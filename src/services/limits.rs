//! System limits: the per-field parse of a `/api/limits` body with that field's fallback, and
//! the cached fetch (7 days from the API, 60 seconds for the fallback).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::http::{ApiRequest, HttpClient, HttpResponse};
use crate::logging::Logger;
use crate::types::SystemLimits;
use crate::util::clock::Clock;

/// How long limits from the API are kept.
pub(crate) const CACHE_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// How long the fallback is kept after a failed fetch.
pub(crate) const FALLBACK_TTL: Duration = Duration::from_secs(60);

/// The message logged when the fallback is used.
pub(crate) const FALLBACK_MESSAGE: &str = "Could not fetch system limits, using fallback values";

/// A field value is used only when it is a finite JSON number above zero.
fn positive_number(record: &Map<String, Value>, key: &str) -> Option<f64> {
    record
        .get(key)
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite() && *value > 0.0)
}

// reason: the value is finite, non-negative and clamped below 2^64 before the cast
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
const fn to_u64(value: f64) -> u64 {
    value.clamp(0.0, 18_446_744_073_709_551_615.0) as u64
}

/// A floored limit: the field floored and at least `min`, else the fallback.
fn floored(record: &Map<String, Value>, key: &str, min: u64, fallback: u64) -> u64 {
    positive_number(record, key).map_or(fallback, |value| to_u64(value.floor()).max(min))
}

/// A ceiled limit: the field ceiled (so at least 1), else the fallback.
fn ceiled(record: &Map<String, Value>, key: &str, fallback: u64) -> u64 {
    positive_number(record, key).map_or(fallback, |value| to_u64(value.ceil()))
}

/// Reads each limit separately from a `/api/limits` body, the 2.0.1 rule shared by every SDK.
///
/// A field is used only when it is a finite JSON number above zero; any other field takes its
/// own fallback. `maxFileSize` and `maxTotalSize` floor to at least 0; `maxRequestSize`,
/// `maxRequestFieldBytes` and `maxFilesPerRequest` floor to at least 1; `maxFilesPerCapsa`
/// ceils; `maxExpirationDays` stays as sent. Returns `None` when the body is not an object, in
/// which case the whole fallback applies.
pub(crate) fn parse_limits(body: &Value) -> Option<SystemLimits> {
    let record = body.as_object()?;
    let fallback = SystemLimits::fallback();
    Some(SystemLimits {
        max_file_size: floored(record, "maxFileSize", 0, fallback.max_file_size),
        max_files_per_capsa: ceiled(record, "maxFilesPerCapsa", fallback.max_files_per_capsa),
        max_total_size: floored(record, "maxTotalSize", 0, fallback.max_total_size),
        max_request_size: floored(record, "maxRequestSize", 1, fallback.max_request_size),
        max_request_field_bytes: floored(
            record,
            "maxRequestFieldBytes",
            1,
            fallback.max_request_field_bytes,
        ),
        max_files_per_request: floored(
            record,
            "maxFilesPerRequest",
            1,
            fallback.max_files_per_request,
        ),
        max_expiration_days: positive_number(record, "maxExpirationDays")
            .unwrap_or(fallback.max_expiration_days),
    })
}

struct Cached {
    limits: SystemLimits,
    expires_at: Instant,
}

/// `GET /api/limits` with the shared cache rules; never fails.
pub(crate) struct LimitsService {
    http: Arc<HttpClient>,
    cached: Mutex<Option<Cached>>,
    logger: Logger,
    cache_ttl: Duration,
    fallback_ttl: Duration,
    clock: Clock,
}

impl LimitsService {
    /// A service over `http`, reporting the fallback through `logger`, with the shared TTLs.
    pub(crate) fn new(http: Arc<HttpClient>, logger: Logger) -> Self {
        Self::with_ttls(http, logger, CACHE_TTL, FALLBACK_TTL)
    }

    /// A service with explicit TTLs for the API limits and the fallback.
    pub(crate) fn with_ttls(
        http: Arc<HttpClient>,
        logger: Logger,
        cache_ttl: Duration,
        fallback_ttl: Duration,
    ) -> Self {
        Self {
            http,
            cached: Mutex::new(None),
            logger,
            cache_ttl,
            fallback_ttl,
            clock: Clock::default(),
        }
    }

    /// The clock the cached limits are timed by; a test moves it forward instead of sleeping.
    #[cfg(test)]
    pub(crate) const fn clock(&self) -> &Clock {
        &self.clock
    }

    /// Drops the cached limits.
    #[cfg(test)]
    pub(crate) fn clear_cache(&self) {
        match self.cached.lock() {
            Ok(mut guard) => *guard = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
    }

    fn cached(&self) -> Option<SystemLimits> {
        let mut guard = match self.cached.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        match guard.as_ref() {
            Some(entry) if self.clock.now() < entry.expires_at => Some(entry.limits),
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        }
    }

    fn store(&self, limits: SystemLimits, ttl: Duration) {
        let entry = Cached {
            limits,
            expires_at: {
                let now = self.clock.now();
                now.checked_add(ttl).unwrap_or(now)
            },
        };
        match self.cached.lock() {
            Ok(mut guard) => *guard = Some(entry),
            Err(poisoned) => *poisoned.into_inner() = Some(entry),
        }
    }

    /// The limits: cached, else fetched; the fallback (cached for 60 seconds, with one logger
    /// message) when the fetch fails or the body is not an object.
    pub(crate) async fn get_limits(&self) -> SystemLimits {
        if let Some(limits) = self.cached() {
            return limits;
        }
        let mut budget = 0;
        let fetched = self
            .http
            .send(&ApiRequest::get("/api/limits"), &mut budget)
            .await
            .ok()
            .filter(HttpResponse::is_success)
            .and_then(|response| response.json())
            .and_then(|json| parse_limits(&json));
        fetched.map_or_else(
            || {
                self.logger.log(FALLBACK_MESSAGE);
                let limits = SystemLimits::fallback();
                self.store(limits, self.fallback_ttl);
                limits
            },
            |limits| {
                self.store(limits, self.cache_ttl);
                limits
            },
        )
    }
}

impl core::fmt::Debug for LimitsService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LimitsService")
            .field("cached", &self.cached())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap, indexing and float comparison
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::float_cmp)]
mod tests {
    use serde_json::{Value, json};

    use super::{CACHE_TTL, FALLBACK_TTL, parse_limits};
    use crate::types::SystemLimits;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/parity-vectors.json")).unwrap()
    }

    #[test]
    fn parity_vector_cases() {
        let vectors = vectors();
        let fallback: SystemLimits =
            serde_json::from_value(vectors["limits"]["fallback"].clone()).unwrap();
        assert_eq!(fallback, SystemLimits::fallback());
        for case in vectors["limits"]["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let expected: SystemLimits = serde_json::from_value(case["expected"].clone()).unwrap();
            let parsed = parse_limits(&case["body"]).unwrap_or(fallback);
            assert_eq!(parsed, expected, "{name}");
        }
    }

    #[test]
    fn rejects_non_finite_and_non_positive_numbers_per_field() {
        let limits = parse_limits(&json!({
            "maxFileSize": -1,
            "maxFilesPerCapsa": 0,
            "maxTotalSize": 5,
            "maxRequestSize": -5.5,
            "maxExpirationDays": "30"
        }))
        .unwrap();
        assert_eq!(limits.max_file_size, 52_428_800);
        assert_eq!(limits.max_files_per_capsa, 500);
        assert_eq!(limits.max_total_size, 5);
        assert_eq!(limits.max_request_size, 2_147_483_648);
        assert_eq!(limits.max_expiration_days, 3650.0);
    }

    #[test]
    fn fractions_below_one_follow_each_fields_floor() {
        let limits = parse_limits(&json!({
            "maxFileSize": 0.4,
            "maxFilesPerCapsa": 0.4,
            "maxTotalSize": 0.4,
            "maxRequestSize": 0.4,
            "maxRequestFieldBytes": 0.4,
            "maxFilesPerRequest": 0.2,
            "maxExpirationDays": 0.4
        }))
        .unwrap();
        assert_eq!(limits.max_file_size, 0);
        assert_eq!(limits.max_files_per_capsa, 1);
        assert_eq!(limits.max_total_size, 0);
        assert_eq!(limits.max_request_size, 1);
        assert_eq!(limits.max_request_field_bytes, 1);
        assert_eq!(limits.max_files_per_request, 1);
        assert_eq!(limits.max_expiration_days, 0.4);
    }

    #[test]
    fn fractions_above_one_floor_every_limit_but_the_file_count() {
        let limits = parse_limits(&json!({
            "maxFileSize": 2.5,
            "maxFilesPerCapsa": 2.5,
            "maxTotalSize": 2.5,
            "maxRequestSize": 2.5,
            "maxRequestFieldBytes": 2.5,
            "maxFilesPerRequest": 2.5,
            "maxExpirationDays": 2.5
        }))
        .unwrap();
        assert_eq!(limits.max_file_size, 2);
        assert_eq!(limits.max_files_per_capsa, 3);
        assert_eq!(limits.max_total_size, 2);
        assert_eq!(limits.max_request_size, 2);
        assert_eq!(limits.max_request_field_bytes, 2);
        assert_eq!(limits.max_files_per_request, 2);
        assert_eq!(limits.max_expiration_days, 2.5);
    }

    #[test]
    fn huge_numbers_saturate_instead_of_wrapping() {
        let limits =
            parse_limits(&json!({ "maxFileSize": 1e300, "maxFilesPerCapsa": 1e300 })).unwrap();
        assert_eq!(limits.max_file_size, u64::MAX);
        assert_eq!(limits.max_files_per_capsa, u64::MAX);
    }

    #[test]
    fn returns_none_for_a_non_object_body() {
        assert!(parse_limits(&Value::Null).is_none());
        assert!(parse_limits(&json!("x")).is_none());
        assert!(parse_limits(&json!([1])).is_none());
        assert!(parse_limits(&json!(7)).is_none());
        assert_eq!(parse_limits(&json!({})).unwrap(), SystemLimits::fallback());
    }

    #[test]
    fn clear_cache_empties_the_cache_and_ttls_are_configurable() {
        let http = std::sync::Arc::new(
            crate::http::HttpClient::new(
                "https://api.test.local",
                "UA".to_owned(),
                crate::http::TimeoutConfig::default(),
                crate::http::RetryPolicy::from_config(
                    &crate::http::RetryConfig::default(),
                    &crate::logging::Logger::silent(),
                ),
            )
            .unwrap(),
        );
        let service = super::LimitsService::with_ttls(
            http,
            crate::logging::Logger::silent(),
            std::time::Duration::from_millis(5),
            std::time::Duration::from_millis(1),
        );
        service.store(SystemLimits::fallback(), std::time::Duration::from_secs(60));
        assert!(service.cached().is_some());
        service.clear_cache();
        assert!(service.cached().is_none());
        assert!(format!("{service:?}").contains("cached: None"));
    }

    #[test]
    fn cache_ttls_match_the_shared_defaults() {
        let vectors = vectors();
        assert_eq!(
            CACHE_TTL.as_millis(),
            vectors["defaults"]["limitsCache"]["ttlMs"]
                .as_u64()
                .unwrap()
                .into()
        );
        assert_eq!(
            FALLBACK_TTL.as_millis(),
            vectors["defaults"]["limitsCache"]["fallbackTtlMs"]
                .as_u64()
                .unwrap()
                .into()
        );
    }
}
