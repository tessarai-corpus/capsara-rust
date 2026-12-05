//! Shared HTTP retry policy: 429/503 and dropped connections, honouring server hints, with
//! capped exponential backoff. One policy serves the API client, the upload and the blob download.

use std::time::Duration;

use reqwest::Method;
use serde_json::Value;

use super::RetryConfig;
use crate::crypto::random;
use crate::error::is_sdk_upgrade_required;
use crate::logging::Logger;
use crate::util::time::{now_ms, parse_http_date_ms};

/// A server hint is never waited on for longer than this.
pub(crate) const MAX_SERVER_HINT: Duration = Duration::from_secs(30);

/// The transport-level outcome of a failed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureKind {
    /// A retryable HTTP status (429 or 503).
    // reason: statuses are told apart before classification; the variant names the kind for the
    // retry message, as the TypeScript FailureKind does
    #[cfg_attr(not(test), allow(dead_code))]
    Status,
    /// The connection dropped or could not be made.
    Network,
    /// The request or connection timed out.
    Timeout,
    /// The TLS handshake or certificate check failed; never retried, told apart from a dropped
    /// connection as the other SDKs do.
    Tls,
    /// Not retryable.
    None,
}

/// Whether an HTTP status is retried.
pub(crate) const fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 503)
}

/// Whether an HTTP response is retried: a retryable status, unless the response says this SDK
/// version is no longer supported (426, or a body whose error code is `SDK_UPGRADE_REQUIRED`
/// with any status), which only upgrading the SDK can change.
pub(crate) fn is_retryable_response(status: u16, body: &[u8]) -> bool {
    is_retryable_status(status) && !is_sdk_upgrade_required(status, body)
}

/// Whether a failure of `kind` is retried for `method`: statuses and dropped connections always,
/// timeouts on every method but POST, nothing else.
pub(crate) fn is_retryable(kind: FailureKind, method: &Method) -> bool {
    match kind {
        FailureKind::Status | FailureKind::Network => true,
        FailureKind::Timeout => *method != Method::POST,
        FailureKind::Tls | FailureKind::None => false,
    }
}

/// Whether an error chain holds a TLS failure, which is never retried: a `rustls::Error`
/// anywhere in the chain, an `InvalidData` read while connecting, or a message naming TLS, a
/// certificate, the handshake or a corrupt record.
///
/// The connector wraps the rustls error in nested `io::Error`s (`Other` around `InvalidData`),
/// and `io::Error::source()` skips its own inner error, so the walk descends through
/// `io::Error::get_ref()` as well as `source()`.
fn is_tls_failure(error: &reqwest::Error) -> bool {
    holds_tls_failure(error, error.is_connect())
}

fn holds_tls_failure(error: &(dyn std::error::Error + 'static), connecting: bool) -> bool {
    if error.downcast_ref::<rustls::Error>().is_some() {
        return true;
    }
    if let Some(io) = error.downcast_ref::<std::io::Error>() {
        if connecting && io.kind() == std::io::ErrorKind::InvalidData {
            return true;
        }
        if io
            .get_ref()
            .is_some_and(|inner| holds_tls_failure(inner, connecting))
        {
            return true;
        }
    }
    let text = error.to_string().to_ascii_lowercase();
    if text.contains("tls")
        || text.contains("certificate")
        || text.contains("handshake")
        || text.contains("corrupt message")
    {
        return true;
    }
    error
        .source()
        .is_some_and(|next| holds_tls_failure(next, connecting))
}

/// Classifies a transport error the way the other SDKs read socket error codes: connection
/// drops (`ECONNRESET`, `EPIPE`, `ECONNREFUSED`, `ENOTFOUND`, `EAI_AGAIN`, `ENETUNREACH`,
/// `ENETDOWN`, `EHOSTUNREACH`) are [`FailureKind::Network`]; timeouts (`ETIMEDOUT`,
/// `ECONNABORTED`, `ESOCKETTIMEDOUT`) are [`FailureKind::Timeout`]; a failed handshake, a
/// corrupt TLS record or a rejected certificate is [`FailureKind::Tls`]; everything else is
/// [`FailureKind::None`]. Only the first two kinds are ever retried.
pub(crate) fn classify_transport(error: &reqwest::Error) -> FailureKind {
    if error.is_timeout() {
        return FailureKind::Timeout;
    }
    if is_tls_failure(error) {
        return FailureKind::Tls;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if let Some(io) = current.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind;
            return match io.kind() {
                ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::ConnectionRefused
                | ErrorKind::BrokenPipe
                | ErrorKind::NotConnected
                | ErrorKind::NetworkUnreachable
                | ErrorKind::NetworkDown
                | ErrorKind::HostUnreachable
                | ErrorKind::AddrNotAvailable
                | ErrorKind::UnexpectedEof => FailureKind::Network,
                ErrorKind::TimedOut | ErrorKind::WouldBlock => FailureKind::Timeout,
                _ if error.is_connect() => FailureKind::Network,
                _ => FailureKind::None,
            };
        }
        source = current.source();
    }
    if error.is_connect() || error.is_request() && !error.is_builder() {
        return FailureKind::Network;
    }
    FailureKind::None
}

/// Names a failure for the retry message: the HTTP status, `timeout` or `network error`.
pub(crate) fn describe_failure(status: Option<u16>, kind: FailureKind) -> String {
    match (status, kind) {
        (Some(status), _) => status.to_string(),
        (None, FailureKind::Timeout) => "timeout".to_owned(),
        (None, _) => "network error".to_owned(),
    }
}

/// The retry message every SDK emits, word for word.
pub(crate) fn format_retry_message(
    attempt: u32,
    max_retries: u32,
    failure: &str,
    delay: Duration,
) -> String {
    // reason: the value is finite, non-negative and rounded, so the cast loses nothing
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let rounded_ms = (delay.as_secs_f64() * 1000.0).round() as u64;
    format!("[Capsara SDK] Retry {attempt}/{max_retries} for {failure} - waiting {rounded_ms}ms")
}

/// Seconds from a server hint as a `Duration`. The hint is clamped to [`MAX_SERVER_HINT`] first,
/// which is where [`RetryPolicy::delay`] caps it anyway (the TypeScript `Math.min(hint, maxDelay,
/// 30000)`), so a huge or non-finite value cannot overflow the conversion.
fn hint_seconds_to_duration(seconds: f64) -> Option<Duration> {
    if !seconds.is_finite() || seconds < 0.0 {
        return None;
    }
    Duration::try_from_secs_f64(seconds.min(MAX_SERVER_HINT.as_secs_f64())).ok()
}

/// A `Retry-After` header: seconds (fractions allowed), or an HTTP-date measured from now.
fn parse_retry_after_header(value: &str) -> Option<Duration> {
    let trimmed = value.trim();
    let numeric = {
        let mut parts = trimmed.splitn(2, '.');
        let whole = parts.next().unwrap_or_default();
        let fraction = parts.next();
        !whole.is_empty()
            && whole.bytes().all(|b| b.is_ascii_digit())
            && fraction.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
    };
    if numeric {
        return trimmed
            .parse::<f64>()
            .ok()
            .and_then(hint_seconds_to_duration);
    }
    let date_ms = parse_http_date_ms(trimmed)?;
    let wait = date_ms.saturating_sub(now_ms()).max(0);
    u64::try_from(wait).ok().map(Duration::from_millis)
}

/// The server's suggested delay: `error.retryAfter` seconds in a JSON body, else the
/// `Retry-After` header. `None` when neither is usable.
pub(crate) fn server_suggested_delay(
    body: &[u8],
    headers: &[(String, String)],
) -> Option<Duration> {
    let body_hint = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|json| json.get("error")?.get("retryAfter")?.as_f64())
        .and_then(hint_seconds_to_duration);
    if body_hint.is_some() {
        return body_hint;
    }
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty())
        .and_then(parse_retry_after_header)
}

/// A random fraction in `[0, 1)` from the CSPRNG; `0.5` if the CSPRNG fails.
fn random_fraction() -> f64 {
    let mut bytes = [0u8; 8];
    if random::fill(&mut bytes).is_err() {
        return 0.5;
    }
    // reason: 53 bits of the random word fit a double exactly; the quotient is in [0, 1)
    #[allow(clippy::cast_precision_loss)]
    let fraction = (u64::from_le_bytes(bytes) >> 11) as f64 / 9_007_199_254_740_992.0;
    fraction
}

/// Whole milliseconds of a non-negative, finite duration in milliseconds.
fn millis_to_duration(ms: f64) -> Duration {
    // reason: the value is finite, non-negative and already floored, so the cast loses nothing
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let whole = ms.max(0.0).floor() as u64;
    Duration::from_millis(whole)
}

/// `base * 2^retry_count` plus up to 30 % jitter, capped at `max_delay`, in whole milliseconds.
pub(crate) fn exponential_backoff(
    retry_count: u32,
    base_delay: Duration,
    max_delay: Duration,
) -> Duration {
    let exponent = i32::try_from(retry_count).unwrap_or(i32::MAX);
    let exponential = base_delay.as_secs_f64() * 1000.0 * 2f64.powi(exponent);
    let jitter = random_fraction() * 0.3 * exponential;
    millis_to_duration((exponential + jitter).min(max_delay.as_secs_f64() * 1000.0))
}

/// The resolved retry policy with the logger retry messages go to.
#[derive(Clone)]
pub(crate) struct RetryPolicy {
    /// Maximum retry attempts.
    pub(crate) max_retries: u32,
    /// Base delay of the exponential backoff.
    pub(crate) base_delay: Duration,
    /// Cap on every delay, server hints included.
    pub(crate) max_delay: Duration,
    /// Whether retry attempts are reported through the logger.
    pub(crate) enable_logging: bool,
    /// Where retry messages go: the retry-level callback when set, else the client logger.
    pub(crate) logger: Logger,
    /// The waits this policy was asked for, in order, shared by its clones. A test build
    /// records each wait here and does not sleep, so no test waits out a backoff.
    #[cfg(test)]
    pub(crate) waits: std::sync::Arc<std::sync::Mutex<Vec<Duration>>>,
}

impl RetryPolicy {
    /// Resolves the caller's config: the retry logger wins for retry messages, the client logger
    /// is the fallback.
    pub(crate) fn from_config(config: &RetryConfig, client_logger: &Logger) -> Self {
        Self {
            max_retries: config.max_retries,
            base_delay: config.base_delay,
            max_delay: config.max_delay,
            enable_logging: config.enable_logging,
            logger: config.logger.as_ref().map_or_else(
                || client_logger.clone(),
                |sink| Logger::new(Some(std::sync::Arc::clone(sink))),
            ),
            #[cfg(test)]
            waits: std::sync::Arc::default(),
        }
    }

    /// Waits `delay` before the next attempt.
    #[cfg(not(test))]
    pub(crate) async fn wait(&self, delay: Duration) {
        let _ = self;
        tokio::time::sleep(delay).await;
    }

    /// Records `delay` and lets other tasks run, without sleeping: the delay a policy chose is
    /// what a test checks, never the time it took.
    #[cfg(test)]
    pub(crate) async fn wait(&self, delay: Duration) {
        match self.waits.lock() {
            Ok(mut waits) => waits.push(delay),
            Err(poisoned) => poisoned.into_inner().push(delay),
        }
        tokio::task::yield_now().await;
    }

    /// The waits recorded so far.
    #[cfg(test)]
    pub(crate) fn recorded_waits(&self) -> Vec<Duration> {
        match self.waits.lock() {
            Ok(waits) => waits.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Whether another attempt is allowed after `retry_count` retries.
    pub(crate) const fn can_retry(&self, retry_count: u32) -> bool {
        retry_count < self.max_retries
    }

    /// The delay before the next attempt: the server hint capped at `min(max_delay, 30 s)`, else
    /// exponential backoff.
    pub(crate) fn delay(&self, retry_count: u32, server_delay: Option<Duration>) -> Duration {
        server_delay.map_or_else(
            || exponential_backoff(retry_count, self.base_delay, self.max_delay),
            |hint| {
                millis_to_duration(
                    hint.min(self.max_delay).min(MAX_SERVER_HINT).as_secs_f64() * 1000.0,
                )
            },
        )
    }

    /// Reports one retry attempt when logging is enabled.
    pub(crate) fn log_attempt(&self, attempt: u32, failure: &str, delay: Duration) {
        if self.enable_logging {
            self.logger.log(&format_retry_message(
                attempt,
                self.max_retries,
                failure,
                delay,
            ));
        }
    }

    /// Reports any other message when logging is enabled.
    pub(crate) fn log(&self, message: &str) {
        if self.enable_logging {
            self.logger.log(message);
        }
    }
}

impl core::fmt::Debug for RetryPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut out = f.debug_struct("RetryPolicy");
        out.field("max_retries", &self.max_retries)
            .field("base_delay", &self.base_delay)
            .field("max_delay", &self.max_delay)
            .field("enable_logging", &self.enable_logging)
            .field("logger", &self.logger);
        #[cfg(test)]
        out.field("waits", &self.waits);
        out.finish()
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap and plain arithmetic
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use reqwest::Method;

    use super::{
        FailureKind, MAX_SERVER_HINT, RetryPolicy, describe_failure, exponential_backoff,
        format_retry_message, is_retryable, is_retryable_response, is_retryable_status,
        server_suggested_delay,
    };
    use crate::http::RetryConfig;
    use crate::logging::Logger;

    #[test]
    fn huge_server_hints_are_capped_at_30_seconds_instead_of_panicking() {
        // TypeScript: Math.min(hint, maxDelay, 30000); a value past Duration's range used to panic
        let body = server_suggested_delay(br#"{"error":{"retryAfter":1e20}}"#, &[]);
        assert_eq!(body, Some(MAX_SERVER_HINT));
        let header =
            server_suggested_delay(b"{}", &headers(&[("retry-after", "99999999999999999999")]));
        assert_eq!(header, Some(MAX_SERVER_HINT));
        let infinite = server_suggested_delay(b"{}", &headers(&[("retry-after", "1e400")]));
        assert_eq!(
            infinite, None,
            "not a plain number: ignored, as in TypeScript"
        );
        let negative = server_suggested_delay(br#"{"error":{"retryAfter":-1}}"#, &[]);
        assert_eq!(negative, None);
        let policy = RetryPolicy::from_config(&RetryConfig::default(), &Logger::silent());
        assert_eq!(policy.delay(0, body), MAX_SERVER_HINT);
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn only_429_and_503_are_retryable_statuses() {
        assert!(is_retryable_status(429));
        assert!(is_retryable_status(503));
        for status in [400, 401, 404, 408, 500, 502, 504] {
            assert!(!is_retryable_status(status), "{status}");
        }
    }

    /// retry-interceptor.test.ts (PQ1 additions, "a server that no longer accepts this SDK
    /// version"): a 429 or 503 whose body code is `SDK_UPGRADE_REQUIRED`, and any 426, is not
    /// retried; an ordinary 429 or 503 still is.
    #[test]
    fn an_upgrade_required_answer_is_never_retried() {
        let upgrade =
            br#"{"error":{"code":"SDK_UPGRADE_REQUIRED","message":"Upgrade the SDK to 3.0.0","retryAfter":1}}"#;
        assert!(!is_retryable_response(503, upgrade));
        assert!(!is_retryable_response(429, upgrade));
        for body in [
            upgrade.as_slice(),
            br#"{"error":{"code":"OTHER","message":"x"}}"#.as_slice(),
            b"".as_slice(),
        ] {
            assert!(!is_retryable_response(426, body));
        }
        let busy = br#"{"error":{"code":"SERVICE_UNAVAILABLE","message":"Busy"}}"#;
        assert!(is_retryable_response(503, busy));
        assert!(is_retryable_response(429, b""));
        assert!(!is_retryable_response(500, busy));
    }

    #[test]
    fn timeouts_are_retried_on_every_method_but_post() {
        assert!(is_retryable(FailureKind::Status, &Method::POST));
        assert!(is_retryable(FailureKind::Network, &Method::POST));
        assert!(is_retryable(FailureKind::Timeout, &Method::GET));
        assert!(is_retryable(FailureKind::Timeout, &Method::DELETE));
        assert!(!is_retryable(FailureKind::Timeout, &Method::POST));
        assert!(!is_retryable(FailureKind::None, &Method::GET));
    }

    #[test]
    fn server_hint_comes_from_the_body_then_the_header() {
        assert_eq!(
            server_suggested_delay(br#"{"error":{"retryAfter":2}}"#, &[]),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            server_suggested_delay(
                br#"{"error":{"retryAfter":1.5}}"#,
                &headers(&[("retry-after", "9")])
            ),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            server_suggested_delay(
                br#"{"error":{"retryAfter":-1}}"#,
                &headers(&[("Retry-After", "4")])
            ),
            Some(Duration::from_secs(4))
        );
        assert_eq!(
            server_suggested_delay(b"not json", &headers(&[("retry-after", "0.25")])),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            server_suggested_delay(b"", &headers(&[("retry-after", "")])),
            None
        );
        assert_eq!(
            server_suggested_delay(b"", &headers(&[("retry-after", "soon")])),
            None
        );
        assert_eq!(server_suggested_delay(b"", &[]), None);
        let past = server_suggested_delay(
            b"",
            &headers(&[("retry-after", "Wed, 21 Oct 2015 07:28:00 GMT")]),
        )
        .unwrap();
        assert_eq!(past, Duration::ZERO, "an HTTP-date in the past waits zero");
    }

    #[test]
    fn backoff_doubles_with_jitter_under_the_cap() {
        let base = Duration::from_secs(1);
        let max = Duration::from_secs(30);
        for retry in 0..3u32 {
            let delay = exponential_backoff(retry, base, max);
            let exponential = 1000u128 << retry;
            assert!(delay.as_millis() >= exponential, "{retry}: {delay:?}");
            assert!(
                delay.as_millis() <= exponential + exponential * 3 / 10,
                "{retry}: {delay:?}"
            );
        }
        assert_eq!(exponential_backoff(10, base, max), max);
    }

    #[test]
    fn policy_caps_server_hints_at_max_delay_and_30_seconds() {
        let policy = RetryPolicy::from_config(&RetryConfig::default(), &Logger::silent());
        assert_eq!(policy.max_retries, 3);
        assert!(policy.can_retry(2));
        assert!(!policy.can_retry(3));
        assert_eq!(
            policy.delay(0, Some(Duration::from_secs(5))),
            Duration::from_secs(5)
        );
        assert_eq!(
            policy.delay(0, Some(Duration::from_secs(120))),
            MAX_SERVER_HINT
        );
        let short = RetryConfig {
            max_delay: Duration::from_secs(2),
            ..RetryConfig::default()
        };
        let policy = RetryPolicy::from_config(&short, &Logger::silent());
        assert_eq!(
            policy.delay(0, Some(Duration::from_secs(5))),
            Duration::from_secs(2)
        );
        assert!(policy.delay(5, None) <= Duration::from_secs(2));
    }

    #[test]
    fn retry_messages_match_the_shared_text_and_go_to_the_right_logger() {
        assert_eq!(
            format_retry_message(1, 3, "503", Duration::from_millis(1234)),
            "[Capsara SDK] Retry 1/3 for 503 - waiting 1234ms"
        );
        assert_eq!(describe_failure(Some(429), FailureKind::Status), "429");
        assert_eq!(describe_failure(None, FailureKind::Timeout), "timeout");
        assert_eq!(
            format_retry_message(1, 3, "503", Duration::from_micros(1600)),
            "[Capsara SDK] Retry 1/3 for 503 - waiting 2ms",
            "the message rounds like Math.round"
        );
        assert!(!is_retryable(FailureKind::Tls, &Method::GET));
        assert_eq!(
            describe_failure(None, FailureKind::Network),
            "network error"
        );

        let client_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let retry_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let client_sink = Arc::clone(&client_seen);
        let client_logger = Logger::new(Some(Arc::new(move |m: &str| {
            client_sink.lock().unwrap().push(m.to_owned());
        })));

        let silent_policy = RetryPolicy::from_config(&RetryConfig::default(), &client_logger);
        silent_policy.log_attempt(1, "503", Duration::from_secs(1));
        assert!(
            client_seen.lock().unwrap().is_empty(),
            "enable_logging gates retry messages"
        );

        let mut enabled = RetryConfig {
            enable_logging: true,
            ..RetryConfig::default()
        };
        let policy = RetryPolicy::from_config(&enabled, &client_logger);
        policy.log_attempt(1, "503", Duration::from_secs(1));
        assert_eq!(
            *client_seen.lock().unwrap(),
            ["[Capsara SDK] Retry 1/3 for 503 - waiting 1000ms"]
        );

        let retry_sink = Arc::clone(&retry_seen);
        enabled.logger = Some(Arc::new(move |m: &str| {
            retry_sink.lock().unwrap().push(m.to_owned());
        }));
        let policy = RetryPolicy::from_config(&enabled, &client_logger);
        policy.log_attempt(2, "network error", Duration::from_millis(2000));
        assert_eq!(
            *retry_seen.lock().unwrap(),
            ["[Capsara SDK] Retry 2/3 for network error - waiting 2000ms"]
        );
        assert_eq!(
            client_seen.lock().unwrap().len(),
            1,
            "the retry logger takes the message instead"
        );
    }
}
