//! Authentication: login, refresh, logout, token state, and the JWT issuer/audience check.
//!
//! Every received access token has its `iss`/`aud` claims compared with the expected values and a
//! mismatch reported through the logger only; it never fails a call. The 401 refresh is
//! single-flight: concurrent callers share one refresh.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde_json::{Map, Value, json};

use crate::error::{ApiDomain, Error, Result, StateError, StateErrorCode, is_sdk_upgrade_required};
use crate::http::{ApiRequest, HttpClient, HttpResponse};
use crate::logging::Logger;
use crate::secrets::{AccessToken, RefreshToken};
use crate::types::{AuthCredentials, AuthResponse};
use crate::util::time::now_ms;

/// The issuer every Capsara token carries.
pub(crate) const DEFAULT_ISSUER: &str = "capsara.api";

/// The audience every Capsara token carries.
pub(crate) const DEFAULT_AUDIENCE: &str = "capsara.api:app";

/// Rendered claim values longer than this are cut, so a hostile token cannot inflate the log.
const MAX_RENDERED_CLAIM_LENGTH: usize = 200;

/// The access-token expiry buffer, in seconds.
const EXPIRY_BUFFER_SECS: i64 = 30;

#[derive(Default)]
struct TokenState {
    access: Option<AccessToken>,
    refresh: Option<RefreshToken>,
    expires_at_ms: Option<i64>,
    generation: u64,
    last_refresh_error: Option<Error>,
}

/// base64url as a token's payload is read: padded or unpadded, as the other SDKs read it. The
/// payload only feeds the expiry and the issuer and audience checks, which never fail a call;
/// no key, signature or ciphertext is decoded this way.
const JWT_SEGMENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// Decodes a JWT's payload segment into a JSON object; `None` for anything else.
pub(crate) fn decode_jwt_payload(token: &str) -> Option<Map<String, Value>> {
    let mut parts = token.split('.');
    let (_header, payload, _signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || payload.is_empty() {
        return None;
    }
    let bytes = JWT_SEGMENT.decode(payload).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    match serde_json::from_str::<Value>(&neutralize_out_of_range_numbers(&text)).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Replaces every numeric literal that does not fit a finite `f64` with `null`, so a payload
/// JavaScript reads with an `Infinity` claim still parses here and its other claims are checked.
fn neutralize_out_of_range_numbers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    let mut in_string = false;
    let mut escaped = false;
    while let Some((index, ch)) = chars.next() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            continue;
        }
        if ch == '-' || ch.is_ascii_digit() {
            let mut end = index.saturating_add(ch.len_utf8());
            while let Some(&(next_index, next)) = chars.peek() {
                if next.is_ascii_digit() || matches!(next, '.' | 'e' | 'E' | '+' | '-') {
                    end = next_index.saturating_add(next.len_utf8());
                    chars.next();
                } else {
                    break;
                }
            }
            let literal = text.get(index..end).unwrap_or_default();
            match literal.parse::<f64>() {
                Ok(value) if value.is_finite() => out.push_str(literal),
                _ => out.push_str("null"),
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// A claim usable for comparison: a non-empty string.
fn string_claim(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| !text.is_empty())
}

/// The usable audiences: a non-empty string, or the non-empty string members of an array.
fn audience_claims(value: &Value) -> Option<Vec<&str>> {
    let members: Vec<&str> = match value {
        Value::Array(items) => items.iter().filter_map(string_claim).collect(),
        other => string_claim(other).into_iter().collect(),
    };
    (!members.is_empty()).then_some(members)
}

/// Makes a claim value safe for a log line: control characters become `?`, and values longer
/// than 200 code points are cut to that many plus `...`.
pub(crate) fn render_claim_value(value: &str) -> String {
    let mut rendered: String = value
        .chars()
        .take(MAX_RENDERED_CLAIM_LENGTH)
        .map(|ch| {
            if u32::from(ch) <= 0x1f || ch == '\u{7f}' {
                '?'
            } else {
                ch
            }
        })
        .collect();
    if value.chars().count() > MAX_RENDERED_CLAIM_LENGTH {
        rendered.push_str("...");
    }
    rendered
}

/// 2^63: a millisecond value at or beyond this magnitude is not an expiry.
const INT64_LIMIT_MS: f64 = 9_223_372_036_854_775_808.0;

/// The `exp` claim in milliseconds, the 2.0.1 rule shared by every SDK: any finite non-zero JSON
/// number (integer, fraction or exponent form, negatives included) whose value in milliseconds is
/// finite and inside the signed 64-bit range, truncated toward zero; `None` for anything else.
fn jwt_expiry_ms(payload: &Map<String, Value>) -> Option<i64> {
    let exp = payload.get("exp")?.as_f64()?;
    if !exp.is_finite() || exp == 0.0 {
        return None;
    }
    let ms = exp * 1000.0;
    if !ms.is_finite() || ms.abs() >= INT64_LIMIT_MS {
        return None;
    }
    // reason: the value is finite and strictly inside the i64 range; `as` truncates toward zero
    #[allow(clippy::cast_possible_truncation)]
    let ms = ms as i64;
    Some(ms)
}

/// How a refresh ended, shared by every caller that waited on it.
#[derive(Debug, Clone)]
pub(crate) enum RefreshOutcome {
    /// A new access token is in place; replay the request.
    Refreshed,
    /// The refresh failed; the error is the one to surface.
    Failed(Error),
    /// No refresh token is held, or the tokens changed hands (login, logout, `set_token`) while
    /// the refresh ran; the caller's response stands.
    NotPossible,
}

/// What a caller does after asking for a refresh: wait on the one in flight, or take an answer
/// that needed no request.
enum RefreshStart {
    /// Wait for this refresh's outcome.
    Wait(tokio::sync::watch::Receiver<Option<RefreshOutcome>>),
    /// Already decided.
    Done(RefreshOutcome),
}

/// The refresh that is in flight, if any: the token generation it was started for, the channel
/// its outcome arrives on, and the handle that aborts its task when the client goes away.
struct InFlightRefresh {
    generation: u64,
    outcome: tokio::sync::watch::Receiver<Option<RefreshOutcome>>,
    abort: tokio::task::AbortHandle,
}

/// Login, refresh and logout, holding the party's tokens.
///
/// Clones share one token store, so the refresh task spawned by [`AuthService::refresh_outcome`]
/// can store the rotated tokens even when the caller that triggered it is cancelled.
#[derive(Clone)]
pub(crate) struct AuthService {
    http: Arc<HttpClient>,
    state: Arc<Mutex<TokenState>>,
    refresh_in_flight: Arc<Mutex<Option<InFlightRefresh>>>,
    /// How many callers have begun to wait for a refresh, in all. A test waits on it to know
    /// that several callers share one refresh before it lets the server answer.
    #[cfg(test)]
    refresh_waiters: Arc<tokio::sync::watch::Sender<usize>>,
    expected_issuer: String,
    expected_audience: String,
    logger: Logger,
}

impl AuthService {
    /// A service over `http` checking tokens against the given issuer and audience (defaults
    /// `capsara.api` / `capsara.api:app`).
    pub(crate) fn new(
        http: Arc<HttpClient>,
        expected_issuer: Option<String>,
        expected_audience: Option<String>,
        logger: Logger,
    ) -> Self {
        Self {
            http,
            state: Arc::new(Mutex::new(TokenState::default())),
            refresh_in_flight: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            refresh_waiters: Arc::new(tokio::sync::watch::Sender::new(0)),
            expected_issuer: expected_issuer.unwrap_or_else(|| DEFAULT_ISSUER.to_owned()),
            expected_audience: expected_audience.unwrap_or_else(|| DEFAULT_AUDIENCE.to_owned()),
            logger,
        }
    }

    fn with_state<T>(&self, f: impl FnOnce(&mut TokenState) -> T) -> T {
        match self.state.lock() {
            Ok(mut guard) => f(&mut guard),
            Err(poisoned) => f(&mut poisoned.into_inner()),
        }
    }

    /// Compares the token's issuer and audience with the expected values and reports a mismatch
    /// through the logger; then reads its expiry. A malformed payload reads as "no expiry".
    fn validate_and_extract_expiry(&self, token: &str) -> Option<i64> {
        let payload = decode_jwt_payload(token)?;
        self.check_claims(&payload);
        jwt_expiry_ms(&payload)
    }

    /// The issuer/audience check, reporting through the logger only.
    pub(crate) fn check_claims(&self, payload: &Map<String, Value>) {
        if let Some(issuer) = payload.get("iss").and_then(string_claim) {
            if issuer != self.expected_issuer {
                self.logger.log(&format!(
                    "JWT issuer mismatch: expected '{}', got '{}'",
                    self.expected_issuer,
                    render_claim_value(issuer)
                ));
            }
        }
        if let Some(audiences) = payload.get("aud").and_then(audience_claims) {
            if !audiences.contains(&self.expected_audience.as_str()) {
                let rendered: Vec<String> =
                    audiences.iter().map(|a| render_claim_value(a)).collect();
                self.logger.log(&format!(
                    "JWT audience mismatch: expected '{}', got '{}'",
                    self.expected_audience,
                    rendered.join(", ")
                ));
            }
        }
    }

    /// Stores a received token pair: `expiresIn` decides the expiry when present, else the JWT.
    fn store_tokens(
        &self,
        access: AccessToken,
        refresh: Option<RefreshToken>,
        expires_in: Option<f64>,
        keep_refresh: Option<RefreshToken>,
    ) {
        // Unconditional: with no generation to check, the store always happens.
        self.store_tokens_for_generation(None, access, refresh, expires_in, keep_refresh);
    }

    /// Stores a received token pair unless the token generation has moved on from `generation`
    /// (a login, logout, `destroy` or `set_tokens` in the meantime): the check and the store
    /// happen under one lock, so a refresh that finishes late cannot overwrite them. Returns
    /// whether the tokens were stored. `None` stores unconditionally.
    fn store_tokens_for_generation(
        &self,
        generation: Option<u64>,
        access: AccessToken,
        refresh: Option<RefreshToken>,
        expires_in: Option<f64>,
        keep_refresh: Option<RefreshToken>,
    ) -> bool {
        let jwt_expiry = self.validate_and_extract_expiry(access.as_str());
        let expires_at = match expires_in {
            Some(seconds) if seconds != 0.0 && seconds.is_finite() => {
                let delta = (seconds * 1000.0).floor();
                // reason: finite seconds; the cast saturates far beyond any date
                #[allow(clippy::cast_possible_truncation)]
                let delta = delta as i64;
                Some(now_ms().saturating_add(delta))
            }
            _ => jwt_expiry,
        };
        self.with_state(|state| {
            if generation.is_some_and(|expected| expected != state.generation) {
                return false;
            }
            state.access = Some(access);
            state.refresh = refresh.filter(|token| !token.is_empty()).or(keep_refresh);
            state.expires_at_ms = expires_at;
            state.last_refresh_error = None;
            true
        })
    }

    /// The token generation: bumped by login, logout, `set_token`, `set_tokens` and
    /// `set_refresh_token`.
    #[cfg(test)]
    pub(crate) fn generation(&self) -> u64 {
        self.with_state(|state| state.generation)
    }

    /// Sends a request whose body carries a secret (a password or a refresh token), then
    /// zeroizes the SDK's copy of that body. The transport's own serialized buffer is not the
    /// SDK's to clear.
    async fn send_secret(&self, mut request: ApiRequest) -> Result<HttpResponse> {
        let mut budget = 0;
        let outcome = self.http.send(&request, &mut budget).await;
        request.zeroize_body();
        outcome
    }

    /// The stored expiry in milliseconds since the epoch, when one is known.
    #[cfg(test)]
    pub(crate) fn token_expires_at_ms(&self) -> Option<i64> {
        self.with_state(|state| state.expires_at_ms)
    }

    /// Whether the access token is expired, or will be within `buffer_secs`.
    // reason: exposed to the golden harness hooks in the next build step
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_token_expired(&self, buffer_secs: i64) -> bool {
        self.with_state(|state| {
            state.expires_at_ms.is_none_or(|expires| {
                now_ms() >= expires.saturating_sub(buffer_secs.saturating_mul(1000))
            })
        })
    }

    /// `POST /api/auth/login`.
    ///
    /// # Errors
    ///
    /// A 400 `VALIDATION_ERROR` as a base API error; every other failure as an auth API error;
    /// `NETWORK_ERROR` when the server cannot be reached; `INVALID_RESPONSE` for a body without
    /// the login shape.
    pub(crate) async fn login(&self, credentials: &AuthCredentials) -> Result<AuthResponse> {
        let body = json!({ "partyId": credentials.party_id.as_str(), "password": credentials.password.as_str() });
        let response = self
            .send_secret(ApiRequest::post("/api/auth/login", body))
            .await
            .map_err(|error| error.for_domain(ApiDomain::Auth))?;
        if !response.is_success() {
            let error = response.into_api_error(ApiDomain::Auth);
            let domain = if error.status == 400 && error.code == "VALIDATION_ERROR" {
                ApiDomain::Base
            } else {
                ApiDomain::Auth
            };
            return Err(Error::Api(Box::new(crate::error::ApiError {
                domain,
                ..error
            })));
        }
        // The body as the server sends it: both tokens present and non-empty.
        // Anything else is a malformed server response, in every SDK alike.
        let parsed: AuthResponse =
            serde_json::from_slice(&response.body).map_err(|_| invalid_auth_response())?;
        if parsed.access_token.is_empty() || parsed.refresh_token.is_empty() {
            return Err(invalid_auth_response());
        }
        self.with_state(|state| state.generation = state.generation.saturating_add(1));
        self.store_tokens(
            AccessToken::new(parsed.access_token.as_str()),
            Some(RefreshToken::new(parsed.refresh_token.as_str())),
            parsed.expires_in,
            None,
        );
        Ok(parsed)
    }

    /// Refreshes the access token once for every concurrent caller: `true` when a new token is
    /// in place, `false` when there is no refresh token or the refresh failed (see
    /// [`AuthService::last_refresh_error`]).
    // reason: the boolean form serves the ported tests; the services use `refresh_outcome`
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn refresh(&self) -> bool {
        matches!(self.refresh_outcome().await, RefreshOutcome::Refreshed)
    }

    /// Refreshes the access token once for every concurrent caller, the TypeScript single
    /// in-flight promise: callers that see a 401 while a refresh for the same token generation
    /// is running wait for that refresh and share its outcome, success or failure.
    ///
    /// The refresh itself runs in a spawned task, so a caller that is cancelled (a timeout, a
    /// `select!`) after the server rotated the refresh token cannot leave the client holding the
    /// revoked one: the task stores the new pair regardless.
    pub(crate) async fn refresh_outcome(&self) -> RefreshOutcome {
        let (generation, refresh_token, access_before) = self.with_state(|state| {
            (
                state.generation,
                state.refresh.clone(),
                state.access.clone(),
            )
        });
        let Some(refresh_token) = refresh_token else {
            return RefreshOutcome::NotPossible;
        };
        let mut receiver =
            match self.join_or_start_refresh(generation, access_before.as_ref(), refresh_token) {
                RefreshStart::Done(outcome) => return outcome,
                RefreshStart::Wait(receiver) => receiver,
            };
        #[cfg(test)]
        self.refresh_waiters
            .send_modify(|waiters| *waiters = waiters.saturating_add(1));
        // A receive error means the task ended without an outcome (it panicked): nothing stored.
        receiver.wait_for(Option::is_some).await.map_or_else(
            |_| RefreshOutcome::NotPossible,
            |outcome| outcome.clone().unwrap_or(RefreshOutcome::NotPossible),
        )
    }

    /// Resolves once `callers` callers, in all, have begun to wait for a refresh.
    ///
    /// # Panics
    ///
    /// When that many callers are not waiting within ten seconds: a test that waits for
    /// callers which never come fails with a message, it does not hang.
    #[cfg(test)]
    // reason: a test-only wait that must fail loudly instead of hanging
    #[allow(clippy::panic)]
    pub(crate) async fn refresh_waiters_reached(&self, callers: usize) {
        let mut waiters = self.refresh_waiters.subscribe();
        // The value the wait hands back borrows the channel; only whether it ended is kept.
        let reached = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            waiters.wait_for(|count| *count >= callers),
        )
        .await
        .map(|ended| ended.map(drop));
        if reached.is_err() {
            let waiting = *self.refresh_waiters.borrow();
            panic!("{waiting} of {callers} callers were waiting for the refresh after 10 seconds");
        }
    }

    /// Joins the refresh in flight for `generation`, or starts one in a detached task. Decided
    /// under the in-flight lock, which is released before any await.
    fn join_or_start_refresh(
        &self,
        generation: u64,
        access_before: Option<&AccessToken>,
        refresh_token: RefreshToken,
    ) -> RefreshStart {
        let mut slot = match self.refresh_in_flight.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(in_flight) = slot.as_ref() {
            if in_flight.generation == generation && in_flight.outcome.borrow().is_none() {
                return RefreshStart::Wait(in_flight.outcome.clone());
            }
        }
        // No refresh running for this generation. Another caller may already have finished one
        // since this caller's 401: then its token is the answer.
        let (current_generation, current_access) =
            self.with_state(|state| (state.generation, state.access.clone()));
        if current_generation != generation {
            return RefreshStart::Done(RefreshOutcome::NotPossible);
        }
        let access_changed = match (&access_before, &current_access) {
            (Some(before), Some(now)) => before.as_str() != now.as_str(),
            (None, Some(_)) => true,
            _ => false,
        };
        if access_changed {
            return RefreshStart::Done(RefreshOutcome::Refreshed);
        }
        self.with_state(|state| state.last_refresh_error = None);
        let (sender, receiver) = tokio::sync::watch::channel(None);
        let service = self.clone();
        let task = tokio::spawn(async move {
            let outcome = service.run_refresh(generation, refresh_token).await;
            // No receiver left means every caller gave up; the tokens are stored anyway.
            drop(sender.send(Some(outcome)));
        });
        *slot = Some(InFlightRefresh {
            generation,
            outcome: receiver.clone(),
            abort: task.abort_handle(),
        });
        drop(slot);
        drop(task);
        RefreshStart::Wait(receiver)
    }

    /// Aborts the refresh in flight, if any, so no task outlives the client: its waiters get
    /// [`RefreshOutcome::NotPossible`] and nothing is stored. Called by `destroy` and when the
    /// client is dropped.
    pub(crate) fn abort_refresh(&self) {
        let slot = match self.refresh_in_flight.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(in_flight) = slot.as_ref() {
            if in_flight.outcome.borrow().is_none() {
                in_flight.abort.abort();
            }
        }
    }

    /// One `POST /api/auth/refresh`, storing the tokens it returns unless the token generation
    /// moved on while it ran.
    async fn run_refresh(&self, generation: u64, refresh_token: RefreshToken) -> RefreshOutcome {
        let body = json!({ "refreshToken": refresh_token.as_str() });
        let outcome = self
            .send_secret(ApiRequest::post("/api/auth/refresh", body))
            .await
            .map_err(|error| error.for_domain(ApiDomain::Auth))
            .and_then(|response| response.into_result(ApiDomain::Auth))
            .and_then(|response| RefreshBody::parse(&response.body));
        match outcome {
            Ok(parsed) => {
                // Checked and stored under one lock: a logout, login or set_tokens that ran
                // while the request was out keeps its tokens.
                if self.store_tokens_for_generation(
                    Some(generation),
                    parsed.access_token,
                    Some(parsed.refresh_token),
                    parsed.expires_in,
                    Some(refresh_token),
                ) {
                    RefreshOutcome::Refreshed
                } else {
                    RefreshOutcome::NotPossible
                }
            }
            Err(error) => {
                let current = self.with_state(|state| {
                    if state.generation == generation {
                        state.last_refresh_error = Some(error.clone());
                        true
                    } else {
                        false
                    }
                });
                if !current {
                    return RefreshOutcome::NotPossible;
                }
                self.logger
                    .log(&format!("Token refresh failed: {}", error.message()));
                RefreshOutcome::Failed(error)
            }
        }
    }

    /// The error of the last failed refresh, if any.
    // reason: the services take the error from `RefreshOutcome`; the ported tests read it here
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn last_refresh_error(&self) -> Option<Error> {
        self.with_state(|state| state.last_refresh_error.clone())
    }

    /// The access token, when logged in.
    pub(crate) fn token(&self) -> Option<AccessToken> {
        self.with_state(|state| state.access.clone())
    }

    /// The refresh token, when one is held.
    // reason: exposed to the golden harness hooks in the next build step
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn refresh_token(&self) -> Option<RefreshToken> {
        self.with_state(|state| state.refresh.clone())
    }

    /// Whether an access token is held.
    pub(crate) fn is_authenticated(&self) -> bool {
        self.with_state(|state| state.access.is_some())
    }

    /// Whether a refresh token is held.
    pub(crate) fn can_refresh(&self) -> bool {
        self.with_state(|state| state.refresh.is_some())
    }

    /// `POST /api/auth/logout`: the local tokens are cleared first; an expired access token is
    /// refreshed once so the server can invalidate the pair.
    ///
    /// # Errors
    ///
    /// An auth API error when the server refuses, or `NETWORK_ERROR`.
    pub(crate) async fn logout(&self) -> Result<bool> {
        let (access, refresh, expires_at) = self.with_state(|state| {
            state.generation = state.generation.saturating_add(1);
            (
                state.access.take(),
                state.refresh.take(),
                state.expires_at_ms.take(),
            )
        });
        if access.is_none() && refresh.is_none() {
            return Ok(true);
        }
        let mut pair = (access, refresh);
        let mut refreshed = false;
        let access_expired = expires_at.is_some_and(|expires| {
            now_ms() >= expires.saturating_sub(EXPIRY_BUFFER_SECS.saturating_mul(1000))
        });
        if let Some(token) = pair
            .1
            .clone()
            .filter(|_| pair.0.is_none() || access_expired)
        {
            pair = self.refresh_detached(&token).await?;
            refreshed = true;
        }
        match self.post_logout(pair.0.as_ref(), pair.1.as_ref()).await {
            Ok(()) => Ok(true),
            Err(PostLogoutFailure::Unauthorized(error)) if !refreshed && pair.1.is_some() => {
                let Some(token) = pair.1.clone() else {
                    return Err(error);
                };
                let pair = self.refresh_detached(&token).await?;
                self.post_logout(pair.0.as_ref(), pair.1.as_ref())
                    .await
                    .map_err(PostLogoutFailure::into_error)?;
                Ok(true)
            }
            Err(failure) => Err(failure.into_error()),
        }
    }

    async fn refresh_detached(
        &self,
        refresh_token: &RefreshToken,
    ) -> Result<(Option<AccessToken>, Option<RefreshToken>)> {
        let response = self
            .send_secret(ApiRequest::post(
                "/api/auth/refresh",
                json!({ "refreshToken": refresh_token.as_str() }),
            ))
            .await
            .map_err(|error| error.for_domain(ApiDomain::Auth))?
            .into_result(ApiDomain::Auth)?;
        let parsed = RefreshBody::parse(&response.body)?;
        Ok((Some(parsed.access_token), Some(parsed.refresh_token)))
    }

    async fn post_logout(
        &self,
        access: Option<&AccessToken>,
        refresh: Option<&RefreshToken>,
    ) -> std::result::Result<(), PostLogoutFailure> {
        let body = refresh.map_or_else(
            || json!({}),
            |token| json!({ "refreshToken": token.as_str() }),
        );
        let request =
            ApiRequest::post("/api/auth/logout", body).bearer(access.map(AccessToken::as_str));
        let response = self
            .send_secret(request)
            .await
            .map_err(|error| PostLogoutFailure::Other(error.for_domain(ApiDomain::Auth)))?;
        if response.is_success() {
            return Ok(());
        }
        let status = response.status;
        let error: Error = response.into_api_error(ApiDomain::Auth).into();
        if status == 401 {
            Err(PostLogoutFailure::Unauthorized(error))
        } else {
            Err(PostLogoutFailure::Other(error))
        }
    }

    /// Installs an access token given by the caller, checking its claims.
    pub(crate) fn set_token(&self, token: AccessToken) {
        let expires_at = self.validate_and_extract_expiry(token.as_str());
        self.with_state(|state| {
            state.generation = state.generation.saturating_add(1);
            state.access = Some(token);
            state.expires_at_ms = expires_at;
        });
    }

    /// Installs a refresh token given by the caller.
    // reason: exposed to the golden harness hooks in the next build step
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_refresh_token(&self, token: RefreshToken) {
        self.with_state(|state| {
            state.generation = state.generation.saturating_add(1);
            state.refresh = Some(token);
        });
    }

    /// Installs both tokens, checking the access token's claims.
    // reason: exposed to the golden harness hooks in the next build step
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_tokens(&self, access: AccessToken, refresh: RefreshToken) {
        let expires_at = self.validate_and_extract_expiry(access.as_str());
        self.with_state(|state| {
            state.generation = state.generation.saturating_add(1);
            state.access = Some(access);
            state.refresh = Some(refresh);
            state.expires_at_ms = expires_at;
        });
    }

    /// Sends an authenticated request: the bearer token goes on, and a 401 is answered with one
    /// shared refresh and one replay within the same retry budget. Any status comes back as `Ok`
    /// except a failed refresh, which surfaces the refresh error.
    ///
    /// # Errors
    ///
    /// `NETWORK_ERROR` from the transport, or the error of a failed refresh.
    pub(crate) async fn send_authenticated(&self, request: ApiRequest) -> Result<HttpResponse> {
        let mut budget = 0;
        let mut refreshed = false;
        loop {
            let token = self.token();
            let response = self
                .http
                .send(
                    &request
                        .clone()
                        .bearer(token.as_ref().map(AccessToken::as_str)),
                    &mut budget,
                )
                .await?;
            // A server that no longer accepts this SDK version is never re-authenticated with
            if response.status == 401
                && !is_sdk_upgrade_required(response.status, &response.body)
                && !refreshed
                && self.can_refresh()
            {
                refreshed = true;
                match self.refresh_outcome().await {
                    RefreshOutcome::Refreshed => continue,
                    RefreshOutcome::Failed(error) => return Err(error),
                    RefreshOutcome::NotPossible => {}
                }
            }
            return Ok(response);
        }
    }
}

impl core::fmt::Debug for AuthService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthService")
            .field("authenticated", &self.is_authenticated())
            .field("can_refresh", &self.can_refresh())
            .field("expected_issuer", &self.expected_issuer)
            .field("expected_audience", &self.expected_audience)
            .finish_non_exhaustive()
    }
}

/// Message of the `INVALID_RESPONSE` for a token body that is not what the server sends; the same
/// text in every SDK.
pub(crate) const INVALID_AUTH_RESPONSE_MESSAGE: &str =
    "The server returned an unexpected authentication response body.";

/// The `INVALID_RESPONSE` for a login or refresh body missing `accessToken` or `refreshToken`.
fn invalid_auth_response() -> Error {
    Error::State(StateError::new(
        StateErrorCode::InvalidResponse,
        INVALID_AUTH_RESPONSE_MESSAGE,
    ))
}

/// The body of a refresh response as the server sends it: both
/// tokens present and non-empty.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshBody {
    access_token: AccessToken,
    refresh_token: RefreshToken,
    #[serde(default)]
    expires_in: Option<f64>,
}

impl RefreshBody {
    /// Parses a refresh body; `INVALID_RESPONSE` when it is not the server's shape or a token is
    /// empty.
    fn parse(body: &[u8]) -> Result<Self> {
        let parsed: Self = serde_json::from_slice(body).map_err(|_| invalid_auth_response())?;
        if parsed.access_token.is_empty() || parsed.refresh_token.is_empty() {
            return Err(invalid_auth_response());
        }
        Ok(parsed)
    }
}

enum PostLogoutFailure {
    Unauthorized(Error),
    Other(Error),
}

impl PostLogoutFailure {
    fn into_error(self) -> Error {
        match self {
            Self::Unauthorized(error) | Self::Other(error) => error,
        }
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap, indexing and plain arithmetic
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::Value;

    use super::{
        AuthService, DEFAULT_AUDIENCE, DEFAULT_ISSUER, decode_jwt_payload, render_claim_value,
    };
    use crate::http::{HttpClient, RetryConfig, RetryPolicy, TimeoutConfig};
    use crate::logging::Logger;
    use crate::ported_tests::support::Held;
    use crate::secrets::{AccessToken, RefreshToken};
    use capsara_crypto::encoding::base64url_encode;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/parity-vectors.json")).unwrap()
    }

    /// The payload segment as JSON text; raw fields are spliced in verbatim so parsers cannot
    /// mangle them (the TypeScript test's `payloadText`).
    fn payload_text(case: &Value) -> String {
        if let Some(payload) = case.get("payload") {
            return payload.to_string();
        }
        let mut members = Vec::new();
        if let Some(raw) = case.get("expRaw").and_then(Value::as_str) {
            members.push(format!("\"exp\":{raw}"));
        } else if let Some(exp) = case.get("exp") {
            if exp.get("omit").and_then(Value::as_bool) != Some(true) {
                members.push(format!(
                    "\"exp\":{}",
                    exp.get("value").cloned().unwrap_or(Value::Null)
                ));
            }
        } else {
            members.push(format!(
                "\"exp\":{}",
                crate::util::time::now_ms() / 1000 + 3600
            ));
        }
        if let Some(raw) = case.get("issRaw").and_then(Value::as_str) {
            members.push(format!("\"iss\":{raw}"));
        } else if let Some(iss) = case.get("iss") {
            members.push(format!("\"iss\":{iss}"));
        }
        if let Some(raw) = case.get("audRaw").and_then(Value::as_str) {
            members.push(format!("\"aud\":{raw}"));
        } else if let Some(aud) = case.get("aud") {
            members.push(format!("\"aud\":{aud}"));
        }
        format!("{{{}}}", members.join(","))
    }

    fn token_for(case: &Value) -> String {
        let header = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = base64url_encode(payload_text(case).as_bytes());
        let signature = case
            .get("signature")
            .and_then(Value::as_str)
            .unwrap_or("sig");
        format!("{header}.{payload}.{signature}")
    }

    fn service(messages: &Arc<Mutex<Vec<String>>>) -> AuthService {
        let http = HttpClient::new(
            "https://api.test.local",
            "UA".to_owned(),
            TimeoutConfig::default(),
            RetryPolicy::from_config(&RetryConfig::default(), &Logger::silent()),
        )
        .unwrap();
        let sink = Arc::clone(messages);
        let logger = Logger::new(Some(Arc::new(move |m: &str| {
            sink.lock().unwrap().push(m.to_owned());
        })));
        AuthService::new(Arc::new(http), None, None, logger)
    }

    #[test]
    fn defaults_are_the_shared_expected_values() {
        let v = vectors();
        assert_eq!(v["jwt"]["expectedIssuer"], DEFAULT_ISSUER);
        assert_eq!(v["jwt"]["expectedAudience"], DEFAULT_AUDIENCE);
    }

    #[test]
    fn set_token_runs_the_claims_check_against_every_parity_vector() {
        let v = vectors();
        for case in v["jwt"]["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let messages = Arc::new(Mutex::new(Vec::new()));
            let auth = service(&messages);
            auth.set_token(AccessToken::new(token_for(case)));
            let expected: Vec<String> = case["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(*messages.lock().unwrap(), expected, "setToken, jwt: {name}");
            assert!(auth.is_authenticated(), "{name}");
            if let Some(expected_expiry) = case.get("expectedExpiresAtMs") {
                assert_eq!(
                    auth.token_expires_at_ms(),
                    expected_expiry.as_i64(),
                    "{name}: expectedExpiresAtMs"
                );
            }
            let standard_expiry = case.get("payload").is_none()
                && case.get("exp").is_none()
                && case.get("expRaw").is_none();
            let lone_surrogate = case.get("issRaw").is_some() || case.get("audRaw").is_some();
            if standard_expiry && !lone_surrogate {
                assert!(
                    !auth.is_token_expired(30),
                    "{name}: a one-hour token is not expired"
                );
            }

            let messages = Arc::new(Mutex::new(Vec::new()));
            let auth = service(&messages);
            auth.set_tokens(
                AccessToken::new(token_for(case)),
                RefreshToken::new("refresh-1"),
            );
            assert_eq!(
                *messages.lock().unwrap(),
                expected,
                "setTokens, jwt: {name}"
            );
            assert!(auth.can_refresh());
        }
    }

    #[test]
    fn jwt_expiry_follows_the_shared_number_rule() {
        let expiry = |text: &str| {
            let payload = serde_json::from_str(&format!("{{\"exp\":{text}}}")).unwrap();
            super::jwt_expiry_ms(&payload)
        };
        assert_eq!(expiry("4102444800"), Some(4_102_444_800_000));
        assert_eq!(expiry("4102444800.5"), Some(4_102_444_800_500));
        assert_eq!(expiry("4.1024448e9"), Some(4_102_444_800_000));
        assert_eq!(expiry("-5"), Some(-5000));
        assert_eq!(expiry("1.0009"), Some(1000), "truncated toward zero");
        assert_eq!(expiry("-1.0009"), Some(-1000), "truncated toward zero");
        assert_eq!(expiry("0"), None);
        assert_eq!(expiry("0.0"), None);
        assert_eq!(expiry("null"), None);
        assert_eq!(expiry("\"abc\""), None);
        assert_eq!(expiry("1e300"), None, "milliseconds beyond 2^63");
        assert_eq!(expiry("9223372036854775.808"), None, "2^63 ms");
        assert_eq!(expiry("-9223372036854775.808"), None, "-2^63 ms");
        assert_eq!(
            expiry("9223372036854"),
            Some(9_223_372_036_854_000),
            "inside i64"
        );
        assert_eq!(
            expiry("-9223372036854"),
            Some(-9_223_372_036_854_000),
            "inside i64"
        );
    }

    fn service_at(base_url: &str) -> AuthService {
        let http = HttpClient::new(
            base_url,
            "UA".to_owned(),
            TimeoutConfig::default(),
            RetryPolicy::from_config(&RetryConfig::default(), &Logger::silent()),
        )
        .unwrap();
        AuthService::new(Arc::new(http), None, None, Logger::silent())
    }

    fn jwt(exp: i64) -> String {
        let header = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = base64url_encode(
            format!(r#"{{"iss":"capsara.api","aud":"capsara.api:app","exp":{exp}}}"#).as_bytes(),
        );
        format!("{header}.{payload}.sig")
    }

    #[tokio::test]
    async fn a_cancelled_caller_does_not_lose_the_rotated_refresh_token() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let held = Held::start(&server, "/api/auth/refresh").await;
        let new_access = jwt(4_102_444_800);
        Mock::given(method("POST"))
            .and(path("/api/auth/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accessToken": new_access,
                "refreshToken": "refresh-2",
                "expiresIn": 900
            })))
            .expect(1)
            .mount(&server)
            .await;
        let auth = service_at(held.uri());
        auth.set_tokens(AccessToken::new(jwt(1)), RefreshToken::new("refresh-1"));

        // The caller gives up while the server is still answering the refresh.
        let caller = {
            let auth = auth.clone();
            tokio::spawn(async move { auth.refresh_outcome().await })
        };
        held.arrived().await;
        caller.abort();
        assert!(
            caller.await.unwrap_err().is_cancelled(),
            "the caller was cancelled"
        );
        assert_eq!(auth.refresh_token().unwrap().as_str(), "refresh-1");

        held.release();
        // A new caller joins the detached refresh, or finds it already finished.
        let outcome = auth.refresh_outcome().await;
        assert!(
            matches!(outcome, super::RefreshOutcome::Refreshed),
            "got {outcome:?}"
        );
        assert_eq!(
            auth.refresh_token().unwrap().as_str(),
            "refresh-2",
            "the detached refresh stored the rotated token"
        );
        assert_eq!(auth.token().unwrap().as_str(), new_access);
        assert!(auth.last_refresh_error().is_none());
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_failed_refresh() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let held = Held::start(&server, "/api/auth/refresh").await;
        Mock::given(method("POST"))
            .and(path("/api/auth/refresh"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({
                        "error": { "code": "INVALID_REFRESH_TOKEN", "message": "Refresh token is invalid or expired" }
                    })),
            )
            // One POST for the three joined callers, one more for the later attempt below
            .expect(2)
            .mount(&server)
            .await;
        let auth = service_at(held.uri());
        auth.set_tokens(AccessToken::new(jwt(1)), RefreshToken::new("refresh-1"));

        let (first, second, third, ()) = tokio::join!(
            auth.refresh_outcome(),
            auth.refresh_outcome(),
            auth.refresh_outcome(),
            async {
                held.arrived().await;
                // The answer is held until all three callers wait on the one refresh, so
                // that they share it is certain, not a matter of timing.
                auth.refresh_waiters_reached(3).await;
                held.release();
            }
        );
        let outcomes: [super::RefreshOutcome; 3] = (first, second, third).into();
        for outcome in outcomes {
            let failure = match &outcome {
                super::RefreshOutcome::Failed(error) => {
                    Some((error.code().to_owned(), error.status_code()))
                }
                _ => None,
            };
            assert_eq!(
                failure,
                Some(("INVALID_REFRESH_TOKEN".to_owned(), 401)),
                "every waiter shares the one failure, got {outcome:?}"
            );
        }
        assert_eq!(
            auth.last_refresh_error().unwrap().code(),
            "INVALID_REFRESH_TOKEN"
        );
        assert_eq!(auth.refresh_token().unwrap().as_str(), "refresh-1");
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            1,
            "the three callers shared one POST"
        );

        // A later refresh starts a new attempt: the finished one is not reused.
        let again = auth.refresh_outcome().await;
        assert!(matches!(again, super::RefreshOutcome::Failed(_)));
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[test]
    fn a_late_refresh_does_not_overwrite_tokens_from_a_newer_generation() {
        let auth = service_at("https://api.test.local");
        auth.set_tokens(AccessToken::new(jwt(1)), RefreshToken::new("refresh-1"));
        let stale = auth.generation();
        // A logout, login or set_tokens between the refresh's request and its store
        auth.set_tokens(AccessToken::new(jwt(2)), RefreshToken::new("refresh-new"));
        assert_ne!(auth.generation(), stale);

        let stored = auth.store_tokens_for_generation(
            Some(stale),
            AccessToken::new(jwt(3)),
            Some(RefreshToken::new("refresh-from-old-refresh")),
            Some(900.0),
            None,
        );
        assert!(
            !stored,
            "the stale generation is refused under the one lock"
        );
        assert_eq!(auth.token().unwrap().as_str(), jwt(2));
        assert_eq!(auth.refresh_token().unwrap().as_str(), "refresh-new");

        let stored = auth.store_tokens_for_generation(
            Some(auth.generation()),
            AccessToken::new(jwt(3)),
            Some(RefreshToken::new("refresh-3")),
            Some(900.0),
            None,
        );
        assert!(stored);
        assert_eq!(auth.refresh_token().unwrap().as_str(), "refresh-3");
    }

    #[tokio::test]
    async fn aborting_the_refresh_leaves_no_task_and_stores_nothing() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let held = Held::start(&server, "/api/auth/refresh").await;
        Mock::given(method("POST"))
            .and(path("/api/auth/refresh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accessToken": jwt(4_102_444_800),
                "refreshToken": "refresh-2"
            })))
            .mount(&server)
            .await;
        let auth = service_at(held.uri());
        auth.set_tokens(AccessToken::new(jwt(1)), RefreshToken::new("refresh-1"));

        let waiting = auth.clone();
        let waiter = tokio::spawn(async move { waiting.refresh_outcome().await });
        held.arrived().await;
        auth.abort_refresh();
        let outcome = waiter.await.unwrap();
        assert!(
            matches!(outcome, super::RefreshOutcome::NotPossible),
            "the waiter is released with no refresh: {outcome:?}"
        );

        // The waiter was released only because the aborted task's future was dropped, so
        // nothing the late answer carries can be stored; let it through to show that.
        held.release();
        assert_eq!(
            auth.refresh_token().unwrap().as_str(),
            "refresh-1",
            "the aborted task stored nothing"
        );
        assert_eq!(auth.token().unwrap().as_str(), jwt(1));
        // Aborting again, or with nothing in flight, is harmless
        auth.abort_refresh();
    }

    #[test]
    fn claim_rendering_replaces_controls_and_cuts_at_200_code_points() {
        assert_eq!(render_claim_value("plain"), "plain");
        assert_eq!(render_claim_value("\u{1}bad\nissuer\u{7f}"), "?bad?issuer?");
        assert_eq!(render_claim_value(&"c".repeat(200)), "c".repeat(200));
        assert_eq!(
            render_claim_value(&"a".repeat(250)),
            format!("{}...", "a".repeat(200))
        );
        let emoji = "\u{1F600}".repeat(250);
        assert_eq!(
            render_claim_value(&emoji),
            format!("{}...", "\u{1F600}".repeat(200))
        );
    }

    #[test]
    fn jwt_payload_decoding_is_lenient_about_padding_and_strict_about_shape() {
        let payload = base64url_encode(br#"{"iss":"x","exp":1}"#);
        let token = format!("h.{payload}.s");
        assert_eq!(decode_jwt_payload(&token).unwrap()["iss"], "x");
        assert!(decode_jwt_payload("h.s").is_none());
        assert!(decode_jwt_payload("h..s").is_none());
        assert!(decode_jwt_payload("h.!!!.s").is_none());
        let array = base64url_encode(b"[1]");
        assert!(decode_jwt_payload(&format!("h.{array}.s")).is_none());
        let padded = format!("h.{}.s", base64url_encode(br#"{"a":1}"#) + "=");
        assert!(decode_jwt_payload(&padded).is_some());
    }

    #[test]
    fn token_state_tracks_expiry_and_refresh_ability() {
        let messages = Arc::new(Mutex::new(Vec::new()));
        let auth = service(&messages);
        assert!(!auth.is_authenticated());
        assert!(!auth.can_refresh());
        assert!(auth.is_token_expired(30), "no token reads as expired");
        assert!(auth.token().is_none());
        assert!(auth.refresh_token().is_none());
        assert!(auth.last_refresh_error().is_none());

        let expired_payload = base64url_encode(br#"{"exp":1}"#);
        auth.set_token(AccessToken::new(format!("h.{expired_payload}.s")));
        assert!(auth.is_token_expired(30));
        auth.set_refresh_token(RefreshToken::new("r"));
        assert!(auth.can_refresh());
        assert_eq!(auth.refresh_token().unwrap().as_str(), "r");
        assert!(format!("{auth:?}").contains("authenticated: true"));

        let far = crate::util::time::now_ms() / 1000 + 7200;
        let payload = base64url_encode(format!(r#"{{"exp":{far}}}"#).as_bytes());
        auth.set_tokens(
            AccessToken::new(format!("h.{payload}.s")),
            RefreshToken::new("r2"),
        );
        assert!(!auth.is_token_expired(30));
        assert!(auth.is_token_expired(7200 + 60), "the buffer counts");
        assert!(
            messages.lock().unwrap().is_empty(),
            "no iss/aud claims, no messages"
        );
    }
}
