//! Account management: the party's public key, key history and key rotation.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::crypto::suite::SuiteCode;
use crate::crypto::suite::json_text::{Refused, Step, parse_json_body};
use crate::error::{ApiDomain, Error, Result, StateError};
use crate::http::{ApiRequest, HttpResponse};
use crate::services::auth::AuthService;
use crate::types::{
    GeneratedKeyBundle, KeyHistoryEntry, KeyRotation, PublicKeyBundle, PublicKeyInfo,
};
use crate::util::time::{format_iso_ms, now_ms};

/// A boxed future returned by the key-rotation callback.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The callback that receives a generated key bundle before it is registered.
pub type KeyBundleCallback =
    Box<dyn for<'a> FnOnce(&'a GeneratedKeyBundle) -> BoxFuture<'a, Result<()>> + Send>;

/// Options of [`crate::client::CapsaraClient::rotate_key`].
#[derive(Default)]
#[non_exhaustive]
pub struct RotateKeyOptions {
    /// Receives the new key bundle before it is registered, so its private key bundle can be
    /// stored first; an error aborts the rotation before anything reaches the server.
    pub on_key_bundle_generated: Option<KeyBundleCallback>,
    /// The reason recorded in the key history.
    pub reason: Option<String>,
}

impl RotateKeyOptions {
    /// No callback, no reason.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the reason.
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Sets the callback that receives the generated key bundle before registration.
    #[must_use]
    pub fn on_key_bundle_generated(
        mut self,
        callback: impl for<'a> FnOnce(&'a GeneratedKeyBundle) -> BoxFuture<'a, Result<()>>
        + Send
        + 'static,
    ) -> Self {
        self.on_key_bundle_generated = Some(Box::new(callback));
        self
    }
}

impl core::fmt::Debug for RotateKeyOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RotateKeyOptions")
            .field(
                "on_key_bundle_generated",
                &self.on_key_bundle_generated.as_ref().map(|_| "callback"),
            )
            .field("reason", &self.reason)
            .finish()
    }
}

fn require_object(response: &HttpResponse) -> Result<serde_json::Map<String, Value>> {
    match response.json() {
        Some(Value::Object(map)) => Ok(map),
        _ => Err(Error::State(StateError::invalid_response())),
    }
}

/// A fault inside the public key bundle of a key response is that bundle's error.
fn key_response_fault_code(path: &[Step]) -> SuiteCode {
    match path {
        [first, ..] if first.is_name("publicKeyBundle") => SuiteCode::InvalidPublicKey,
        _ => SuiteCode::ValidationError,
    }
}

/// A key response, read as bytes and parsed by the SDK itself: it holds a public key bundle, so
/// a member name that appears twice is refused, never silently resolved to one of the two values.
fn parse_key_response(response: &HttpResponse) -> Result<serde_json::Map<String, Value>> {
    match parse_json_body(&response.body, &key_response_fault_code) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) | Err(Refused::NotJson | Refused::NotUtf8) => {
            Err(Error::State(StateError::invalid_response()))
        }
        Err(Refused::Fault(error)) => Err(Error::from_suite(&error, Value::Null)),
    }
}

/// Whether a JSON value is falsy the way the TypeScript SDK's `!value` check reads it.
fn is_falsy(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::String(text) => text.is_empty(),
        Value::Number(number) => number.as_f64() == Some(0.0),
        Value::Bool(true) | Value::Array(_) | Value::Object(_) => false,
    }
}

fn string_field(map: &serde_json::Map<String, Value>, key: &str) -> String {
    map.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// `/api/account/key` and `/api/account/key/history`.
pub(crate) struct AccountService {
    auth: Arc<AuthService>,
}

impl AccountService {
    /// A service sending through `auth`.
    pub(crate) const fn new(auth: Arc<AuthService>) -> Self {
        Self { auth }
    }

    /// `GET /api/account/key`: the current public key bundle, or `None` when the party has none.
    ///
    /// # Errors
    ///
    /// The server's error (account domain), `NETWORK_ERROR`, `INVALID_PUBLIC_KEY` for a bundle
    /// with a duplicate member name, or `INVALID_RESPONSE` for a body that is not an object.
    pub(crate) async fn get_current_public_key(&self) -> Result<Option<PublicKeyInfo>> {
        let response = self
            .auth
            .send_authenticated(ApiRequest::get("/api/account/key"))
            .await
            .map_err(|error| error.for_domain(ApiDomain::Account))?
            .into_result(ApiDomain::Account)?;
        let map = parse_key_response(&response)?;
        let Some(bundle) = map
            .get("publicKeyBundle")
            .filter(|bundle| !is_falsy(bundle))
        else {
            return Ok(None);
        };
        Ok(Some(PublicKeyInfo {
            public_key_bundle: PublicKeyBundle::from_json(bundle.clone()),
            key_fingerprint: string_field(&map, "publicKeyFingerprint"),
            created_at: String::new(),
            is_active: true,
        }))
    }

    /// `POST /api/account/key`: registers a public key bundle, replacing the current one.
    ///
    /// # Errors
    ///
    /// As [`AccountService::get_current_public_key`].
    pub(crate) async fn add_public_key(
        &self,
        public_key_bundle: &PublicKeyBundle,
        fingerprint: &str,
        reason: Option<&str>,
    ) -> Result<PublicKeyInfo> {
        let mut body = json!({
            "publicKeyBundle": public_key_bundle.as_json(),
            "publicKeyFingerprint": fingerprint,
        });
        if let Some(reason) = reason.filter(|text| !text.is_empty()) {
            if let Some(object) = body.as_object_mut() {
                object.insert("reason".to_owned(), Value::String(reason.to_owned()));
            }
        }
        let response = self
            .auth
            .send_authenticated(ApiRequest::post("/api/account/key", body))
            .await
            .map_err(|error| error.for_domain(ApiDomain::Account))?
            .into_result(ApiDomain::Account)?;
        let map = parse_key_response(&response)?;
        Ok(PublicKeyInfo {
            public_key_bundle: PublicKeyBundle::from_json(
                map.get("publicKeyBundle").cloned().unwrap_or(Value::Null),
            ),
            key_fingerprint: string_field(&map, "publicKeyFingerprint"),
            created_at: format_iso_ms(now_ms()),
            is_active: true,
        })
    }

    /// `GET /api/account/key/history`: the rotations, as sent.
    ///
    /// # Errors
    ///
    /// As [`AccountService::get_current_public_key`].
    pub(crate) async fn get_key_history(&self) -> Result<Vec<KeyHistoryEntry>> {
        let response = self
            .auth
            .send_authenticated(ApiRequest::get("/api/account/key/history"))
            .await
            .map_err(|error| error.for_domain(ApiDomain::Account))?
            .into_result(ApiDomain::Account)?;
        let map = require_object(&response)?;
        let entries = map
            .get("keyHistory")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(entries
            .iter()
            .filter_map(Value::as_object)
            .map(|entry| KeyHistoryEntry {
                key_fingerprint: string_field(entry, "keyFingerprint"),
                rotated_at: string_field(entry, "rotatedAt"),
                rotated_by: string_field(entry, "rotatedBy"),
                reason: entry
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                envelopes_affected: entry.get("envelopesAffected").and_then(Value::as_u64),
            })
            .collect())
    }

    /// Generates a new key bundle, hands it to the callback, then registers its public key
    /// bundle, replacing the whole current bundle.
    ///
    /// # Errors
    ///
    /// `INVALID_PRIVATE_KEY` when the bundle cannot be generated; the callback's error; then as
    /// [`AccountService::add_public_key`].
    pub(crate) async fn rotate_key(&self, options: RotateKeyOptions) -> Result<KeyRotation> {
        let key_bundle = tokio::task::spawn_blocking(GeneratedKeyBundle::generate)
            .await
            .map_err(|error| Error::network(error.to_string()))??;
        if let Some(callback) = options.on_key_bundle_generated {
            callback(&key_bundle).await?;
        }
        let server_info = self
            .add_public_key(
                &key_bundle.public_key_bundle,
                &key_bundle.public_key_fingerprint,
                options.reason.as_deref(),
            )
            .await?;
        Ok(KeyRotation::new(key_bundle, server_info))
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::{RotateKeyOptions, require_object, string_field};
    use crate::http::HttpResponse;

    #[test]
    fn rotate_key_options_chain() {
        let options = RotateKeyOptions::new().with_reason("scheduled");
        assert_eq!(options.reason.as_deref(), Some("scheduled"));
        assert!(options.on_key_bundle_generated.is_none());
        let with_callback =
            RotateKeyOptions::new().on_key_bundle_generated(|_| Box::pin(async { Ok(()) }));
        assert!(with_callback.on_key_bundle_generated.is_some());
        assert!(format!("{with_callback:?}").contains("Some(\"callback\")"));
    }

    #[test]
    fn object_bodies_are_required_and_strings_default_to_empty() {
        let response = HttpResponse {
            status: 200,
            body: serde_json::to_vec(&json!({ "publicKeyBundle": "k", "n": 1 })).unwrap(),
            ..HttpResponse::default()
        };
        let map = require_object(&response).unwrap();
        assert_eq!(string_field(&map, "publicKeyBundle"), "k");
        assert_eq!(string_field(&map, "n"), "");
        assert_eq!(string_field(&map, "missing"), "");
        let array = HttpResponse {
            status: 200,
            body: b"[1]".to_vec(),
            ..HttpResponse::default()
        };
        assert_eq!(
            require_object(&array).unwrap_err().code(),
            "INVALID_RESPONSE"
        );
    }
}
