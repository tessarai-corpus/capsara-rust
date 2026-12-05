//! Typed errors: one [`Error`] whose variants carry the `code` / `statusCode` / `details` triple
//! the other SDKs expose, plus the shared parser for API error responses.
//!
//! Client-side failures have status 0. Server failures are [`ApiError`]s: the server's code and
//! message verbatim, `details` raw, `retryAfter` and `requestId` when present, and a body that is
//! not in the standard shape falls back to `HTTP_<status>` with the reason phrase.
#![deny(clippy::exhaustive_enums, clippy::exhaustive_structs)]

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::crypto::PrimitiveError;
use crate::crypto::suite::{SuiteCode, SuiteError};

/// Result type of every fallible SDK call.
pub type Result<T> = core::result::Result<T, Error>;

/// Headers kept on a stored error response; everything else is dropped.
const SAFE_HEADERS: [&str; 3] = ["content-type", "x-request-id", "retry-after"];

/// Code of the error for a server that no longer accepts this SDK version.
pub const SDK_UPGRADE_REQUIRED: &str = "SDK_UPGRADE_REQUIRED";

/// The message of `SDK_UPGRADE_REQUIRED` when the server's response carries none.
pub const SDK_UPGRADE_REQUIRED_MESSAGE: &str =
    "This Capsara SDK version is no longer supported. Upgrade to version 3.0.0 or later.";

/// Stored response bodies longer than this many characters are cut and marked.
const MAX_STORED_BODY_CHARS: usize = 1024;

/// The marker appended to a cut body.
const TRUNCATED_MARKER: &str = "...[truncated]";

/// Every error the SDK returns.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The server answered with an error.
    Api(Box<ApiError>),
    /// The server could not be reached, or an upload sat idle too long.
    Network(NetworkError),
    /// A signature, key or content check failed while opening a capsa.
    Crypto(CryptoError),
    /// An input was refused before anything was sent.
    Validation(ValidationError),
    /// A capsa could not be built, or its recipient has no key.
    Build(BuildError),
    /// The client is not in a state to perform the call, or the server's answer had no usable shape.
    State(StateError),
    /// A file could not be read or written.
    Io(std::io::Error),
}

impl Error {
    /// The error code: the server's for [`Error::Api`], the SDK's otherwise.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::Api(error) => error.code.as_str(),
            Self::Network(error) => error.code.as_str(),
            Self::Crypto(error) => error.code.as_str(),
            Self::Validation(_) => ValidationError::CODE,
            Self::Build(error) => error.code.as_str(),
            Self::State(error) => error.code.as_str(),
            Self::Io(_) => "IO_ERROR",
        }
    }

    /// The HTTP status for [`Error::Api`]; 0 for every client-side error.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Api(error) => error.status,
            _ => 0,
        }
    }

    /// The human-readable message.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Api(error) => error.message.clone(),
            Self::Network(error) => error.message.clone(),
            Self::Crypto(error) => error.message.clone(),
            Self::Validation(error) => error.message.clone(),
            Self::Build(error) => error.message.clone(),
            Self::State(error) => error.message.clone(),
            Self::Io(error) => error.to_string(),
        }
    }

    /// Structured details, when any: raw from the server, or the SDK's own (`capsaId`,
    /// `reason`, `originalError`, …).
    #[must_use]
    pub const fn details(&self) -> Option<&Value> {
        match self {
            Self::Api(error) => error.details.as_ref(),
            Self::Network(error) => error.details.as_ref(),
            Self::Crypto(error) => error.details.as_ref(),
            Self::Validation(error) => error.details.as_ref(),
            Self::Build(error) => error.details.as_ref(),
            Self::State(error) => error.details.as_ref(),
            Self::Io(_) => None,
        }
    }

    /// Seconds to wait before retrying, when the server said so.
    #[must_use]
    pub const fn retry_after(&self) -> Option<f64> {
        match self {
            Self::Api(error) => error.retry_after,
            _ => None,
        }
    }

    /// The server's request id, when it sent one.
    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::Api(error) => error.request_id.as_deref(),
            _ => None,
        }
    }

    /// Whether a retry may succeed: a 429 or 503 answer, or a connection failure.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Api(error) => {
                matches!(error.status, 429 | 503) && error.code != SDK_UPGRADE_REQUIRED
            }
            Self::Network(error) => error.code == NetworkErrorCode::NetworkError,
            _ => false,
        }
    }

    /// A `VALIDATION_ERROR` with no details.
    pub(crate) fn validation(message: impl Into<String>) -> Self {
        Self::Validation(ValidationError::new(message))
    }

    /// A `VALIDATION_ERROR` with details.
    pub(crate) fn validation_with_details(message: impl Into<String>, details: Value) -> Self {
        Self::Validation(ValidationError::new(message).with_details(details))
    }

    /// A `BUILD_FAILED` with `details.reason`.
    pub(crate) fn build_failed(reason: BuildReason, message: impl Into<String>) -> Self {
        Self::Build(BuildError::failed(reason, message))
    }

    /// A build refusal with a code of its own, and a `details.reason` where there is one.
    pub(crate) fn build_coded(
        code: BuildErrorCode,
        reason: Option<BuildReason>,
        message: impl Into<String>,
    ) -> Self {
        Self::Build(BuildError::coded(code, reason, message))
    }

    /// A `VALIDATION_ERROR` whose `details.reason` names the limit that was passed.
    pub(crate) fn validation_with_reason(reason: BuildReason, message: impl Into<String>) -> Self {
        Self::validation_with_details(message, json!({ "reason": reason.as_str() }))
    }

    /// A `RECIPIENT_KEY_NOT_FOUND` for `party_id`.
    pub(crate) fn recipient_key_not_found(party_id: &str) -> Self {
        Self::Build(BuildError::recipient_key_not_found(party_id))
    }

    /// A client-side state error.
    pub(crate) fn state(code: StateErrorCode, message: impl Into<String>) -> Self {
        Self::State(StateError::new(code, message))
    }

    /// A client-side cryptographic error.
    pub(crate) fn crypto(code: CryptoErrorCode, message: impl Into<String>) -> Self {
        Self::Crypto(CryptoError::new(code, message))
    }

    /// A `NETWORK_ERROR` carrying the transport's own message.
    pub(crate) fn network(original_error: impl Into<String>) -> Self {
        Self::Network(NetworkError::unreachable(original_error))
    }

    /// Gives a request that never left the client (an [`ApiError`] of the base domain with
    /// status 0, as the transport reports a header it cannot send) the calling service's
    /// domain and fallback code, the way each TypeScript service wraps such a failure.
    /// Every other error is returned unchanged.
    #[must_use]
    pub(crate) fn for_domain(self, domain: ApiDomain) -> Self {
        match self {
            Self::Api(api)
                if api.status == 0
                    && api.domain == ApiDomain::Base
                    && api.code == ApiDomain::Base.fallback_code() =>
            {
                Self::Api(Box::new(ApiError {
                    domain,
                    code: ErrorCode::new(domain.fallback_code()),
                    ..*api
                }))
            }
            other => other,
        }
    }

    /// The SDK error for a failed CAPSARA-PQ1 rule: the same code and message, status 0.
    ///
    /// The message is always the rule's caller-facing text, never its log detail. `details` is
    /// attached unless it is `Value::Null`.
    pub(crate) fn from_suite(error: &SuiteError, details: Value) -> Self {
        let message = error.message.clone();
        let details = (!details.is_null()).then_some(details);
        match crypto_code_of(error.code) {
            Some(code) => Self::Crypto(CryptoError {
                code,
                message,
                details,
            }),
            None if error.code == SuiteCode::FileNotFound => Self::State(StateError {
                code: StateErrorCode::FileNotFound,
                message,
                details,
            }),
            None => Self::Validation(ValidationError { message, details }),
        }
    }
}

/// The [`CryptoErrorCode`] of a suite code; `None` for the two codes that are not crypto
/// errors (`VALIDATION_ERROR` and `FILE_NOT_FOUND`).
const fn crypto_code_of(code: SuiteCode) -> Option<CryptoErrorCode> {
    Some(match code {
        SuiteCode::UnsupportedSuite => CryptoErrorCode::UnsupportedSuite,
        SuiteCode::InvalidPublicKey => CryptoErrorCode::InvalidPublicKey,
        SuiteCode::FingerprintMismatch => CryptoErrorCode::FingerprintMismatch,
        SuiteCode::InvalidPrivateKey => CryptoErrorCode::InvalidPrivateKey,
        SuiteCode::InvalidSignatureSet => CryptoErrorCode::InvalidSignatureSet,
        SuiteCode::InvalidSignatureEncoding => CryptoErrorCode::InvalidSignatureEncoding,
        SuiteCode::SignatureVerificationFailed => CryptoErrorCode::SignatureVerificationFailed,
        SuiteCode::SignatureKeyMissing => CryptoErrorCode::SignatureKeyMissing,
        SuiteCode::InvalidKemCiphertext => CryptoErrorCode::InvalidKemCiphertext,
        SuiteCode::InvalidEncryptedKey => CryptoErrorCode::InvalidEncryptedKey,
        SuiteCode::InvalidKeychain => CryptoErrorCode::InvalidKeychain,
        SuiteCode::KeyDecryptionFailed => CryptoErrorCode::KeyDecryptionFailed,
        SuiteCode::NoEncryptedKey => CryptoErrorCode::NoEncryptedKey,
        SuiteCode::NotInKeychain => CryptoErrorCode::NotInKeychain,
        SuiteCode::PrivateKeyNotAvailable => CryptoErrorCode::PrivateKeyNotAvailable,
        SuiteCode::ContentDecryptionFailed => CryptoErrorCode::ContentDecryptionFailed,
        SuiteCode::FileHashMismatch => CryptoErrorCode::FileHashMismatch,
        SuiteCode::DownloadFailed => CryptoErrorCode::DownloadFailed,
        SuiteCode::ValidationError | SuiteCode::FileNotFound => return None,
    })
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl Clone for Error {
    /// Every variant copies as is; an `Io` error keeps its kind and message but not its source.
    fn clone(&self) -> Self {
        match self {
            Self::Api(error) => Self::Api(error.clone()),
            Self::Network(error) => Self::Network(error.clone()),
            Self::Crypto(error) => Self::Crypto(error.clone()),
            Self::Validation(error) => Self::Validation(error.clone()),
            Self::Build(error) => Self::Build(error.clone()),
            Self::State(error) => Self::State(error.clone()),
            Self::Io(error) => Self::Io(std::io::Error::new(error.kind(), error.to_string())),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ApiError> for Error {
    fn from(error: ApiError) -> Self {
        Self::Api(Box::new(error))
    }
}

impl From<NetworkError> for Error {
    fn from(error: NetworkError) -> Self {
        Self::Network(error)
    }
}

impl From<CryptoError> for Error {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<ValidationError> for Error {
    fn from(error: ValidationError) -> Self {
        Self::Validation(error)
    }
}

impl From<BuildError> for Error {
    fn from(error: BuildError) -> Self {
        Self::Build(error)
    }
}

impl From<StateError> for Error {
    fn from(error: StateError) -> Self {
        Self::State(error)
    }
}

/// A server error code, as sent, or `HTTP_<status>` when the body carried none.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ErrorCode(String);

impl ErrorCode {
    /// Wraps a code string.
    pub fn new(code: impl Into<String>) -> Self {
        Self(code.into())
    }

    /// The code text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The fallback code for `status` when the body carried none.
    #[must_use]
    pub fn http(status: u16) -> Self {
        Self(format!("HTTP_{status}"))
    }
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ErrorCode({:?})", self.0)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ErrorCode {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for ErrorCode {
    fn from(code: String) -> Self {
        Self(code)
    }
}

impl From<&str> for ErrorCode {
    fn from(code: &str) -> Self {
        Self(code.to_owned())
    }
}

impl PartialEq<str> for ErrorCode {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for ErrorCode {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Which family of endpoints an [`ApiError`] came from; the TypeScript error subclasses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApiDomain {
    /// No specific domain (`CapsaraError`).
    Base,
    /// Login and refresh (`CapsaraAuthError`).
    Auth,
    /// Capsa, file and decryption operations (`CapsaraCapsaError`).
    Capsa,
    /// Keys and key history (`CapsaraAccountError`).
    Account,
    /// Audit trail (`CapsaraAuditError`).
    Audit,
}

impl ApiDomain {
    /// The code used for a failure in this domain that carries no code of its own.
    #[must_use]
    pub const fn fallback_code(self) -> &'static str {
        match self {
            Self::Base => "UNKNOWN_ERROR",
            Self::Auth => "AUTH_ERROR",
            Self::Capsa => "CAPSA_ERROR",
            Self::Account => "ACCOUNT_ERROR",
            Self::Audit => "AUDIT_ERROR",
        }
    }

    /// The TypeScript class name, for the harness `type` field.
    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::Base => "CapsaraError",
            Self::Auth => "CapsaraAuthError",
            Self::Capsa => "CapsaraCapsaError",
            Self::Account => "CapsaraAccountError",
            Self::Audit => "CapsaraAuditError",
        }
    }
}

/// The sanitized copy of an error response kept on an [`ApiError`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct StoredResponse {
    /// HTTP status.
    pub status: u16,
    /// Reason phrase as received, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_text: Option<String>,
    /// Only `content-type`, `x-request-id` and `retry-after`, in their received casing;
    /// repeated values joined with `, `.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// The decoded body, cut to 1024 characters and marked `...[truncated]` when longer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// An error the server answered with.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ApiError {
    /// Which endpoints it came from.
    pub domain: ApiDomain,
    /// The server's code verbatim, or `HTTP_<status>`.
    pub code: ErrorCode,
    /// HTTP status.
    pub status: u16,
    /// The server's message, or the reason phrase.
    pub message: String,
    /// `error.details` as sent.
    pub details: Option<Value>,
    /// Seconds to wait, from `error.retryAfter` or the `Retry-After` header.
    pub retry_after: Option<f64>,
    /// From `error.requestId`, else the top-level `requestId`.
    pub request_id: Option<String>,
    /// The sanitized response.
    pub response: Option<StoredResponse>,
}

impl ApiError {
    /// An error with the fields every variant has; the optionals start unset.
    pub(crate) fn new(
        domain: ApiDomain,
        code: impl Into<ErrorCode>,
        status: u16,
        message: impl Into<String>,
    ) -> Self {
        Self {
            domain,
            code: code.into(),
            status,
            message: message.into(),
            details: None,
            retry_after: None,
            request_id: None,
            response: None,
        }
    }

    /// Parses an HTTP error response the way every SDK does.
    ///
    /// The body is decoded as JSON when it parses, else kept as text. A body of the standard
    /// shape `{ error: { code, message, details, retryAfter, requestId } }` gives the server's
    /// code and message verbatim; anything else gives `HTTP_<status>` and the reason phrase.
    /// `retryAfter` comes from the body (a non-negative number, or a string of digits), else from
    /// a digits-only `Retry-After` header; an HTTP-date header is ignored.
    pub(crate) fn from_response(domain: ApiDomain, response: &RawResponse) -> Self {
        let body = decode_body(&response.body);
        let error_object = body
            .as_ref()
            .and_then(Value::as_object)
            .and_then(|object| object.get("error"))
            .and_then(Value::as_object);
        let stated_code = error_object
            .and_then(|object| object.get("code"))
            .and_then(Value::as_str)
            .filter(|code| !code.is_empty());
        let upgrade_required = response.status == 426 || stated_code == Some(SDK_UPGRADE_REQUIRED);
        let code = if upgrade_required {
            Some(SDK_UPGRADE_REQUIRED)
        } else {
            stated_code
        };
        let phrase = if upgrade_required {
            SDK_UPGRADE_REQUIRED_MESSAGE.to_owned()
        } else {
            reason_phrase(response.status, response.status_text.as_deref())
        };

        let mut error = match code {
            Some(code) => {
                let message = error_object
                    .and_then(|object| object.get("message"))
                    .and_then(Value::as_str)
                    .filter(|message| !message.is_empty())
                    .map_or(phrase, str::to_owned);
                let mut error = Self::new(domain, code, response.status, message);
                error.details = error_object
                    .and_then(|object| object.get("details"))
                    .filter(|details| !details.is_null())
                    .cloned();
                error
            }
            None => Self::new(
                domain,
                ErrorCode::http(response.status),
                response.status,
                phrase,
            ),
        };

        error.retry_after = error_object
            .and_then(|object| object.get("retryAfter"))
            .and_then(body_seconds)
            .or_else(|| {
                header_value(&response.headers, "retry-after").and_then(|v| header_seconds(&v))
            });

        error.request_id = match error_object.and_then(|object| object.get("requestId")) {
            Some(Value::Null) | None => body
                .as_ref()
                .and_then(Value::as_object)
                .and_then(|object| object.get("requestId"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            Some(value) => value.as_str().map(str::to_owned),
        };

        error.response = Some(StoredResponse {
            status: response.status,
            status_text: response.status_text.clone(),
            headers: safe_headers(&response.headers),
            data: body.map(truncate_body),
        });
        error
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.status, self.message)
    }
}

impl std::error::Error for ApiError {}

/// Whether a response says this SDK version is no longer supported: HTTP 426, or a body whose
/// error code is `SDK_UPGRADE_REQUIRED` with any status. Such a response is never retried and
/// never triggers a token refresh: only upgrading the SDK can change the answer.
pub(crate) fn is_sdk_upgrade_required(status: u16, body: &[u8]) -> bool {
    if status == 426 {
        return true;
    }
    decode_body(body)
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|object| object.get("error"))
        .and_then(Value::as_object)
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
        == Some(SDK_UPGRADE_REQUIRED)
}

/// An HTTP error response before parsing, as the transport layer hands it over.
#[derive(Debug, Clone, Default)]
pub(crate) struct RawResponse {
    /// HTTP status.
    pub(crate) status: u16,
    /// Reason phrase, when the transport exposes one.
    pub(crate) status_text: Option<String>,
    /// Every header, repeated names repeated.
    pub(crate) headers: Vec<(String, String)>,
    /// The body bytes.
    pub(crate) body: Vec<u8>,
}

/// Decodes a body: `None` when empty, the parsed JSON when it parses, else the text.
fn decode_body(body: &[u8]) -> Option<Value> {
    if body.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(body);
    Some(serde_json::from_str(&text).unwrap_or_else(|_| Value::String(text.into_owned())))
}

/// `error.retryAfter`: a finite non-negative number (fraction kept) or a string of digits.
fn body_seconds(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64().filter(|v| v.is_finite() && *v >= 0.0),
        Value::String(text) => header_seconds(text),
        _ => None,
    }
}

/// A `Retry-After` value: digits only (after trimming) counts; an HTTP-date does not.
fn header_seconds(text: &str) -> Option<f64> {
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<f64>().ok()
}

/// All values of a header, matched case-insensitively, joined with `, `.
fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    let values: Vec<&str> = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect();
    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

/// Keeps only the safe headers, in their received casing, repeated values joined with `, `.
fn safe_headers(headers: &[(String, String)]) -> BTreeMap<String, String> {
    let mut kept = BTreeMap::new();
    for (key, value) in headers {
        if !SAFE_HEADERS
            .iter()
            .any(|safe| key.eq_ignore_ascii_case(safe))
        {
            continue;
        }
        kept.entry(key.clone())
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(value);
            })
            .or_insert_with(|| value.clone());
    }
    kept
}

/// Cuts a decoded body to 1024 characters of its serialized form and marks the cut.
fn truncate_body(body: Value) -> Value {
    let serialized = match &body {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    if serialized.chars().count() <= MAX_STORED_BODY_CHARS {
        return body;
    }
    let mut cut: String = serialized.chars().take(MAX_STORED_BODY_CHARS).collect();
    cut.push_str(TRUNCATED_MARKER);
    Value::String(cut)
}

/// The reason phrase for `status`: the transport's own when given, else the IANA phrase, else
/// `HTTP <status>`.
pub(crate) fn reason_phrase(status: u16, status_text: Option<&str>) -> String {
    match status_text {
        Some(text) if !text.is_empty() => text.to_owned(),
        _ => standard_reason_phrase(status).map_or_else(|| format!("HTTP {status}"), str::to_owned),
    }
}

/// The IANA reason phrases Node's `http.STATUS_CODES` carries.
const fn standard_reason_phrase(status: u16) -> Option<&'static str> {
    Some(match status {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a Teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        509 => "Bandwidth Limit Exceeded",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => return None,
    })
}

/// Codes of [`NetworkError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NetworkErrorCode {
    /// The server could not be reached after the retries the policy allows.
    NetworkError,
    /// An upload produced no traffic for the idle timeout.
    UploadTimeout,
}

impl NetworkErrorCode {
    /// The code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkError => "NETWORK_ERROR",
            Self::UploadTimeout => "UPLOAD_TIMEOUT",
        }
    }
}

/// A transport failure; status 0.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct NetworkError {
    /// The code.
    pub code: NetworkErrorCode,
    /// The message.
    pub message: String,
    /// `{ originalError }` for `NETWORK_ERROR`.
    pub details: Option<Value>,
}

impl NetworkError {
    /// A network error with the given code and message.
    pub(crate) fn new(code: NetworkErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    /// The `NETWORK_ERROR` every SDK raises when the API cannot be reached.
    pub(crate) fn unreachable(original_error: impl Into<String>) -> Self {
        let original: String = original_error.into();
        let original = if original.is_empty() {
            "Unknown network error".to_owned()
        } else {
            original
        };
        let mut error = Self::new(
            NetworkErrorCode::NetworkError,
            "Network error: Unable to reach the API",
        );
        error.details = Some(json!({ "originalError": original }));
        error
    }

    /// Attaches details.
    pub(crate) fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for NetworkError {}

/// Codes of [`CryptoError`], all status 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CryptoErrorCode {
    /// The capsa carries no `creatorSigningKeys`.
    SignatureKeyMissing,
    /// A public key bundle's stated fingerprint (a party record while building; the creator's
    /// keychain entry while receiving) is not the fingerprint computed from the bundle. The
    /// server's registration code, shared by every SDK.
    FingerprintMismatch,
    /// A signature does not verify, or the response is not the capsa that was requested.
    SignatureVerificationFailed,
    /// A party's public key bundle cannot be used: not a valid public key bundle object, a key of
    /// the wrong length or encoding, a point not on the curve, an ML-KEM key that fails its
    /// check, or identical ECDH and ECDSA keys; or a received capsa's creator signing keys that
    /// are not a valid creator signing keys object.
    InvalidPublicKey,
    /// The capsa uses a version or cryptographic suite that is not supported here.
    UnsupportedSuite,
    /// The signatures are not exactly one ML-DSA-87 and one ECDSA-P384-SHA384 signature.
    InvalidSignatureSet,
    /// A signature is not valid base64url of the length its algorithm gives.
    InvalidSignatureEncoding,
    /// A keychain entry's KEM ciphertext is not a valid CAPSARA-PQ1 ciphertext.
    InvalidKemCiphertext,
    /// A keychain entry has only one of `encryptedKey` and `kemCiphertext`, or its entries are
    /// otherwise inconsistent.
    InvalidKeychain,
    /// The caller has no keychain entry, directly or as a delegate.
    NotInKeychain,
    /// The caller's entry has an empty `encryptedKey` (delegated recipient).
    NoEncryptedKey,
    /// The caller's `encryptedKey` is not a valid CAPSARA-PQ1 wrapped key.
    InvalidEncryptedKey,
    /// No configured private key bundle matches the entry's fingerprint, or no party id was
    /// given.
    PrivateKeyNotAvailable,
    /// A configured private key bundle is not a valid CAPSARA-PQ1 private key bundle.
    InvalidPrivateKey,
    /// Master key unwrap failed, or the key commitment does not match.
    KeyDecryptionFailed,
    /// Subject, body or structured data failed to decrypt.
    ContentDecryptionFailed,
    /// A downloaded file's content does not match its signed hash.
    FileHashMismatch,
    /// A file download or its decryption failed.
    DownloadFailed,
}

impl CryptoErrorCode {
    /// The code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignatureKeyMissing => "SIGNATURE_KEY_MISSING",
            Self::FingerprintMismatch => "FINGERPRINT_MISMATCH",
            Self::SignatureVerificationFailed => "SIGNATURE_VERIFICATION_FAILED",
            Self::InvalidPublicKey => "INVALID_PUBLIC_KEY",
            Self::UnsupportedSuite => "UNSUPPORTED_SUITE",
            Self::InvalidSignatureSet => "INVALID_SIGNATURE_SET",
            Self::InvalidSignatureEncoding => "INVALID_SIGNATURE_ENCODING",
            Self::InvalidKemCiphertext => "INVALID_KEM_CIPHERTEXT",
            Self::InvalidKeychain => "INVALID_KEYCHAIN",
            Self::NotInKeychain => "NOT_IN_KEYCHAIN",
            Self::NoEncryptedKey => "NO_ENCRYPTED_KEY",
            Self::InvalidEncryptedKey => "INVALID_ENCRYPTED_KEY",
            Self::PrivateKeyNotAvailable => "PRIVATE_KEY_NOT_AVAILABLE",
            Self::InvalidPrivateKey => "INVALID_PRIVATE_KEY",
            Self::KeyDecryptionFailed => "KEY_DECRYPTION_FAILED",
            Self::ContentDecryptionFailed => "CONTENT_DECRYPTION_FAILED",
            Self::FileHashMismatch => "FILE_HASH_MISMATCH",
            Self::DownloadFailed => "DOWNLOAD_FAILED",
        }
    }
}

/// A client-side cryptographic failure; status 0.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct CryptoError {
    /// The code.
    pub code: CryptoErrorCode,
    /// The message.
    pub message: String,
    /// `{ capsaId, … }` as the TypeScript decryptor attaches them.
    pub details: Option<Value>,
}

impl CryptoError {
    /// A crypto error with the given code and message.
    pub(crate) fn new(code: CryptoErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    /// Attaches details.
    pub(crate) fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    /// The `DOWNLOAD_FAILED` wrapping a failure while fetching or decrypting `file_id`.
    pub(crate) fn download_failed(capsa_id: &str, file_id: &str, cause: &str) -> Self {
        Self::new(
            CryptoErrorCode::DownloadFailed,
            format!("Failed to download file {file_id} from capsa {capsa_id}: {cause}"),
        )
        .with_details(json!({ "capsaId": capsa_id, "fileId": file_id, "originalError": cause }))
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for CryptoError {}

/// An input refused before anything was sent; code `VALIDATION_ERROR`, status 0.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ValidationError {
    /// The message.
    pub message: String,
    /// `{ index }` for a send-time refusal of one builder, else none.
    pub details: Option<Value>,
}

impl ValidationError {
    /// The one code this error carries.
    pub const CODE: &'static str = "VALIDATION_ERROR";

    /// A validation error with the given message.
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            details: None,
        }
    }

    /// Attaches details.
    pub(crate) fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", Self::CODE, self.message)
    }
}

impl std::error::Error for ValidationError {}

/// Codes of [`BuildError`], all status 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BuildErrorCode {
    /// `build()` refused the capsa; `reason` says why.
    BuildFailed,
    /// The recipient has no registered public key.
    RecipientKeyNotFound,
    /// No files, and no subject, body or structured data. The server's code for the
    /// same capsa.
    NoContent,
    /// The permissions given for the recipient are not those of its role.
    InvalidPermissions,
    /// A file expiration that is not after now, or is after the capsa's own, or (with the
    /// reason `FILE_EXPIRATION_TOO_FAR`) is beyond `maxExpirationDays`: the server's code.
    InvalidFileExpiration,
    /// The capsa JSON is over 1 MiB (`details.reason` `CAPSA_JSON_TOO_LARGE`): the server's
    /// code.
    FieldTooLarge,
}

impl BuildErrorCode {
    /// The code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuildFailed => "BUILD_FAILED",
            Self::RecipientKeyNotFound => "RECIPIENT_KEY_NOT_FOUND",
            Self::NoContent => "NO_CONTENT",
            Self::InvalidPermissions => "INVALID_PERMISSIONS",
            Self::InvalidFileExpiration => "INVALID_FILE_EXPIRATION",
            Self::FieldTooLarge => "FIELD_TOO_LARGE",
        }
    }
}

/// Why `build()` refused a capsa: `details.reason` of a `BUILD_FAILED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum BuildReason {
    /// No recipient was added.
    NoRecipient,
    /// No expiration was set.
    ExpirationRequired,
    /// The expiration is not after now.
    ExpirationInPast,
    /// The expiration is more than `maxExpirationDays` away.
    ExpirationTooFar,
    /// A file path could not be read.
    FileReadFailed,
    /// A file input has neither a path nor bytes.
    FileSourceMissing,
    /// A file has no bytes.
    EmptyFile,
    /// The encrypted file name exceeds 2048 characters.
    FilenameTooLong,
    /// A file expiration is more than `maxExpirationDays` away: the reason of an
    /// `INVALID_FILE_EXPIRATION` (a past one, or one after the capsa's, has none; a format error
    /// is `VALIDATION_ERROR` at `add_file`).
    FileExpirationTooFar,
    /// The encrypted files exceed `maxTotalSize`.
    TotalSizeExceeded,
    /// The encrypted subject exceeds 65 536 characters: the reason of a `VALIDATION_ERROR`. (An
    /// encrypted body or structured value over its cap is the 1 MiB capsa JSON limit, which
    /// trips first: `FIELD_TOO_LARGE` with `CAPSA_JSON_TOO_LARGE`.)
    SubjectTooLarge,
    /// The structured data is nested deeper than 64 arrays and objects: the reason of a
    /// `VALIDATION_ERROR`.
    StructuredTooDeep,
    /// `without_creator_access` on a self-send: the creator is the recipient. The reason of a
    /// `VALIDATION_ERROR`.
    CreatorIsRecipient,
    /// More than 100 keychain entries.
    TooManyKeychainEntries,
    /// The metadata label exceeds 512 characters.
    MetadataLabelTooLong,
    /// More than 100 tags.
    TooManyTags,
    /// A tag exceeds 100 characters.
    TagTooLong,
    /// The notes exceed 10 240 characters.
    MetadataNotesTooLong,
    /// More than 50 related packages.
    TooManyRelatedPackages,
    /// A related package reference exceeds 100 characters.
    RelatedPackageTooLong,
    /// The serialized capsa exceeds 1 MiB.
    CapsaJsonTooLarge,
    /// Two IVs collide; a CSPRNG failure.
    DuplicateIv,
    /// A file's media type is not an RFC 6838 `type/subtype`.
    InvalidMimetype,
}

impl BuildReason {
    /// The reason as `details.reason` carries it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoRecipient => "NO_RECIPIENT",
            Self::ExpirationRequired => "EXPIRATION_REQUIRED",
            Self::ExpirationInPast => "EXPIRATION_IN_PAST",
            Self::ExpirationTooFar => "EXPIRATION_TOO_FAR",
            Self::FileReadFailed => "FILE_READ_FAILED",
            Self::FileSourceMissing => "FILE_SOURCE_MISSING",
            Self::EmptyFile => "EMPTY_FILE",
            Self::FilenameTooLong => "FILENAME_TOO_LONG",
            Self::FileExpirationTooFar => "FILE_EXPIRATION_TOO_FAR",
            Self::TotalSizeExceeded => "TOTAL_SIZE_EXCEEDED",
            Self::SubjectTooLarge => "SUBJECT_TOO_LARGE",
            Self::StructuredTooDeep => "STRUCTURED_TOO_DEEP",
            Self::CreatorIsRecipient => "CREATOR_IS_RECIPIENT",
            Self::TooManyKeychainEntries => "TOO_MANY_KEYCHAIN_ENTRIES",
            Self::MetadataLabelTooLong => "METADATA_LABEL_TOO_LONG",
            Self::TooManyTags => "TOO_MANY_TAGS",
            Self::TagTooLong => "TAG_TOO_LONG",
            Self::MetadataNotesTooLong => "METADATA_NOTES_TOO_LONG",
            Self::TooManyRelatedPackages => "TOO_MANY_RELATED_PACKAGES",
            Self::RelatedPackageTooLong => "RELATED_PACKAGE_TOO_LONG",
            Self::CapsaJsonTooLarge => "CAPSA_JSON_TOO_LARGE",
            Self::DuplicateIv => "DUPLICATE_IV",
            Self::InvalidMimetype => "INVALID_MIMETYPE",
        }
    }

    /// Every reason, for tests.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 23] = [
        Self::NoRecipient,
        Self::ExpirationRequired,
        Self::ExpirationInPast,
        Self::ExpirationTooFar,
        Self::FileReadFailed,
        Self::FileSourceMissing,
        Self::EmptyFile,
        Self::FilenameTooLong,
        Self::FileExpirationTooFar,
        Self::TotalSizeExceeded,
        Self::SubjectTooLarge,
        Self::StructuredTooDeep,
        Self::CreatorIsRecipient,
        Self::TooManyKeychainEntries,
        Self::MetadataLabelTooLong,
        Self::TooManyTags,
        Self::TagTooLong,
        Self::MetadataNotesTooLong,
        Self::TooManyRelatedPackages,
        Self::RelatedPackageTooLong,
        Self::CapsaJsonTooLarge,
        Self::DuplicateIv,
        Self::InvalidMimetype,
    ];
}

impl fmt::Display for BuildReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A capsa that could not be built; status 0.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct BuildError {
    /// The code.
    pub code: BuildErrorCode,
    /// Why, for `BUILD_FAILED`.
    pub reason: Option<BuildReason>,
    /// The message.
    pub message: String,
    /// `{ reason }` for `BUILD_FAILED`; `{ partyId }` for `RECIPIENT_KEY_NOT_FOUND`.
    pub details: Option<Value>,
}

impl BuildError {
    /// A `BUILD_FAILED` with `details.reason`.
    pub(crate) fn failed(reason: BuildReason, message: impl Into<String>) -> Self {
        Self {
            code: BuildErrorCode::BuildFailed,
            reason: Some(reason),
            message: message.into(),
            details: Some(json!({ "reason": reason.as_str() })),
        }
    }

    /// A build refusal with a code of its own: `details.reason` is set only when there is a
    /// reason.
    pub(crate) fn coded(
        code: BuildErrorCode,
        reason: Option<BuildReason>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            reason,
            message: message.into(),
            details: reason.map(|reason| json!({ "reason": reason.as_str() })),
        }
    }

    /// A `BUILD_FAILED` for a primitive that failed inside `build()`: no reason and no details,
    /// the message being the primitive's, as when the TypeScript builder lets a plain `Error`
    /// through and `sendCapsas` records it under `BUILD_FAILED`.
    pub(crate) fn from_primitive(error: &PrimitiveError) -> Self {
        Self {
            code: BuildErrorCode::BuildFailed,
            reason: None,
            message: error.to_string(),
            details: None,
        }
    }

    /// A `RECIPIENT_KEY_NOT_FOUND` with `details.partyId`.
    pub(crate) fn recipient_key_not_found(party_id: &str) -> Self {
        Self {
            code: BuildErrorCode::RecipientKeyNotFound,
            reason: None,
            message: format!("Recipient {party_id} has no registered public key"),
            details: Some(json!({ "partyId": party_id })),
        }
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for BuildError {}

/// Codes of [`StateError`], all status 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StateErrorCode {
    /// The call needs a login first.
    NotLoggedIn,
    /// The call needs a private key first.
    MissingPrivateKey,
    /// The capsa has no file with that id.
    FileNotFound,
    /// `details` is required for a `log` audit entry.
    MissingDetails,
    /// The server's answer had no usable shape.
    InvalidResponse,
}

impl StateErrorCode {
    /// The code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotLoggedIn => "NOT_LOGGED_IN",
            Self::MissingPrivateKey => "MISSING_PRIVATE_KEY",
            Self::FileNotFound => "FILE_NOT_FOUND",
            Self::MissingDetails => "MISSING_DETAILS",
            Self::InvalidResponse => "INVALID_RESPONSE",
        }
    }
}

/// A client-side state failure; status 0.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct StateError {
    /// The code.
    pub code: StateErrorCode,
    /// The message.
    pub message: String,
    /// `{ capsaId, fileId }` for `FILE_NOT_FOUND`, else none.
    pub details: Option<Value>,
}

impl StateError {
    /// A state error with the given code and message.
    pub(crate) fn new(code: StateErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    /// Attaches details.
    pub(crate) fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    /// The `MISSING_DETAILS` for a `log` audit entry without details.
    pub(crate) fn missing_details() -> Self {
        Self::new(
            StateErrorCode::MissingDetails,
            "Details field is required for log action",
        )
    }

    /// The `INVALID_RESPONSE` for a body that is not an object.
    pub(crate) fn invalid_response() -> Self {
        Self::new(
            StateErrorCode::InvalidResponse,
            "The server returned an unexpected response body.",
        )
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for StateError {}

#[cfg(test)]
// reason: test code opts back into unwrap, indexing and plain arithmetic
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::float_cmp
)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        ApiDomain, ApiError, BuildError, BuildErrorCode, BuildReason, CryptoError, CryptoErrorCode,
        Error, ErrorCode, NetworkError, NetworkErrorCode, RawResponse, SDK_UPGRADE_REQUIRED,
        SDK_UPGRADE_REQUIRED_MESSAGE, StateError, StateErrorCode, ValidationError,
        is_sdk_upgrade_required, reason_phrase,
    };
    use crate::crypto::PrimitiveError;
    use crate::crypto::suite::{SuiteCode, SuiteError, validation_message};

    /// A primitive failure inside `build()` is a `BUILD_FAILED` with the primitive's own message
    /// and no `details.reason`, as the TypeScript builder lets a plain `Error` through.
    #[test]
    fn primitive_failures_map_to_build_failed_with_the_primitive_message() {
        let primitives = [
            PrimitiveError::Random,
            PrimitiveError::EncryptionFailed,
            PrimitiveError::Compression("stream ended early".to_owned()),
        ];
        for primitive in &primitives {
            let error: Error = BuildError::from_primitive(primitive).into();
            assert_eq!(error.code(), "BUILD_FAILED", "{primitive:?}");
            assert_eq!(error.status_code(), 0);
            assert_eq!(
                error.details(),
                None,
                "no details.reason for a primitive failure"
            );
            assert_eq!(error.message(), primitive.to_string());
            assert!(matches!(&error, Error::Build(inner) if inner.reason.is_none()));
        }
        assert_eq!(
            PrimitiveError::Random.to_string(),
            "Random number generation failed"
        );
        assert_eq!(
            PrimitiveError::EncryptionFailed.to_string(),
            "AES-GCM encryption failed"
        );
        assert_eq!(
            PrimitiveError::Compression("x".to_owned()).to_string(),
            "Failed to compress data: x"
        );
    }

    /// The message table, written out here so a change to a library message
    /// is caught: (suite code, wire code, message).
    const SPEC_TABLE: [(SuiteCode, &str, &str); 17] = [
        (
            SuiteCode::UnsupportedSuite,
            "UNSUPPORTED_SUITE",
            "This capsa uses a version or cryptographic suite that is not supported here. If you are using a Capsara SDK, upgrade to the latest version.",
        ),
        (
            SuiteCode::InvalidPublicKey,
            "INVALID_PUBLIC_KEY",
            "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle.",
        ),
        (
            SuiteCode::FingerprintMismatch,
            "FINGERPRINT_MISMATCH",
            "Public key fingerprint does not match the public key.",
        ),
        (
            SuiteCode::InvalidPrivateKey,
            "INVALID_PRIVATE_KEY",
            "Invalid private key bundle: not a valid CAPSARA-PQ1 private key bundle.",
        ),
        (
            SuiteCode::InvalidSignatureSet,
            "INVALID_SIGNATURE_SET",
            "Signatures are invalid: exactly one ML-DSA-87 and one ECDSA-P384-SHA384 signature are required.",
        ),
        (
            SuiteCode::InvalidSignatureEncoding,
            "INVALID_SIGNATURE_ENCODING",
            "Signature encoding is invalid.",
        ),
        (
            SuiteCode::SignatureVerificationFailed,
            "SIGNATURE_VERIFICATION_FAILED",
            "Signature verification failed.",
        ),
        (
            SuiteCode::SignatureKeyMissing,
            "SIGNATURE_KEY_MISSING",
            "Capsa has no creator signing keys; its signatures cannot be verified.",
        ),
        (
            SuiteCode::InvalidKemCiphertext,
            "INVALID_KEM_CIPHERTEXT",
            "Invalid KEM ciphertext: not a valid CAPSARA-PQ1 ciphertext.",
        ),
        (
            SuiteCode::InvalidEncryptedKey,
            "INVALID_ENCRYPTED_KEY",
            "Invalid encrypted key: not a valid CAPSARA-PQ1 wrapped key.",
        ),
        (
            SuiteCode::InvalidKeychain,
            "INVALID_KEYCHAIN",
            "Invalid keychain entry: encryptedKey and kemCiphertext must both be present or both be empty.",
        ),
        (
            SuiteCode::KeyDecryptionFailed,
            "KEY_DECRYPTION_FAILED",
            "Master key decryption failed.",
        ),
        (
            SuiteCode::FileHashMismatch,
            "FILE_HASH_MISMATCH",
            "File content does not match its signed hash.",
        ),
        (
            SuiteCode::NoEncryptedKey,
            "NO_ENCRYPTED_KEY",
            "This party has no encrypted key in the keychain. It may be a delegated recipient without direct access.",
        ),
        (
            SuiteCode::NotInKeychain,
            "NOT_IN_KEYCHAIN",
            "This party is not in the capsa keychain. Cannot decrypt.",
        ),
        (
            SuiteCode::PrivateKeyNotAvailable,
            "PRIVATE_KEY_NOT_AVAILABLE",
            "None of the configured private key bundles matches the key this capsa was encrypted to. If this account rotated its key, add the earlier private key bundle with addPreviousPrivateKey().",
        ),
        (
            SuiteCode::ContentDecryptionFailed,
            "CONTENT_DECRYPTION_FAILED",
            "Failed to decrypt the content of this capsa.",
        ),
    ];

    /// errors.test.ts (PQ1 additions): every code maps to its error variant with
    /// the table's message and status 0, whatever detail the failing rule logged.
    #[test]
    fn suite_failures_map_to_the_code_and_message_of_the_error_table() {
        for (suite_code, wire, message) in SPEC_TABLE {
            assert_eq!(suite_code.as_str(), wire);
            assert_eq!(suite_code.message(), message, "{wire}");
            let suite_error = SuiteError::new(suite_code, "internal detail never shown");
            let error = Error::from_suite(&suite_error, Value::Null);
            assert_eq!(error.code(), wire);
            assert_eq!(error.message(), message, "{wire}");
            assert_eq!(error.status_code(), 0);
            assert_eq!(error.details(), None);
            assert!(matches!(error, Error::Crypto(_)), "{wire}");
        }
        let with_details = Error::from_suite(
            &SuiteError::new(SuiteCode::NotInKeychain, "x"),
            json!({ "capsaId": "capsa_1" }),
        );
        assert_eq!(
            with_details.details(),
            Some(&json!({ "capsaId": "capsa_1" }))
        );

        let validation = Error::from_suite(
            &SuiteError::new(SuiteCode::ValidationError, "detail"),
            Value::Null,
        );
        assert!(matches!(validation, Error::Validation(_)));
        assert_eq!(validation.code(), "VALIDATION_ERROR");
        assert_eq!(validation.message(), "Invalid capsa.");
        let missing_file = Error::from_suite(
            &SuiteError::new(SuiteCode::FileNotFound, "detail"),
            json!({ "capsaId": "capsa_1", "fileId": "f.enc" }),
        );
        assert!(matches!(missing_file, Error::State(_)));
        assert_eq!(missing_file.code(), "FILE_NOT_FOUND");
        assert_eq!(
            missing_file.message(),
            "The requested file is not in this capsa."
        );
        let download = Error::from_suite(
            &SuiteError::new(SuiteCode::DownloadFailed, "detail"),
            Value::Null,
        );
        assert_eq!(download.code(), "DOWNLOAD_FAILED");
        assert_eq!(
            download.message(),
            "The file could not be downloaded, decrypted or decompressed."
        );
    }

    /// The fixed messages of `VALIDATION_ERROR` for the causes the table names.
    #[test]
    fn validation_messages_are_the_fixed_strings_of_the_error_table() {
        assert_eq!(
            validation_message::SALT,
            "Invalid keychain entry: salt must be 16 bytes."
        );
        assert_eq!(
            validation_message::DUPLICATE_VALUE,
            "Invalid keychain entry: permissions and actingFor must not contain duplicate values."
        );
        assert_eq!(
            validation_message::KEY_COMMITMENT,
            "Invalid capsa: keyCommitment must be 64 lowercase hex characters."
        );
        assert_eq!(
            validation_message::PARTY_TWICE,
            "Invalid keychain: a party appears more than once."
        );
        assert_eq!(
            validation_message::DUPLICATE_MEMBER,
            "Invalid JSON: duplicate member name."
        );
        assert_eq!(
            validation_message::NOT_WELL_FORMED,
            "Invalid JSON: text is not well-formed Unicode."
        );
        assert_eq!(
            validation_message::SIZE,
            "Invalid capsa: file sizes must be integers from 1 to 9007199254740991 and their total must not exceed 9007199254740991."
        );
    }

    fn raw(status: u16, body: &Value) -> RawResponse {
        RawResponse {
            status,
            status_text: None,
            headers: Vec::new(),
            body: serde_json::to_vec(body).unwrap(),
        }
    }

    fn standard(code: &str, message: &str, details: Option<Value>) -> Value {
        let mut error = json!({ "code": code, "message": message });
        if let Some(details) = details {
            error["details"] = details;
        }
        json!({ "error": error })
    }

    #[test]
    fn standard_shape_gives_code_message_and_raw_details() {
        let error = ApiError::from_response(
            ApiDomain::Capsa,
            &raw(
                404,
                &standard(
                    "ENVELOPE_NOT_FOUND",
                    "Capsa not found",
                    Some(json!({ "capsaId": "capsa_1" })),
                ),
            ),
        );
        assert_eq!(error.code, "ENVELOPE_NOT_FOUND");
        assert_eq!(error.message, "Capsa not found");
        assert_eq!(error.status, 404);
        assert_eq!(error.details, Some(json!({ "capsaId": "capsa_1" })));
        assert_eq!(error.domain, ApiDomain::Capsa);
        let issues = json!([{ "path": "limit", "message": "Too big" }]);
        let error = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                400,
                &standard("VALIDATION_ERROR", "Invalid", Some(issues.clone())),
            ),
        );
        assert_eq!(error.details, Some(issues));
        let error = ApiError::from_response(
            ApiDomain::Base,
            &raw(400, &standard("X", "Y", Some(json!("free text")))),
        );
        assert_eq!(error.details, Some(json!("free text")));
    }

    #[test]
    fn non_standard_bodies_fall_back_to_http_status_and_reason_phrase() {
        let html = RawResponse {
            status: 502,
            body: b"<html>Bad Gateway</html>".to_vec(),
            ..RawResponse::default()
        };
        let error = ApiError::from_response(ApiDomain::Base, &html);
        assert_eq!(error.code, "HTTP_502");
        assert_eq!(error.message, "Bad Gateway");
        assert_eq!(error.details, None);
        assert_eq!(
            error.response.as_ref().unwrap().data,
            Some(json!("<html>Bad Gateway</html>"))
        );

        let melted = RawResponse {
            status: 500,
            status_text: Some("Server Melted".to_owned()),
            ..RawResponse::default()
        };
        assert_eq!(
            ApiError::from_response(ApiDomain::Base, &melted).message,
            "Server Melted"
        );
        let unknown = RawResponse {
            status: 599,
            ..RawResponse::default()
        };
        let error = ApiError::from_response(ApiDomain::Base, &unknown);
        assert_eq!(error.message, "HTTP 599");
        assert_eq!(error.response.as_ref().unwrap().data, None);

        let string_error = ApiError::from_response(
            ApiDomain::Base,
            &raw(401, &json!({ "error": "Unauthorized" })),
        );
        assert_eq!(string_error.code, "HTTP_401");
        assert_eq!(string_error.message, "Unauthorized");
        assert_eq!(
            ApiError::from_response(ApiDomain::Base, &raw(400, &json!([1, 2]))).code,
            "HTTP_400"
        );
        assert_eq!(
            ApiError::from_response(ApiDomain::Base, &raw(400, &json!(42))).code,
            "HTTP_400"
        );
        assert_eq!(
            ApiError::from_response(
                ApiDomain::Base,
                &raw(403, &json!({ "error": { "message": "Nope" } }))
            )
            .code,
            "HTTP_403"
        );
        let no_message = ApiError::from_response(
            ApiDomain::Base,
            &raw(404, &json!({ "error": { "code": "ENVELOPE_NOT_FOUND" } })),
        );
        assert_eq!(no_message.code, "ENVELOPE_NOT_FOUND");
        assert_eq!(no_message.message, "Not Found");
    }

    #[test]
    fn retry_after_comes_from_the_body_then_a_digits_only_header() {
        let body = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                429,
                &json!({ "error": { "code": "RATE_LIMIT_EXCEEDED", "message": "Slow down", "retryAfter": 30 } }),
            ),
        );
        assert_eq!(body.retry_after, Some(30.0));
        let fraction = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                429,
                &json!({ "error": { "code": "X", "message": "Y", "retryAfter": 1.5 } }),
            ),
        );
        assert_eq!(fraction.retry_after, Some(1.5));
        let digits = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                429,
                &json!({ "error": { "code": "X", "message": "Y", "retryAfter": " 7 " } }),
            ),
        );
        assert_eq!(digits.retry_after, Some(7.0));

        let header = RawResponse {
            headers: vec![("Retry-After".to_owned(), "12".to_owned())],
            ..raw(
                429,
                &standard("TOO_MANY_FAILURES", "Too many failures", None),
            )
        };
        assert_eq!(
            ApiError::from_response(ApiDomain::Base, &header).retry_after,
            Some(12.0)
        );
        let date = RawResponse {
            status: 503,
            headers: vec![(
                "retry-after".to_owned(),
                "Wed, 21 Oct 2015 07:28:00 GMT".to_owned(),
            )],
            ..RawResponse::default()
        };
        assert_eq!(
            ApiError::from_response(ApiDomain::Base, &date).retry_after,
            None
        );
        for bad in [json!(-1), json!("soon"), json!(null), json!(true)] {
            let error = ApiError::from_response(
                ApiDomain::Base,
                &raw(
                    429,
                    &json!({ "error": { "code": "X", "message": "Y", "retryAfter": bad } }),
                ),
            );
            assert_eq!(error.retry_after, None, "{bad}");
        }
    }

    #[test]
    fn request_id_comes_from_the_error_object_then_the_top_level_and_must_be_a_string() {
        let inner = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                500,
                &json!({ "error": { "code": "X", "message": "Y", "requestId": "req-1" } }),
            ),
        );
        assert_eq!(inner.request_id.as_deref(), Some("req-1"));
        let outer = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                500,
                &json!({ "error": { "code": "X", "message": "Y" }, "requestId": "req-2" }),
            ),
        );
        assert_eq!(outer.request_id.as_deref(), Some("req-2"));
        let number = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                500,
                &json!({ "error": { "code": "X", "message": "Y", "requestId": 7 }, "requestId": "req-3" }),
            ),
        );
        assert_eq!(
            number.request_id, None,
            "a non-string inner id is not replaced by the outer one"
        );
    }

    #[test]
    fn stored_response_keeps_safe_headers_and_truncates_long_bodies() {
        let response = RawResponse {
            status: 429,
            status_text: Some("Too Many Requests".to_owned()),
            headers: vec![
                ("Retry-After".to_owned(), "10".to_owned()),
                ("X-Request-Id".to_owned(), "a".to_owned()),
                ("X-Request-Id".to_owned(), "b".to_owned()),
                ("set-cookie".to_owned(), "secret".to_owned()),
                ("authorization".to_owned(), "Bearer token".to_owned()),
                ("content-type".to_owned(), "application/json".to_owned()),
            ],
            body: serde_json::to_vec(&json!({ "blob": "x".repeat(5000) })).unwrap(),
        };
        let error = ApiError::from_response(ApiDomain::Audit, &response);
        let stored = error.response.unwrap();
        assert_eq!(stored.status, 429);
        assert_eq!(stored.status_text.as_deref(), Some("Too Many Requests"));
        assert_eq!(stored.headers.len(), 3);
        assert_eq!(stored.headers["Retry-After"], "10");
        assert_eq!(stored.headers["X-Request-Id"], "a, b");
        assert_eq!(stored.headers["content-type"], "application/json");
        assert!(!stored.headers.contains_key("authorization"));
        let data = stored.data.unwrap();
        let text = data.as_str().unwrap();
        assert!(text.ends_with("...[truncated]"));
        assert_eq!(text.chars().count(), 1024 + "...[truncated]".len());
        assert_eq!(error.retry_after, Some(10.0));

        let short = ApiError::from_response(ApiDomain::Base, &raw(400, &standard("X", "Y", None)));
        assert_eq!(short.response.unwrap().data, Some(standard("X", "Y", None)));
        let long_text = RawResponse {
            status: 500,
            body: "y".repeat(2000).into_bytes(),
            ..RawResponse::default()
        };
        let data = ApiError::from_response(ApiDomain::Base, &long_text)
            .response
            .unwrap()
            .data
            .unwrap();
        assert!(data.as_str().unwrap().ends_with("...[truncated]"));
    }

    #[test]
    fn error_accessors_expose_code_status_details_and_retry_hints() {
        let api: Error = ApiError::from_response(
            ApiDomain::Auth,
            &raw(503, &json!({ "error": { "code": "SERVICE_UNAVAILABLE", "message": "Busy", "retryAfter": 2, "requestId": "req-9" } })),
        )
        .into();
        assert_eq!(api.code(), "SERVICE_UNAVAILABLE");
        assert_eq!(api.status_code(), 503);
        assert_eq!(api.message(), "Busy");
        assert_eq!(api.retry_after(), Some(2.0));
        assert_eq!(api.request_id(), Some("req-9"));
        assert!(api.is_retryable());
        assert_eq!(api.to_string(), "SERVICE_UNAVAILABLE: Busy");
        assert!(matches!(&api, Error::Api(inner) if inner.domain == ApiDomain::Auth));

        let not_found: Error = ApiError::from_response(
            ApiDomain::Capsa,
            &raw(404, &standard("ENVELOPE_NOT_FOUND", "gone", None)),
        )
        .into();
        assert!(!not_found.is_retryable());

        let network = Error::network("ECONNREFUSED");
        assert_eq!(network.code(), "NETWORK_ERROR");
        assert_eq!(network.status_code(), 0);
        assert_eq!(
            network.details(),
            Some(&json!({ "originalError": "ECONNREFUSED" }))
        );
        assert!(network.is_retryable());
        assert_eq!(network.message(), "Network error: Unable to reach the API");
        assert_eq!(
            Error::network("").details(),
            Some(&json!({ "originalError": "Unknown network error" }))
        );
        let timeout: Error = NetworkError::new(NetworkErrorCode::UploadTimeout, "idle")
            .with_details(json!({ "idleMs": 900_000 }))
            .into();
        assert!(!timeout.is_retryable());
        assert_eq!(timeout.code(), "UPLOAD_TIMEOUT");
        assert_eq!(timeout.details(), Some(&json!({ "idleMs": 900_000 })));

        let validation = Error::validation_with_details("bad", json!({ "index": 2 }));
        assert_eq!(validation.code(), "VALIDATION_ERROR");
        assert_eq!(validation.status_code(), 0);
        assert_eq!(validation.details(), Some(&json!({ "index": 2 })));
        assert_eq!(validation.retry_after(), None);
        assert_eq!(validation.request_id(), None);
        assert_eq!(Error::validation("plain").details(), None);
        assert_eq!(ValidationError::new("m").to_string(), "VALIDATION_ERROR: m");

        let build = Error::build_failed(BuildReason::NoRecipient, "add one");
        assert_eq!(build.code(), "BUILD_FAILED");
        assert_eq!(build.details(), Some(&json!({ "reason": "NO_RECIPIENT" })));
        assert!(
            matches!(&build, Error::Build(inner) if inner.reason == Some(BuildReason::NoRecipient))
        );
        let missing_key = Error::recipient_key_not_found("party_r");
        assert_eq!(missing_key.code(), "RECIPIENT_KEY_NOT_FOUND");
        assert_eq!(
            missing_key.details(),
            Some(&json!({ "partyId": "party_r" }))
        );
        assert_eq!(
            missing_key.message(),
            "Recipient party_r has no registered public key"
        );

        let state = Error::state(StateErrorCode::NotLoggedIn, "log in first");
        assert_eq!(state.code(), "NOT_LOGGED_IN");
        assert_eq!(state.status_code(), 0);
        let missing: Error = StateError::missing_details().into();
        assert_eq!(missing.code(), "MISSING_DETAILS");
        assert_eq!(
            missing.message(),
            "Details field is required for log action"
        );
        let invalid: Error = StateError::invalid_response().into();
        assert_eq!(invalid.code(), "INVALID_RESPONSE");
        let not_found: Error = StateError::new(StateErrorCode::FileNotFound, "no such file")
            .with_details(json!({ "capsaId": "capsa_1", "fileId": "file_1.enc" }))
            .into();
        assert_eq!(not_found.code(), "FILE_NOT_FOUND");
        assert_eq!(
            not_found.details(),
            Some(&json!({ "capsaId": "capsa_1", "fileId": "file_1.enc" }))
        );

        let crypto = Error::crypto(CryptoErrorCode::NotInKeychain, "no entry");
        assert_eq!(crypto.code(), "NOT_IN_KEYCHAIN");
        let download: Error =
            CryptoError::download_failed("capsa_1", "file_1.enc", "bad tag").into();
        assert_eq!(download.code(), "DOWNLOAD_FAILED");
        assert!(download.message().contains("file_1.enc"));
        assert_eq!(
            download.details(),
            Some(
                &json!({ "capsaId": "capsa_1", "fileId": "file_1.enc", "originalError": "bad tag" })
            )
        );

        let io: Error = std::io::Error::other("disk").into();
        assert_eq!(io.code(), "IO_ERROR");
        assert_eq!(io.message(), "disk");
        assert!(std::error::Error::source(&io).is_some());
        assert!(std::error::Error::source(&validation).is_none());
    }

    #[test]
    fn every_code_string_matches_the_typescript_set() {
        for (code, expected) in [
            (
                CryptoErrorCode::SignatureKeyMissing,
                "SIGNATURE_KEY_MISSING",
            ),
            (CryptoErrorCode::FingerprintMismatch, "FINGERPRINT_MISMATCH"),
            (
                CryptoErrorCode::SignatureVerificationFailed,
                "SIGNATURE_VERIFICATION_FAILED",
            ),
            (CryptoErrorCode::NotInKeychain, "NOT_IN_KEYCHAIN"),
            (CryptoErrorCode::NoEncryptedKey, "NO_ENCRYPTED_KEY"),
            (
                CryptoErrorCode::InvalidEncryptedKey,
                "INVALID_ENCRYPTED_KEY",
            ),
            (
                CryptoErrorCode::PrivateKeyNotAvailable,
                "PRIVATE_KEY_NOT_AVAILABLE",
            ),
            (CryptoErrorCode::InvalidPrivateKey, "INVALID_PRIVATE_KEY"),
            (
                CryptoErrorCode::KeyDecryptionFailed,
                "KEY_DECRYPTION_FAILED",
            ),
            (
                CryptoErrorCode::ContentDecryptionFailed,
                "CONTENT_DECRYPTION_FAILED",
            ),
            (CryptoErrorCode::DownloadFailed, "DOWNLOAD_FAILED"),
            (CryptoErrorCode::InvalidPublicKey, "INVALID_PUBLIC_KEY"),
            (CryptoErrorCode::UnsupportedSuite, "UNSUPPORTED_SUITE"),
            (
                CryptoErrorCode::InvalidSignatureSet,
                "INVALID_SIGNATURE_SET",
            ),
            (
                CryptoErrorCode::InvalidSignatureEncoding,
                "INVALID_SIGNATURE_ENCODING",
            ),
            (
                CryptoErrorCode::InvalidKemCiphertext,
                "INVALID_KEM_CIPHERTEXT",
            ),
            (CryptoErrorCode::InvalidKeychain, "INVALID_KEYCHAIN"),
            (CryptoErrorCode::FileHashMismatch, "FILE_HASH_MISMATCH"),
        ] {
            assert_eq!(code.as_str(), expected);
        }
        for (code, expected) in [
            (StateErrorCode::NotLoggedIn, "NOT_LOGGED_IN"),
            (StateErrorCode::MissingPrivateKey, "MISSING_PRIVATE_KEY"),
            (StateErrorCode::FileNotFound, "FILE_NOT_FOUND"),
            (StateErrorCode::MissingDetails, "MISSING_DETAILS"),
            (StateErrorCode::InvalidResponse, "INVALID_RESPONSE"),
        ] {
            assert_eq!(code.as_str(), expected);
        }
        assert_eq!(ApiDomain::Base.fallback_code(), "UNKNOWN_ERROR");
        assert_eq!(ApiDomain::Auth.fallback_code(), "AUTH_ERROR");
        assert_eq!(ApiDomain::Capsa.fallback_code(), "CAPSA_ERROR");
        assert_eq!(ApiDomain::Account.fallback_code(), "ACCOUNT_ERROR");
        assert_eq!(ApiDomain::Audit.fallback_code(), "AUDIT_ERROR");
        assert_eq!(ApiDomain::Capsa.type_name(), "CapsaraCapsaError");
    }

    #[test]
    fn build_reasons_serialize_to_their_screaming_snake_names() {
        for reason in BuildReason::ALL {
            assert_eq!(
                serde_json::to_value(reason).unwrap(),
                json!(reason.as_str()),
                "{reason:?}"
            );
            assert_eq!(reason.to_string(), reason.as_str());
            assert!(
                reason
                    .as_str()
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c == '_')
            );
        }
        assert_eq!(BuildReason::DuplicateIv.as_str(), "DUPLICATE_IV");
        assert_eq!(
            BuildReason::CapsaJsonTooLarge.as_str(),
            "CAPSA_JSON_TOO_LARGE"
        );
        assert_eq!(BuildReason::ALL.len(), 23);
        assert_eq!(
            BuildReason::FileExpirationTooFar.as_str(),
            "FILE_EXPIRATION_TOO_FAR"
        );
        assert_eq!(BuildReason::InvalidMimetype.as_str(), "INVALID_MIMETYPE");
    }

    #[test]
    fn build_codes_of_their_own_have_a_reason_only_when_they_are_given_one() {
        for (code, name) in [
            (BuildErrorCode::NoContent, "NO_CONTENT"),
            (BuildErrorCode::InvalidPermissions, "INVALID_PERMISSIONS"),
            (
                BuildErrorCode::InvalidFileExpiration,
                "INVALID_FILE_EXPIRATION",
            ),
            (BuildErrorCode::FieldTooLarge, "FIELD_TOO_LARGE"),
        ] {
            assert_eq!(code.as_str(), name);
            let without = Error::build_coded(code, None, "m");
            assert_eq!(without.code(), name);
            assert_eq!(without.status_code(), 0);
            assert!(without.details().is_none());
        }
        let with = Error::build_coded(
            BuildErrorCode::FieldTooLarge,
            Some(BuildReason::CapsaJsonTooLarge),
            "m",
        );
        assert_eq!(
            with.details(),
            Some(&json!({ "reason": "CAPSA_JSON_TOO_LARGE" }))
        );
        let validation = Error::validation_with_reason(BuildReason::TooManyTags, "m");
        assert_eq!(validation.code(), "VALIDATION_ERROR");
        assert_eq!(
            validation.details(),
            Some(&json!({ "reason": "TOO_MANY_TAGS" }))
        );
    }

    #[test]
    fn error_code_newtype_compares_with_strings_and_serializes_transparently() {
        let code = ErrorCode::from("ENVELOPE_EXPIRED");
        assert_eq!(code, "ENVELOPE_EXPIRED");
        assert_eq!(code.as_str(), "ENVELOPE_EXPIRED");
        assert_eq!(code.to_string(), "ENVELOPE_EXPIRED");
        assert_eq!(format!("{code:?}"), "ErrorCode(\"ENVELOPE_EXPIRED\")");
        assert_eq!(
            serde_json::to_value(&code).unwrap(),
            json!("ENVELOPE_EXPIRED")
        );
        assert_eq!(ErrorCode::http(418).as_str(), "HTTP_418");
        assert_eq!(
            ErrorCode::new(String::from("X")),
            ErrorCode::from(String::from("X"))
        );
    }

    #[test]
    fn reason_phrases_follow_node() {
        assert_eq!(reason_phrase(404, None), "Not Found");
        assert_eq!(reason_phrase(418, None), "I'm a Teapot");
        assert_eq!(reason_phrase(504, None), "Gateway Timeout");
        assert_eq!(reason_phrase(599, None), "HTTP 599");
        assert_eq!(reason_phrase(500, Some("")), "Internal Server Error");
        assert_eq!(reason_phrase(500, Some("Custom")), "Custom");
    }

    const UPGRADE_SERVER_MESSAGE: &str =
        "This SDK version is no longer supported. Upgrade to 3.0.0 or later.";

    /// errors.test.ts:163-175: the code and the message that tells the caller to upgrade.
    #[test]
    fn sdk_upgrade_required_names_the_code_and_the_upgrade_message() {
        assert_eq!(SDK_UPGRADE_REQUIRED, "SDK_UPGRADE_REQUIRED");
        assert_eq!(
            SDK_UPGRADE_REQUIRED_MESSAGE,
            "This Capsara SDK version is no longer supported. Upgrade to version 3.0.0 or later."
        );
    }

    /// errors.test.ts:177-181: HTTP 426 gives the code with the server's message.
    #[test]
    fn http_426_gives_the_upgrade_code_with_the_server_message() {
        let error = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                426,
                &standard(SDK_UPGRADE_REQUIRED, UPGRADE_SERVER_MESSAGE, None),
            ),
        );
        assert_eq!(error.code, SDK_UPGRADE_REQUIRED);
        assert_eq!(error.status, 426);
        assert_eq!(error.message, UPGRADE_SERVER_MESSAGE);
    }

    /// errors.test.ts:183-195: HTTP 426 with no usable message gives the SDK message.
    #[test]
    fn http_426_without_a_usable_message_gives_the_sdk_message() {
        let bodies: Vec<(&str, Vec<u8>)> = vec![
            ("no body", Vec::new()),
            ("an HTML body", b"<html>Upgrade Required</html>".to_vec()),
            ("an empty object", b"{}".to_vec()),
            (
                "an error object without a message",
                br#"{"error":{"code":"SDK_UPGRADE_REQUIRED"}}"#.to_vec(),
            ),
            (
                "an error object with an empty message",
                br#"{"error":{"code":"SDK_UPGRADE_REQUIRED","message":""}}"#.to_vec(),
            ),
            (
                "an error object without a code or a message",
                br#"{"error":{}}"#.to_vec(),
            ),
        ];
        for (label, body) in bodies {
            let response = RawResponse {
                status: 426,
                status_text: Some("Upgrade Required".to_owned()),
                body,
                ..RawResponse::default()
            };
            let error = ApiError::from_response(ApiDomain::Base, &response);
            assert_eq!(error.code, SDK_UPGRADE_REQUIRED, "{label}");
            assert_eq!(error.status, 426, "{label}");
            assert_eq!(error.message, SDK_UPGRADE_REQUIRED_MESSAGE, "{label}");
        }
    }

    /// errors.test.ts:197-201: HTTP 426 gives the upgrade code whatever code the body states.
    #[test]
    fn http_426_overrides_the_stated_code_and_keeps_the_stated_message() {
        let error = ApiError::from_response(
            ApiDomain::Base,
            &raw(426, &standard("UNSUPPORTED_SUITE", "Old capsa shape", None)),
        );
        assert_eq!(error.code, SDK_UPGRADE_REQUIRED);
        assert_eq!(error.status, 426);
        assert_eq!(error.message, "Old capsa shape");
    }

    /// errors.test.ts:203-207, 209-213: the body code gives the upgrade code with any status; a
    /// code without a message gets the SDK message, not the reason phrase.
    #[test]
    fn the_body_code_gives_the_upgrade_code_with_any_status() {
        for status in [400_u16, 401, 403, 429, 500, 503] {
            let error = ApiError::from_response(
                ApiDomain::Base,
                &raw(
                    status,
                    &standard(SDK_UPGRADE_REQUIRED, UPGRADE_SERVER_MESSAGE, None),
                ),
            );
            assert_eq!(error.code, SDK_UPGRADE_REQUIRED, "{status}");
            assert_eq!(error.status, status);
            assert_eq!(error.message, UPGRADE_SERVER_MESSAGE);
        }
        let response = RawResponse {
            status: 503,
            status_text: Some("Service Unavailable".to_owned()),
            body: br#"{"error":{"code":"SDK_UPGRADE_REQUIRED"}}"#.to_vec(),
            ..RawResponse::default()
        };
        let error = ApiError::from_response(ApiDomain::Base, &response);
        assert_eq!(error.code, SDK_UPGRADE_REQUIRED);
        assert_eq!(error.message, SDK_UPGRADE_REQUIRED_MESSAGE);
    }

    /// errors.test.ts:222-228: `details`, `retryAfter` and `requestId` of the response are kept.
    #[test]
    fn the_upgrade_error_keeps_details_retry_after_and_request_id() {
        let body = json!({
            "error": {
                "code": "SDK_UPGRADE_REQUIRED",
                "message": UPGRADE_SERVER_MESSAGE,
                "details": { "minimumVersion": "3.0.0" },
                "retryAfter": 5,
                "requestId": "req-1"
            }
        });
        let error = ApiError::from_response(ApiDomain::Capsa, &raw(426, &body));
        assert_eq!(error.details, Some(json!({ "minimumVersion": "3.0.0" })));
        assert_eq!(error.request_id.as_deref(), Some("req-1"));
        assert_eq!(error.retry_after, Some(5.0));
        assert_eq!(error.domain, ApiDomain::Capsa);
    }

    /// errors.test.ts:230-234: another code is not given the upgrade code.
    #[test]
    fn another_code_is_not_given_the_upgrade_code() {
        assert_eq!(
            ApiError::from_response(
                ApiDomain::Base,
                &raw(400, &standard("UNSUPPORTED_SUITE", "x", None))
            )
            .code,
            "UNSUPPORTED_SUITE"
        );
        for (status, code) in [(425_u16, "HTTP_425"), (427, "HTTP_427")] {
            assert_eq!(
                ApiError::from_response(ApiDomain::Base, &raw(status, &json!({}))).code,
                code
            );
        }
    }

    /// errors.test.ts:236-258 (`fromApiError` for each class): the upgrade code in every domain.
    #[test]
    fn the_upgrade_code_applies_in_every_domain() {
        for domain in [
            ApiDomain::Base,
            ApiDomain::Auth,
            ApiDomain::Capsa,
            ApiDomain::Account,
            ApiDomain::Audit,
        ] {
            let error = ApiError::from_response(
                domain,
                &raw(
                    426,
                    &standard(SDK_UPGRADE_REQUIRED, UPGRADE_SERVER_MESSAGE, None),
                ),
            );
            assert_eq!(error.domain, domain);
            assert_eq!(error.code, SDK_UPGRADE_REQUIRED);
            let no_body = RawResponse {
                status: 426,
                ..RawResponse::default()
            };
            assert_eq!(
                ApiError::from_response(domain, &no_body).message,
                SDK_UPGRADE_REQUIRED_MESSAGE
            );
        }
    }

    /// errors.test.ts:260-285: `isSdkUpgradeRequired`.
    #[test]
    fn is_sdk_upgrade_required_reads_the_status_and_the_body_code() {
        let body = serde_json::to_vec(&standard(
            SDK_UPGRADE_REQUIRED,
            UPGRADE_SERVER_MESSAGE,
            None,
        ))
        .unwrap();
        assert!(is_sdk_upgrade_required(426, b""));
        assert!(is_sdk_upgrade_required(
            426,
            &serde_json::to_vec(&standard("OTHER", "x", None)).unwrap()
        ));
        for status in [400_u16, 401, 429, 503, 0] {
            assert!(is_sdk_upgrade_required(status, &body), "{status}");
        }
        let others: Vec<(&str, Vec<u8>)> = vec![
            (
                "another code",
                serde_json::to_vec(&standard("SERVICE_UNAVAILABLE", "Busy", None)).unwrap(),
            ),
            (
                "the code outside the error object",
                br#"{"code":"SDK_UPGRADE_REQUIRED"}"#.to_vec(),
            ),
            (
                "the code as the message only",
                serde_json::to_vec(&standard("X", "SDK_UPGRADE_REQUIRED", None)).unwrap(),
            ),
            (
                "an error that is not an object",
                br#"{"error":"SDK_UPGRADE_REQUIRED"}"#.to_vec(),
            ),
            ("text that is not JSON", b"SDK_UPGRADE_REQUIRED".to_vec()),
            ("null", b"null".to_vec()),
            ("no body", Vec::new()),
            ("an array", [b"[".to_vec(), body, b"]".to_vec()].concat()),
        ];
        for (label, data) in others {
            assert!(!is_sdk_upgrade_required(503, &data), "{label}");
            assert!(!is_sdk_upgrade_required(401, &data), "{label}");
        }
    }

    /// An upgrade-required answer is never retryable, whatever its status.
    #[test]
    fn an_upgrade_required_error_is_not_retryable() {
        let busy = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                503,
                &standard(SDK_UPGRADE_REQUIRED, UPGRADE_SERVER_MESSAGE, None),
            ),
        );
        assert!(!Error::from(busy).is_retryable());
        let too_many = ApiError::from_response(
            ApiDomain::Base,
            &raw(
                429,
                &standard(SDK_UPGRADE_REQUIRED, UPGRADE_SERVER_MESSAGE, None),
            ),
        );
        assert!(!Error::from(too_many).is_retryable());
        let gone = ApiError::from_response(ApiDomain::Base, &raw(426, &json!({})));
        assert!(!Error::from(gone).is_retryable());
    }

    #[test]
    fn error_is_small_enough_for_result() {
        assert!(
            core::mem::size_of::<Error>() <= 128,
            "{}",
            core::mem::size_of::<Error>()
        );
    }
}
