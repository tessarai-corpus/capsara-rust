//! HTTP transport: one `reqwest` client carrying the SDK headers and timeouts, the shared retry
//! policy, and the parse of error responses into [`ApiError`].
//!
//! Every Capsara API request carries `User-Agent` and `X-SDK-Version`; blob downloads go through
//! a second client with no SDK headers, since the SAS URL carries the credentials.

use std::time::Duration;

use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, USER_AGENT,
};
use reqwest::{Client, Method};
use serde_json::Value;
use zeroize::Zeroize as _;

use crate::error::{ApiDomain, ApiError, Error, RawResponse, Result};
use crate::logging::LogCallback;
use crate::util::version::SDK_VERSION;

pub(crate) mod body;
pub(crate) mod multipart;
pub(crate) mod retry;

pub(crate) use retry::RetryPolicy;

/// Timeouts, the four fields every SDK exposes.
///
/// `api` bounds an API request, `connect` the TCP/TLS connection, `download` the wait for a
/// blob's response headers and then each gap between its body chunks, and `upload` is an idle
/// timeout: a multipart upload fails only when no bytes move for that long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimeoutConfig {
    /// Whole-request timeout for API calls (default 12 minutes, past the server's 10).
    pub api: Duration,
    /// Idle timeout for multipart uploads (default 15 minutes).
    pub upload: Duration,
    /// Blob downloads: the wait for the response headers, then the longest gap between body
    /// chunks (default 60 seconds). A transfer that keeps moving never times out, as in the
    /// TypeScript SDK.
    pub download: Duration,
    /// Connection timeout (default 30 seconds).
    pub connect: Duration,
}

impl TimeoutConfig {
    /// The defaults shared by every SDK.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            api: Duration::from_secs(12 * 60),
            upload: Duration::from_secs(15 * 60),
            download: Duration::from_secs(60),
            connect: Duration::from_secs(30),
        }
    }
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Retry policy for 429/503 answers and dropped connections.
#[derive(Clone)]
#[non_exhaustive]
pub struct RetryConfig {
    /// Maximum retry attempts (default 3).
    pub max_retries: u32,
    /// Base delay of the exponential backoff (default 1 second).
    pub base_delay: Duration,
    /// Cap on every delay, server hints included (default 30 seconds).
    pub max_delay: Duration,
    /// Report each retry attempt through the logger (default `false`).
    pub enable_logging: bool,
    /// Logger for retry messages. When set it takes them in place of the client-level logger,
    /// which is otherwise the fallback. With neither set, retry messages are discarded.
    pub logger: Option<LogCallback>,
}

impl RetryConfig {
    /// The defaults shared by every SDK.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_retries: 3,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            enable_logging: false,
            logger: None,
        }
    }
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for RetryConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RetryConfig")
            .field("max_retries", &self.max_retries)
            .field("base_delay", &self.base_delay)
            .field("max_delay", &self.max_delay)
            .field("enable_logging", &self.enable_logging)
            .field("logger", &self.logger.as_ref().map(|_| "callback"))
            .finish()
    }
}

/// A response as the services read it: status, reason phrase, headers and the whole body.
#[derive(Debug, Clone, Default)]
pub(crate) struct HttpResponse {
    /// HTTP status.
    pub(crate) status: u16,
    /// The standard reason phrase for the status, when there is one.
    pub(crate) status_text: Option<String>,
    /// Every header, lowercase names, repeated names repeated.
    pub(crate) headers: Vec<(String, String)>,
    /// The body bytes.
    pub(crate) body: Vec<u8>,
}

impl HttpResponse {
    /// Whether the status is 2xx.
    pub(crate) const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }

    /// The body parsed as JSON, when it parses.
    pub(crate) fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// The first value of a header, matched case-insensitively.
    #[cfg(test)]
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The response as the error parser takes it.
    pub(crate) fn into_raw(self) -> RawResponse {
        RawResponse {
            status: self.status,
            status_text: self.status_text,
            headers: self.headers,
            body: self.body,
        }
    }

    /// The response parsed as an [`ApiError`] of `domain`.
    pub(crate) fn into_api_error(self, domain: ApiDomain) -> ApiError {
        ApiError::from_response(domain, &self.into_raw())
    }

    /// `Ok(self)` for a 2xx answer, else the [`ApiError`] of `domain`.
    pub(crate) fn into_result(self, domain: ApiDomain) -> Result<Self> {
        if self.is_success() {
            Ok(self)
        } else {
            Err(self.into_api_error(domain).into())
        }
    }
}

/// One API request before it is sent.
#[derive(Debug, Clone)]
pub(crate) struct ApiRequest {
    method: Method,
    path: String,
    query: Vec<(String, String)>,
    body: Option<Value>,
    bearer: Option<String>,
    timeout: Option<Duration>,
}

impl ApiRequest {
    /// A request with no query, body or token.
    pub(crate) fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            query: Vec::new(),
            body: None,
            bearer: None,
            timeout: None,
        }
    }

    /// `GET path`.
    pub(crate) fn get(path: impl Into<String>) -> Self {
        Self::new(Method::GET, path)
    }

    /// `POST path` with a JSON body.
    pub(crate) fn post(path: impl Into<String>, body: Value) -> Self {
        let mut request = Self::new(Method::POST, path);
        request.body = Some(body);
        request
    }

    /// `DELETE path`.
    pub(crate) fn delete(path: impl Into<String>) -> Self {
        Self::new(Method::DELETE, path)
    }

    /// Adds a query parameter.
    #[must_use]
    pub(crate) fn query(mut self, name: &str, value: &impl ToString) -> Self {
        self.query.push((name.to_owned(), value.to_string()));
        self
    }

    /// Adds a query parameter when the value is present.
    #[must_use]
    pub(crate) fn query_opt(self, name: &str, value: Option<impl ToString>) -> Self {
        match value {
            Some(value) => self.query(name, &value),
            None => self,
        }
    }

    /// Sends `Authorization: Bearer <token>`.
    #[must_use]
    pub(crate) fn bearer(mut self, token: Option<&str>) -> Self {
        self.bearer = token.map(str::to_owned);
        self
    }

    /// Zeroizes every string in the JSON body, for bodies that carried a secret.
    pub(crate) fn zeroize_body(&mut self) {
        if let Some(body) = self.body.as_mut() {
            zeroize_json(body);
        }
    }

    /// Overrides the whole-request timeout (default: the API timeout).
    #[must_use]
    #[cfg(test)]
    pub(crate) const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// The HTTP method.
    #[cfg(test)]
    pub(crate) const fn method(&self) -> &Method {
        &self.method
    }

    /// The path, as given.
    #[cfg(test)]
    pub(crate) fn path(&self) -> &str {
        &self.path
    }
}

/// Overwrites every string in a JSON value with zeros (leaving it empty), arrays and objects
/// included.
fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        Value::Object(map) => map.values_mut().for_each(zeroize_json),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The transport the services share.
#[derive(Debug, Clone)]
pub(crate) struct HttpClient {
    api: Client,
    blob: Client,
    base_url: String,
    user_agent: String,
    timeouts: TimeoutConfig,
    retry: RetryPolicy,
}

impl HttpClient {
    /// Builds the API and blob clients. `base_url` loses a trailing `/`.
    ///
    /// # Errors
    ///
    /// `NETWORK_ERROR` when the TLS backend cannot be initialized.
    pub(crate) fn new(
        base_url: &str,
        user_agent: String,
        timeouts: TimeoutConfig,
        retry: RetryPolicy,
    ) -> Result<Self> {
        let api = Client::builder()
            .connect_timeout(timeouts.connect)
            .build()
            .map_err(|error| Error::network(error.without_url().to_string()))?;
        // No whole-request deadline: `send_blob_of_size` times the headers and each body chunk itself.
        let blob = Client::builder()
            .connect_timeout(timeouts.connect)
            .build()
            .map_err(|error| Error::network(error.without_url().to_string()))?;
        Ok(Self {
            api,
            blob,
            base_url: base_url.trim_end_matches('/').to_owned(),
            user_agent,
            timeouts,
            retry,
        })
    }

    /// The base URL without a trailing slash.
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The `User-Agent` every API request carries.
    pub(crate) fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// The configured timeouts.
    pub(crate) const fn timeouts(&self) -> &TimeoutConfig {
        &self.timeouts
    }

    /// The resolved retry policy.
    pub(crate) const fn retry(&self) -> &RetryPolicy {
        &self.retry
    }

    /// The underlying API client, for the streamed upload.
    pub(crate) const fn api_client(&self) -> &Client {
        &self.api
    }

    /// `<base>/<path>`.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    /// Sends an API request with the SDK headers, retrying 429/503 and dropped connections
    /// within `budget`. Any other status comes back as `Ok` for the caller to interpret.
    ///
    /// # Errors
    ///
    /// `NETWORK_ERROR` when the transport fails after the retries the policy allows.
    pub(crate) async fn send(
        &self,
        request: &ApiRequest,
        budget: &mut u32,
    ) -> Result<HttpResponse> {
        let url = self.url(&request.path);
        let make = || {
            let mut builder = self
                .api
                .request(request.method.clone(), &url)
                .header(USER_AGENT, self.user_agent.as_str())
                .header("X-SDK-Version", SDK_VERSION)
                .header(ACCEPT, "application/json")
                .timeout(request.timeout.unwrap_or(self.timeouts.api));
            if !request.query.is_empty() {
                builder = builder.query(&request.query);
            }
            if let Some(token) = &request.bearer {
                builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
            }
            if let Some(body) = &request.body {
                builder = builder.json(body);
            }
            builder
        };
        self.execute(make, &request.method, budget, None, None)
            .await?
            .into_response()
    }

    /// Downloads the blob of a file whose signed size is `signed_size` bytes, by its SAS URL
    /// and with no SDK headers, retrying as the policy allows. The body is
    /// streamed and counted as it arrives, and the transfer is abandoned the moment a successful
    /// response passes the signed size: nothing longer is ever buffered. The body of a response
    /// that is not a success is read up to [`ERROR_BODY_BYTES`] and cut there.
    ///
    /// # Errors
    ///
    /// `NETWORK_ERROR` when the transport fails after the retries the policy allows, or the wait
    /// for the headers or a body chunk exceeds the download timeout. The SAS URL never appears
    /// in the error.
    pub(crate) async fn send_blob_of_size(
        &self,
        url: &str,
        budget: &mut u32,
        signed_size: usize,
    ) -> Result<Fetched> {
        let make = || self.blob.get(url);
        self.execute(
            make,
            &Method::GET,
            budget,
            Some(signed_size),
            Some(self.timeouts.download),
        )
        .await
    }

    /// The retry loop shared by the API and blob paths. `idle`, when set, bounds the wait for
    /// the response headers and then each gap between body chunks.
    async fn execute(
        &self,
        make: impl Fn() -> reqwest::RequestBuilder,
        method: &Method,
        budget: &mut u32,
        success_cap: Option<usize>,
        idle: Option<Duration>,
    ) -> Result<Fetched> {
        loop {
            let sent = match idle {
                Some(limit) => tokio::time::timeout(limit, make().send())
                    .await
                    .map_or_else(
                        |_| Err(TransportFailure::Timeout(limit)),
                        |sent| sent.map_err(TransportFailure::Transport),
                    ),
                None => make().send().await.map_err(TransportFailure::Transport),
            };
            let outcome = match sent {
                Ok(response) => read_response(response, success_cap, idle).await,
                Err(failure) => Err(failure),
            };
            match outcome {
                Ok(response) => {
                    if retry::is_retryable_response(response.status, &response.body)
                        && self.retry.can_retry(*budget)
                    {
                        let hint = retry::server_suggested_delay(&response.body, &response.headers);
                        let delay = self.retry.delay(*budget, hint);
                        *budget = budget.saturating_add(1);
                        self.retry
                            .log_attempt(*budget, &response.status.to_string(), delay);
                        self.retry.wait(delay).await;
                        continue;
                    }
                    return Ok(Fetched::Response(response));
                }
                Err(TransportFailure::TooLarge(limit)) => return Ok(Fetched::TooLarge(limit)),
                Err(TransportFailure::Transport(error)) => {
                    let kind = retry::classify_transport(&error);
                    if retry::is_retryable(kind, method) && self.retry.can_retry(*budget) {
                        let delay = self.retry.delay(*budget, None);
                        *budget = budget.saturating_add(1);
                        self.retry.log_attempt(
                            *budget,
                            &retry::describe_failure(None, kind),
                            delay,
                        );
                        self.retry.wait(delay).await;
                        continue;
                    }
                    if error.is_builder() {
                        // The request never left the client (a header value the transport
                        // refuses, such as a control character in the User-Agent suffix). Node
                        // throws at request creation and TypeScript reports it with the calling
                        // service's fallback code and status 0; the service sets the domain.
                        return Err(Error::Api(Box::new(ApiError::new(
                            ApiDomain::Base,
                            ApiDomain::Base.fallback_code(),
                            0,
                            transport_message(error),
                        ))));
                    }
                    return Err(Error::network(transport_message(error)));
                }
                Err(TransportFailure::Timeout(limit)) => {
                    let kind = retry::FailureKind::Timeout;
                    if retry::is_retryable(kind, method) && self.retry.can_retry(*budget) {
                        let delay = self.retry.delay(*budget, None);
                        *budget = budget.saturating_add(1);
                        self.retry.log_attempt(
                            *budget,
                            &retry::describe_failure(None, kind),
                            delay,
                        );
                        self.retry.wait(delay).await;
                        continue;
                    }
                    return Err(Error::network(timeout_message(limit)));
                }
            }
        }
    }
}

/// A transport error's text without the request URL: a blob URL carries the SAS signature, and
/// the message reaches `DOWNLOAD_FAILED` details that callers log.
pub(crate) fn transport_message(error: reqwest::Error) -> String {
    error.without_url().to_string()
}

/// The message of a download that went idle, in the axios wording.
pub(crate) fn timeout_message(limit: Duration) -> String {
    format!("timeout of {}ms exceeded", limit.as_millis())
}

/// Reads a response the streamed upload received: status, headers and the whole body.
///
/// # Errors
///
/// [`TransportFailure::Transport`] when the body cannot be read; no size cap applies.
pub(crate) async fn collect_response(
    response: reqwest::Response,
) -> std::result::Result<HttpResponse, TransportFailure> {
    read_response(response, None, None).await
}

/// The most bytes read of the body of a blob response that is not a success: enough for the
/// storage service's error document, which only the retry policy reads.
pub(crate) const ERROR_BODY_BYTES: usize = 64 * 1024;

/// What a capped request produced.
pub(crate) enum Fetched {
    /// A response whose body is within the cap.
    Response(HttpResponse),
    /// The body passed the cap, in bytes, and the transfer was abandoned.
    TooLarge(usize),
}

impl Fetched {
    /// The response; a body over the cap as the `NETWORK_ERROR` the HTTP path reports.
    fn into_response(self) -> Result<HttpResponse> {
        match self {
            Self::Response(response) => Ok(response),
            Self::TooLarge(limit) => Err(Error::network(format!(
                "maxContentLength size of {limit} exceeded"
            ))),
        }
    }
}

/// Why an attempt produced no [`HttpResponse`].
pub(crate) enum TransportFailure {
    /// The transport failed.
    Transport(reqwest::Error),
    /// The body exceeded the cap, in bytes.
    TooLarge(usize),
    /// The response headers, or the next body chunk, did not arrive within the limit.
    Timeout(Duration),
}

/// Reads status, headers and body, stopping a successful response at `success_cap` when one is set, and failing when
/// `idle` passes between two body chunks.
async fn read_response(
    response: reqwest::Response,
    success_cap: Option<usize>,
    idle: Option<Duration>,
) -> std::result::Result<HttpResponse, TransportFailure> {
    let status = response.status();
    // The cap applies to a successful response. The body of any other response is cut at
    // `ERROR_BODY_BYTES`, never refused: `cut` is where it stops being read.
    let (max_bytes, cut) = match success_cap {
        None => (None, None),
        Some(limit) if status.is_success() => (Some(limit), None),
        Some(_) => (None, Some(ERROR_BODY_BYTES)),
    };
    let status_text = status.canonical_reason().map(str::to_owned);
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    if let Some(limit) = max_bytes {
        if response
            .content_length()
            .is_some_and(|length| length > u64::try_from(limit).unwrap_or(u64::MAX))
        {
            return Err(TransportFailure::TooLarge(limit));
        }
    }
    let mut response = response;
    let mut body: Vec<u8> = Vec::new();
    loop {
        let next = match idle {
            Some(limit) => match tokio::time::timeout(limit, response.chunk()).await {
                Ok(next) => next,
                Err(_) => return Err(TransportFailure::Timeout(limit)),
            },
            None => response.chunk().await,
        };
        let Some(chunk) = next.map_err(TransportFailure::Transport)? else {
            break;
        };
        if let Some(limit) = max_bytes {
            if body.len().saturating_add(chunk.len()) > limit {
                return Err(TransportFailure::TooLarge(limit));
            }
        }
        if let Some(cut) = cut {
            let room = cut.saturating_sub(body.len());
            if chunk.len() >= room {
                body.extend_from_slice(chunk.get(..room).unwrap_or_default());
                break;
            }
        }
        body.extend_from_slice(&chunk);
    }
    Ok(HttpResponse {
        status: status.as_u16(),
        status_text,
        headers,
        body,
    })
}

/// The headers a streamed upload sends, as the `reqwest` builder takes them.
///
/// # Errors
///
/// `VALIDATION_ERROR` (status 0) when the `User-Agent` holds a character the header cannot
/// carry. Unreachable through [`crate::client::CapsaraClient`], which refuses such a value at
/// construction (`util::version::assert_valid_user_agent`), so no request fails on it.
pub(crate) fn upload_headers(
    user_agent: &str,
    content_type: &str,
    content_length: usize,
    bearer: Option<&str>,
) -> Result<Vec<(reqwest::header::HeaderName, HeaderValue)>> {
    let user_agent = HeaderValue::from_str(user_agent)
        .map_err(|_| Error::validation(crate::util::version::INVALID_USER_AGENT_MESSAGE))?;
    let mut headers = vec![
        (
            CONTENT_TYPE,
            HeaderValue::from_str(content_type)
                .unwrap_or(HeaderValue::from_static("multipart/form-data")),
        ),
        (
            CONTENT_LENGTH,
            HeaderValue::from(u64::try_from(content_length).unwrap_or(u64::MAX)),
        ),
        (USER_AGENT, user_agent),
        (
            reqwest::header::HeaderName::from_static("x-sdk-version"),
            HeaderValue::from_static(SDK_VERSION),
        ),
    ];
    if let Some(token) = bearer {
        if let Ok(value) = HeaderValue::from_str(&format!("Bearer {token}")) {
            headers.push((AUTHORIZATION, value));
        }
    }
    Ok(headers)
}

#[cfg(test)]
// reason: test code opts back into unwrap, indexing and panic
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use std::time::Duration;

    use reqwest::Method;

    use super::{
        ApiRequest, ERROR_BODY_BYTES, Fetched, HttpClient, HttpResponse, RetryConfig, RetryPolicy,
        TimeoutConfig, upload_headers,
    };
    use crate::error::{ApiDomain, Error};
    use crate::logging::Logger;

    #[test]
    fn defaults_match_the_shared_values() {
        let timeouts = TimeoutConfig::default();
        assert_eq!(timeouts.api, Duration::from_secs(720));
        assert_eq!(timeouts.upload, Duration::from_secs(900));
        assert_eq!(timeouts.download, Duration::from_secs(60));
        assert_eq!(timeouts.connect, Duration::from_secs(30));
        let retry = RetryConfig::default();
        assert_eq!(retry.max_retries, 3);
        assert_eq!(retry.base_delay, Duration::from_secs(1));
        assert_eq!(retry.max_delay, Duration::from_secs(30));
        assert!(!retry.enable_logging);
        assert!(retry.logger.is_none());
        assert!(format!("{retry:?}").contains("logger: None"));
    }

    #[test]
    fn requests_collect_query_bearer_and_timeout() {
        let request = ApiRequest::get("/api/capsas")
            .query("limit", &20)
            .query_opt("after", Some("c1"))
            .query_opt("before", None::<&str>)
            .bearer(Some("tok"))
            .timeout(Duration::from_secs(5));
        assert_eq!(request.method(), &Method::GET);
        assert_eq!(request.path(), "/api/capsas");
        assert_eq!(
            request.query,
            [
                ("limit".to_owned(), "20".to_owned()),
                ("after".to_owned(), "c1".to_owned())
            ]
        );
        assert_eq!(request.bearer.as_deref(), Some("tok"));
        assert_eq!(request.timeout, Some(Duration::from_secs(5)));
        assert!(ApiRequest::delete("/x").body.is_none());
        assert!(
            ApiRequest::post("/x", serde_json::json!({"a": 1}))
                .body
                .is_some()
        );
    }

    #[test]
    fn secret_bodies_are_zeroized_after_sending() {
        let mut request = ApiRequest::post(
            "/api/auth/login",
            serde_json::json!({
                "partyId": "party_me",
                "password": "hunter2",
                "nested": { "list": ["a", { "b": "c" }], "n": 1, "flag": true, "none": null }
            }),
        );
        request.zeroize_body();
        let body = request.body.as_ref().unwrap();
        assert_eq!(body["partyId"], "");
        assert_eq!(body["password"], "");
        assert_eq!(body["nested"]["list"][0], "");
        assert_eq!(body["nested"]["list"][1]["b"], "");
        assert_eq!(body["nested"]["n"], 1);
        assert_eq!(body["nested"]["flag"], true);
        let mut bare = ApiRequest::get("/x");
        bare.zeroize_body();
        assert!(bare.body.is_none());
    }

    #[test]
    fn client_strips_the_trailing_slash_and_builds_urls() {
        let client = HttpClient::new(
            "https://api.example.com/",
            "UA".to_owned(),
            TimeoutConfig::default(),
            RetryPolicy::from_config(&RetryConfig::default(), &Logger::silent()),
        )
        .unwrap();
        assert_eq!(client.base_url(), "https://api.example.com");
        assert_eq!(
            client.url("/api/limits"),
            "https://api.example.com/api/limits"
        );
        assert_eq!(client.user_agent(), "UA");
        assert_eq!(client.timeouts().download, Duration::from_secs(60));
        assert_eq!(client.retry().max_retries, 3);
    }

    #[test]
    fn responses_turn_into_api_errors_of_their_domain() {
        let response = HttpResponse {
            status: 404,
            status_text: Some("Not Found".to_owned()),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: br#"{"error":{"code":"ENVELOPE_NOT_FOUND","message":"gone"}}"#.to_vec(),
        };
        assert!(!response.is_success());
        assert_eq!(response.header("Content-Type"), Some("application/json"));
        assert!(response.json().is_some());
        let error = response.into_result(ApiDomain::Capsa).unwrap_err();
        assert_eq!(error.code(), "ENVELOPE_NOT_FOUND");
        assert_eq!(error.status_code(), 404);
        assert!(matches!(error, Error::Api(ref inner) if inner.domain == ApiDomain::Capsa));
        let ok = HttpResponse {
            status: 204,
            ..HttpResponse::default()
        };
        assert!(ok.into_result(ApiDomain::Capsa).is_ok());
    }

    #[tokio::test]
    async fn transport_messages_drop_the_url_and_its_sas_signature() {
        // A closed local port: the connection is refused without any network beyond loopback
        let error = reqwest::Client::new()
            .get("http://127.0.0.1:1/container/blob?sv=1&sig=SECRET")
            .send()
            .await
            .unwrap_err();
        assert!(
            format!("{error}").contains("sig=SECRET"),
            "reqwest's Display names the URL: {error}"
        );
        let message = super::transport_message(error);
        assert!(!message.contains("sig="), "{message}");
        assert!(!message.contains("127.0.0.1"), "{message}");
        assert_ne!(message, "");
    }

    fn blob_client() -> HttpClient {
        HttpClient::new(
            "http://127.0.0.1:1",
            "UA".to_owned(),
            TimeoutConfig::default(),
            RetryPolicy::from_config(
                &RetryConfig {
                    max_retries: 0,
                    ..RetryConfig::default()
                },
                &Logger::silent(),
            ),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_successful_blob_body_over_the_signed_size_is_too_large() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/blob"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1u8; 2048]))
            .mount(&server)
            .await;
        let client = blob_client();
        let url = format!("{}/blob", server.uri());
        let mut budget = 0;
        match client
            .send_blob_of_size(&url, &mut budget, 2047)
            .await
            .unwrap()
        {
            Fetched::TooLarge(limit) => assert_eq!(limit, 2047),
            Fetched::Response(_) => panic!("a 2xx body over the signed size must be refused"),
        }
        // A body of exactly the signed size is a response
        match client
            .send_blob_of_size(&url, &mut budget, 2048)
            .await
            .unwrap()
        {
            Fetched::Response(response) => assert_eq!(response.body.len(), 2048),
            Fetched::TooLarge(_) => panic!("a body of the signed size is within the cap"),
        }
    }

    #[tokio::test]
    async fn a_non_success_blob_body_over_the_signed_size_is_a_response_cut_at_the_error_limit() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/blob"))
            .respond_with(
                ResponseTemplate::new(403).set_body_bytes(vec![b'e'; 2 * ERROR_BODY_BYTES]),
            )
            .mount(&server)
            .await;
        let mut budget = 0;
        match blob_client()
            .send_blob_of_size(&format!("{}/blob", server.uri()), &mut budget, 10)
            .await
            .unwrap()
        {
            Fetched::Response(response) => {
                assert_eq!(response.status, 403);
                assert_ne!(response.body, [] as [u8; 0]);
                assert!(response.body.len() <= ERROR_BODY_BYTES);
            }
            Fetched::TooLarge(_) => panic!("an error document is cut, never refused"),
        }
    }

    #[test]
    fn upload_headers_refuse_an_unsendable_user_agent_with_the_shared_validation_error() {
        // Unreachable through CapsaraClient (construction refuses it); the defensive mapping
        // keeps the shared code and message rather than a transport code.
        let error = upload_headers(
            "Capsara-SDK-rust/2.0.1 (Rust 1.0; Linux) App\u{1}",
            "t",
            0,
            None,
        )
        .unwrap_err();
        assert_eq!(error.code(), "VALIDATION_ERROR");
        assert_eq!(error.status_code(), 0);
        assert_eq!(
            error.message(),
            crate::util::version::INVALID_USER_AGENT_MESSAGE
        );
    }

    #[test]
    fn upload_headers_carry_the_sdk_identity_and_the_token() {
        let headers =
            upload_headers("UA", "multipart/form-data; boundary=b", 42, Some("tok")).unwrap();
        let names: Vec<&str> = headers.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "content-type",
                "content-length",
                "user-agent",
                "x-sdk-version",
                "authorization"
            ]
        );
        assert_eq!(headers[1].1, "42");
        assert_eq!(headers[4].1, "Bearer tok");
        assert_eq!(upload_headers("UA", "t", 0, None).unwrap().len(), 4);
    }
}
