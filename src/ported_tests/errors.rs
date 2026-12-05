//! Ports of `typescript/tests/unit/errors/errors.test.ts`.

use serde_json::{Value, json};

use crate::error::{
    ApiDomain, ApiError, CryptoError, CryptoErrorCode, Error, NetworkError, RawResponse,
    StateError, StateErrorCode, StoredResponse,
};

const DOMAINS: [ApiDomain; 5] = [
    ApiDomain::Base,
    ApiDomain::Capsa,
    ApiDomain::Account,
    ApiDomain::Auth,
    ApiDomain::Audit,
];

fn standard(code: &str, message: &str, details: Option<Value>, more: Value) -> Value {
    let mut error = json!({ "code": code, "message": message });
    if let Some(details) = details {
        error["details"] = details;
    }
    if let Value::Object(extra) = more {
        for (key, value) in extra {
            error[key] = value;
        }
    }
    json!({ "error": error })
}

fn raw_bytes(status: u16, body: &[u8]) -> RawResponse {
    RawResponse {
        status,
        status_text: None,
        headers: Vec::new(),
        body: body.to_vec(),
    }
}

fn raw_json(status: u16, body: &Value) -> RawResponse {
    raw_bytes(status, body.to_string().as_bytes())
}

fn with_header(mut raw: RawResponse, name: &str, value: &str) -> RawResponse {
    raw.headers.push((name.to_owned(), value.to_owned()));
    raw
}

fn parse(raw: &RawResponse) -> ApiError {
    ApiError::from_response(ApiDomain::Base, raw)
}

// ---- parseErrorResponse (errors.test.ts:38-158) ----

#[test]
fn parse_error_response_reads_code_message_and_details_from_the_standard_shape() {
    // errors.test.ts:39-50
    let body = standard(
        "ENVELOPE_NOT_FOUND",
        "Capsa not found",
        Some(json!({ "capsaId": "capsa_1" })),
        json!({}),
    );
    let parsed = parse(&raw_json(404, &body));
    assert_eq!(parsed.code, "ENVELOPE_NOT_FOUND");
    assert_eq!(parsed.message, "Capsa not found");
    assert_eq!(parsed.status, 404);
    assert_eq!(parsed.details, Some(json!({ "capsaId": "capsa_1" })));
}

#[test]
fn parse_error_response_keeps_array_details_raw_validation_issues() {
    // errors.test.ts:52-56
    let issues = json!([{ "path": "limit", "message": "Too big" }]);
    let body = standard(
        "VALIDATION_ERROR",
        "Invalid",
        Some(issues.clone()),
        json!({}),
    );
    assert_eq!(parse(&raw_json(400, &body)).details, Some(issues));
}

#[test]
fn parse_error_response_keeps_string_details_raw() {
    // errors.test.ts:58-61
    let body = standard("X", "Y", Some(json!("free text")), json!({}));
    assert_eq!(
        parse(&raw_json(400, &body)).details,
        Some(json!("free text"))
    );
}

#[test]
fn parse_error_response_parses_a_json_body_that_arrived_as_a_string() {
    // errors.test.ts:63-70
    let details = json!({ "status": "expired", "expiredAt": "2026-01-01T00:00:00.000Z" });
    let body = standard(
        "ENVELOPE_EXPIRED",
        "Expired",
        Some(details.clone()),
        json!({}),
    );
    let parsed = parse(&raw_bytes(410, body.to_string().as_bytes()));
    assert_eq!(parsed.code, "ENVELOPE_EXPIRED");
    assert_eq!(parsed.details, Some(details));
}

#[test]
fn parse_error_response_parses_a_json_body_that_arrived_as_a_buffer() {
    // errors.test.ts:72-75 (raw bytes, as every Rust transport hands them over)
    let body = standard("ENVELOPE_ALREADY_EXISTS", "Exists", None, json!({}));
    let parsed = parse(&raw_bytes(409, &serde_json::to_vec(&body).unwrap()));
    assert_eq!(parsed.code, "ENVELOPE_ALREADY_EXISTS");
}

#[test]
fn parse_error_response_falls_back_to_http_status_and_the_reason_phrase_for_a_non_json_body() {
    // errors.test.ts:83-88
    let parsed = parse(&raw_bytes(502, b"<html>Bad Gateway</html>"));
    assert_eq!(parsed.code, "HTTP_502");
    assert_eq!(parsed.message, "Bad Gateway");
    assert_eq!(parsed.details, None);
}

#[test]
fn parse_error_response_prefers_status_text_over_the_standard_reason_phrase() {
    // errors.test.ts:90-93
    let mut raw = raw_bytes(500, b"");
    raw.status_text = Some("Server Melted".to_owned());
    assert_eq!(parse(&raw).message, "Server Melted");
}

#[test]
fn parse_error_response_uses_a_generic_message_for_a_status_with_no_reason_phrase() {
    // errors.test.ts:95-97
    assert_eq!(parse(&raw_bytes(599, b"")).message, "HTTP 599");
}

#[test]
fn parse_error_response_falls_back_when_error_is_a_string_rather_than_an_object() {
    // errors.test.ts:99-103
    let parsed = parse(&raw_json(401, &json!({ "error": "Unauthorized" })));
    assert_eq!(parsed.code, "HTTP_401");
    assert_eq!(parsed.message, "Unauthorized");
}

#[test]
fn parse_error_response_falls_back_when_the_body_is_an_array_or_a_number() {
    // errors.test.ts:105-108
    assert_eq!(parse(&raw_json(400, &json!([1, 2]))).code, "HTTP_400");
    assert_eq!(parse(&raw_json(400, &json!(42))).code, "HTTP_400");
}

#[test]
fn parse_error_response_falls_back_when_the_error_object_has_no_code() {
    // errors.test.ts:110-113
    let parsed = parse(&raw_json(403, &json!({ "error": { "message": "Nope" } })));
    assert_eq!(parsed.code, "HTTP_403");
}

#[test]
fn parse_error_response_uses_the_reason_phrase_when_the_standard_shape_has_no_message() {
    // errors.test.ts:115-119
    let parsed = parse(&raw_json(
        404,
        &json!({ "error": { "code": "ENVELOPE_NOT_FOUND" } }),
    ));
    assert_eq!(parsed.code, "ENVELOPE_NOT_FOUND");
    assert_eq!(parsed.message, "Not Found");
}

#[test]
fn parse_error_response_reads_retry_after_from_the_error_body() {
    // errors.test.ts:121-124
    let body = standard(
        "RATE_LIMIT_EXCEEDED",
        "Slow down",
        None,
        json!({ "retryAfter": 30 }),
    );
    assert_eq!(parse(&raw_json(429, &body)).retry_after, Some(30.0));
}

#[test]
fn parse_error_response_falls_back_to_the_retry_after_header_any_case() {
    // errors.test.ts:126-133
    let body = standard("TOO_MANY_FAILURES", "Too many failures", None, json!({}));
    for name in ["Retry-After", "retry-after", "RETRY-AFTER"] {
        let raw = with_header(raw_json(429, &body), name, "12");
        assert_eq!(parse(&raw).retry_after, Some(12.0), "{name}");
    }
}

#[test]
fn parse_error_response_accepts_a_numeric_retry_after_header_and_ignores_an_http_date_one() {
    // errors.test.ts:135-138
    let numeric = with_header(raw_bytes(503, b"null"), "retry-after", "5");
    assert_eq!(parse(&numeric).retry_after, Some(5.0));
    let date = with_header(
        raw_bytes(503, b"null"),
        "retry-after",
        "Wed, 21 Oct 2015 07:28:00 GMT",
    );
    assert_eq!(parse(&date).retry_after, None);
}

#[test]
fn parse_error_response_ignores_a_negative_or_non_numeric_body_retry_after() {
    // errors.test.ts:140-143
    let negative = standard("X", "Y", None, json!({ "retryAfter": -1 }));
    assert_eq!(parse(&raw_json(429, &negative)).retry_after, None);
    let soon = standard("X", "Y", None, json!({ "retryAfter": "soon" }));
    assert_eq!(parse(&raw_json(429, &soon)).retry_after, None);
}

#[test]
fn parse_error_response_reads_request_id_from_the_error_object_or_the_top_level() {
    // errors.test.ts:145-148
    let inner = standard("X", "Y", None, json!({ "requestId": "req-1" }));
    assert_eq!(
        parse(&raw_json(500, &inner)).request_id.as_deref(),
        Some("req-1")
    );
    let mut top = standard("X", "Y", None, json!({}));
    top["requestId"] = json!("req-2");
    assert_eq!(
        parse(&raw_json(500, &top)).request_id.as_deref(),
        Some("req-2")
    );
}

#[test]
fn parse_error_response_ignores_a_non_string_request_id() {
    // errors.test.ts:150-152
    let body = standard("X", "Y", None, json!({ "requestId": 7 }));
    assert_eq!(parse(&raw_json(500, &body)).request_id, None);
}

#[test]
fn parse_error_response_returns_the_decoded_body_on_the_response() {
    // errors.test.ts:154-157
    let body = standard("X", "Y", None, json!({}));
    let parsed = parse(&raw_bytes(400, body.to_string().as_bytes()));
    assert_eq!(parsed.response.unwrap().data, Some(body));
}

// ---- parseApiError (errors.test.ts:160-205) ----

#[test]
fn parse_api_error_parses_a_response() {
    // errors.test.ts:161-163
    let body = standard("ACCESS_DENIED", "Denied", None, json!({}));
    assert_eq!(parse(&raw_json(403, &body)).code, "ACCESS_DENIED");
}

#[test]
fn parse_api_error_maps_a_request_without_a_response_to_network_error() {
    // errors.test.ts:165-168
    let error = Error::from(NetworkError::unreachable("ECONNREFUSED"));
    assert_eq!(error.code(), "NETWORK_ERROR");
    assert_eq!(error.status_code(), 0);
    assert_eq!(
        error.details(),
        Some(&json!({ "originalError": "ECONNREFUSED" }))
    );
}

#[test]
fn parse_api_error_reports_an_unknown_network_error_when_there_is_no_message() {
    // errors.test.ts:170-172
    let error = Error::from(NetworkError::unreachable(""));
    assert_eq!(
        error.details(),
        Some(&json!({ "originalError": "Unknown network error" }))
    );
}

// ---- $name.fromApiError for each error class (errors.test.ts:207-259) ----

#[test]
fn from_api_error_exposes_the_server_code_and_message_verbatim() {
    // errors.test.ts:208-215 (for each of the five error classes)
    let names = [
        "CapsaraError",
        "CapsaraCapsaError",
        "CapsaraAccountError",
        "CapsaraAuthError",
        "CapsaraAuditError",
    ];
    let body = standard("ENVELOPE_NOT_FOUND", "Envelope not found", None, json!({}));
    for (domain, name) in DOMAINS.into_iter().zip(names) {
        let error = ApiError::from_response(domain, &raw_json(404, &body));
        assert_eq!(error.domain, domain);
        assert_eq!(domain.type_name(), name);
        assert_eq!(error.code, "ENVELOPE_NOT_FOUND");
        assert_eq!(error.message, "Envelope not found");
        assert_eq!(error.status, 404);
    }
}

#[test]
fn from_api_error_keeps_details_raw() {
    // errors.test.ts:217-220
    let issues = json!([{ "path": "x", "message": "bad" }]);
    let body = standard(
        "VALIDATION_ERROR",
        "Invalid",
        Some(issues.clone()),
        json!({}),
    );
    for domain in DOMAINS {
        let error = ApiError::from_response(domain, &raw_json(400, &body));
        assert_eq!(error.details, Some(issues.clone()));
    }
}

#[test]
fn from_api_error_exposes_retry_after_and_request_id() {
    // errors.test.ts:222-226
    let body = standard(
        "SERVICE_UNAVAILABLE",
        "Busy",
        None,
        json!({ "retryAfter": 2, "requestId": "req-9" }),
    );
    for domain in DOMAINS {
        let error = Error::from(ApiError::from_response(domain, &raw_json(503, &body)));
        assert_eq!(error.retry_after(), Some(2.0));
        assert_eq!(error.request_id(), Some("req-9"));
    }
}

#[test]
fn from_api_error_tolerates_a_non_json_body() {
    // errors.test.ts:228-232
    for domain in DOMAINS {
        let error = ApiError::from_response(domain, &raw_bytes(504, b"upstream timed out"));
        assert_eq!(error.code, "HTTP_504");
        assert_eq!(error.message, "Gateway Timeout");
    }
}

#[test]
fn from_api_error_maps_network_errors() {
    // errors.test.ts:234-238 (a network error is the same value in every domain)
    let error = Error::from(NetworkError::unreachable("socket hang up"));
    assert_eq!(error.code(), "NETWORK_ERROR");
    assert_eq!(error.status_code(), 0);
    assert!(error.is_retryable());
}

#[test]
fn from_api_error_uses_its_own_fallback_code_for_client_side_errors() {
    // errors.test.ts:240-244
    let expected = [
        (ApiDomain::Base, "UNKNOWN_ERROR"),
        (ApiDomain::Capsa, "CAPSA_ERROR"),
        (ApiDomain::Account, "ACCOUNT_ERROR"),
        (ApiDomain::Auth, "AUTH_ERROR"),
        (ApiDomain::Audit, "AUDIT_ERROR"),
    ];
    for (domain, code) in expected {
        assert_eq!(domain.fallback_code(), code);
    }
}

#[test]
fn from_api_error_stores_a_sanitized_response() {
    // errors.test.ts:251-258
    let body = standard("X", "Y", None, json!({}));
    for domain in DOMAINS {
        let mut raw = raw_json(400, &body);
        raw.status_text = Some("Bad Request".to_owned());
        raw = with_header(raw, "content-type", "application/json");
        raw = with_header(raw, "authorization", "Bearer secret");
        let stored: StoredResponse = ApiError::from_response(domain, &raw).response.unwrap();
        assert_eq!(stored.status, 400);
        assert_eq!(stored.status_text.as_deref(), Some("Bad Request"));
        let headers: Vec<(&str, &str)> = stored
            .headers
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        assert_eq!(headers, [("content-type", "application/json")]);
    }
}

// ---- CapsaraError (errors.test.ts:287-347) ----

#[test]
fn capsara_error_constructs_with_all_fields() {
    // errors.test.ts:288-299
    let mut api = ApiError::new(ApiDomain::Base, "CODE", 418, "msg");
    api.details = Some(json!({ "x": 1 }));
    api.retry_after = Some(1.0);
    api.request_id = Some("r".to_owned());
    let error = Error::from(api);
    assert_eq!(error.message(), "msg");
    assert_eq!(error.code(), "CODE");
    assert_eq!(error.status_code(), 418);
    assert_eq!(error.details(), Some(&json!({ "x": 1 })));
    assert_eq!(error.retry_after(), Some(1.0));
    assert_eq!(error.request_id(), Some("r"));
    assert!(std::error::Error::source(&error).is_none());
    assert_ne!(error.to_string(), "");
}

#[test]
fn capsara_error_leaves_optional_fields_unset() {
    // errors.test.ts:301-307
    let error = Error::from(ApiError::new(ApiDomain::Base, "C", 0, "m"));
    assert!(error.details().is_none());
    assert!(error.retry_after().is_none());
    assert!(error.request_id().is_none());
    let api = ApiError::new(ApiDomain::Base, "C", 0, "m");
    assert!(api.response.is_none());
}

#[test]
fn capsara_error_keeps_only_safe_headers_joining_array_values() {
    // errors.test.ts:309-321
    let mut raw = raw_bytes(429, b"");
    for (name, value) in [
        ("Retry-After", "10"),
        ("X-Request-Id", "a"),
        ("X-Request-Id", "b"),
        ("set-cookie", "secret"),
        ("authorization", "Bearer token"),
    ] {
        raw = with_header(raw, name, value);
    }
    let stored = parse(&raw).response.unwrap();
    let headers: Vec<(&str, &str)> = stored
        .headers
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    assert_eq!(headers, [("Retry-After", "10"), ("X-Request-Id", "a, b")]);
}

#[test]
fn capsara_error_truncates_large_object_bodies() {
    // errors.test.ts:323-328
    let body = json!({ "blob": "x".repeat(5000) });
    let data = parse(&raw_json(500, &body)).response.unwrap().data.unwrap();
    let text = data.as_str().unwrap();
    assert!(text.ends_with("...[truncated]"));
    assert_eq!(text.chars().count(), 1024 + "...[truncated]".len());
}

#[test]
fn capsara_error_truncates_large_string_bodies() {
    // errors.test.ts:330-333
    let body = "y".repeat(2000);
    let data = parse(&raw_bytes(500, body.as_bytes()))
        .response
        .unwrap()
        .data
        .unwrap();
    assert!(data.as_str().unwrap().ends_with("...[truncated]"));
}

#[test]
fn capsara_error_keeps_small_and_empty_bodies_as_is() {
    // errors.test.ts:335-338
    let short = parse(&raw_bytes(500, b"short")).response.unwrap().data;
    assert_eq!(short, Some(json!("short")));
    let null = parse(&raw_bytes(500, b"null")).response.unwrap().data;
    assert_eq!(null, Some(Value::Null));
    assert_eq!(parse(&raw_bytes(500, b"")).response.unwrap().data, None);
}

// ---- subclass specifics (errors.test.ts:349-377) ----

#[test]
fn capsa_error_download_failed_wraps_a_client_side_cause() {
    // errors.test.ts:350-358
    let error = CryptoError::download_failed("capsa_1", "file_1.enc", "bad tag");
    assert_eq!(error.code, CryptoErrorCode::DownloadFailed);
    let error = Error::from(error);
    assert_eq!(error.code(), "DOWNLOAD_FAILED");
    assert_eq!(error.status_code(), 0);
    assert!(error.message().contains("file_1.enc"));
    assert_eq!(
        error.details(),
        Some(&json!({ "capsaId": "capsa_1", "fileId": "file_1.enc", "originalError": "bad tag" }))
    );
}

#[test]
fn capsa_error_download_failed_accepts_a_non_error_cause() {
    // errors.test.ts:360-364 (a plain string cause)
    let error = Error::from(CryptoError::download_failed("c", "f", "oops"));
    assert_eq!(error.details().unwrap()["originalError"], "oops");
}

#[test]
fn audit_error_missing_details_is_a_client_side_error() {
    // errors.test.ts:366-370
    let error = StateError::missing_details();
    assert_eq!(error.code, StateErrorCode::MissingDetails);
    let error = Error::from(error);
    assert_eq!(error.code(), "MISSING_DETAILS");
    assert_eq!(error.status_code(), 0);
}
