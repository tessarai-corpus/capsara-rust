//! Ports of the TypeScript transport tests: `retry-interceptor.test.ts`, `http-client.test.ts`,
//! `http-factory.test.ts` and `connect-timeout.test.ts`.
//!
//! The TS tests drive axios interceptors through mocks and fake timers. Rust has no interceptor
//! layer: `HttpClient::send` owns the retry loop, so each case runs the real client against a
//! wiremock server (or a raw socket server for dropped and stalled connections), and every
//! delay assertion reads the pure policy (`RetryPolicy::delay`, `server_suggested_delay`) instead
//! of waiting for the clock. Cases about `http.Agent` pools and interceptor registration are
//! not ported.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::Method;
use serde_json::json;
use wiremock::matchers::{header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::error::{ApiDomain, Error};
use crate::http::retry::{
    FailureKind, describe_failure, exponential_backoff, format_retry_message, is_retryable,
    is_retryable_status, server_suggested_delay,
};
use crate::http::{ApiRequest, HttpClient, RetryConfig, RetryPolicy, TimeoutConfig};
use crate::logging::{LogCallback, Logger};
use crate::util::time::now_ms;
use crate::util::version::{SDK_VERSION, build_user_agent, default_user_agent};

pub(in crate::ported_tests) fn config(max_retries: u32, base_ms: u64, max_ms: u64) -> RetryConfig {
    let mut config = RetryConfig::new();
    config.max_retries = max_retries;
    config.base_delay = Duration::from_millis(base_ms);
    config.max_delay = Duration::from_millis(max_ms);
    config
}

pub(in crate::ported_tests) fn policy(config: &RetryConfig) -> RetryPolicy {
    RetryPolicy::from_config(config, &Logger::silent())
}

pub(in crate::ported_tests) fn client_for(base_url: &str, config: &RetryConfig) -> HttpClient {
    HttpClient::new(
        base_url,
        default_user_agent(),
        TimeoutConfig::new(),
        policy(config),
    )
    .unwrap()
}

async fn requests(server: &MockServer) -> usize {
    server.received_requests().await.unwrap().len()
}

/// Mounts `statuses` in order on `GET /test`, the last one repeating.
pub(in crate::ported_tests) async fn script(server: &MockServer, statuses: &[ResponseTemplate]) {
    let (last, first) = statuses.split_last().unwrap();
    for template in first {
        Mock::given(method("GET"))
            .and(path("/test"))
            .respond_with(template.clone())
            .up_to_n_times(1)
            .mount(server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/test"))
        .respond_with(last.clone())
        .mount(server)
        .await;
}

pub(in crate::ported_tests) fn status(code: u16) -> ResponseTemplate {
    ResponseTemplate::new(code)
}

pub(in crate::ported_tests) async fn get(
    client: &HttpClient,
) -> (crate::error::Result<crate::http::HttpResponse>, u32) {
    let mut budget = 0;
    let result = client.send(&ApiRequest::get("/test"), &mut budget).await;
    (result, budget)
}

/// A raw TCP server for failures wiremock cannot produce.
#[derive(Clone, Copy)]
pub(in crate::ported_tests) enum Behaviour {
    /// Accept and close at once: a dropped connection.
    Drop,
    /// Accept and say nothing: a stalled connection.
    Hang,
    /// Read the request and answer 200 with `{}`.
    Ok,
    /// Write bytes that are not TLS and close.
    Garbage,
}

pub(in crate::ported_tests) struct Raw {
    pub(in crate::ported_tests) port: u16,
    pub(in crate::ported_tests) hits: Arc<AtomicUsize>,
}

pub(in crate::ported_tests) fn raw_server(script: Vec<Behaviour>) -> Raw {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    std::thread::spawn(move || {
        let held: Mutex<Vec<std::net::TcpStream>> = Mutex::new(Vec::new());
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let index = counter.fetch_add(1, Ordering::SeqCst);
            let behaviour = script
                .get(index)
                .or_else(|| script.last())
                .copied()
                .unwrap();
            match behaviour {
                Behaviour::Drop => drop(stream),
                Behaviour::Hang => held.lock().unwrap().push(stream),
                Behaviour::Garbage => {
                    // read the ClientHello first so closing does not reset the connection
                    let mut hello = [0u8; 4096];
                    drop(stream.read(&mut hello));
                    drop(stream.write_all(b"this is not a TLS handshake at all"));
                    // keep the connection open, as `Hang` does, until the client has reacted
                    held.lock().unwrap().push(stream);
                }
                Behaviour::Ok => {
                    let mut buffer = [0u8; 4096];
                    let mut seen = Vec::new();
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buffer) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => seen.extend_from_slice(&buffer[..n]),
                        }
                    }
                    drop(stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    ));
                }
            }
        }
    });
    Raw { port, hits }
}

fn capture() -> (LogCallback, Arc<Mutex<Vec<String>>>) {
    let messages = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&messages);
    let callback: LogCallback =
        Arc::new(move |line: &str| sink.lock().unwrap().push(line.to_owned()));
    (callback, messages)
}

/// An RFC 7231 IMF-fixdate for `ms`.
fn imf_date(ms: i64) -> String {
    let iso = crate::util::time::format_iso_ms(ms);
    let year = &iso[0..4];
    let month: usize = iso[5..7].parse().unwrap();
    let day = &iso[8..10];
    let time = &iso[11..19];
    let days = ms.div_euclid(86_400_000);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"]
        [usize::try_from(days.rem_euclid(7)).unwrap()];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!("{weekday}, {day} {} {year} {time} GMT", months[month - 1])
}

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

// ---- retry behaviour for 503 errors (retry-interceptor.test.ts:112-186) ----

#[tokio::test]
async fn retry_should_pass_through_successful_responses() {
    // retry-interceptor.test.ts:99-109
    let server = MockServer::start().await;
    script(&server, &[status(200)]).await;
    let (result, budget) = get(&client_for(&server.uri(), &config(3, 1, 10))).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(budget, 0);
}

#[tokio::test]
async fn retry_should_retry_on_503_service_unavailable() {
    // retry-interceptor.test.ts:113-132
    let server = MockServer::start().await;
    script(&server, &[status(503), status(200)]).await;
    let (result, budget) = get(&client_for(&server.uri(), &config(3, 1, 10))).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(budget, 1);
    assert_eq!(requests(&server).await, 2);
}

#[tokio::test]
async fn retry_should_increment_retry_count_on_each_attempt() {
    // retry-interceptor.test.ts:134-164
    let server = MockServer::start().await;
    script(&server, &[status(503), status(503), status(200)]).await;
    let (result, budget) = get(&client_for(&server.uri(), &config(3, 1, 10))).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(budget, 2);
    assert_eq!(requests(&server).await, 3);
}

#[tokio::test]
async fn retry_should_stop_retrying_after_max_retries_exceeded() {
    // retry-interceptor.test.ts:166-185 (the last 503 comes back as the response; into_result
    // turns it into the API error)
    let server = MockServer::start().await;
    script(&server, &[status(503)]).await;
    let (result, budget) = get(&client_for(&server.uri(), &config(2, 1, 10))).await;
    let response = result.unwrap();
    assert_eq!(response.status, 503);
    assert_eq!(budget, 2);
    assert_eq!(requests(&server).await, 3);
    assert!(response.into_result(ApiDomain::Base).is_err());
}

// ---- retry behaviour for 429 errors (retry-interceptor.test.ts:188-221) ----

#[tokio::test]
async fn retry_should_retry_on_429_with_retry_after_header() {
    // retry-interceptor.test.ts:189-204 (a zero-second hint keeps the test fast; the delay of a
    // 1 s hint is asserted on the policy below)
    let server = MockServer::start().await;
    script(
        &server,
        &[status(429).insert_header("retry-after", "0"), status(200)],
    )
    .await;
    let client = client_for(&server.uri(), &config(3, 100, 1000));
    let (result, _) = get(&client).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(
        client.retry().recorded_waits(),
        [Duration::ZERO],
        "the hint of 0 s is used instead of the 100 ms backoff"
    );
    let hint = server_suggested_delay(b"{}", &headers(&[("retry-after", "1")]));
    assert_eq!(hint, Some(Duration::from_secs(1)));
}

#[test]
fn retry_should_retry_429_without_retry_after_using_exponential_backoff() {
    // retry-interceptor.test.ts:206-220 (not called before 999 ms, called by 1300 ms)
    let delay = policy(&config(3, 1000, 30_000)).delay(0, None);
    assert!(delay >= Duration::from_millis(1000), "{delay:?}");
    assert!(delay <= Duration::from_millis(1300), "{delay:?}");
}

// ---- non-retryable errors (retry-interceptor.test.ts:223-322) ----

#[tokio::test]
async fn retry_should_not_retry_on_400_401_403_404_and_500() {
    // retry-interceptor.test.ts:224-292 (five cases, one status each)
    for code in [400u16, 401, 403, 404, 500] {
        let server = MockServer::start().await;
        script(&server, &[status(code)]).await;
        let (result, budget) = get(&client_for(&server.uri(), &config(3, 1, 10))).await;
        assert_eq!(result.unwrap().status, code);
        assert_eq!(budget, 0, "{code}");
        assert_eq!(requests(&server).await, 1, "{code}");
    }
    assert!(is_retryable_status(429) && is_retryable_status(503));
    assert!(!is_retryable_status(500) && !is_retryable_status(502) && !is_retryable_status(401));
}

// ---- a server that no longer accepts this SDK version (retry-interceptor.test.ts, PQ1) ----

#[tokio::test]
async fn retry_should_not_retry_a_503_or_429_whose_body_code_is_sdk_upgrade_required() {
    // retry-interceptor.test.ts (PQ1): classifies as not retryable, whatever the status
    let body = r#"{"error":{"code":"SDK_UPGRADE_REQUIRED","message":"Upgrade the SDK to 3.0.0","retryAfter":1}}"#;
    for code in [503u16, 429] {
        let server = MockServer::start().await;
        script(&server, &[status(code).set_body_string(body), status(200)]).await;
        let (result, budget) = get(&client_for(&server.uri(), &config(3, 1, 10))).await;
        assert_eq!(result.unwrap().status, code);
        assert_eq!(budget, 0, "{code}");
        assert_eq!(requests(&server).await, 1, "{code}");
    }
}

#[tokio::test]
async fn retry_should_not_retry_a_426() {
    // retry-interceptor.test.ts (PQ1): "does not retry a 426"
    let body = r#"{"error":{"code":"SDK_UPGRADE_REQUIRED","message":"Upgrade the SDK to 3.0.0"}}"#;
    for template in [
        status(426)
            .set_body_string(body)
            .insert_header("retry-after", "1"),
        status(426),
    ] {
        let server = MockServer::start().await;
        script(&server, &[template, status(200)]).await;
        let (result, budget) = get(&client_for(&server.uri(), &config(3, 1, 10))).await;
        let response = result.unwrap();
        assert_eq!(response.status, 426);
        assert_eq!(budget, 0);
        assert_eq!(requests(&server).await, 1);
        let error = response.into_result(ApiDomain::Base).unwrap_err();
        assert_eq!(error.code(), "SDK_UPGRADE_REQUIRED");
        assert!(!error.is_retryable());
    }
}

#[tokio::test]
async fn retry_should_still_retry_an_ordinary_503_and_429() {
    // retry-interceptor.test.ts (PQ1): "still classifies an ordinary 503 and 429 as retryable"
    let busy = r#"{"error":{"code":"SERVICE_UNAVAILABLE","message":"Busy"}}"#;
    for code in [503u16, 429] {
        let server = MockServer::start().await;
        script(
            &server,
            &[
                status(code)
                    .set_body_string(busy)
                    .insert_header("retry-after", "0"),
                status(200),
            ],
        )
        .await;
        let client = client_for(&server.uri(), &config(3, 1, 10));
        let (result, budget) = get(&client).await;
        assert_eq!(result.unwrap().status, 200);
        assert_eq!(budget, 1, "{code}");
        assert_eq!(
            client.retry().recorded_waits(),
            [Duration::ZERO],
            "{code}: the hint of 0 s is used"
        );
    }
}

// ---- Retry-After header handling (retry-interceptor.test.ts:324-400) ----

#[test]
fn retry_after_should_use_retry_after_header_when_specified_in_seconds() {
    // retry-interceptor.test.ts:325-344
    let hint = server_suggested_delay(b"{}", &headers(&[("retry-after", "5")]));
    assert_eq!(
        policy(&config(3, 100, 60_000)).delay(0, hint),
        Duration::from_millis(5000)
    );
}

#[test]
fn retry_after_should_use_retry_after_header_when_specified_as_http_date() {
    // retry-interceptor.test.ts:346-367
    // The date has one-second resolution and the clock moves between building the header and
    // reading it, so the hint is a window below the 3 s asked for, not an exact value.
    let date = imf_date(now_ms() + 3000);
    let hint = server_suggested_delay(b"{}", &headers(&[("retry-after", &date)])).unwrap();
    assert!(hint <= Duration::from_millis(3000), "{hint:?}");
    assert!(hint >= Duration::from_millis(1900), "{hint:?}");
}

#[test]
fn retry_after_should_cap_a_server_retry_after_at_max_delay() {
    // retry-interceptor.test.ts:369-383
    let hint = server_suggested_delay(b"{}", &headers(&[("retry-after", "60")]));
    assert_eq!(
        policy(&config(3, 100, 5000)).delay(0, hint),
        Duration::from_millis(5000)
    );
}

#[test]
fn retry_after_should_cap_a_server_hint_at_the_default_30_seconds() {
    // retry-interceptor.test.ts:385-399
    let hint = server_suggested_delay(br#"{"error":{"retryAfter":120}}"#, &[]);
    assert_eq!(
        policy(&RetryConfig::new()).delay(0, hint),
        Duration::from_secs(30)
    );
}

// ---- retryAfter field in response body (retry-interceptor.test.ts:402-452) ----

#[test]
fn retry_after_body_should_use_retry_after_from_response_body_error_object() {
    // retry-interceptor.test.ts:403-428
    let hint = server_suggested_delay(
        br#"{"error":{"retryAfter":2,"message":"Rate limited"}}"#,
        &[],
    );
    assert_eq!(
        policy(&config(3, 100, 60_000)).delay(0, hint),
        Duration::from_millis(2000)
    );
}

#[test]
fn retry_after_body_should_prefer_response_body_retry_after_over_header() {
    // retry-interceptor.test.ts:430-451
    let hint = server_suggested_delay(
        br#"{"error":{"retryAfter":1}}"#,
        &headers(&[("retry-after", "10")]),
    );
    assert_eq!(hint, Some(Duration::from_secs(1)));
}

// ---- exponential backoff (retry-interceptor.test.ts:454-510) ----

#[test]
fn backoff_should_use_exponential_backoff_when_no_server_delay_is_provided() {
    // retry-interceptor.test.ts:455-481 (attempt n waits base * 2^n plus up to 30 percent)
    let policy = policy(&config(3, 1000, 30_000));
    for (attempt, floor) in [(0u32, 1000u64), (1, 2000), (2, 4000)] {
        let delay = policy.delay(attempt, None);
        assert!(
            delay >= Duration::from_millis(floor),
            "{attempt}: {delay:?}"
        );
        assert!(
            delay <= Duration::from_millis(floor * 13 / 10),
            "{attempt}: {delay:?}"
        );
    }
}

#[test]
fn backoff_should_respect_max_delay_for_exponential_backoff() {
    // retry-interceptor.test.ts:483-509
    let policy = policy(&config(5, 5000, 10_000));
    assert_eq!(policy.delay(1, None), Duration::from_millis(10_000));
    assert_eq!(policy.delay(2, None), Duration::from_millis(10_000));
    assert_eq!(
        exponential_backoff(
            10,
            Duration::from_millis(5000),
            Duration::from_millis(10_000)
        ),
        Duration::from_millis(10_000)
    );
}

// ---- logging (retry-interceptor.test.ts:512-648) ----

fn with_logger(mut config: RetryConfig, enabled: bool, sink: &LogCallback) -> RetryConfig {
    config.enable_logging = enabled;
    config.logger = Some(Arc::clone(sink));
    config
}

#[tokio::test]
async fn logging_should_log_retry_attempts_when_logging_is_enabled() {
    // retry-interceptor.test.ts:513-539
    let (sink, messages) = capture();
    let server = MockServer::start().await;
    script(&server, &[status(503), status(200)]).await;
    let config = with_logger(config(3, 10, 100), true, &sink);
    let (result, _) = get(&client_for(&server.uri(), &config)).await;
    assert_eq!(result.unwrap().status, 200);
    let lines = messages.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert!(
        line.starts_with("[Capsara SDK] Retry 1/3 for 503 - waiting "),
        "{line}"
    );
    assert!(line.ends_with("ms"), "{line}");
    let digits = line
        .trim_start_matches("[Capsara SDK] Retry 1/3 for 503 - waiting ")
        .trim_end_matches("ms");
    assert!(digits.parse::<u64>().is_ok(), "{line}");
}

#[test]
fn logging_should_log_with_server_suggested_delay_message() {
    // retry-interceptor.test.ts:541-566
    let (sink, messages) = capture();
    let policy = policy(&with_logger(config(3, 100, 60_000), true, &sink));
    let hint = server_suggested_delay(b"{}", &headers(&[("retry-after", "5")]));
    policy.log_attempt(1, "429", policy.delay(0, hint));
    assert_eq!(
        messages.lock().unwrap()[0],
        "[Capsara SDK] Retry 1/3 for 429 - waiting 5000ms"
    );
}

#[test]
fn logging_should_log_the_backoff_delay_when_no_server_delay() {
    // retry-interceptor.test.ts:568-595 (100 to 130 ms for a 100 ms base)
    let (sink, messages) = capture();
    let policy = policy(&with_logger(config(3, 100, 30_000), true, &sink));
    policy.log_attempt(1, "503", policy.delay(0, None));
    let line = messages.lock().unwrap()[0].clone();
    let delay: u64 = line
        .rsplit("waiting ")
        .next()
        .unwrap()
        .trim_end_matches("ms")
        .parse()
        .unwrap();
    assert!((100..=130).contains(&delay), "{line}");
}

#[tokio::test]
async fn logging_should_not_log_when_logging_is_disabled() {
    // retry-interceptor.test.ts:597-621
    let (sink, messages) = capture();
    let server = MockServer::start().await;
    script(&server, &[status(503), status(200)]).await;
    let config = with_logger(config(3, 10, 100), false, &sink);
    let (result, _) = get(&client_for(&server.uri(), &config)).await;
    assert_eq!(result.unwrap().status, 200);
    assert!(messages.lock().unwrap().is_empty());
}

#[tokio::test]
async fn logging_should_write_nothing_when_no_logger_is_provided() {
    // retry-interceptor.test.ts:623-647 (the retry still happens, and the policy holds a silent
    // logger; the source scan in `silent_by_default` proves nothing prints)
    let server = MockServer::start().await;
    script(&server, &[status(503), status(200)]).await;
    let mut config = config(3, 10, 100);
    config.enable_logging = true;
    let (result, _) = get(&client_for(&server.uri(), &config)).await;
    assert_eq!(result.unwrap().status, 200);
    assert!(policy(&config).logger.is_silent());
}

// ---- retry message (retry-interceptor.test.ts:650-688) ----

#[test]
fn message_formats_the_attempt_limit_failure_and_delay_word_for_word() {
    // retry-interceptor.test.ts:651-653
    assert_eq!(
        format_retry_message(2, 3, "timeout", Duration::from_millis(250)),
        "[Capsara SDK] Retry 2/3 for timeout - waiting 250ms"
    );
}

#[test]
fn message_rounds_a_fractional_delay_to_whole_milliseconds() {
    // retry-interceptor.test.ts:655-658
    assert_eq!(
        format_retry_message(
            1,
            3,
            "503",
            Duration::from_secs_f64(1.100_000_000_000_000_2)
        ),
        "[Capsara SDK] Retry 1/3 for 503 - waiting 1100ms"
    );
    assert_eq!(
        format_retry_message(1, 3, "503", Duration::from_micros(1600)),
        "[Capsara SDK] Retry 1/3 for 503 - waiting 2ms"
    );
}

#[test]
fn message_logs_a_fractional_server_hint_as_whole_milliseconds() {
    // retry-interceptor.test.ts:660-673
    let (sink, messages) = capture();
    let policy = policy(&with_logger(config(3, 100, 30_000), true, &sink));
    let hint = server_suggested_delay(br#"{"error":{"retryAfter":1.1}}"#, &[]);
    policy.log_attempt(1, "503", policy.delay(0, hint));
    assert_eq!(
        messages.lock().unwrap()[0],
        "[Capsara SDK] Retry 1/3 for 503 - waiting 1100ms"
    );
}

#[test]
fn message_names_a_status_failure_by_its_status_code() {
    // retry-interceptor.test.ts:675-677
    assert_eq!(describe_failure(Some(503), FailureKind::Status), "503");
}

#[test]
fn message_names_a_dropped_connection_network_error_whatever_its_code() {
    // retry-interceptor.test.ts:679-682
    assert_eq!(
        describe_failure(None, FailureKind::Network),
        "network error"
    );
}

#[test]
fn message_names_a_timeout_timeout() {
    // retry-interceptor.test.ts:684-687
    assert_eq!(describe_failure(None, FailureKind::Timeout), "timeout");
}

// ---- default configuration (retry-interceptor.test.ts:690-739) ----

#[tokio::test]
async fn defaults_should_use_default_max_retries_of_3() {
    // retry-interceptor.test.ts:691-716 (the default base delay is shortened so the case is fast)
    assert_eq!(RetryConfig::new().max_retries, 3);
    let server = MockServer::start().await;
    script(&server, &[status(503)]).await;
    let mut config = RetryConfig::new();
    config.base_delay = Duration::from_millis(1);
    let (result, budget) = get(&client_for(&server.uri(), &config)).await;
    assert_eq!(result.unwrap().status, 503);
    assert_eq!(budget, 3);
    assert_eq!(requests(&server).await, 4);
}

#[test]
fn defaults_should_use_default_base_delay_of_1000ms() {
    // retry-interceptor.test.ts:718-738
    assert_eq!(RetryConfig::new().base_delay, Duration::from_millis(1000));
    let delay = policy(&RetryConfig::new()).delay(0, None);
    assert!(
        delay >= Duration::from_millis(1000) && delay <= Duration::from_millis(1300),
        "{delay:?}"
    );
}

// ---- network drops and timeouts (retry-interceptor.test.ts:764-907) ----

#[tokio::test]
async fn network_should_retry_a_dropped_connection_on_get() {
    // retry-interceptor.test.ts:772-783
    let raw = raw_server(vec![Behaviour::Drop, Behaviour::Ok]);
    let client = client_for(
        &format!("http://127.0.0.1:{}", raw.port),
        &config(3, 10, 100),
    );
    let (result, budget) = get(&client).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(budget, 1);
    assert_eq!(raw.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn network_should_retry_a_dropped_connection_on_post() {
    // retry-interceptor.test.ts:785-796
    let raw = raw_server(vec![Behaviour::Drop, Behaviour::Ok]);
    let client = client_for(
        &format!("http://127.0.0.1:{}", raw.port),
        &config(3, 10, 100),
    );
    let mut budget = 0;
    let request = ApiRequest::post("/test", json!({ "a": 1 }));
    let response = client.send(&request, &mut budget).await.unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(budget, 1);
}

#[test]
fn network_should_not_retry_a_post_timeout_by_failure_kind() {
    // retry-interceptor.test.ts:821-829
    assert!(!is_retryable(FailureKind::Timeout, &Method::POST));
    assert!(is_retryable(FailureKind::Timeout, &Method::GET));
    assert!(is_retryable(FailureKind::Network, &Method::POST));
    assert!(!is_retryable(FailureKind::None, &Method::GET));
}

#[tokio::test]
async fn network_should_retry_connection_refused_on_post() {
    // retry-interceptor.test.ts:831-844 (the ECONNREFUSED row; the other error-code rows are
    // Node-specific and not ported)
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let client = client_for(&format!("http://127.0.0.1:{port}"), &config(3, 5, 50));
    let mut budget = 0;
    let error = client
        .send(&ApiRequest::post("/test", json!({})), &mut budget)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "NETWORK_ERROR");
    assert_eq!(budget, 3);
}

#[tokio::test]
async fn network_should_not_retry_a_tls_failure() {
    // retry-interceptor.test.ts:846-859 (a TLS failure row): an https client against a server
    // that answers with bytes that are not TLS
    let raw = raw_server(vec![Behaviour::Garbage]);
    let client = client_for(
        &format!("https://127.0.0.1:{}", raw.port),
        &config(3, 5, 50),
    );
    let (result, budget) = get(&client).await;
    let error = result.unwrap_err();
    assert_eq!(error.code(), "NETWORK_ERROR");
    assert_eq!(budget, 0, "{error:?}");
    assert_eq!(raw.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn network_should_not_retry_an_error_without_a_code() {
    // retry-interceptor.test.ts:846-859 (an error without a code): a request that cannot even
    // be built is never retried. Since 4609041 a request the HTTP layer cannot build is reported
    // with the base fallback code and status 0, as the TS services wrap it.
    let client = client_for("not a url", &config(3, 5, 50));
    let (result, budget) = get(&client).await;
    let error = result.unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("UNKNOWN_ERROR", 0));
    assert_eq!(budget, 0);
}

#[test]
fn network_should_cap_a_server_hint_at_30_seconds_even_when_max_delay_is_higher() {
    // retry-interceptor.test.ts:861-873
    let hint = server_suggested_delay(br#"{"error":{"retryAfter":90}}"#, &[]);
    assert_eq!(
        policy(&config(3, 1000, 120_000)).delay(0, hint),
        Duration::from_secs(30)
    );
}

#[test]
fn network_should_accept_a_fractional_retry_after_header() {
    // retry-interceptor.test.ts:875-887
    let hint = server_suggested_delay(b"{}", &headers(&[("retry-after", "1.5")]));
    assert_eq!(hint, Some(Duration::from_millis(1500)));
    assert_eq!(
        policy(&config(3, 10_000, 30_000)).delay(0, hint),
        Duration::from_millis(1500)
    );
}

#[tokio::test]
async fn network_should_give_up_on_dropped_connections_after_max_retries() {
    // retry-interceptor.test.ts:889-906
    let raw = raw_server(vec![Behaviour::Drop]);
    let client = client_for(&format!("http://127.0.0.1:{}", raw.port), &config(3, 5, 50));
    let mut budget = 0;
    let error = client
        .send(&ApiRequest::post("/test", json!({})), &mut budget)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "NETWORK_ERROR");
    assert_eq!(budget, 3);
    assert_eq!(raw.hits.load(Ordering::SeqCst), 4);
}

// ---- edge cases (retry-interceptor.test.ts:909-988) ----

#[tokio::test]
async fn edge_should_back_off_on_429_with_an_unparseable_retry_after_header() {
    // retry-interceptor.test.ts:910-922
    assert_eq!(
        server_suggested_delay(b"{}", &headers(&[("retry-after", "invalid-date")])),
        None
    );
    let server = MockServer::start().await;
    script(
        &server,
        &[
            status(429).insert_header("retry-after", "invalid-date"),
            status(200),
        ],
    )
    .await;
    let client = client_for(&server.uri(), &config(3, 5, 50));
    let (result, _) = get(&client).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(requests(&server).await, 2);
    let waits = client.retry().recorded_waits();
    assert_eq!(waits.len(), 1, "{waits:?}");
    assert!(
        (Duration::from_millis(5)..=Duration::from_millis(6)).contains(&waits[0]),
        "the backoff of the first retry is used: {waits:?}"
    );
}

#[test]
fn edge_should_handle_past_date_in_retry_after_header() {
    // retry-interceptor.test.ts:924-944 (a past date means no wait)
    let date = imf_date(now_ms() - 3_600_000);
    assert_eq!(
        server_suggested_delay(b"{}", &headers(&[("retry-after", &date)])),
        Some(Duration::ZERO)
    );
}

#[test]
fn edge_should_back_off_on_429_with_a_body_that_has_no_usable_retry_after() {
    // retry-interceptor.test.ts:946-965 (it.each: a non-number retryAfter, null data, no error
    // field, a null error field, non-JSON text)
    let bodies: [&[u8]; 5] = [
        br#"{"error":{"retryAfter":"five","message":"Rate limited"}}"#,
        b"null",
        br#"{"message":"Rate limited"}"#,
        br#"{"error":null}"#,
        b"Too Many Requests",
    ];
    for body in bodies {
        assert_eq!(
            server_suggested_delay(body, &[]),
            None,
            "{}",
            String::from_utf8_lossy(body)
        );
        let delay = policy(&config(3, 1000, 30_000)).delay(0, None);
        assert!(delay >= Duration::from_millis(1000));
    }
}

#[test]
fn edge_should_read_retry_after_from_a_json_text_body() {
    // retry-interceptor.test.ts:967-980
    let hint = server_suggested_delay(br#"{"error":{"retryAfter":4}}"#, &[]);
    assert_eq!(hint, Some(Duration::from_secs(4)));
}

// ---- http-client.test.ts ----

#[test]
fn http_client_should_have_correct_default_values() {
    // http-client.test.ts:28-36 (the keep-alive and socket-pool fields are Node agent options)
    let defaults = TimeoutConfig::new();
    assert_eq!(defaults.api, Duration::from_secs(12 * 60));
    assert_eq!(defaults.upload, Duration::from_secs(15 * 60));
    assert_eq!(defaults.download, Duration::from_secs(60));
    assert_eq!(defaults.connect, Duration::from_secs(30));
}

#[test]
fn http_client_should_have_api_timeout_greater_than_10_minutes() {
    // http-client.test.ts:38-41
    assert!(TimeoutConfig::new().api > Duration::from_secs(10 * 60));
}

#[test]
fn http_client_should_have_upload_timeout_greater_than_api_timeout() {
    // http-client.test.ts:43-46
    assert!(TimeoutConfig::new().upload > TimeoutConfig::new().api);
}

#[test]
fn http_client_should_create_config_with_required_base_url() {
    // http-client.test.ts:119-126, 417-429 (and http-factory.test.ts:58-68, 613-622)
    for (given, expected) in [
        ("https://api.example.com", "https://api.example.com"),
        ("https://api.example.com/", "https://api.example.com"),
        ("https://api.example.com/v1", "https://api.example.com/v1"),
        (
            "https://api.example.com:8443",
            "https://api.example.com:8443",
        ),
    ] {
        let client = client_for(given, &RetryConfig::new());
        assert_eq!(client.base_url(), expected);
        assert_eq!(client.url("/api/x"), format!("{expected}/api/x"));
        assert_eq!(client.timeouts().api, TimeoutConfig::new().api);
    }
}

#[test]
fn http_client_should_create_config_with_custom_timeout_config() {
    // http-client.test.ts:128-156 (and http-factory.test.ts:70-93)
    let mut timeouts = TimeoutConfig::new();
    timeouts.api = Duration::from_secs(60);
    timeouts.upload = Duration::from_secs(120);
    timeouts.download = Duration::from_secs(30);
    timeouts.connect = Duration::from_secs(10);
    let client = HttpClient::new(
        "https://api.example.com",
        default_user_agent(),
        timeouts,
        policy(&RetryConfig::new()),
    )
    .unwrap();
    assert_eq!(client.timeouts(), &timeouts);
}

#[tokio::test]
async fn http_client_should_include_sdk_headers_on_every_request() {
    // http-client.test.ts:158-164 (and http-factory.test.ts:107-117)
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/test"))
        .and(header("x-sdk-version", SDK_VERSION))
        .and(header("user-agent", build_user_agent(None).as_str()))
        .and(header("accept", "application/json"))
        .respond_with(status(200))
        .mount(&server)
        .await;
    let (result, _) = get(&client_for(&server.uri(), &RetryConfig::new())).await;
    assert_eq!(result.unwrap().status, 200);
}

#[tokio::test]
async fn http_client_should_include_custom_user_agent_when_provided() {
    // http-client.test.ts:166-177 (and http-factory.test.ts:119-130)
    let server = MockServer::start().await;
    let agent = build_user_agent(Some("MyApp/2.0"));
    Mock::given(method("GET"))
        .and(path("/test"))
        .and(header("user-agent", agent.as_str()))
        .respond_with(status(200))
        .mount(&server)
        .await;
    let client = HttpClient::new(
        &server.uri(),
        agent.clone(),
        TimeoutConfig::new(),
        policy(&RetryConfig::new()),
    )
    .unwrap();
    let (result, _) = get(&client).await;
    assert_eq!(result.unwrap().status, 200);
    assert!(agent.contains("MyApp/2.0"));
}

#[test]
fn http_client_should_use_default_user_agent_when_not_provided() {
    // http-client.test.ts:179-185
    let agent = build_user_agent(None);
    assert!(agent.contains("Capsara-SDK"));
    assert_eq!(agent, default_user_agent());
}

// ---- http-factory.test.ts: auth header ----

#[tokio::test]
async fn factory_should_add_authorization_header_when_token_is_available() {
    // http-factory.test.ts:179-194
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/test"))
        .and(header("authorization", "Bearer my-auth-token"))
        .respond_with(status(200))
        .mount(&server)
        .await;
    let client = client_for(&server.uri(), &RetryConfig::new());
    let mut budget = 0;
    let request = ApiRequest::get("/test").bearer(Some("my-auth-token"));
    assert_eq!(
        client.send(&request, &mut budget).await.unwrap().status,
        200
    );
}

#[tokio::test]
async fn factory_should_not_add_authorization_header_when_token_is_null() {
    // http-factory.test.ts:196-209 (and :158-177 add/not add the interceptor)
    let server = MockServer::start().await;
    script(&server, &[status(200)]).await;
    let client = client_for(&server.uri(), &RetryConfig::new());
    let mut budget = 0;
    client
        .send(&ApiRequest::get("/test").bearer(None), &mut budget)
        .await
        .unwrap();
    let seen = server.received_requests().await.unwrap();
    assert!(seen[0].headers.get("authorization").is_none());
}

#[tokio::test]
async fn factory_should_use_the_token_given_to_each_request() {
    // http-factory.test.ts:211-229 (getToken is called for each request: each request carries
    // the token it was built with)
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/test"))
        .and(header_exists("authorization"))
        .respond_with(status(200))
        .mount(&server)
        .await;
    let client = client_for(&server.uri(), &RetryConfig::new());
    for token in ["t1", "t2", "t3"] {
        let mut budget = 0;
        client
            .send(&ApiRequest::get("/test").bearer(Some(token)), &mut budget)
            .await
            .unwrap();
    }
    let seen = server.received_requests().await.unwrap();
    let tokens: Vec<String> = seen
        .iter()
        .map(|r| {
            r.headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(tokens, ["Bearer t1", "Bearer t2", "Bearer t3"]);
}

#[tokio::test]
async fn factory_should_reject_non_retryable_errors() {
    // http-factory.test.ts:349-365
    let server = MockServer::start().await;
    script(&server, &[status(404)]).await;
    let (result, budget) = get(&client_for(&server.uri(), &config(3, 1, 10))).await;
    let error: Error = result.unwrap().into_result(ApiDomain::Base).unwrap_err();
    assert_eq!(error.status_code(), 404);
    assert_eq!(budget, 0);
}

#[tokio::test]
async fn factory_should_retry_429_errors() {
    // http-factory.test.ts:435-457
    let server = MockServer::start().await;
    script(&server, &[status(429), status(200)]).await;
    let (result, budget) = get(&client_for(&server.uri(), &config(3, 1, 10))).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(budget, 1);
}

#[tokio::test]
async fn factory_should_use_retry_after_from_response_body() {
    // http-factory.test.ts:487-509
    let server = MockServer::start().await;
    script(
        &server,
        &[
            status(429).set_body_json(json!({ "error": { "retryAfter": 0 } })),
            status(200),
        ],
    )
    .await;
    let client = client_for(&server.uri(), &config(3, 1000, 5000));
    let (result, _) = get(&client).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(
        client.retry().recorded_waits(),
        [Duration::ZERO],
        "the body hint of 0 s must win over the 1 s backoff"
    );
}

#[tokio::test]
async fn factory_should_use_retry_after_header_when_present() {
    // http-factory.test.ts:459-485
    let server = MockServer::start().await;
    script(
        &server,
        &[status(429).insert_header("retry-after", "0"), status(200)],
    )
    .await;
    let client = client_for(&server.uri(), &config(3, 1000, 5000));
    let (result, _) = get(&client).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(
        client.retry().recorded_waits(),
        [Duration::ZERO],
        "the header hint of 0 s must win over the 1 s backoff"
    );
}

#[tokio::test]
async fn factory_should_handle_http_date_format_in_retry_after_header() {
    // http-factory.test.ts:640-668
    let server = MockServer::start().await;
    let date = imf_date(now_ms() - 5000);
    script(
        &server,
        &[
            status(429).insert_header("retry-after", date.as_str()),
            status(200),
        ],
    )
    .await;
    let client = client_for(&server.uri(), &config(3, 1000, 5000));
    let (result, _) = get(&client).await;
    assert_eq!(result.unwrap().status, 200);
    assert_eq!(
        client.retry().recorded_waits(),
        [Duration::ZERO],
        "a date in the past means no wait"
    );
}

#[test]
fn factory_should_cap_server_delay_to_max_delay() {
    // http-factory.test.ts:670-698
    let hint = server_suggested_delay(br#"{"error":{"retryAfter":600}}"#, &[]);
    assert_eq!(
        policy(&config(3, 100, 2000)).delay(0, hint),
        Duration::from_millis(2000)
    );
}

// The connect-timeout cases that wait on a real limit are in `real_time::http`.

// ---- parity vectors: defaults ----

#[test]
fn parity_defaults_match_the_shared_retry_and_timeout_values() {
    // parity-vectors.json `defaults` (shared by every SDK)
    let defaults = &super::support::parity_vectors()["defaults"];
    let ms = |value: &serde_json::Value| Duration::from_millis(value.as_u64().unwrap());
    let retry = RetryConfig::new();
    assert_eq!(
        u64::from(retry.max_retries),
        defaults["retry"]["maxRetries"].as_u64().unwrap()
    );
    assert_eq!(retry.base_delay, ms(&defaults["retry"]["baseDelayMs"]));
    assert_eq!(retry.max_delay, ms(&defaults["retry"]["maxDelayMs"]));
    assert_eq!(
        crate::http::retry::MAX_SERVER_HINT,
        ms(&defaults["retry"]["maxServerHintMs"])
    );
    let timeouts = TimeoutConfig::new();
    assert_eq!(timeouts.connect, ms(&defaults["timeout"]["connectMs"]));
    assert_eq!(timeouts.api, ms(&defaults["timeout"]["apiMs"]));
    assert_eq!(timeouts.download, ms(&defaults["timeout"]["downloadMs"]));
    assert_eq!(timeouts.upload, ms(&defaults["timeout"]["uploadMs"]));
}

// ---- silent by default ----

fn rust_files(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "ported_tests") {
                rust_files(&path, found);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn silent_by_default_no_source_file_prints_to_stdout_or_stderr() {
    // retry-interceptor.test.ts:623-647 and client/logger.test.ts: the SDK's only message channel
    // is the logger callback, so no print macro may appear in the crate
    let mut files = Vec::new();
    rust_files(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 20);
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for (number, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for forbidden in ["println!", "eprintln!", "print!", "eprint!", "dbg!"] {
                assert!(
                    !code.contains(forbidden),
                    "{}:{} uses {forbidden}",
                    file.display(),
                    number + 1
                );
            }
        }
    }
}

#[test]
fn logger_swallows_a_panicking_callback_and_a_silent_logger_does_nothing() {
    // client/logger.test.ts: a failing logger never breaks an SDK call
    let throwing: LogCallback = Arc::new(|_: &str| panic!("logger failed"));
    Logger::new(Some(throwing)).log("message");
    Logger::silent().log("message");
    assert!(Logger::silent().is_silent());
}
