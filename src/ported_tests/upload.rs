//! Ports of `internal/services/upload-service.test.ts` (send, batching, request splitting,
//! delegate-set rebuild, retry policy, aggregation, 401 refresh and the send-result mapping).
//!
//! The TS tests mock `http.request` and the builders. These run the real `UploadService` with
//! real builders against wiremock: `POST /api/capsas` is scripted per call, the key lookup and
//! limits endpoints answer with real CAPSARA-PQ1 public key bundles, and request sizes are measured from a
//! probe build so the boundaries are exact.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::support::{TestParty, default_limits, in_days};
use crate::builder::{CapsaBuilder, FileInput};
use crate::crypto::suite::bundle::LoadedPrivateBundle;
use crate::http::{HttpClient, RetryConfig, RetryPolicy, TimeoutConfig};
use crate::ids::PartyId;
use crate::logging::{LogCallback, Logger};
use crate::secrets::{AccessToken, RefreshToken};
use crate::services::auth::AuthService;
use crate::services::keys::KeyService;
use crate::services::limits::LimitsService;
use crate::services::upload::UploadService;
use crate::types::{PartyKey, SendResult, SystemLimits};

const CREATOR: &str = "party_creator";

/// Three key bundles, like `testKeyBundle(0..3)` of the TS fixtures: 0 is the creator's, 1 the
/// one every other party of these tests shares, 2 is a different one for tests that tell
/// parties apart.
fn parties() -> &'static [TestParty; 3] {
    static PARTIES: OnceLock<[TestParty; 3]> = OnceLock::new();
    PARTIES.get_or_init(|| {
        [
            TestParty::new(CREATOR),
            TestParty::new("party_recipient"),
            TestParty::new("party_third"),
        ]
    })
}

fn creator_key() -> PartyKey {
    parties()[0].party_key()
}

/// A record for party `id` with key bundle `index`.
fn party_key_with(id: &str, index: usize) -> PartyKey {
    let mut key = parties()[index].party_key();
    key.id = PartyId::from(id);
    key
}

/// A record for party `id` with the shared recipient key bundle.
fn party_key(id: &str) -> PartyKey {
    party_key_with(id, 1)
}

fn recipient_key() -> PartyKey {
    party_key("party_recipient")
}

fn creator_private() -> LoadedPrivateBundle {
    parties()[0].loaded.clone()
}

/// A party key record as `POST /api/party/keys` answers it.
fn key_record(id: &str, key: &PartyKey) -> Value {
    json!({ "id": id, "publicKeyBundle": key.public_key_bundle, "fingerprint": key.fingerprint })
}

/// The record the key lookup answers for `id`.
pub(in crate::ported_tests) fn record_for(id: &str) -> Value {
    let key: PartyKey = if id == CREATOR {
        creator_key()
    } else {
        party_key(id)
    };
    key_record(id, &key)
}

/// One scripted answer of `POST /api/capsas`.
#[derive(Clone)]
pub(in crate::ported_tests) enum Step {
    /// A fixed status and body text, with optional headers.
    Fixed(u16, String, Vec<(&'static str, &'static str)>),
    /// 201 with every capsa of the request reported created, in request order.
    CreatedAll,
}

fn fixed(status: u16, body: &Value) -> Step {
    Step::Fixed(status, body.to_string(), Vec::new())
}

fn text(status: u16, body: &str) -> Step {
    Step::Fixed(status, body.to_owned(), Vec::new())
}

fn capsa_count(request: &Request) -> usize {
    let body = String::from_utf8_lossy(&request.body);
    let marker = "\"capsaCount\":";
    let start = body.find(marker).map_or(0, |at| at + marker.len());
    body[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

pub(in crate::ported_tests) fn created_all(count: usize) -> Value {
    let created: Vec<Value> = (0..count)
        .map(|index| json!({ "index": index, "packageId": format!("pkg_{index}"), "createdAt": "2026-01-01T00:00:00.000Z" }))
        .collect();
    json!({ "batchId": "batch_1", "successful": count, "failed": 0, "created": created })
}

pub(in crate::ported_tests) struct Rig {
    pub(in crate::ported_tests) server: MockServer,
    service: UploadService,
    auth: Arc<AuthService>,
    logged: Arc<Mutex<Vec<String>>>,
    key_calls: Arc<AtomicUsize>,
    limit_calls: Arc<AtomicUsize>,
    /// The retry policy the upload runs under; clones share the record of the waits it asked for.
    policy: RetryPolicy,
}

pub(in crate::ported_tests) struct Options {
    pub(in crate::ported_tests) retries: u32,
    pub(in crate::ported_tests) base_ms: u64,
    pub(in crate::ported_tests) max_batch: usize,
    pub(in crate::ported_tests) logging: bool,
    pub(in crate::ported_tests) limits: Value,
    pub(in crate::ported_tests) steps: Vec<Step>,
    pub(in crate::ported_tests) upload_timeout: Duration,
    pub(in crate::ported_tests) missing_keys: Vec<&'static str>,
    pub(in crate::ported_tests) fail_keys: bool,
    /// When not empty, the n-th key lookup answers `key_script[n]` (the last one repeats)
    /// instead of one record per requested id.
    pub(in crate::ported_tests) key_script: Vec<Vec<Value>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            retries: 3,
            base_ms: 1,
            max_batch: 100,
            logging: false,
            limits: json!({ "maxRequestSize": 2_147_483_648u64, "maxFilesPerRequest": 5000 }),
            steps: vec![Step::CreatedAll],
            upload_timeout: Duration::from_secs(900),
            missing_keys: Vec::new(),
            fail_keys: false,
            key_script: Vec::new(),
        }
    }
}

pub(in crate::ported_tests) async fn rig(options: Options) -> Rig {
    let server = MockServer::start().await;

    let key_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&key_calls);
    let missing = options.missing_keys.clone();
    let fail_keys = options.fail_keys;
    let key_script = options.key_script.clone();
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(move |request: &Request| {
            let key_call = counter.fetch_add(1, Ordering::SeqCst);
            if let Some(records) = key_script.get(key_call).or_else(|| key_script.last()) {
                return ResponseTemplate::new(200).set_body_json(json!({ "parties": records }));
            }
            if fail_keys {
                return ResponseTemplate::new(503).set_body_json(json!({ "error": { "code": "SERVICE_UNAVAILABLE", "message": "Party lookup failed" } }));
            }
            let ids: Vec<String> = serde_json::from_slice::<Value>(&request.body).unwrap()["ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| id.as_str().unwrap().to_owned())
                .collect();
            let parties: Vec<Value> = ids
                .iter()
                .filter(|id| !missing.contains(&id.as_str()))
                .map(|id| {
                    record_for(id)
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(json!({ "parties": parties }))
        })
        .mount(&server)
        .await;

    let limit_calls = Arc::new(AtomicUsize::new(0));
    let limit_counter = Arc::clone(&limit_calls);
    let limits_body = options.limits.clone();
    Mock::given(method("GET"))
        .and(path("/api/limits"))
        .respond_with(move |_: &Request| {
            limit_counter.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(limits_body.clone())
        })
        .mount(&server)
        .await;

    let steps = options.steps.clone();
    let position = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/api/capsas"))
        .respond_with(move |request: &Request| {
            let call = position.fetch_add(1, Ordering::SeqCst);
            let step = steps.get(call).or_else(|| steps.last()).cloned().unwrap();
            match step {
                Step::CreatedAll => {
                    ResponseTemplate::new(201).set_body_json(created_all(capsa_count(request)))
                }
                Step::Fixed(status, body, headers) => {
                    let mut template = ResponseTemplate::new(status).set_body_string(body);
                    for (name, value) in headers {
                        template = template.insert_header(name, value);
                    }
                    template
                }
            }
        })
        .mount(&server)
        .await;

    let logged = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&logged);
    let callback: LogCallback =
        Arc::new(move |line: &str| sink.lock().unwrap().push(line.to_owned()));
    let mut retry = RetryConfig::new();
    retry.max_retries = options.retries;
    retry.base_delay = Duration::from_millis(options.base_ms);
    retry.max_delay = Duration::from_millis(options.base_ms.max(20));
    retry.enable_logging = options.logging;
    retry.logger = Some(Arc::clone(&callback));
    let mut timeouts = TimeoutConfig::new();
    timeouts.upload = options.upload_timeout;
    let policy = RetryPolicy::from_config(&retry, &Logger::silent());
    let http = Arc::new(
        HttpClient::new(&server.uri(), "UA/1.0".to_owned(), timeouts, policy.clone()).unwrap(),
    );
    let auth = Arc::new(AuthService::new(
        Arc::clone(&http),
        None,
        None,
        Logger::silent(),
    ));
    auth.set_token(AccessToken::new("test-token"));
    let keys = Arc::new(KeyService::new(Arc::clone(&auth)));
    let limits = Arc::new(LimitsService::new(Arc::clone(&http), Logger::silent()));
    let service = UploadService::new(
        Arc::clone(&http),
        Arc::clone(&auth),
        keys,
        limits,
        options.max_batch,
    );
    Rig {
        server,
        service,
        auth,
        logged,
        key_calls,
        limit_calls,
        policy,
    }
}

/// Asserts `wait` is what a backoff with base `base_ms` and cap `max_ms` chooses for retry
/// number `retry` (counted from 0): `base * 2^retry` plus up to 30 % jitter, capped, in whole
/// milliseconds.
fn assert_backoff(wait: Duration, base_ms: u64, max_ms: u64, retry: u32) {
    let exponential = base_ms * (1u64 << retry);
    let low = u128::from(exponential.min(max_ms));
    let high = u128::from((exponential * 13 / 10).min(max_ms));
    let got = wait.as_millis();
    assert!(
        (low..=high).contains(&got),
        "retry {retry}: waited {got} ms, expected {low}..={high} ms"
    );
}

/// A builder for `recipient` with `files` one-line files (each `size` bytes, random so it does
/// not compress) and an optional label.
fn builder_for(recipient: &str, files: usize, size: usize, label: Option<&str>) -> CapsaBuilder {
    let limits = SystemLimits {
        max_files_per_capsa: 10_000,
        max_file_size: 50 * 1024 * 1024,
        max_total_size: 2 * 1024 * 1024 * 1024,
        ..default_limits()
    };
    let mut builder = CapsaBuilder::new(PartyId::from(CREATOR), creator_private(), limits)
        .unwrap()
        .with_expiration(in_days(400.0))
        .unwrap()
        .add_recipient(recipient)
        .unwrap();
    for index in 0..files {
        let mut data = vec![0u8; size];
        crate::crypto::random::fill(&mut data).unwrap();
        builder = builder
            .add_file(FileInput::from_bytes(data, format!("f{index}.bin"), None))
            .unwrap();
    }
    if let Some(label) = label {
        let mut metadata = crate::types::CapsaMetadata::new();
        metadata.label = Some(label.to_owned());
        builder = builder.with_metadata(metadata);
    }
    builder
}

pub(in crate::ported_tests) fn simple() -> CapsaBuilder {
    builder_for("party_recipient", 1, 16, None)
}

fn files(count: usize) -> CapsaBuilder {
    builder_for("party_recipient", count, 1, None)
}

pub(in crate::ported_tests) async fn run(rig: &Rig, builders: Vec<CapsaBuilder>) -> SendResult {
    rig.service
        .send_capsas(builders, &PartyId::from(CREATOR))
        .await
        .unwrap()
}

async fn posts(server: &MockServer) -> Vec<Request> {
    server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/api/capsas")
        .collect()
}

fn failure_codes(result: &SendResult) -> Vec<(usize, String)> {
    result
        .errors
        .as_ref()
        .map(|rows| {
            rows.iter()
                .map(|row| (row.index, row.code.clone()))
                .collect()
        })
        .unwrap_or_default()
}

/// Bytes of one capsa's JSON part and of its encrypted files, measured from a probe build.
fn measure(builder: &CapsaBuilder) -> (u64, u64) {
    let built = builder
        .build(&[creator_key(), party_key("party_recipient")])
        .unwrap();
    let json = serde_json::to_vec(&built.capsa).unwrap().len() as u64;
    let files: u64 = built.files.iter().map(|f| f.data.len() as u64).sum();
    (json, files)
}

fn api_limits(max_request_size: u64, max_field: Option<u64>) -> Value {
    let mut limits = json!({ "maxRequestSize": max_request_size, "maxFilesPerRequest": 5000 });
    if let Some(field) = max_field {
        limits["maxRequestFieldBytes"] = json!(field);
    }
    limits
}

// ---- validation (upload-service.test.ts:238-303) ----

#[tokio::test]
async fn validation_should_throw_when_no_capsas_provided() {
    // upload-service.test.ts:239-243, 245-260
    let rig = rig(Options::default()).await;
    let error = rig
        .service
        .send_capsas(Vec::new(), &PartyId::from(CREATOR))
        .await
        .unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("VALIDATION_ERROR", 0));
    assert!(error.message().contains("No capsas provided"));
    assert!(posts(&rig.server).await.is_empty());
}

#[tokio::test]
async fn validation_should_throw_when_more_than_500_capsas_provided() {
    // upload-service.test.ts:272-281
    let rig = rig(Options::default()).await;
    let builders: Vec<CapsaBuilder> = (0..501).map(|_| simple()).collect();
    let error = rig
        .service
        .send_capsas(builders, &PartyId::from(CREATOR))
        .await
        .unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("VALIDATION_ERROR", 0));
    assert!(error.message().contains("limited to 500 capsas"), "{error}");
}

#[tokio::test]
async fn validation_should_throw_when_a_capsa_exceeds_the_file_limit() {
    // upload-service.test.ts:283-290, 245-260 (details.index)
    let rig = rig(Options::default()).await;
    let error = rig
        .service
        .send_capsas(vec![files(5001)], &PartyId::from(CREATOR))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "VALIDATION_ERROR");
    assert!(
        error.message().contains("exceeding the batch limit"),
        "{error}"
    );
    assert_eq!(error.details(), Some(&json!({ "index": 0 })));
    assert!(posts(&rig.server).await.is_empty());
}

#[tokio::test]
async fn validation_should_throw_before_any_network_call_when_a_capsa_has_no_recipient() {
    // upload-service.test.ts:292-303
    let rig = rig(Options::default()).await;
    let no_recipient =
        CapsaBuilder::new(PartyId::from(CREATOR), creator_private(), default_limits()).unwrap();
    let error = rig
        .service
        .send_capsas(vec![simple(), no_recipient], &PartyId::from(CREATOR))
        .await
        .unwrap_err();
    assert_eq!(
        error.message(),
        "Capsa at index 1 has no recipient. Call addRecipient() with the party this capsa is sent to."
    );
    assert_eq!(error.details(), Some(&json!({ "index": 1 })));
    assert_eq!(rig.key_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn validation_accepts_a_capsa_with_exactly_500_files() {
    // upload-service.test.ts:262-270. The TS test mocks the builder; here a real 500-file capsa is
    // built and signed (within the server limit of 1 MiB for one capsa) and sent.
    let rig = rig(Options {
        limits: json!({ "maxFilesPerRequest": 500 }),
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![files(500)]).await;
    assert_eq!(result.successful, 1, "{:?}", result.errors);
    assert_eq!(posts(&rig.server).await.len(), 1);
}

// ---- successful upload (upload-service.test.ts:305-403) ----

#[tokio::test]
async fn upload_should_send_single_capsa_successfully() {
    // upload-service.test.ts:306-323
    let rig = rig(Options::default()).await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(
        (result.successful, result.failed, result.created.len()),
        (1, 0, 1)
    );
    assert!(result.errors.is_none());
    assert_eq!(result.batch_id.as_str(), "batch_1");
}

#[tokio::test]
async fn upload_should_send_multiple_capsas_successfully() {
    // upload-service.test.ts:325-346
    let rig = rig(Options::default()).await;
    let result = run(&rig, vec![simple(), simple(), simple()]).await;
    assert_eq!((result.successful, result.created.len()), (3, 3));
}

#[tokio::test]
async fn upload_should_send_one_capsa_per_principal_in_a_single_batch() {
    // upload-service.test.ts:348-379
    let rig = rig(Options::default()).await;
    let result = run(
        &rig,
        vec![
            builder_for("agent_1", 1, 8, None),
            builder_for("vendor_1", 1, 8, None),
        ],
    )
    .await;
    assert_eq!(result.successful, 2);
    assert_eq!(rig.key_calls.load(Ordering::SeqCst), 1);
    let seen = rig.server.received_requests().await.unwrap();
    let lookup = seen
        .iter()
        .find(|r| r.url.path() == "/api/party/keys")
        .unwrap();
    let ids: Value = serde_json::from_slice::<Value>(&lookup.body).unwrap()["ids"].clone();
    assert_eq!(ids, json!([CREATOR, "agent_1", "vendor_1"]));
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn upload_should_handle_207_multi_status_response() {
    // upload-service.test.ts:381-403
    let body = json!({
        "batchId": "batch_123", "successful": 2, "failed": 1,
        "created": [{ "packageId": "pkg_1", "index": 0 }, { "packageId": "pkg_2", "index": 1 }],
        "errors": [{ "index": 2, "packageId": "pkg_3", "error": "Validation failed" }]
    });
    let rig = rig(Options {
        steps: vec![fixed(207, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple(), simple()]).await;
    assert_eq!((result.successful, result.failed), (2, 1));
}

// ---- batching (upload-service.test.ts:405-577) ----

#[tokio::test]
async fn batching_should_split_capsas_into_batches_based_on_max_batch_size() {
    // upload-service.test.ts:406-440
    let rig = rig(Options {
        max_batch: 2,
        ..Options::default()
    })
    .await;
    let result = run(&rig, (0..4).map(|_| simple()).collect()).await;
    assert_eq!(result.successful, 4);
    assert_eq!(posts(&rig.server).await.len(), 2);
}

#[tokio::test]
async fn batching_should_split_capsas_into_batches_based_on_file_count_limit() {
    // upload-service.test.ts:442-470
    let rig = rig(Options {
        limits: json!({ "maxFilesPerRequest": 5 }),
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![files(3), files(3)]).await;
    assert_eq!(result.successful, 2);
    assert_eq!(posts(&rig.server).await.len(), 2);
}

async fn request_count(builders: Vec<CapsaBuilder>, max_files: Option<i64>) -> usize {
    let limits =
        max_files.map_or_else(|| json!({}), |value| json!({ "maxFilesPerRequest": value }));
    let rig = rig(Options {
        limits,
        ..Options::default()
    })
    .await;
    run(&rig, builders).await;
    posts(&rig.server).await.len()
}

#[tokio::test]
async fn batching_max_files_per_request_follows_the_published_limit() {
    // upload-service.test.ts:495-517 (accepts a capsa above 500 files; keeps capsas together;
    // splits a batch on file count at the limit)
    assert_eq!(request_count(vec![files(501)], Some(5000)).await, 1);
    assert_eq!(request_count(vec![files(300)], Some(5000)).await, 1);
    assert_eq!(request_count(vec![files(5), files(5)], Some(10)).await, 1);
    assert_eq!(request_count(vec![files(5), files(6)], Some(10)).await, 2);
}

#[tokio::test]
async fn batching_rejects_a_capsa_above_the_published_limit() {
    // upload-service.test.ts:509-517
    let rig = rig(Options {
        limits: json!({ "maxFilesPerRequest": 10 }),
        ..Options::default()
    })
    .await;
    let error = rig
        .service
        .send_capsas(vec![files(11)], &PartyId::from(CREATOR))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "VALIDATION_ERROR");
    assert_eq!(
        error.message(),
        "Capsa at index 0 has 11 files, exceeding the batch limit of 10 files."
    );
    assert!(posts(&rig.server).await.is_empty());
}

#[tokio::test]
async fn batching_falls_back_to_500_files_when_max_files_per_request_is_absent_zero_or_negative() {
    // upload-service.test.ts:519-529
    for value in [None, Some(0), Some(-1)] {
        assert_eq!(
            request_count(vec![files(300), files(300)], value).await,
            2,
            "{value:?}"
        );
        let limits = value.map_or_else(|| json!({}), |v| json!({ "maxFilesPerRequest": v }));
        let rig = rig(Options {
            limits,
            ..Options::default()
        })
        .await;
        let error = rig
            .service
            .send_capsas(vec![files(501)], &PartyId::from(CREATOR))
            .await
            .unwrap_err();
        assert!(
            error
                .message()
                .contains("exceeding the batch limit of 500 files"),
            "{value:?}: {error}"
        );
    }
}

#[tokio::test]
async fn batching_fetches_the_limits_once_per_send() {
    // upload-service.test.ts:531-546
    let rig = rig(Options {
        limits: json!({ "maxFilesPerRequest": 10 }),
        ..Options::default()
    })
    .await;
    run(&rig, vec![files(6), files(6), files(6)]).await;
    assert_eq!(posts(&rig.server).await.len(), 3);
    assert_eq!(rig.limit_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn batching_should_log_batch_information_when_logging_enabled() {
    // upload-service.test.ts:549-577
    let rig = rig(Options {
        logging: true,
        ..Options::default()
    })
    .await;
    run(&rig, vec![simple()]).await;
    let lines = rig.logged.lock().unwrap().clone();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("[Capsara SDK] Smart auto-split: 1 capsas (1 files)")),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"[Capsara SDK] Sending batch 1/1 (1 capsas, offset: 0)".to_owned()),
        "{lines:?}"
    );
    assert!(lines.contains(&"[Capsara SDK] Batch 1/1 completed".to_owned()));
    assert!(
        lines
            .contains(&"[Capsara SDK] All batches completed: 1/1 succeeded, 0/1 failed".to_owned())
    );
}

#[tokio::test]
async fn batching_should_stay_silent_when_logging_is_disabled() {
    // upload-service.test.ts:549-577 (the default: no retry logging, no batch lines)
    let rig = rig(Options::default()).await;
    run(&rig, vec![simple()]).await;
    assert!(rig.logged.lock().unwrap().is_empty());
}

// ---- error handling (upload-service.test.ts:579-806) ----

#[tokio::test]
async fn errors_should_handle_batch_failure_and_continue_with_next_batch() {
    // upload-service.test.ts:580-616
    let body = json!({ "error": "Server error" });
    let rig = rig(Options {
        retries: 0,
        max_batch: 2,
        steps: vec![fixed(500, &body), Step::CreatedAll],
        ..Options::default()
    })
    .await;
    let result = run(&rig, (0..4).map(|_| simple()).collect()).await;
    assert_eq!((result.successful, result.failed), (2, 2));
    assert_eq!(result.errors.as_ref().unwrap().len(), 2);
}

#[tokio::test]
async fn errors_should_log_batch_failure_when_logging_enabled() {
    // upload-service.test.ts:618-651
    let rig = rig(Options {
        retries: 0,
        max_batch: 1,
        logging: true,
        steps: vec![fixed(500, &json!({ "error": "x" })), Step::CreatedAll],
        ..Options::default()
    })
    .await;
    run(&rig, vec![simple(), simple()]).await;
    let lines = rig.logged.lock().unwrap().clone();
    assert!(lines.iter().any(|l| l.contains("failed")), "{lines:?}");
}

#[tokio::test]
async fn errors_should_handle_parse_error() {
    // upload-service.test.ts:653-674
    let rig = rig(Options {
        retries: 0,
        steps: vec![text(200, "invalid-json")],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.failed, 1);
    assert!(
        result.errors.as_ref().unwrap()[0]
            .error
            .contains("Failed to parse")
    );
    assert_eq!(result.errors.as_ref().unwrap()[0].code, "INVALID_RESPONSE");
}

#[tokio::test]
async fn errors_should_handle_non_retryable_error_status() {
    // upload-service.test.ts:676-700
    let rig = rig(Options {
        steps: vec![fixed(400, &json!({ "error": "Bad request" }))],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(
        (row.code.as_str(), row.error.as_str()),
        ("HTTP_400", "Bad Request")
    );
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn errors_should_keep_each_capsas_code_when_the_server_rejects_every_capsa() {
    // upload-service.test.ts:702-727
    let body = json!({
        "success": false, "successful": 0, "failed": 2, "created": [],
        "errors": [
            { "index": 0, "packageId": "pkg_0", "code": "KEYCHAIN_SINGLE_PRINCIPAL_REQUIRED", "message": "Exactly one principal is required" },
            { "index": 1, "packageId": "pkg_1", "code": "DELEGATE_PRINCIPAL_MISMATCH", "message": "Delegate acts for another party" }
        ]
    });
    let rig = rig(Options {
        steps: vec![fixed(422, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(result.failed, 2);
    let rows = result.errors.unwrap();
    assert_eq!(
        (
            rows[0].index,
            rows[0].package_id.as_ref().map(ToString::to_string),
            rows[0].code.as_str(),
            rows[0].error.as_str()
        ),
        (
            0,
            Some("pkg_0".to_owned()),
            "KEYCHAIN_SINGLE_PRINCIPAL_REQUIRED",
            "Exactly one principal is required"
        )
    );
    assert_eq!(
        (rows[1].index, rows[1].code.as_str()),
        (1, "DELEGATE_PRINCIPAL_MISMATCH")
    );
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn errors_should_carry_the_server_code_on_a_rejected_request_without_per_capsa_failures() {
    // upload-service.test.ts:729-741
    let body = json!({ "error": { "code": "DELEGATE_PRINCIPAL_MISMATCH", "message": "Delegate acts for another party" } });
    let rig = rig(Options {
        steps: vec![fixed(400, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    let row = &result.errors.unwrap()[0];
    assert_eq!(
        (row.code.as_str(), row.error.as_str()),
        (
            "DELEGATE_PRINCIPAL_MISMATCH",
            "Delegate acts for another party"
        )
    );
}

#[tokio::test]
async fn errors_should_pass_through_per_capsa_codes_in_a_207_response() {
    // upload-service.test.ts:743-761
    let body = json!({
        "batchId": "batch_123", "successful": 1, "failed": 1,
        "created": [{ "packageId": "pkg_1", "index": 0 }],
        "errors": [{ "index": 1, "packageId": "pkg_2", "error": "Delegate acts for another party", "code": "DELEGATE_PRINCIPAL_MISMATCH" }]
    });
    let rig = rig(Options {
        steps: vec![fixed(207, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(
        result.errors.unwrap()[0].code,
        "DELEGATE_PRINCIPAL_MISMATCH"
    );
}

#[tokio::test]
async fn errors_should_handle_request_error() {
    // upload-service.test.ts:785-806 and 1959-1965
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
    let rig = rig(Options {
        retries: 0,
        ..Options::default()
    })
    .await;
    // a second service pointed at a closed port, sharing the key and limit mocks' answers
    let mut retry = RetryConfig::new();
    retry.max_retries = 0;
    let http = Arc::new(
        HttpClient::new(
            &format!("http://127.0.0.1:{port}"),
            "UA".to_owned(),
            TimeoutConfig::new(),
            RetryPolicy::from_config(&retry, &Logger::silent()),
        )
        .unwrap(),
    );
    let auth = Arc::new(AuthService::new(
        Arc::clone(&http),
        None,
        None,
        Logger::silent(),
    ));
    auth.set_tokens(AccessToken::new("t"), RefreshToken::new("r"));
    drop(rig);
    // key lookup fails first, so the whole chunk fails with the transport error
    let service = UploadService::new(
        Arc::clone(&http),
        Arc::clone(&auth),
        Arc::new(KeyService::new(Arc::clone(&auth))),
        Arc::new(LimitsService::new(http, Logger::silent())),
        100,
    );
    let result = service
        .send_capsas(vec![simple()], &PartyId::from(CREATOR))
        .await
        .unwrap();
    assert_eq!(result.failed, 1);
    assert_eq!(result.errors.unwrap()[0].code, "NETWORK_ERROR");
}

// ---- request size splitting (upload-service.test.ts:808-1001) ----

#[tokio::test]
async fn size_splits_one_batch_into_several_requests_when_encrypted_bytes_exceed_the_limit() {
    // upload-service.test.ts:831-854
    let probe = measure(&builder_for("party_recipient", 1, 400, None));
    let limit = (probe.0 + probe.1) * 2 + 50;
    let rig = rig(Options {
        limits: api_limits(limit, None),
        ..Options::default()
    })
    .await;
    run(
        &rig,
        (0..3)
            .map(|_| builder_for("party_recipient", 1, 400, None))
            .collect(),
    )
    .await;
    assert_eq!(posts(&rig.server).await.len(), 2);
}

#[tokio::test]
async fn size_sends_a_single_request_when_the_batch_fits() {
    // upload-service.test.ts:856-878
    let probe = measure(&builder_for("party_recipient", 1, 100, None));
    let limit = (probe.0 + probe.1) * 2 + 50;
    let rig = rig(Options {
        limits: api_limits(limit, None),
        ..Options::default()
    })
    .await;
    run(
        &rig,
        (0..2)
            .map(|_| builder_for("party_recipient", 1, 100, None))
            .collect(),
    )
    .await;
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn size_counts_each_capsa_json_part_together_with_its_file_bytes_against_max_request_size() {
    // upload-service.test.ts:907-911 (exactly at the limit fits; one byte more splits)
    let probe = measure(&builder_for("party_recipient", 1, 400, None));
    let total = (probe.0 + probe.1) * 2;
    let make = || {
        (0..2)
            .map(|_| builder_for("party_recipient", 1, 400, None))
            .collect::<Vec<_>>()
    };
    let exact = rig(Options {
        limits: api_limits(total, None),
        ..Options::default()
    })
    .await;
    run(&exact, make()).await;
    assert_eq!(posts(&exact.server).await.len(), 1);
    let short = rig(Options {
        limits: api_limits(total - 1, None),
        ..Options::default()
    })
    .await;
    run(&short, make()).await;
    assert_eq!(posts(&short.server).await.len(), 2);
}

#[tokio::test]
async fn size_keeps_the_sum_of_json_parts_per_request_within_max_request_field_bytes() {
    // upload-service.test.ts:913-917, 919-922 (exactly the limit in one request, one byte less splits)
    let (json_bytes, _) = measure(&simple());
    let make = || (0..2).map(|_| simple()).collect::<Vec<_>>();
    let exact = rig(Options {
        limits: api_limits(1_000_000, Some(json_bytes * 2)),
        ..Options::default()
    })
    .await;
    run(&exact, make()).await;
    assert_eq!(posts(&exact.server).await.len(), 1);
    let short = rig(Options {
        limits: api_limits(1_000_000, Some(json_bytes * 2 - 1)),
        ..Options::default()
    })
    .await;
    run(&short, make()).await;
    assert_eq!(posts(&short.server).await.len(), 2);
}

#[tokio::test]
async fn size_gives_a_capsa_whose_json_alone_exceeds_the_field_limit_its_own_request() {
    // upload-service.test.ts:924-928
    let small = simple();
    let (json_bytes, _) = measure(&small);
    let big_label = "L".repeat(400);
    let rig = rig(Options {
        limits: api_limits(1_000_000, Some(json_bytes + 100)),
        ..Options::default()
    })
    .await;
    let builders = vec![
        simple(),
        builder_for("party_recipient", 1, 16, Some(&big_label)),
        simple(),
    ];
    let result = run(&rig, builders).await;
    assert_eq!(result.successful, 3);
    assert_eq!(posts(&rig.server).await.len(), 3);
}

#[tokio::test]
async fn size_falls_back_to_64_mib_when_max_request_field_bytes_is_missing_zero_or_negative() {
    // upload-service.test.ts:930-939
    for field in [None, Some(0u64)] {
        let rig = rig(Options {
            limits: api_limits(1_000_000, field),
            ..Options::default()
        })
        .await;
        run(&rig, (0..3).map(|_| simple()).collect()).await;
        assert_eq!(posts(&rig.server).await.len(), 1, "{field:?}");
    }
    let rig = rig(Options { limits: json!({ "maxRequestSize": 1_000_000, "maxRequestFieldBytes": -1, "maxFilesPerRequest": 5000 }), ..Options::default() }).await;
    run(&rig, (0..3).map(|_| simple()).collect()).await;
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn size_measures_json_in_utf8_bytes_not_characters() {
    // upload-service.test.ts:941-954
    let label = "\u{e9}".repeat(200);
    let make = || builder_for("party_recipient", 1, 16, Some(&label));
    let built = make().build(&[creator_key(), recipient_key()]).unwrap();
    let json = serde_json::to_string(&built.capsa).unwrap();
    let chars = json.chars().count() as u64;
    let bytes = json.len() as u64;
    assert!(bytes > chars);
    let rig = rig(Options {
        limits: api_limits(1_000_000, Some(chars * 2)),
        ..Options::default()
    })
    .await;
    run(&rig, vec![make(), make()]).await;
    assert_eq!(
        posts(&rig.server).await.len(),
        2,
        "two capsas of {bytes} bytes do not fit {} bytes",
        chars * 2
    );
}

#[tokio::test]
async fn size_gives_an_oversized_capsa_its_own_request_rather_than_failing_its_neighbours() {
    // upload-service.test.ts:956-980
    let probe = measure(&builder_for("party_recipient", 1, 100, None));
    let limit = (probe.0 + probe.1) * 2 + 50;
    let rig = rig(Options {
        limits: api_limits(limit, None),
        ..Options::default()
    })
    .await;
    let result = run(
        &rig,
        vec![
            builder_for("party_recipient", 1, 100, None),
            builder_for("party_recipient", 1, 5000, None),
            builder_for("party_recipient", 1, 100, None),
        ],
    )
    .await;
    assert_eq!(result.successful, 3);
    assert_eq!(posts(&rig.server).await.len(), 3);
}

#[tokio::test]
async fn size_falls_back_to_a_default_limit_when_the_api_advertises_none() {
    // upload-service.test.ts:982-1001
    let rig = rig(Options {
        limits: json!({}),
        ..Options::default()
    })
    .await;
    run(&rig, vec![builder_for("party_recipient", 1, 400, None)]).await;
    assert_eq!(posts(&rig.server).await.len(), 1);
}

// ---- delegate set mismatch (upload-service.test.ts:1003-1070) ----

fn mismatch() -> Step {
    fixed(
        409,
        &json!({ "error": { "code": "KEYCHAIN_DELEGATES_MISMATCH", "message": "Keychain does not match the current delegate registrations.", "details": { "problems": ["x"] } } }),
    )
}

#[tokio::test]
async fn mismatch_should_refetch_party_keys_and_rebuild_on_a_delegate_set_mismatch() {
    // upload-service.test.ts:1022-1036
    let rig = rig(Options {
        steps: vec![mismatch(), Step::CreatedAll],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.successful, 1);
    assert_eq!(rig.key_calls.load(Ordering::SeqCst), 2);
    assert_eq!(posts(&rig.server).await.len(), 2);
}

#[tokio::test]
async fn mismatch_should_give_up_after_one_rebuild_and_surface_the_error() {
    // upload-service.test.ts:1038-1051
    let rig = rig(Options {
        steps: vec![mismatch()],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.failed, 1);
    assert!(
        result.errors.as_ref().unwrap()[0]
            .error
            .contains("delegate registrations")
    );
    assert_eq!(rig.key_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn mismatch_should_not_rebuild_for_errors_other_than_a_delegate_set_mismatch() {
    // upload-service.test.ts:1053-1070
    let body = json!({ "error": { "code": "INVALID_KEYCHAIN", "message": "no such party" } });
    let rig = rig(Options {
        steps: vec![fixed(400, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.failed, 1);
    assert!(
        result.errors.as_ref().unwrap()[0]
            .error
            .contains("no such party")
    );
    assert_eq!(rig.key_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn mismatch_also_rebuilds_on_a_keychain_key_outdated_answer() {
    // upload-service.test.ts:1003-1020 (both stale-party-graph codes)
    let outdated = fixed(
        409,
        &json!({ "error": { "code": "KEYCHAIN_KEY_OUTDATED", "message": "A key changed" } }),
    );
    let rig = rig(Options {
        steps: vec![outdated, Step::CreatedAll],
        ..Options::default()
    })
    .await;
    assert_eq!(run(&rig, vec![simple()]).await.successful, 1);
    assert_eq!(rig.key_calls.load(Ordering::SeqCst), 2);
}

// ---- retry logic (upload-service.test.ts:1072-1413) ----

#[tokio::test]
async fn retry_should_retry_on_503_and_429_status() {
    // upload-service.test.ts:1073-1175
    for status in [503u16, 429] {
        let rig = rig(Options {
            steps: vec![fixed(status, &json!({})), Step::CreatedAll],
            ..Options::default()
        })
        .await;
        let result = run(&rig, vec![simple()]).await;
        assert_eq!(result.successful, 1, "{status}");
        assert_eq!(posts(&rig.server).await.len(), 2, "{status}");
        let waits = rig.policy.recorded_waits();
        assert_eq!(waits.len(), 1, "{status}: one wait before the resend");
        assert_backoff(waits[0], 1, 20, 0);
    }
}

#[tokio::test]
async fn retry_should_stop_retrying_after_max_retries_exceeded() {
    // upload-service.test.ts:1177-1227
    let rig = rig(Options {
        retries: 2,
        steps: vec![fixed(
            503,
            &json!({ "error": { "code": "SERVICE_UNAVAILABLE", "message": "down" } }),
        )],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.failed, 1);
    assert_eq!(posts(&rig.server).await.len(), 3);
    assert_eq!(result.errors.unwrap()[0].code, "SERVICE_UNAVAILABLE");
    let waits = rig.policy.recorded_waits();
    assert_eq!(waits.len(), 2, "one wait per retry, none after the last");
    for (retry, wait) in waits.iter().enumerate() {
        assert_backoff(*wait, 1, 20, u32::try_from(retry).unwrap());
    }
}

#[tokio::test]
async fn retry_should_use_exponential_backoff_when_the_response_cannot_be_parsed() {
    // upload-service.test.ts:1229-1282
    let rig = rig(Options {
        steps: vec![text(503, "<html>gateway</html>"), Step::CreatedAll],
        ..Options::default()
    })
    .await;
    assert_eq!(run(&rig, vec![simple()]).await.successful, 1);
    assert_eq!(posts(&rig.server).await.len(), 2);
    let waits = rig.policy.recorded_waits();
    assert_eq!(waits.len(), 1);
    assert_backoff(waits[0], 1, 20, 0);
}

#[tokio::test]
async fn retry_should_use_server_suggested_retry_delay() {
    // upload-service.test.ts:1284-1348 and 2276-2289 (a zero-second hint from the body, then the header)
    for step in [
        fixed(429, &json!({ "error": { "retryAfter": 0 } })),
        Step::Fixed(429, "{}".to_owned(), vec![("retry-after", "0")]),
    ] {
        let rig = rig(Options {
            base_ms: 1000,
            steps: vec![step, Step::CreatedAll],
            ..Options::default()
        })
        .await;
        assert_eq!(run(&rig, vec![simple()]).await.successful, 1);
        assert_eq!(
            rig.policy.recorded_waits(),
            [Duration::ZERO],
            "the hint of 0 s beats the 1 s backoff"
        );
    }
}

#[tokio::test]
async fn retry_should_log_retry_attempts_when_logging_enabled() {
    // upload-service.test.ts:1350-1413
    let rig = rig(Options {
        logging: true,
        steps: vec![fixed(503, &json!({})), Step::CreatedAll],
        ..Options::default()
    })
    .await;
    run(&rig, vec![simple()]).await;
    let lines = rig.logged.lock().unwrap().clone();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("[Capsara SDK] Retry 1/3 for 503 - waiting ")),
        "{lines:?}"
    );
}

// ---- aggregation (upload-service.test.ts:1415-1596) ----

#[tokio::test]
async fn aggregation_should_aggregate_results_from_multiple_batches() {
    // upload-service.test.ts:1416-1473
    let rig = rig(Options {
        max_batch: 2,
        ..Options::default()
    })
    .await;
    let result = run(&rig, (0..4).map(|_| simple()).collect()).await;
    assert_eq!((result.successful, result.created.len()), (4, 4));
}

#[tokio::test]
async fn aggregation_should_include_errors_from_all_batches_and_adjust_indices() {
    // upload-service.test.ts:1475-1533, 1535-1596
    let first = json!({ "created": [{ "index": 0, "packageId": "a" }], "errors": [{ "index": 1, "packageId": "b", "code": "E1", "message": "m1" }] });
    let second = json!({ "created": [{ "index": 1, "packageId": "d" }], "errors": [{ "index": 0, "packageId": "c", "code": "E2", "message": "m2" }] });
    let rig = rig(Options {
        max_batch: 2,
        steps: vec![fixed(207, &first), fixed(207, &second)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, (0..4).map(|_| simple()).collect()).await;
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [0, 3]
    );
    assert_eq!(
        failure_codes(&result),
        [(1, "E1".to_owned()), (2, "E2".to_owned())]
    );
    assert_eq!((result.successful, result.failed), (2, 2));
}

// ---- token refresh on 401 (upload-service.test.ts:1598-1690) ----

fn unauthorized() -> Step {
    fixed(401, &json!({ "error": { "code": "UNAUTHORIZED" } }))
}

async fn refresh_rig(steps: Vec<Step>, refresh_ok: bool) -> Rig {
    let rig = rig(Options {
        steps,
        ..Options::default()
    })
    .await;
    rig.auth.set_tokens(
        AccessToken::new("old-token"),
        RefreshToken::new("refresh-1"),
    );
    let (status, body) = if refresh_ok {
        (
            200,
            json!({ "accessToken": "new-token", "refreshToken": "refresh-2", "expiresIn": 900 }),
        )
    } else {
        (
            401,
            json!({ "error": { "code": "INVALID_REFRESH_TOKEN", "message": "Invalid or expired refresh token" } }),
        )
    };
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(&rig.server)
        .await;
    rig
}

fn auth_headers(requests: &[Request]) -> Vec<String> {
    requests
        .iter()
        .map(|r| {
            r.headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

#[tokio::test]
async fn refresh_refreshes_and_resends_with_the_new_token() {
    // upload-service.test.ts:1621-1632
    let rig = refresh_rig(vec![unauthorized(), Step::CreatedAll], true).await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.successful, 1);
    assert_eq!(
        auth_headers(&posts(&rig.server).await),
        ["Bearer old-token", "Bearer new-token"]
    );
}

#[tokio::test]
async fn refresh_reports_the_refresh_error_when_the_refresh_fails() {
    // upload-service.test.ts:1634-1647
    let rig = refresh_rig(vec![unauthorized()], false).await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.failed, 1);
    assert!(
        result.errors.unwrap()[0]
            .error
            .contains("Invalid or expired refresh token")
    );
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn refresh_does_not_refresh_a_second_time_when_the_resent_request_is_also_rejected() {
    // upload-service.test.ts:1649-1659
    let rig = refresh_rig(
        vec![fixed(
            401,
            &json!({ "error": { "code": "UNAUTHORIZED", "message": "Still unauthorized" } }),
        )],
        true,
    )
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.failed, 1);
    let refreshes = rig
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/api/auth/refresh")
        .count();
    assert_eq!(refreshes, 1);
    assert_eq!(posts(&rig.server).await.len(), 2);
}

#[tokio::test]
async fn refresh_does_not_refresh_when_there_is_no_refresh_token() {
    // upload-service.test.ts:1661-1671
    let rig = rig(Options {
        steps: vec![unauthorized()],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.failed, 1);
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn refresh_still_retries_a_503_after_refreshing() {
    // upload-service.test.ts:1673-1689
    let rig = refresh_rig(
        vec![
            unauthorized(),
            fixed(503, &json!({ "error": { "code": "SERVICE_UNAVAILABLE" } })),
            Step::CreatedAll,
        ],
        true,
    )
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.successful, 1);
    assert_eq!(posts(&rig.server).await.len(), 3);
    assert_eq!(
        rig.policy.recorded_waits().len(),
        1,
        "the refresh resends without a wait; only the 503 waits"
    );
}

// ---- send results (upload-service.test.ts:1692-2167) ----

#[tokio::test]
async fn results_maps_created_and_errors_by_request_position_with_the_server_code() {
    // upload-service.test.ts:1729-1752
    let body = json!({
        "batchId": "batch_1",
        "created": [{ "index": 1, "packageId": "capsa_b", "createdAt": "2026-11-08T10:00:00.000Z" }],
        "errors": [{ "index": 0, "packageId": "capsa_a", "code": "FILE_HASH_MISMATCH", "message": "Hash" }]
    });
    let rig = rig(Options {
        steps: vec![fixed(207, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(result.batch_id.as_str(), "batch_1");
    assert_eq!(
        (
            result.created[0].index,
            result.created[0].package_id.as_str(),
            result.created[0].created_at.as_str()
        ),
        (1, "capsa_b", "2026-11-08T10:00:00.000Z")
    );
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(
        (row.index, row.code.as_str(), row.error.as_str()),
        (0, "FILE_HASH_MISMATCH", "Hash")
    );
    assert_eq!((result.successful, result.failed), (1, 1));
}

#[tokio::test]
async fn results_surfaces_idempotency_conflicts_per_capsa_without_retrying() {
    // upload-service.test.ts:1754-1773
    let body = json!({
        "created": [],
        "errors": [
            { "index": 0, "packageId": "a", "code": "ENVELOPE_ALREADY_EXISTS", "message": "exists" },
            { "index": 1, "packageId": "b", "code": "ENVELOPE_CREATION_IN_PROGRESS", "message": "busy" }
        ]
    });
    let rig = rig(Options {
        steps: vec![fixed(207, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(
        failure_codes(&result)
            .iter()
            .map(|(_, c)| c.as_str())
            .collect::<Vec<_>>(),
        ["ENVELOPE_ALREADY_EXISTS", "ENVELOPE_CREATION_IN_PROGRESS"]
    );
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn results_reports_a_201_with_every_capsa_created() {
    // upload-service.test.ts:1775-1785
    let rig = rig(Options::default()).await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [0, 1]
    );
    assert!(result.errors.is_none());
}

#[tokio::test]
async fn results_surfaces_an_all_fail_422_as_per_capsa_failures_not_a_thrown_error() {
    // upload-service.test.ts:1787-1811
    let body = json!({
        "success": false, "created": [],
        "errors": [{ "index": 0, "code": "A", "message": "a" }, { "index": 1, "code": "B", "message": "b" }]
    });
    let rig = rig(Options {
        steps: vec![fixed(422, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!((result.successful, result.failed), (0, 2));
    assert_eq!(
        failure_codes(&result),
        [(0, "A".to_owned()), (1, "B".to_owned())]
    );
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn results_treats_a_422_in_the_standard_error_shape_as_a_request_failure_with_its_code() {
    // upload-service.test.ts:1813-1819
    let rig = rig(Options {
        steps: vec![fixed(
            422,
            &json!({ "error": { "code": "UNPROCESSABLE", "message": "Nope" } }),
        )],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(
        (row.index, row.code.as_str(), row.error.as_str()),
        (0, "UNPROCESSABLE", "Nope")
    );
    assert!(row.package_id.is_some());
}

#[tokio::test]
async fn results_treats_a_non_json_422_as_a_request_failure_with_http_422() {
    // upload-service.test.ts:1821-1827
    let rig = rig(Options {
        steps: vec![text(422, "not json")],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.errors.unwrap()[0].code, "HTTP_422");
}

#[tokio::test]
async fn results_defaults_a_per_capsa_failure_with_no_code_or_message() {
    // upload-service.test.ts:1829-1835
    let rig = rig(Options {
        steps: vec![fixed(
            422,
            &json!({ "success": false, "created": [], "errors": [{ "index": 0 }] }),
        )],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(
        (
            row.index,
            row.code.as_str(),
            row.error.as_str(),
            row.package_id.is_none()
        ),
        (0, "UNKNOWN_ERROR", "Capsa was not created", true)
    );
}

#[tokio::test]
async fn results_adds_the_chunk_offset_so_indexes_are_positions_in_the_caller_array() {
    // upload-service.test.ts:1837-1854
    let second = json!({ "created": [], "errors": [{ "index": 0, "packageId": "capsa_c", "code": "FILE_HASH_MISMATCH", "message": "Hash" }] });
    let rig = rig(Options {
        max_batch: 2,
        steps: vec![Step::CreatedAll, fixed(207, &second)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple(), simple()]).await;
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [0, 1]
    );
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!((row.index, row.code.as_str()), (2, "FILE_HASH_MISMATCH"));
}

fn unbuildable() -> CapsaBuilder {
    CapsaBuilder::new(PartyId::from(CREATOR), creator_private(), default_limits())
        .unwrap()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_bytes(b"data".to_vec(), "a.txt", None))
        .unwrap()
}

#[tokio::test]
async fn results_fails_only_the_builder_that_cannot_build_the_rest_of_its_chunk_is_sent() {
    // upload-service.test.ts:1856-1884
    let rig = rig(Options::default()).await;
    let result = run(&rig, vec![unbuildable(), simple()]).await;
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [1]
    );
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!((row.index, row.code.as_str()), (0, "BUILD_FAILED"));
    assert!(
        row.error.contains("Expiration is required"),
        "{}",
        row.error
    );
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn results_fails_only_the_capsa_whose_recipient_has_no_key_with_recipient_key_not_found() {
    // upload-service.test.ts:1886-1896
    let rig = rig(Options {
        missing_keys: vec!["nobody"],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![builder_for("nobody", 1, 8, None), simple()]).await;
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(
        (row.index, row.code.as_str()),
        (0, "RECIPIENT_KEY_NOT_FOUND")
    );
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [1]
    );
}

#[tokio::test]
async fn results_sends_nothing_when_every_builder_in_a_chunk_fails_to_build() {
    // upload-service.test.ts:1898-1905
    let rig = rig(Options::default()).await;
    let result = run(&rig, vec![unbuildable()]).await;
    assert_eq!(result.failed, 1);
    assert!(posts(&rig.server).await.is_empty());
}

#[tokio::test]
async fn results_fails_the_whole_chunk_with_the_key_lookup_error_when_party_keys_cannot_be_fetched()
{
    // upload-service.test.ts:1916-1927
    let rig = rig(Options {
        retries: 0,
        fail_keys: true,
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(
        (row.index, row.code.as_str(), row.error.as_str()),
        (0, "SERVICE_UNAVAILABLE", "Party lookup failed")
    );
    assert!(posts(&rig.server).await.is_empty());
}

#[tokio::test]
async fn results_only_fails_the_request_that_failed_when_a_chunk_is_split_by_size() {
    // upload-service.test.ts:1929-1946
    let probe = measure(&simple());
    let rig = rig(Options {
        limits: api_limits(probe.0 + probe.1, None),
        steps: vec![
            Step::CreatedAll,
            fixed(
                413,
                &json!({ "error": { "code": "REQUEST_TOO_LARGE", "message": "Too large" } }),
            ),
        ],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [0]
    );
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(
        (row.index, row.code.as_str(), row.error.as_str()),
        (1, "REQUEST_TOO_LARGE", "Too large")
    );
}

#[tokio::test]
async fn results_keeps_the_server_code_details_and_retry_after_of_a_batch_level_error() {
    // upload-service.test.ts:1948-1957
    let body = json!({ "error": { "code": "ENVELOPE_ALREADY_EXISTS", "message": "Already exists", "details": { "x": 1 }, "retryAfter": 5 } });
    let rig = rig(Options {
        steps: vec![fixed(409, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(
        (row.index, row.code.as_str(), row.error.as_str()),
        (0, "ENVELOPE_ALREADY_EXISTS", "Already exists")
    );
    assert!(row.package_id.is_some());
}

#[tokio::test]
async fn results_reports_invalid_response_for_an_unparseable_success_body() {
    // upload-service.test.ts:1975-1981
    let rig = rig(Options {
        retries: 0,
        steps: vec![text(201, "not json")],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.errors.unwrap()[0].code, "INVALID_RESPONSE");
}

#[tokio::test]
async fn results_reports_invalid_response_when_a_success_body_has_no_usable_shape() {
    // upload-service.test.ts:1983-1998 (it.each over unusable bodies: every capsa reported)
    for body in ["[]", "\"x\"", "null", "7"] {
        let rig = rig(Options {
            retries: 0,
            steps: vec![text(201, body)],
            ..Options::default()
        })
        .await;
        let result = run(&rig, vec![simple(), simple()]).await;
        assert_eq!(result.created.len(), 0, "{body}");
        assert_eq!(
            failure_codes(&result),
            [
                (0, "INVALID_RESPONSE".to_owned()),
                (1, "INVALID_RESPONSE".to_owned())
            ],
            "{body}"
        );
    }
}

#[tokio::test]
async fn results_fails_every_capsa_of_the_request_with_invalid_response_when_an_index_is_out_of_range()
 {
    // upload-service.test.ts:2000-2016
    let body = json!({ "created": [{ "index": 0, "packageId": "capsa_a" }, { "index": 9, "packageId": "capsa_x" }] });
    let rig = rig(Options {
        steps: vec![fixed(201, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(result.created, []);
    let codes: Vec<(usize, String)> = failure_codes(&result);
    assert_eq!(
        codes,
        [
            (0, "INVALID_RESPONSE".to_owned()),
            (1, "INVALID_RESPONSE".to_owned())
        ]
    );
    assert!(
        result
            .errors
            .as_ref()
            .unwrap()
            .iter()
            .all(|row| row.package_id.is_some())
    );
}

#[tokio::test]
async fn results_does_not_match_by_package_id_when_the_index_is_missing() {
    // upload-service.test.ts:2018-2027
    let rig = rig(Options {
        steps: vec![fixed(
            201,
            &json!({ "created": [{ "packageId": "capsa_a" }] }),
        )],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.created, []);
    assert_eq!(result.errors.unwrap()[0].code, "INVALID_RESPONSE");
}

#[tokio::test]
async fn results_treats_a_duplicate_index_as_an_invalid_response() {
    // upload-service.test.ts:2029-2039
    let body =
        json!({ "created": [{ "index": 0, "packageId": "a" }, { "index": 0, "packageId": "b" }] });
    let rig = rig(Options {
        steps: vec![fixed(201, &body)],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(result.successful, 0);
    assert!(
        result
            .errors
            .unwrap()
            .iter()
            .all(|row| row.code == "INVALID_RESPONSE")
    );
}

#[tokio::test]
async fn results_reports_a_capsa_the_response_leaves_out_as_invalid_response_and_keeps_the_rest() {
    // upload-service.test.ts:2041-2050
    let rig = rig(Options {
        steps: vec![fixed(
            201,
            &json!({ "created": [{ "index": 1, "packageId": "capsa_b" }] }),
        )],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(failure_codes(&result), [(0, "INVALID_RESPONSE".to_owned())]);
}

#[tokio::test]
async fn results_drops_a_builder_that_fails_during_a_keychain_rebuild_and_sends_the_rest() {
    // upload-service.test.ts:2052-2070 (the recipient's key vanishes between the two builds)
    let rig = rig(Options {
        steps: vec![mismatch(), Step::CreatedAll],
        ..Options::default()
    })
    .await;
    // after the first key lookup the party "gone" has no key: a stateful responder swaps the answer
    rig.server.reset().await;
    let lookups = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&lookups);
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(move |request: &Request| {
            let call = counter.fetch_add(1, Ordering::SeqCst);
            let ids: Vec<String> = serde_json::from_slice::<Value>(&request.body).unwrap()["ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i.as_str().unwrap().to_owned())
                .collect();
            let parties: Vec<Value> = ids
                .iter()
                .filter(|id| !(call > 0 && *id == "gone"))
                .map(|id| record_for(id))
                .collect();
            ResponseTemplate::new(200).set_body_json(json!({ "parties": parties }))
        })
        .mount(&rig.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/limits"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&rig.server)
        .await;
    let posted = Arc::new(AtomicUsize::new(0));
    let post_counter = Arc::clone(&posted);
    Mock::given(method("POST")).and(path("/api/capsas"))
        .respond_with(move |request: &Request| {
            if post_counter.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(409).set_body_json(json!({ "error": { "code": "KEYCHAIN_DELEGATES_MISMATCH", "message": "Moved" } }))
            } else {
                ResponseTemplate::new(201).set_body_json(created_all(capsa_count(request)))
            }
        })
        .mount(&rig.server).await;
    let result = run(&rig, vec![builder_for("gone", 1, 8, None), simple()]).await;
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [1]
    );
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(
        (row.index, row.code.as_str()),
        (0, "RECIPIENT_KEY_NOT_FOUND")
    );
}

#[tokio::test]
async fn results_keeps_sending_later_requests_after_a_middle_request_fails() {
    // upload-service.test.ts:2072-2093
    let probe = measure(&simple());
    let rig = rig(Options {
        limits: api_limits(probe.0 + probe.1, None),
        steps: vec![
            Step::CreatedAll,
            fixed(
                400,
                &json!({ "error": { "code": "INVALID_FILE", "message": "Bad file part" } }),
            ),
            Step::CreatedAll,
        ],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple(), simple()]).await;
    assert_eq!(posts(&rig.server).await.len(), 3);
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [0, 2]
    );
    assert_eq!(failure_codes(&result), [(1, "INVALID_FILE".to_owned())]);
}

#[tokio::test]
async fn results_keeps_sending_later_chunks_after_a_chunk_fails_at_request_level() {
    // upload-service.test.ts:2095-2108
    let rig = rig(Options {
        max_batch: 1,
        steps: vec![
            fixed(
                413,
                &json!({ "error": { "code": "REQUEST_TOO_LARGE", "message": "big" } }),
            ),
            Step::CreatedAll,
        ],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple(), simple()]).await;
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(
        failure_codes(&result),
        [(0, "REQUEST_TOO_LARGE".to_owned())]
    );
}

// ---- retry policy (upload-service.test.ts:2169-2325) ----

#[tokio::test]
async fn policy_resends_the_post_after_a_dropped_connection() {
    // upload-service.test.ts:2192-2201: the upload goes to a raw server that drops the first
    // connection (a real dropped upload), then answers
    let (port, hits) = drop_then_answer(1, created_all(1));
    let (result, policy) = send_via_raw(port, 3).await;
    assert_eq!(result.successful, 1);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let waits = policy.recorded_waits();
    assert_eq!(waits.len(), 1, "one backoff before the resend");
    assert_backoff(waits[0], 2, 20, 0);
}

#[tokio::test]
async fn policy_gives_up_after_three_retries_of_a_dropped_connection_with_network_error() {
    // upload-service.test.ts:2203-2212
    let (port, hits) = drop_then_answer(usize::MAX, created_all(1));
    let (result, policy) = send_via_raw(port, 3).await;
    let row = &result.errors.as_ref().unwrap()[0];
    assert_eq!(row.code, "NETWORK_ERROR");
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    let waits = policy.recorded_waits();
    assert_eq!(waits.len(), 3, "one backoff per retry, none after the last");
    for (retry, wait) in waits.iter().enumerate() {
        assert_backoff(*wait, 2, 20, u32::try_from(retry).unwrap());
    }
}

#[tokio::test]
async fn policy_retries_a_429_without_a_hint_using_backoff() {
    // upload-service.test.ts:2247-2259
    let rig = rig(Options {
        steps: vec![fixed(429, &json!({})), Step::CreatedAll],
        ..Options::default()
    })
    .await;
    assert_eq!(run(&rig, vec![simple()]).await.successful, 1);
    assert_eq!(posts(&rig.server).await.len(), 2);
    let waits = rig.policy.recorded_waits();
    assert_eq!(waits.len(), 1);
    assert_backoff(waits[0], 1, 20, 0);
}

#[tokio::test]
async fn policy_does_not_retry_a_500() {
    // upload-service.test.ts:2291-2303
    let rig = rig(Options {
        steps: vec![fixed(
            500,
            &json!({ "error": { "code": "INTERNAL_ERROR", "message": "Oops" } }),
        )],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.errors.unwrap()[0].code, "INTERNAL_ERROR");
    assert_eq!(posts(&rig.server).await.len(), 1);
    assert!(
        rig.policy.recorded_waits().is_empty(),
        "a 500 is not retried, so nothing is waited on"
    );
}

/// A raw server that drops the first `drops` connections to `/api/capsas`, then answers 201.
/// Key and limit lookups are answered normally by the same server.
fn drop_then_answer(drops: usize, answer: Value) -> (u16, Arc<AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut head = Vec::new();
            let mut buffer = [0u8; 8192];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buffer[..n]),
                }
            }
            let head_text = String::from_utf8_lossy(&head).into_owned();
            let request_line = head_text.lines().next().unwrap_or_default().to_owned();
            // The whole request is read before a connection is answered. Closing a socket
            // that still holds unread request bytes resets the connection, and the client can
            // then lose the answer and send again: an upload body is larger than one read, so
            // the number of connections would depend on timing. A connection that is dropped
            // on purpose is dropped at once, as before.
            let head_end = head
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map_or(head.len(), |at| at + 4);
            let declared = head_text.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            });
            let chunked = head_text
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked");
            let read_rest = |stream: &mut std::net::TcpStream| {
                let mut chunk = [0u8; 8192];
                if let Some(length) = declared {
                    let mut received = head.len() - head_end;
                    while received < length {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => received += n,
                        }
                    }
                } else if chunked {
                    // A chunked body ends with the zero-length chunk.
                    let mut tail = head[head_end..].to_vec();
                    while !tail.ends_with(b"0\r\n\r\n") {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => tail.extend_from_slice(&chunk[..n]),
                        }
                    }
                }
            };
            let body = if request_line.contains("/api/party/keys") {
                let keys: Vec<Value> = [
                    (CREATOR, creator_key()),
                    ("party_recipient", recipient_key()),
                ]
                .iter()
                .map(|(id, key)| key_record(id, key))
                .collect();
                json!({ "parties": keys }).to_string()
            } else if request_line.contains("/api/limits") {
                "{}".to_owned()
            } else {
                if counter.fetch_add(1, Ordering::SeqCst) < drops {
                    drop(stream);
                    continue;
                }
                read_rest(&mut stream);
                answer.to_string()
            };
            let reply = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            drop(stream.write_all(reply.as_bytes()));
        }
    });
    (port, hits)
}

async fn send_via_raw(port: u16, retries: u32) -> (SendResult, RetryPolicy) {
    let mut retry = RetryConfig::new();
    retry.max_retries = retries;
    retry.base_delay = Duration::from_millis(2);
    retry.max_delay = Duration::from_millis(20);
    let policy = RetryPolicy::from_config(&retry, &Logger::silent());
    let http = Arc::new(
        HttpClient::new(
            &format!("http://127.0.0.1:{port}"),
            "UA".to_owned(),
            TimeoutConfig::new(),
            policy.clone(),
        )
        .unwrap(),
    );
    let auth = Arc::new(AuthService::new(
        Arc::clone(&http),
        None,
        None,
        Logger::silent(),
    ));
    auth.set_token(AccessToken::new("t"));
    let service = UploadService::new(
        Arc::clone(&http),
        Arc::clone(&auth),
        Arc::new(KeyService::new(Arc::clone(&auth))),
        Arc::new(LimitsService::new(http, Logger::silent())),
        100,
    );
    let result = service
        .send_capsas(vec![simple()], &PartyId::from(CREATOR))
        .await
        .unwrap();
    (result, policy)
}

// ---- CAPSARA-PQ1 upload results (upload-service.test.ts, "with real builders") ----

/// The posted request bodies, as text.
async fn posted_text(server: &MockServer) -> Vec<String> {
    posts(server)
        .await
        .iter()
        .map(|request| String::from_utf8_lossy(&request.body).into_owned())
        .collect()
}

/// A key lookup answer: the creator (bundle 0), then each of `others`.
fn script_of(others: &[(&str, usize, Option<&[&str]>)]) -> Vec<Value> {
    let mut records = vec![key_record(CREATOR, &creator_key())];
    for (id, index, acting_for) in others {
        let mut record = key_record(id, &party_key_with(id, *index));
        if let Some(list) = acting_for {
            record["isDelegate"] = json!(list);
        }
        records.push(record);
    }
    records
}

fn fingerprint_of(index: usize) -> String {
    parties()[index].bundle.fingerprint.clone()
}

fn fingerprints_of(created: &crate::types::SendCreated) -> Vec<(String, String)> {
    created
        .recipient_key_fingerprints
        .iter()
        .map(|entry| (entry.party.to_string(), entry.fingerprint.clone()))
        .collect()
}

#[tokio::test]
async fn pq1_returns_the_built_capsa_keychain_parties_and_fingerprints_as_recipient_key_fingerprints()
 {
    // upload-service.test.ts (PQ1): "returns the built capsa keychain parties and fingerprints"
    let rig = rig(Options {
        key_script: vec![script_of(&[
            ("party_recipient", 1, None),
            ("party_delegate", 2, Some(&["party_recipient"][..])),
        ])],
        steps: vec![fixed(
            201,
            &json!({ "batchId": "batch_1", "created": [{ "index": 0, "packageId": "server_echo", "createdAt": "2026-12-03T00:00:00.000Z" }] }),
        )],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert!(result.errors.is_none(), "{:?}", result.errors);
    let seen = rig.server.received_requests().await.unwrap();
    let lookup = seen
        .iter()
        .find(|r| r.url.path() == "/api/party/keys")
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&lookup.body).unwrap()["ids"],
        json!([CREATOR, "party_recipient"])
    );
    assert_eq!(result.created.len(), 1);
    let mut fingerprints = fingerprints_of(&result.created[0]);
    fingerprints.sort();
    assert_eq!(
        fingerprints,
        [
            (CREATOR.to_owned(), fingerprint_of(0)),
            ("party_delegate".to_owned(), fingerprint_of(2)),
            ("party_recipient".to_owned(), fingerprint_of(1)),
        ]
    );
}

#[tokio::test]
async fn pq1_uploads_a_capsa_with_two_signatures_and_neither_a_single_signature_nor_a_delivery_priority()
 {
    // upload-service.test.ts (PQ1): "uploads a CAPSARA-PQ1 capsa"
    let rig = rig(Options::default()).await;
    run(&rig, vec![simple()]).await;
    let bodies = posted_text(&rig.server).await;
    assert_eq!(bodies.len(), 1);
    let body = &bodies[0];
    assert!(body.contains("\"version\":\"3.0.0\""));
    assert!(body.contains("\"suite\":\"CAPSARA-PQ1\""));
    let ml_dsa = body.find("\"algorithm\":\"ML-DSA-87\"").unwrap();
    let ecdsa = body.find("\"algorithm\":\"ECDSA-P384-SHA384\"").unwrap();
    assert!(ml_dsa < ecdsa, "the ML-DSA-87 signature comes first");
    assert!(!body.contains("\"signature\":{"));
    assert!(!body.contains("deliveryPriority"));
    assert!(!body.contains("\"keychain\":{\"algorithm\""));
}

#[tokio::test]
async fn pq1_matches_each_created_capsa_to_its_own_fingerprints_when_the_server_answers_out_of_order()
 {
    // upload-service.test.ts (PQ1): "matches each created capsa to its own fingerprints"
    let rig = rig(Options {
        key_script: vec![script_of(&[("party_a", 1, None), ("party_b", 2, None)])],
        steps: vec![fixed(
            201,
            &json!({ "created": [
                { "index": 1, "packageId": "capsa_for_b", "createdAt": "2026-12-03T00:00:00.000Z" },
                { "index": 0, "packageId": "capsa_for_a", "createdAt": "2026-12-03T00:00:00.000Z" }
            ] }),
        )],
        ..Options::default()
    })
    .await;
    let result = run(
        &rig,
        vec![
            builder_for("party_a", 1, 8, None),
            builder_for("party_b", 1, 8, None),
        ],
    )
    .await;
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [0, 1]
    );
    let first = fingerprints_of(&result.created[0]);
    let second = fingerprints_of(&result.created[1]);
    assert!(first.contains(&("party_a".to_owned(), fingerprint_of(1))));
    assert!(second.contains(&("party_b".to_owned(), fingerprint_of(2))));
    assert!(!first.iter().any(|(party, _)| party == "party_b"));
    assert!(!second.iter().any(|(party, _)| party == "party_a"));
}

#[tokio::test]
async fn pq1_reports_the_fingerprints_of_the_rebuilt_capsa_after_the_recipient_key_changed() {
    // upload-service.test.ts (PQ1): "reports the fingerprints of the rebuilt capsa"
    let rig = rig(Options {
        key_script: vec![
            script_of(&[("party_recipient", 1, None)]),
            script_of(&[("party_recipient", 2, None)]),
        ],
        steps: vec![
            fixed(
                409,
                &json!({ "error": { "code": "KEYCHAIN_KEY_OUTDATED", "message": "Key outdated" } }),
            ),
            Step::CreatedAll,
        ],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.successful, 1, "{:?}", result.errors);
    let fingerprints = fingerprints_of(&result.created[0]);
    assert!(fingerprints.contains(&("party_recipient".to_owned(), fingerprint_of(2))));
    assert!(!fingerprints.contains(&("party_recipient".to_owned(), fingerprint_of(1))));
    assert_eq!(rig.key_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn pq1_fails_only_the_capsa_whose_recipient_record_states_a_fingerprint_that_is_not_its_bundles()
 {
    // upload-service.test.ts (PQ1): "fails only the capsa whose recipient record states a
    // fingerprint that is not its bundle's"
    let mut wrong = key_record("party_a", &party_key_with("party_a", 1));
    wrong["fingerprint"] = json!("a".repeat(64));
    let mut records = script_of(&[("party_b", 2, None)]);
    records.insert(1, wrong);
    let rig = rig(Options {
        key_script: vec![records],
        ..Options::default()
    })
    .await;
    let result = run(
        &rig,
        vec![
            builder_for("party_a", 1, 8, None),
            builder_for("party_b", 1, 8, None),
        ],
    )
    .await;
    let errors = result.errors.as_ref().unwrap();
    assert_eq!(errors.len(), 1);
    assert_eq!(
        (
            errors[0].index,
            errors[0].code.as_str(),
            errors[0].error.as_str()
        ),
        (
            0,
            "FINGERPRINT_MISMATCH",
            "Public key fingerprint does not match the public key."
        )
    );
    assert_eq!(
        result.created.iter().map(|c| c.index).collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(posts(&rig.server).await.len(), 1);
}

#[tokio::test]
async fn pq1_fails_the_capsa_whose_recipient_record_does_not_hold_a_valid_public_key_bundle_before_any_upload()
 {
    // upload-service.test.ts (PQ1): "does not hold a valid public key bundle"
    let mut invalid = key_record("party_a", &party_key_with("party_a", 1));
    invalid["publicKeyBundle"] = json!("not a bundle");
    let rig = rig(Options {
        key_script: vec![vec![key_record(CREATOR, &creator_key()), invalid]],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![builder_for("party_a", 1, 8, None)]).await;
    let errors = result.errors.as_ref().unwrap();
    assert_eq!(
        (
            errors[0].index,
            errors[0].code.as_str(),
            errors[0].error.as_str()
        ),
        (
            0,
            "INVALID_PUBLIC_KEY",
            "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle."
        )
    );
    assert_eq!(result.created, [] as [crate::types::SendCreated; 0]);
    assert!(posts(&rig.server).await.is_empty());
}

// ---- a server that no longer accepts this SDK version (upload-service.test.ts, PQ1) ----

#[tokio::test]
async fn upgrade_does_not_retry_a_426_and_reports_sdk_upgrade_required_with_the_server_message() {
    let rig = rig(Options {
        steps: vec![
            fixed(
                426,
                &json!({ "error": { "code": "SDK_UPGRADE_REQUIRED", "message": "Upgrade the SDK to 3.0.0" } }),
            ),
            Step::CreatedAll,
        ],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(posts(&rig.server).await.len(), 1);
    assert_eq!(result.created, [] as [crate::types::SendCreated; 0]);
    let errors = result.errors.as_ref().unwrap();
    assert_eq!(
        (
            errors[0].index,
            errors[0].code.as_str(),
            errors[0].error.as_str()
        ),
        (0, "SDK_UPGRADE_REQUIRED", "Upgrade the SDK to 3.0.0")
    );
}

#[tokio::test]
async fn upgrade_reports_a_426_without_a_body_as_sdk_upgrade_required_with_the_sdk_message() {
    let rig = rig(Options {
        steps: vec![text(426, ""), Step::CreatedAll],
        ..Options::default()
    })
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(posts(&rig.server).await.len(), 1);
    let errors = result.errors.as_ref().unwrap();
    assert_eq!(errors[0].code, "SDK_UPGRADE_REQUIRED");
    assert_eq!(
        errors[0].error,
        "This Capsara SDK version is no longer supported. Upgrade to version 3.0.0 or later."
    );
}

#[tokio::test]
async fn upgrade_does_not_retry_a_503_or_429_whose_body_code_is_sdk_upgrade_required() {
    for status in [503u16, 429] {
        let rig = rig(Options {
            steps: vec![
                fixed(
                    status,
                    &json!({ "error": { "code": "SDK_UPGRADE_REQUIRED", "message": "Upgrade", "retryAfter": 1 } }),
                ),
                Step::CreatedAll,
            ],
            ..Options::default()
        })
        .await;
        let result = run(&rig, vec![simple()]).await;
        assert_eq!(posts(&rig.server).await.len(), 1, "{status}");
        let errors = result.errors.as_ref().unwrap();
        assert_eq!(
            (errors[0].code.as_str(), errors[0].error.as_str()),
            ("SDK_UPGRADE_REQUIRED", "Upgrade"),
            "{status}"
        );
    }
}

#[tokio::test]
async fn upgrade_does_not_refresh_on_a_401_whose_body_code_is_sdk_upgrade_required() {
    let rig = refresh_rig(
        vec![
            fixed(
                401,
                &json!({ "error": { "code": "SDK_UPGRADE_REQUIRED", "message": "Upgrade the SDK to 3.0.0" } }),
            ),
            Step::CreatedAll,
        ],
        true,
    )
    .await;
    let result = run(&rig, vec![simple()]).await;
    assert_eq!(result.failed, 1);
    let errors = result.errors.as_ref().unwrap();
    assert_eq!(
        (errors[0].code.as_str(), errors[0].error.as_str()),
        ("SDK_UPGRADE_REQUIRED", "Upgrade the SDK to 3.0.0")
    );
    let refreshes = rig
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/api/auth/refresh")
        .count();
    assert_eq!(refreshes, 0);
    assert_eq!(posts(&rig.server).await.len(), 1);
}
