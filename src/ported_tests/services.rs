//! Ports of the TypeScript service tests that need only a mock API: `key-service.test.ts`,
//! `limits-service.test.ts`, `capsa-service.test.ts`, `audit-service.test.ts` and
//! `account-service.test.ts`.
//!
//! The TS tests mock the axios instance and assert on `get`/`post` calls. These run the real
//! service against wiremock and assert on the requests the server received.

use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::support::{TestParty, parity_vectors};
use crate::IsDelegate;
use crate::crypto::suite::bundle::public_bundle_json;
use crate::error::{ApiDomain, Error};
use crate::http::{HttpClient, RetryConfig, RetryPolicy, TimeoutConfig};
use crate::ids::{CapsaId, PartyId};
use crate::logging::{LogCallback, Logger};
use crate::secrets::AccessToken;
use crate::services::account::{AccountService, RotateKeyOptions};
use crate::services::audit::AuditService;
use crate::services::auth::AuthService;
use crate::services::capsa::CapsaService;
use crate::services::keys::KeyService;
use crate::services::limits::{FALLBACK_MESSAGE, LimitsService};
use crate::types::{
    AuditFilters, AuditWriteAction, CapsaListFilters, CreateAuditEntry, PartyKey, PublicKeyBundle,
    SystemLimits,
};
use crate::util::on_behalf_of::OnBehalfOf;

struct Api {
    server: MockServer,
    auth: Arc<AuthService>,
    http: Arc<HttpClient>,
    logged: Arc<Mutex<Vec<String>>>,
}

async fn api() -> Api {
    let server = MockServer::start().await;
    let mut retry = RetryConfig::new();
    retry.max_retries = 0;
    let http = Arc::new(
        HttpClient::new(
            &server.uri(),
            "UA/1.0".to_owned(),
            TimeoutConfig::new(),
            RetryPolicy::from_config(&retry, &Logger::silent()),
        )
        .unwrap(),
    );
    let logged = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&logged);
    let callback: LogCallback =
        Arc::new(move |line: &str| sink.lock().unwrap().push(line.to_owned()));
    let auth = Arc::new(AuthService::new(
        Arc::clone(&http),
        None,
        None,
        Logger::new(Some(callback)),
    ));
    auth.set_token(AccessToken::new("test-token"));
    Api {
        server,
        auth,
        http,
        logged,
    }
}

fn error_body(code: &str, message: &str) -> Value {
    json!({ "error": { "code": code, "message": message } })
}

async fn reply(server: &MockServer, verb: &str, route: &str, status: u16, body: Value) {
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

async fn count(server: &MockServer) -> usize {
    server.received_requests().await.unwrap().len()
}

fn pid(text: &str) -> PartyId {
    PartyId::from(text)
}

fn cid(text: &str) -> CapsaId {
    CapsaId::from(text)
}

fn api_error(error: &Error) -> &crate::error::ApiError {
    match error {
        Error::Api(inner) => inner,
        other => panic!("expected an API error, got {other:?}"),
    }
}

// ============================ key-service.test.ts ============================

/// Real public key bundles (JSON and fingerprint), generated once: the tests' counterpart of
/// `testKeyBundle(n)` of `fixtures/key-bundles.ts`.
fn test_bundle(index: usize) -> &'static (Value, String) {
    static BUNDLES: OnceLock<Vec<(Value, String)>> = OnceLock::new();
    &BUNDLES.get_or_init(|| {
        (0..3)
            .map(|n| {
                let party = TestParty::new(&format!("party_bundle_{n}"));
                (
                    public_bundle_json(&party.bundle.public),
                    party.bundle.fingerprint.clone(),
                )
            })
            .collect()
    })[index]
}

/// A party record carrying test key bundle `index`.
fn key_json_with(id: &str, index: usize, delegate: Option<Vec<&str>>) -> Value {
    let (bundle, fingerprint) = test_bundle(index);
    let mut value = json!({ "id": id, "publicKeyBundle": bundle, "fingerprint": fingerprint });
    if let Some(list) = delegate {
        value["isDelegate"] = json!(list);
    }
    value
}

/// A party record for any id; every one carries test key bundle 0.
fn key_json(id: &str, delegate: Option<Vec<&str>>) -> Value {
    key_json_with(id, 0, delegate)
}

fn ids(count: usize) -> Vec<PartyId> {
    (0..count).map(|i| pid(&format!("party_{i}"))).collect()
}

fn sent_ids(request: &wiremock::Request) -> Vec<String> {
    serde_json::from_slice::<Value>(&request.body).unwrap()["ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn keys_should_add_a_bearer_token_when_available() {
    // key-service.test.ts:116-137 (the auth interceptor: every call carries the held token)
    let api = api().await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "parties": [] })))
        .mount(&api.server)
        .await;
    let keys = KeyService::new(Arc::clone(&api.auth));
    assert_eq!(keys.fetch_party_keys(&[pid("party_1")]).await.unwrap(), []);
}

#[tokio::test]
async fn keys_should_fetch_multiple_party_keys() {
    // key-service.test.ts:140-176
    let api = api().await;
    let parties = json!({ "parties": [key_json_with("party_1", 0, None), key_json_with("party_2", 1, None), key_json_with("party_3", 2, None)] });
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .and(body_json(
            json!({ "ids": ["party_1", "party_2", "party_3"] }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(parties))
        .mount(&api.server)
        .await;
    let keys = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&[pid("party_1"), pid("party_2"), pid("party_3")])
        .await
        .unwrap();
    assert_eq!(keys.len(), 3);
    assert_eq!(keys[0].id, "party_1");
    assert_eq!(
        keys[1].public_key_bundle,
        PublicKeyBundle::from_json(test_bundle(1).0.clone())
    );
    assert_eq!(keys[1].fingerprint, test_bundle(1).1);
    assert_eq!(keys[2].fingerprint, test_bundle(2).1);
}

#[tokio::test]
async fn keys_should_return_empty_array_when_no_parties_found() {
    // key-service.test.ts:178-190
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/party/keys",
        200,
        json!({ "parties": [] }),
    )
    .await;
    let result = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&[pid("nonexistent_1"), pid("nonexistent_2")])
        .await
        .unwrap();
    assert_eq!(result, []);
}

#[tokio::test]
async fn keys_should_include_delegates_in_response() {
    // key-service.test.ts:192-221
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/party/keys",
        200,
        json!({ "parties": [key_json_with("party_1", 0, None), key_json_with("delegate_of_party_1", 1, Some(vec!["party_1"]))] }),
    )
    .await;
    let result = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&[pid("party_1")])
        .await
        .unwrap();
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].id, "party_1");
    assert_eq!(result[1].id, "delegate_of_party_1");
    assert_eq!(
        result[1].is_delegate,
        Some(IsDelegate::ActingFor(vec![pid("party_1")]))
    );
}

#[tokio::test]
async fn keys_should_handle_large_batches_via_post() {
    // key-service.test.ts:223-247 (100 ids in one request)
    let api = api().await;
    reply(&api.server, "POST", "/api/party/keys", 200, json!({ "parties": ids(100).iter().map(|id| key_json(id.as_str(), None)).collect::<Vec<_>>() })).await;
    let result = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&ids(100))
        .await
        .unwrap();
    assert_eq!(result.len(), 100);
    let seen = api.server.received_requests().await.unwrap();
    assert_eq!(sent_ids(&seen[0]).len(), 100);
}

#[tokio::test]
async fn keys_sends_exactly_500_ids_in_one_request() {
    // key-service.test.ts:253-261
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/party/keys",
        200,
        json!({ "parties": [] }),
    )
    .await;
    KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&ids(500))
        .await
        .unwrap();
    assert_eq!(count(&api.server).await, 1);
}

#[tokio::test]
async fn keys_splits_more_than_500_ids_into_sequential_requests_and_concatenates_the_results() {
    // key-service.test.ts:263-283
    let api = api().await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(|request: &wiremock::Request| {
            let parties: Vec<Value> = sent_ids(request)
                .iter()
                .map(|id| key_json(id, None))
                .collect();
            ResponseTemplate::new(200).set_body_json(json!({ "parties": parties }))
        })
        .mount(&api.server)
        .await;
    let all = ids(1201);
    let result = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&all)
        .await
        .unwrap();
    let seen = api.server.received_requests().await.unwrap();
    let sizes: Vec<usize> = seen.iter().map(|r| sent_ids(r).len()).collect();
    assert_eq!(sizes, [500, 500, 201]);
    let flat: Vec<String> = seen.iter().flat_map(sent_ids).collect();
    assert_eq!(
        flat,
        all.iter().map(ToString::to_string).collect::<Vec<_>>()
    );
    assert_eq!(
        result.iter().map(|p| p.id.to_string()).collect::<Vec<_>>(),
        flat
    );
}

#[tokio::test]
async fn keys_drops_duplicate_ids_before_splitting() {
    // key-service.test.ts:285-293
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/party/keys",
        200,
        json!({ "parties": [] }),
    )
    .await;
    let mut all = ids(500);
    all.push(pid("party_0"));
    all.push(pid("party_1"));
    KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&all)
        .await
        .unwrap();
    assert_eq!(count(&api.server).await, 1);
}

async fn two_pages(first: Value, second: Value) -> (Api, Vec<PartyKey>) {
    let api = api().await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "parties": first })))
        .up_to_n_times(1)
        .mount(&api.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "parties": second })))
        .mount(&api.server)
        .await;
    let result = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&ids(501))
        .await
        .unwrap();
    (api, result)
}

#[tokio::test]
async fn keys_merges_a_party_returned_by_several_requests_combining_whom_it_acts_for() {
    // key-service.test.ts:295-310
    let (_api, result) = two_pages(
        json!([
            key_json("party_0", None),
            key_json("delegate_d", Some(vec!["party_0"]))
        ]),
        json!([
            key_json("party_500", None),
            key_json("delegate_d", Some(vec!["party_500"]))
        ]),
    )
    .await;
    let order: Vec<&str> = result.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(order, ["party_0", "delegate_d", "party_500"]);
    let delegate = result.iter().find(|p| p.id == "delegate_d").unwrap();
    assert_eq!(
        serde_json::to_value(&delegate.is_delegate).unwrap(),
        json!(["party_0", "party_500"])
    );
}

#[tokio::test]
async fn keys_keeps_the_first_entry_for_a_party_repeated_without_delegate_info() {
    // key-service.test.ts:312-324
    let mut other = key_json("shared", None);
    other["fingerprint"] = json!("other");
    let (_api, result) = two_pages(json!([key_json("shared", None)]), json!([other])).await;
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].fingerprint, test_bundle(0).1);
}

#[tokio::test]
async fn keys_refuse_a_boolean_delegate_flag_in_a_later_page() {
    // The server writes isDelegate only as a list of party ids (party.service.ts:91-96); a boolean is
    // not its shape and fails the whole lookup with INVALID_RESPONSE, in every SDK alike
    let mut flagged = key_json("shared", None);
    flagged["isDelegate"] = json!(true);
    let api = api().await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "parties": [key_json("shared", None)] })),
        )
        .up_to_n_times(1)
        .mount(&api.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "parties": [flagged] })))
        .mount(&api.server)
        .await;
    let error = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&ids(501))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "INVALID_RESPONSE");
    assert_eq!(error.status_code(), 0);
}

#[tokio::test]
async fn keys_propagates_a_failure_of_a_later_request() {
    // key-service.test.ts:340-351
    let api = api().await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "parties": [] })))
        .up_to_n_times(1)
        .mount(&api.server)
        .await;
    reply(
        &api.server,
        "POST",
        "/api/party/keys",
        500,
        error_body("SERVICE_UNAVAILABLE", "Service unavailable"),
    )
    .await;
    let error = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&ids(501))
        .await
        .unwrap_err();
    assert_eq!(error.message(), "Service unavailable");
}

#[tokio::test]
async fn keys_failures_pass_the_server_code_status_and_message_through() {
    // key-service.test.ts:359-370
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/party/keys",
        403,
        error_body("FORBIDDEN", "Not allowed to look up these parties"),
    )
    .await;
    let error = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&[pid("party_1")])
        .await
        .unwrap_err();
    let inner = api_error(&error);
    assert_eq!(
        (inner.code.as_str(), inner.status, inner.message.as_str()),
        ("FORBIDDEN", 403, "Not allowed to look up these parties")
    );
}

#[tokio::test]
async fn keys_failures_report_an_unreachable_api_as_network_error() {
    // key-service.test.ts:372-385 and 387-392 (a timeout is the same code)
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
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
    let auth = Arc::new(AuthService::new(http, None, None, Logger::silent()));
    let error = KeyService::new(auth)
        .fetch_party_keys(&[pid("party_1")])
        .await
        .unwrap_err();
    assert_eq!(error.code(), "NETWORK_ERROR");
    assert_eq!(error.status_code(), 0);
    assert!(error.details().unwrap()["originalError"].is_string());
}

#[tokio::test]
async fn keys_failures_report_a_200_with_a_non_object_body_as_invalid_response() {
    // key-service.test.ts:402-415 (HTML text and bytes, an empty body, JSON null, an array, a
    // number, a string; the transport always hands the SDK bytes)
    for body in ["<html>gateway</html>", "", "null", "[1]", "42", "\"key\""] {
        let api = api().await;
        Mock::given(method("POST"))
            .and(path("/api/party/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&api.server)
            .await;
        let error = KeyService::new(Arc::clone(&api.auth))
            .fetch_party_keys(&[pid("party_1")])
            .await
            .unwrap_err();
        assert_eq!(error.code(), "INVALID_RESPONSE", "{body:?}");
        assert_eq!(error.status_code(), 0);
    }
}

#[tokio::test]
async fn keys_refuse_a_body_whose_parties_is_missing_null_or_not_an_array() {
    // The server always sends `parties` as an array (party.service.ts:77-82/:91-96); anything else is
    // not its shape and fails the call with INVALID_RESPONSE, in every SDK alike
    for body in [
        json!({}),
        json!({ "parties": null }),
        json!({ "parties": "party_1" }),
    ] {
        let api = api().await;
        reply(&api.server, "POST", "/api/party/keys", 200, body.clone()).await;
        let error = KeyService::new(Arc::clone(&api.auth))
            .fetch_party_keys(&[pid("party_1")])
            .await
            .unwrap_err();
        assert_eq!(error.code(), "INVALID_RESPONSE", "{body:?}");
        assert_eq!(error.status_code(), 0, "{body:?}");
    }
}

#[tokio::test]
async fn keys_fail_the_whole_lookup_with_invalid_response_for_a_malformed_party_record() {
    // A record that is not the server's shape is never dropped silently: the same rule in every SDK
    let bundle = test_bundle(1).0.clone();
    let fingerprint = test_bundle(1).1.clone();
    for record in [
        json!("party_2"),
        json!({ "publicKeyBundle": bundle, "fingerprint": fingerprint }),
        json!({ "id": "", "publicKeyBundle": bundle, "fingerprint": fingerprint }),
        json!({ "id": "party_2", "fingerprint": fingerprint }),
        json!({ "id": "party_2", "publicKeyBundle": null, "fingerprint": fingerprint }),
        json!({ "id": "party_2", "publicKey": bundle, "fingerprint": fingerprint }),
        json!({ "id": "party_2", "publicKeyBundle": bundle }),
        json!({ "id": "party_2", "publicKeyBundle": bundle, "fingerprint": "" }),
        json!({ "id": "party_2", "publicKeyBundle": bundle, "fingerprint": 5 }),
        json!({ "id": "party_2", "publicKeyBundle": bundle, "fingerprint": fingerprint, "isDelegate": "party_1" }),
        json!({ "id": "party_2", "publicKeyBundle": bundle, "fingerprint": fingerprint, "isDelegate": ["party_1", 7] }),
    ] {
        let api = api().await;
        reply(
            &api.server,
            "POST",
            "/api/party/keys",
            200,
            json!({ "parties": [key_json("party_1", None), record] }),
        )
        .await;
        let error = KeyService::new(Arc::clone(&api.auth))
            .fetch_party_keys(&[pid("party_1"), pid("party_2")])
            .await
            .unwrap_err();
        assert_eq!(error.code(), "INVALID_RESPONSE", "{record}");
        assert_eq!(error.status_code(), 0);
        assert_eq!(
            error.message(),
            "The server returned an unexpected party keys response body."
        );
    }
}

#[tokio::test]
async fn keys_accept_the_server_shape_and_refuse_every_malformed_body_in_the_shared_vectors() {
    // The server always writes id, publicKeyBundle and fingerprint; isDelegate only as a list of
    // party ids; parties is always an array
    let vectors = &parity_vectors()["partyKeys"];
    let valid = api().await;
    reply(
        &valid.server,
        "POST",
        "/api/party/keys",
        200,
        vectors["valid"].clone(),
    )
    .await;
    let parties = KeyService::new(Arc::clone(&valid.auth))
        .fetch_party_keys(&[pid("party_1"), pid("party_2")])
        .await
        .unwrap();
    assert_eq!(parties.len(), 2);
    assert_eq!(
        parties[1].is_delegate,
        Some(IsDelegate::ActingFor(vec![pid("party_1")]))
    );

    for case in vectors["malformed"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let api = api().await;
        reply(
            &api.server,
            "POST",
            "/api/party/keys",
            200,
            case["body"].clone(),
        )
        .await;
        let error = KeyService::new(Arc::clone(&api.auth))
            .fetch_party_keys(&[pid("party_1"), pid("party_2")])
            .await
            .unwrap_err();
        assert_eq!(error.code(), "INVALID_RESPONSE", "{name}");
        assert_eq!(error.status_code(), 0, "{name}");
        assert_eq!(
            error.message(),
            vectors["message"].as_str().unwrap(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn keys_sends_no_request_for_an_empty_id_list() {
    // key-service.test.ts:430-436
    let api = api().await;
    assert_eq!(
        KeyService::new(Arc::clone(&api.auth))
            .fetch_party_keys(&[])
            .await
            .unwrap(),
        []
    );
    assert_eq!(count(&api.server).await, 0);
}

#[tokio::test]
async fn keys_return_a_public_key_bundle_of_any_json_type_untouched() {
    // key-service.test.ts (PQ1): the builder validates the bundle, the key service does not
    let api = api().await;
    let parties = json!([{ "id": "party_1", "publicKeyBundle": "not a bundle", "fingerprint": "f".repeat(64) }]);
    reply(
        &api.server,
        "POST",
        "/api/party/keys",
        200,
        json!({ "parties": parties }),
    )
    .await;
    let result = KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&[pid("party_1")])
        .await
        .unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(
        result[0].public_key_bundle,
        PublicKeyBundle::from_json(json!("not a bundle"))
    );
}

/// Mounts one fixed response body (bytes) for `POST /api/party/keys`.
async fn keys_answering(body: Vec<u8>) -> Api {
    let api = api().await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&api.server)
        .await;
    api
}

/// The party keys text of the duplicate-member tests: `party_1` with bundle 0, `party_2` with bundle 1.
fn keys_text() -> String {
    serde_json::to_string(
        &json!({ "parties": [key_json("party_1", None), key_json_with("party_2", 1, None)] }),
    )
    .unwrap()
}

async fn fetch_two(api: &Api) -> crate::error::Result<Vec<PartyKey>> {
    KeyService::new(Arc::clone(&api.auth))
        .fetch_party_keys(&[pid("party_1"), pid("party_2")])
        .await
}

#[tokio::test]
async fn keys_accept_the_same_text_without_a_duplicate() {
    // key-service.test.ts (PQ1): "accepts the same text without the duplicate"
    let api = keys_answering(keys_text().into_bytes()).await;
    let result = fetch_two(&api).await.unwrap();
    assert_eq!(
        result.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        ["party_1", "party_2"]
    );
}

#[tokio::test]
async fn keys_refuse_a_member_name_written_twice_inside_a_party_bundle_with_invalid_public_key() {
    // key-service.test.ts (PQ1): "refuses one inside a party publicKeyBundle"
    let valid = keys_text();
    let needle = "\"suite\":\"CAPSARA-PQ1\"";
    let at = valid.rfind(needle).unwrap();
    let doubled = format!(
        "{}{needle},{needle}{}",
        &valid[..at],
        &valid[at + needle.len()..]
    );
    assert_eq!(doubled.matches("\"suite\"").count(), 3);
    assert!(serde_json::from_str::<Value>(&doubled).is_ok());
    let api = keys_answering(doubled.into_bytes()).await;
    let error = fetch_two(&api).await.unwrap_err();
    assert_eq!(error.code(), "INVALID_PUBLIC_KEY");
    assert_eq!(error.status_code(), 0);
    assert_eq!(
        error.message(),
        "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle."
    );
}

#[tokio::test]
async fn keys_refuse_a_member_name_written_twice_elsewhere_with_validation_error() {
    // key-service.test.ts (PQ1): "refuses one elsewhere" (a party record, and the response)
    let valid = keys_text();
    let in_record = valid.replace(
        "\"id\":\"party_2\"",
        "\"id\":\"party_2\",\"id\":\"party_2\"",
    );
    let at_top = format!("{{\"parties\":[],{}", &valid[1..]);
    for (where_, text) in [("a party record", in_record), ("the response", at_top)] {
        assert_ne!(text, valid, "{where_}");
        assert!(serde_json::from_str::<Value>(&text).is_ok(), "{where_}");
        let api = keys_answering(text.into_bytes()).await;
        let error = fetch_two(&api).await.unwrap_err();
        assert_eq!(error.code(), "VALIDATION_ERROR", "{where_}");
        assert_eq!(error.status_code(), 0);
        assert_eq!(
            error.message(),
            "Invalid JSON: duplicate member name.",
            "{where_}"
        );
    }
}

#[tokio::test]
async fn keys_refuse_response_bytes_that_are_not_valid_utf8_as_an_unexpected_response() {
    // key-service.test.ts (PQ1): "refuses response bytes that are not valid UTF-8"
    let api = keys_answering(vec![0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]).await;
    let error = fetch_two(&api).await.unwrap_err();
    assert_eq!(error.code(), "INVALID_RESPONSE");
    assert_eq!(error.status_code(), 0);
    assert_eq!(
        error.message(),
        "The server returned an unexpected party keys response body."
    );
}

// ============================ limits-service.test.ts ============================

fn limits_service(api: &Api) -> LimitsService {
    LimitsService::new(Arc::clone(&api.http), Logger::silent())
}

fn api_limits() -> Value {
    json!({
        "maxFileSize": 100 * 1024 * 1024,
        "maxFilesPerCapsa": 200,
        "maxTotalSize": 2 * 1024 * 1024 * 1024u64,
        "maxRequestSize": 4 * 1024 * 1024 * 1024u64,
        "maxRequestFieldBytes": 1_048_576,
        "maxFilesPerRequest": 300,
        "maxExpirationDays": 365,
    })
}

#[tokio::test]
async fn limits_should_fetch_limits_from_api() {
    // limits-service.test.ts:109-123
    let api = api().await;
    reply(&api.server, "GET", "/api/limits", 200, api_limits()).await;
    let limits = limits_service(&api).get_limits().await;
    assert_eq!(limits.max_file_size, 100 * 1024 * 1024);
    assert_eq!(limits.max_files_per_capsa, 200);
    assert_eq!(limits.max_files_per_request, 300);
    let seen = api.server.received_requests().await.unwrap();
    assert_eq!(seen[0].url.path(), "/api/limits");
}

#[tokio::test]
async fn limits_should_cache_limits_after_fetching() {
    // limits-service.test.ts:125-144
    let api = api().await;
    reply(&api.server, "GET", "/api/limits", 200, api_limits()).await;
    let service = limits_service(&api);
    let first = service.get_limits().await;
    let second = service.get_limits().await;
    assert_eq!(first, second);
    assert_eq!(count(&api.server).await, 1);
}

#[tokio::test]
async fn limits_should_return_fallback_limits_on_api_error() {
    // limits-service.test.ts:146-161 (and the logged message of the fallback)
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/limits",
        500,
        error_body("SERVER_ERROR", "down"),
    )
    .await;
    let service = LimitsService::new(
        Arc::clone(&api.http),
        Logger::new(Some({
            let sink = Arc::clone(&api.logged);
            Arc::new(move |line: &str| sink.lock().unwrap().push(line.to_owned()))
        })),
    );
    assert_eq!(service.get_limits().await, SystemLimits::fallback());
    assert_eq!(*api.logged.lock().unwrap(), [FALLBACK_MESSAGE]);
}

#[tokio::test]
async fn limits_should_not_ask_the_api_again_while_the_fallback_is_held() {
    // limits-service.test.ts:163-187 (the first half: the fallback is held, so a second call
    // does not fetch; the 60 s expiry and the 7 day TTL are fixed constants with no clock seam,
    // so they are not ported)
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/limits",
        500,
        error_body("SERVER_ERROR", "down"),
    )
    .await;
    let service = limits_service(&api);
    assert_eq!(service.get_limits().await, SystemLimits::fallback());
    assert_eq!(service.get_limits().await, SystemLimits::fallback());
    assert_eq!(count(&api.server).await, 1);
}

#[tokio::test]
async fn limits_should_hold_the_fallback_for_a_body_that_is_not_an_object() {
    // limits-service.test.ts:189-216 (it.each: unusable bodies fall back as a whole)
    for body in ["not json", "null", "[1]", "7"] {
        let api = api().await;
        Mock::given(method("GET"))
            .and(path("/api/limits"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&api.server)
            .await;
        let service = limits_service(&api);
        assert_eq!(
            service.get_limits().await,
            SystemLimits::fallback(),
            "{body}"
        );
        assert_eq!(service.get_limits().await, SystemLimits::fallback());
        assert_eq!(count(&api.server).await, 1, "{body}");
    }
}

#[tokio::test]
async fn limits_should_not_let_callers_mutate_the_cached_fallback() {
    // limits-service.test.ts:218-226 (SystemLimits is Copy: a changed copy leaves the cache alone)
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/limits",
        500,
        error_body("X", "down"),
    )
    .await;
    let service = limits_service(&api);
    let mut fallback = service.get_limits().await;
    fallback.max_file_size = 0;
    assert_eq!(fallback.max_file_size, 0);
    assert_eq!(service.get_limits().await.max_file_size, 50 * 1024 * 1024);
}

// ============================ capsa-service.test.ts ============================

/// A capsa response of the shape the server sends (`createSampleCapsa` of the TS test). Nothing
/// is signed: the service does not verify, and the client tests use real capsas.
fn capsa_body(id: &str) -> Value {
    json!({
        "id": id, "creator": "party_creator",
        "creatorSigningKeys": {
            "suite": "CAPSARA-PQ1",
            "mlDsa87PublicKey": "AAAA",
            "ecdsaP384PublicKey": "AAAA",
            "encryptionKeysHash": "e".repeat(64)
        },
        "status": "active",
        "createdAt": "2024-01-15T10:30:00Z", "updatedAt": "2024-01-15T10:30:00Z",
        "version": "3.0.0", "suite": "CAPSARA-PQ1", "keyCommitment": "c".repeat(64),
        "keychain": {
            "keys": [{
                "party": "party_recipient", "encryptedKey": "encrypted-master-key-for-recipient",
                "kemCiphertext": "kem-ciphertext-for-recipient", "iv": "iv", "salt": "salt",
                "fingerprint": "fp", "permissions": ["read"]
            }],
            "digests": ["d".repeat(64)]
        },
        "files": [],
        "signatures": [
            { "algorithm": "ML-DSA-87", "signature": "s1" },
            { "algorithm": "ECDSA-P384-SHA384", "signature": "s2" }
        ],
        "accessControl": { "expiresAt": "2025-01-15T10:30:00Z" },
        "totalSize": 0
    })
}

#[tokio::test]
async fn capsa_should_fetch_capsa_by_id() {
    // capsa-service.test.ts:79-87
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA",
        200,
        capsa_body("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
    )
    .await;
    let capsa = CapsaService::new(Arc::clone(&api.auth))
        .get_capsa(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .await
        .unwrap();
    assert_eq!(capsa.id, "capsa_AAAAAAAAAAAAAAAAAAAAAA");
    assert_eq!(capsa.version, "3.0.0");
    assert_eq!(capsa.keychain.digests, Some(vec!["d".repeat(64)]));
    assert_eq!(capsa.signatures.len(), 2);
}

#[tokio::test]
async fn capsa_get_should_not_verify_it_returns_what_the_server_sent() {
    // capsa-service.test.ts:120-126
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA",
        200,
        capsa_body("capsa_BBBBBBBBBBBBBBBBBBBBBB"),
    )
    .await;
    let capsa = CapsaService::new(Arc::clone(&api.auth))
        .get_capsa(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .await
        .unwrap();
    assert_eq!(capsa.id, "capsa_BBBBBBBBBBBBBBBBBBBBBB");
}

#[tokio::test]
async fn capsa_should_expose_404_envelope_not_found_verbatim() {
    // capsa-service.test.ts:89-98
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas/capsa_FFFFFFFFFFFFFFFFFFFFFF",
        404,
        error_body("ENVELOPE_NOT_FOUND", "Envelope not found"),
    )
    .await;
    let error = CapsaService::new(Arc::clone(&api.auth))
        .get_capsa(&cid("capsa_FFFFFFFFFFFFFFFFFFFFFF"))
        .await
        .unwrap_err();
    let inner = api_error(&error);
    assert_eq!(
        (inner.code.as_str(), inner.status, inner.domain),
        ("ENVELOPE_NOT_FOUND", 404, ApiDomain::Capsa)
    );
}

#[tokio::test]
async fn capsa_should_surface_410_envelope_expired_and_deleted_with_their_details() {
    // capsa-service.test.ts:100-119
    for (code, id) in [
        ("ENVELOPE_EXPIRED", "capsa_CCCCCCCCCCCCCCCCCCCCCC"),
        ("ENVELOPE_DELETED", "capsa_DDDDDDDDDDDDDDDDDDDDDD"),
    ] {
        let api = api().await;
        let details = json!({ "status": "expired", "expiredAt": "2026-01-01T00:00:00.000Z" });
        let body = json!({ "error": { "code": code, "message": "gone", "details": details } });
        reply(&api.server, "GET", &format!("/api/capsas/{id}"), 410, body).await;
        let error = CapsaService::new(Arc::clone(&api.auth))
            .get_capsa(&cid(id))
            .await
            .unwrap_err();
        let inner = api_error(&error);
        assert_eq!((inner.code.as_str(), inner.status), (code, 410));
        assert_eq!(inner.details, Some(details));
    }
}

#[tokio::test]
async fn capsa_should_expose_retry_after_on_429() {
    // capsa-service.test.ts:121-127 (retries are off in this fixture, so the 429 comes back)
    let api = api().await;
    let body =
        json!({ "error": { "code": "TOO_MANY_FAILURES", "message": "slow", "retryAfter": 30 } });
    reply(
        &api.server,
        "GET",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA",
        429,
        body,
    )
    .await;
    let error = CapsaService::new(Arc::clone(&api.auth))
        .get_capsa(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "TOO_MANY_FAILURES");
    assert_eq!(error.retry_after(), Some(30.0));
}

#[tokio::test]
async fn capsa_should_report_a_2xx_body_that_is_not_a_capsa_as_invalid_response() {
    // capsa-service.test.ts:182-203 (it.each of unusable bodies; the transport always hands the
    // SDK bytes, so the "already parsed" and "not bytes" rows have no Rust counterpart)
    for body in [
        "<html>x</html>",
        "",
        "null",
        "[1]",
        "42",
        "1",
        "\"capsa_AAAAAAAAAAAAAAAAAAAAAA\"",
    ] {
        let api = api().await;
        Mock::given(method("GET"))
            .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&api.server)
            .await;
        let error = CapsaService::new(Arc::clone(&api.auth))
            .get_capsa(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "INVALID_RESPONSE", "{body:?}");
        assert_eq!(error.status_code(), 0);
        assert_eq!(
            error.details(),
            Some(&json!({ "capsaId": "capsa_AAAAAAAAAAAAAAAAAAAAAA" }))
        );
    }
}

/// Fetches `body` as the response of `GET /api/capsas/{CID}`.
async fn get_capsa_answering(body: Vec<u8>) -> crate::error::Result<crate::types::Capsa> {
    let api = api().await;
    Mock::given(method("GET"))
        .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&api.server)
        .await;
    CapsaService::new(Arc::clone(&api.auth))
        .get_capsa(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .await
}

#[tokio::test]
async fn capsa_refuses_a_member_name_written_twice_in_the_capsa_text() {
    // capsa-service.test.ts:205-263: the fixture differs from the valid text only by a
    // duplicate that serde_json would silently resolve
    let valid = capsa_body("capsa_AAAAAAAAAAAAAAAAAAAAAA").to_string();
    let suite = "\"suite\":\"CAPSARA-PQ1\"";
    let cases: Vec<(&str, String, &str, &str)> = vec![
        (
            "the capsa itself",
            format!("{{\"id\":\"capsa_EEEEEEEEEEEEEEEEEEEEEE\",{}", &valid[1..]),
            "VALIDATION_ERROR",
            "Invalid JSON: duplicate member name.",
        ),
        (
            "a keychain entry",
            valid.replace(
                "\"party\":\"party_recipient\"",
                "\"party\":\"party_recipient\",\"party\":\"party_other\"",
            ),
            "VALIDATION_ERROR",
            "Invalid JSON: duplicate member name.",
        ),
        (
            "accessControl",
            valid.replace(
                "\"accessControl\":{",
                "\"accessControl\":{\"expiresAt\":\"2099-01-01T00:00:00Z\",",
            ),
            "VALIDATION_ERROR",
            "Invalid JSON: duplicate member name.",
        ),
        (
            "creatorSigningKeys",
            valid.replacen(suite, &format!("{suite},{suite}"), 1),
            "INVALID_PUBLIC_KEY",
            "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle.",
        ),
        (
            "a signatures element",
            valid.replace(
                "\"algorithm\":\"ML-DSA-87\"",
                "\"algorithm\":\"ML-DSA-87\",\"algorithm\":\"ECDSA-P384-SHA384\"",
            ),
            "INVALID_SIGNATURE_SET",
            "Signatures are invalid: exactly one ML-DSA-87 and one ECDSA-P384-SHA384 signature are required.",
        ),
    ];
    for (where_, text, code, message) in cases {
        assert_ne!(text, valid, "{where_}");
        assert!(serde_json::from_str::<Value>(&text).is_ok(), "{where_}");
        let error = get_capsa_answering(text.into_bytes()).await.unwrap_err();
        assert_eq!(error.code(), code, "{where_}");
        assert_eq!(error.status_code(), 0, "{where_}");
        assert_eq!(error.message(), message, "{where_}");
        assert_eq!(
            error.details(),
            Some(&json!({ "capsaId": "capsa_AAAAAAAAAAAAAAAAAAAAAA" })),
            "{where_}"
        );
    }
}

#[tokio::test]
async fn capsa_refuses_an_unpaired_surrogate_and_bytes_that_are_not_utf8_with_validation_error() {
    // capsa-service.test.ts:273-292
    let valid = capsa_body("capsa_AAAAAAAAAAAAAAAAAAAAAA").to_string();
    let text = valid.replace("\"status\":\"active\"", "\"status\":\"\\ud800\"");
    assert_ne!(text, valid);
    let error = get_capsa_answering(text.into_bytes()).await.unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("VALIDATION_ERROR", 0));
    assert_eq!(
        error.message(),
        "Invalid JSON: text is not well-formed Unicode."
    );

    let mut bytes = b"{\"id\":\"".to_vec();
    bytes.extend_from_slice(&[0xff, 0xfe]);
    bytes.extend_from_slice(b"\"}");
    let error = get_capsa_answering(bytes).await.unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("VALIDATION_ERROR", 0));
    assert_eq!(
        error.message(),
        "Invalid JSON: text is not well-formed Unicode."
    );
    assert_eq!(
        error.details(),
        Some(&json!({ "capsaId": "capsa_AAAAAAAAAAAAAAAAAAAAAA" }))
    );
}

/// Ids that are not capsa ids (`a capsa ID that is not one` of the TS test).
const BAD_CAPSA_IDS: [&str; 10] = [
    "capsa_123",
    "capsa_AAAAAAAAAAAAAAAAAAAAAAA",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "capsa_AAAAAAAAAAAAAAAAAAAA/x",
    "../account/key",
    "capsa_AAAAAAAAAAAAAAAAAAAA?x",
    "capsa_AAAAAAAAAAAAAAAAAAAA#x",
    "capsa_AAAAAAAAAAAAAAAAAAAAAA\n",
    "",
    "capsa_AAAAAAAAAAAAAAAAAAAAA ",
];

#[tokio::test]
async fn capsa_ids_that_are_not_capsa_ids_are_refused_before_any_request() {
    // capsa-service.test.ts:665-698 (getCapsa, deleteCapsa; the audit calls share the check)
    let api = api().await;
    let service = CapsaService::new(Arc::clone(&api.auth));
    for id in BAD_CAPSA_IDS {
        let error = service.get_capsa(&cid(id)).await.unwrap_err();
        assert_eq!(
            (error.code(), error.status_code()),
            ("VALIDATION_ERROR", 0),
            "{id:?}"
        );
        assert_eq!(
            error.message(),
            crate::util::ids::INVALID_CAPSA_ID_MESSAGE,
            "{id:?}"
        );
        let error = service.delete_capsa(&cid(id)).await.unwrap_err();
        assert_eq!(error.code(), "VALIDATION_ERROR", "{id:?}");
        let error = AuditService::new(Arc::clone(&api.auth))
            .get_audit_entries(&cid(id), &AuditFilters::new())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "VALIDATION_ERROR", "{id:?}");
    }
    assert_eq!(count(&api.server).await, 0);
}

#[tokio::test]
async fn capsa_passes_the_raw_status_through_on_a_capsa_and_on_list_items() {
    // capsa-service.test.ts:144-160
    let api = api().await;
    let mut body = capsa_body("capsa_AAAAAAAAAAAAAAAAAAAAAA");
    body["status"] = json!("archived");
    reply(
        &api.server,
        "GET",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA",
        200,
        body,
    )
    .await;
    let service = CapsaService::new(Arc::clone(&api.auth));
    assert_eq!(
        service
            .get_capsa(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
            .await
            .unwrap()
            .status
            .as_deref(),
        Some("archived")
    );
    reply(
        &api.server,
        "GET",
        "/api/capsas",
        200,
        json!({
            "capsas": [
                { "id": "a", "createdAt": "t", "creator": "p", "status": "soft_deleted" },
                { "id": "b", "createdAt": "t", "creator": "p", "status": "archived" },
                { "id": "c", "createdAt": "t", "creator": "p" }
            ],
            "pagination": { "limit": 20, "hasMore": false }
        }),
    )
    .await;
    let list = service.list_capsas(&CapsaListFilters::new()).await.unwrap();
    let statuses: Vec<Option<&str>> = list.capsas.iter().map(|c| c.status.as_deref()).collect();
    assert_eq!(statuses, [Some("soft_deleted"), Some("archived"), None]);
}

#[tokio::test]
async fn capsa_should_list_capsas_without_filters() {
    // capsa-service.test.ts:234-246
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas",
        200,
        json!({
            "capsas": [
                { "id": "capsa_1", "createdAt": "t", "creator": "p" },
                { "id": "capsa_2", "createdAt": "t", "creator": "p" }
            ],
            "pagination": { "limit": 20, "hasMore": false }
        }),
    )
    .await;
    let result = CapsaService::new(Arc::clone(&api.auth))
        .list_capsas(&CapsaListFilters::new())
        .await
        .unwrap();
    assert_eq!(result.capsas.len(), 2);
    assert!(!result.pagination.has_more);
    let seen = api.server.received_requests().await.unwrap();
    assert_eq!(seen[0].url.query(), None);
}

#[tokio::test]
async fn capsa_list_fails_the_whole_call_with_invalid_response_for_a_body_or_item_not_the_server_shape()
 {
    // Nothing is dropped or defaulted silently: the same rule in every SDK
    let good = json!({ "id": "capsa_1", "createdAt": "t", "creator": "p" });
    let bodies = [
        json!(null),
        json!([1]),
        json!({ "pagination": { "limit": 5 } }),
        json!({ "capsas": "capsa_1" }),
        json!({ "capsas": [good, "capsa_2"] }),
        json!({ "capsas": [good, { "createdAt": "t", "creator": "p" }] }),
        json!({ "capsas": [good, { "id": "", "createdAt": "t", "creator": "p" }] }),
        json!({ "capsas": [good, { "id": "capsa_2", "creator": "p" }] }),
        json!({ "capsas": [good, { "id": "capsa_2", "createdAt": "t" }] }),
        json!({ "capsas": [good, { "id": "capsa_2", "createdAt": "t", "creator": "p", "status": 1 }] }),
        json!({ "capsas": [good, { "id": "capsa_2", "createdAt": "t", "creator": "p", "expiresAt": 5 }] }),
        json!({ "capsas": [], "pagination": [] }),
        json!({ "capsas": [], "pagination": { "limit": "20" } }),
        json!({ "capsas": [], "pagination": { "hasMore": "yes" } }),
    ];
    for body in bodies {
        let api = api().await;
        reply(&api.server, "GET", "/api/capsas", 200, body.clone()).await;
        let error = CapsaService::new(Arc::clone(&api.auth))
            .list_capsas(&CapsaListFilters::new())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "INVALID_RESPONSE", "{body}");
        assert_eq!(error.status_code(), 0);
        assert_eq!(
            error.message(),
            "The server returned an unexpected capsa list response body."
        );
    }
}

#[tokio::test]
async fn capsa_list_accepts_a_null_status_and_a_missing_pagination() {
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas",
        200,
        json!({ "capsas": [{ "id": "capsa_1", "createdAt": "t", "creator": "p", "status": null }] }),
    )
    .await;
    let result = CapsaService::new(Arc::clone(&api.auth))
        .list_capsas(&CapsaListFilters::new())
        .await
        .unwrap();
    assert_eq!(result.capsas.len(), 1);
    assert_eq!(result.capsas[0].status, None);
    assert!(!result.pagination.has_more);
}

#[tokio::test]
async fn capsa_list_applies_the_one_pagination_rule_to_the_shared_vectors() {
    // A missing or null pagination, or a null field inside it, counts as absent (defaults, the
    // caller's limit kept); a limit that is not a non-negative integer, or a field of the wrong
    // type, is INVALID_RESPONSE
    let vectors = &parity_vectors()["listPagination"];
    let caller_limit = u32::try_from(vectors["callerLimit"].as_u64().unwrap()).unwrap();
    for case in vectors["accepted"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let api = api().await;
        reply(&api.server, "GET", "/api/capsas", 200, case["body"].clone()).await;
        let mut filters = CapsaListFilters::new();
        filters.limit = Some(caller_limit);
        let result = CapsaService::new(Arc::clone(&api.auth))
            .list_capsas(&filters)
            .await
            .unwrap();
        assert_eq!(
            u64::from(result.pagination.limit),
            case["limit"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            result.pagination.has_more,
            case["hasMore"].as_bool().unwrap(),
            "{name}"
        );
        assert_eq!(
            result.pagination.next_cursor.as_deref(),
            case["nextCursor"].as_str(),
            "{name}"
        );
        assert_eq!(
            result.pagination.prev_cursor.as_deref(),
            case["prevCursor"].as_str(),
            "{name}"
        );
    }
    for case in vectors["rejected"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let api = api().await;
        reply(&api.server, "GET", "/api/capsas", 200, case["body"].clone()).await;
        let error = CapsaService::new(Arc::clone(&api.auth))
            .list_capsas(&CapsaListFilters::new())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "INVALID_RESPONSE", "{name}");
        assert_eq!(error.status_code(), 0, "{name}");
        assert_eq!(
            error.message(),
            vectors["message"].as_str().unwrap(),
            "{name}"
        );
    }
}

#[tokio::test]
async fn capsa_list_refuses_a_date_filter_that_is_not_rfc_3339_before_any_request() {
    // The same rule and vectors as a capsa's expiration; VALIDATION_ERROR, status 0, no request
    let dates = &parity_vectors()["dates"];
    let rule = dates["rule"].as_str().unwrap();
    let api = api().await;
    let service = CapsaService::new(Arc::clone(&api.auth));
    for name in ["startDate", "endDate", "expiringBefore"] {
        for case in dates["rejected"].as_array().unwrap() {
            let text = case.as_str().unwrap();
            let mut filters = CapsaListFilters::new();
            match name {
                "startDate" => filters.start_date = Some(text.to_owned()),
                "endDate" => filters.end_date = Some(text.to_owned()),
                _ => filters.expiring_before = Some(text.to_owned()),
            }
            let error = service.list_capsas(&filters).await.unwrap_err();
            assert_eq!(error.code(), "VALIDATION_ERROR", "{name} {text:?}");
            assert_eq!(error.status_code(), 0, "{name} {text:?}");
            assert_eq!(
                error.message(),
                format!("Invalid {name}: {text}. {rule}"),
                "{name} {text:?}"
            );
        }
    }
    assert!(api.server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn capsa_should_pass_filters_including_soft_deleted_status() {
    // capsa-service.test.ts:248-254
    let api = api().await;
    Mock::given(method("GET"))
        .and(path("/api/capsas"))
        .and(query_param("status", "soft_deleted"))
        .and(query_param("limit", "10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "capsas": [], "pagination": { "limit": 10, "hasMore": false } }),
        ))
        .mount(&api.server)
        .await;
    let mut filters = CapsaListFilters::new();
    filters.status = Some("soft_deleted".to_owned());
    filters.limit = Some(10);
    assert_eq!(
        CapsaService::new(Arc::clone(&api.auth))
            .list_capsas(&filters)
            .await
            .unwrap()
            .capsas,
        []
    );
}

#[tokio::test]
async fn capsa_should_return_cursors() {
    // capsa-service.test.ts:256-264
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas",
        200,
        json!({
            "capsas": [{ "id": "a", "createdAt": "t", "creator": "p" }],
            "pagination": { "limit": 1, "hasMore": true, "nextCursor": "n", "prevCursor": "p" }
        }),
    )
    .await;
    let page = CapsaService::new(Arc::clone(&api.auth))
        .list_capsas(&CapsaListFilters::new())
        .await
        .unwrap()
        .pagination;
    assert_eq!(
        (
            page.limit,
            page.has_more,
            page.next_cursor.as_deref(),
            page.prev_cursor.as_deref()
        ),
        (1, true, Some("n"), Some("p"))
    );
}

#[tokio::test]
async fn capsa_should_default_the_limit_when_neither_response_nor_filters_give_one() {
    // capsa-service.test.ts (a body with an empty page and no pagination keeps the caller's limit,
    // or 20 when none was given; a null body is INVALID_RESPONSE, see the shape test above)
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas",
        200,
        json!({ "capsas": [] }),
    )
    .await;
    let mut filters = CapsaListFilters::new();
    filters.limit = Some(5);
    let result = CapsaService::new(Arc::clone(&api.auth))
        .list_capsas(&filters)
        .await
        .unwrap();
    assert_eq!(result.capsas, []);
    assert_eq!(
        (result.pagination.limit, result.pagination.has_more),
        (5, false)
    );
    let default = CapsaService::new(Arc::clone(&api.auth))
        .list_capsas(&CapsaListFilters::new())
        .await
        .unwrap();
    assert_eq!(default.pagination.limit, 20);
}

#[tokio::test]
async fn capsa_should_expose_validation_error_array_details() {
    // capsa-service.test.ts:282-288
    let api = api().await;
    let issues = json!([{ "path": "limit", "message": "Too big" }]);
    reply(
        &api.server,
        "GET",
        "/api/capsas",
        400,
        json!({ "error": { "code": "VALIDATION_ERROR", "message": "Invalid", "details": issues } }),
    )
    .await;
    let mut filters = CapsaListFilters::new();
    filters.limit = Some(5000);
    let error = CapsaService::new(Arc::clone(&api.auth))
        .list_capsas(&filters)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "VALIDATION_ERROR");
    assert_eq!(error.details(), Some(&issues));
}

#[tokio::test]
async fn capsa_should_delete_capsa_by_id() {
    // capsa-service.test.ts:291-297
    let api = api().await;
    reply(
        &api.server,
        "DELETE",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA",
        200,
        json!({}),
    )
    .await;
    CapsaService::new(Arc::clone(&api.auth))
        .delete_capsa(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .await
        .unwrap();
    let seen = api.server.received_requests().await.unwrap();
    assert_eq!(seen[0].method.as_str(), "DELETE");
}

#[tokio::test]
async fn capsa_should_expose_permission_denied_verbatim() {
    // capsa-service.test.ts:299-303
    let api = api().await;
    reply(
        &api.server,
        "DELETE",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA",
        403,
        error_body("PERMISSION_DENIED", "no"),
    )
    .await;
    let error = CapsaService::new(Arc::clone(&api.auth))
        .delete_capsa(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .await
        .unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("PERMISSION_DENIED", 403)
    );
}

#[tokio::test]
async fn capsa_should_tolerate_a_non_json_error_body() {
    // capsa-service.test.ts:305-309
    let api = api().await;
    Mock::given(method("DELETE"))
        .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .respond_with(ResponseTemplate::new(502).set_body_string("<html>"))
        .mount(&api.server)
        .await;
    let error = CapsaService::new(Arc::clone(&api.auth))
        .delete_capsa(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "HTTP_502");
    assert_eq!(error.message(), "Bad Gateway");
}

// ============================ audit-service.test.ts ============================

fn audit_entry(action: &str) -> Value {
    json!({ "timestamp": "2024-01-01T00:00:00Z", "party": "party_1", "action": action })
}

#[tokio::test]
async fn audit_returns_none_for_pagination_fields_the_server_omits_or_nulls() {
    // audit-service.test.ts:63-69, 71-83 (no invented defaults)
    for pagination in [json!({ "page": 2, "limit": null }), json!({}), json!(null)] {
        let api = api().await;
        reply(
            &api.server,
            "GET",
            "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit",
            200,
            json!({ "auditEntries": [], "pagination": pagination }),
        )
        .await;
        let result = AuditService::new(Arc::clone(&api.auth))
            .get_audit_entries(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"), &AuditFilters::new())
            .await
            .unwrap();
        assert!(
            result.pagination.limit.is_none()
                && result.pagination.total.is_none()
                && result.pagination.total_pages.is_none()
        );
        assert_eq!(result.audit_entries, []);
    }
}

#[tokio::test]
async fn audit_keeps_zero_values_as_sent() {
    // audit-service.test.ts:85-93 (the extra `cursor` field of a pagination object is ignored)
    let api = api().await;
    reply(&api.server, "GET", "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit", 200, json!({ "auditEntries": [], "pagination": { "page": 0, "limit": 0, "total": 0, "totalPages": 0, "cursor": "x" } })).await;
    let page = AuditService::new(Arc::clone(&api.auth))
        .get_audit_entries(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"), &AuditFilters::new())
        .await
        .unwrap()
        .pagination;
    assert_eq!(
        (page.page, page.limit, page.total, page.total_pages),
        (Some(0), Some(0), Some(0), Some(0))
    );
}

#[tokio::test]
async fn audit_reports_a_non_object_2xx_body_as_invalid_response() {
    // audit-service.test.ts:95-99 (TS returns the body as is; Rust reports INVALID_RESPONSE)
    let api = api().await;
    Mock::given(method("GET"))
        .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
        .mount(&api.server)
        .await;
    let error = AuditService::new(Arc::clone(&api.auth))
        .get_audit_entries(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"), &AuditFilters::new())
        .await
        .unwrap_err();
    assert_eq!(error.code(), "INVALID_RESPONSE");
}

#[tokio::test]
async fn audit_should_fetch_audit_entries_without_filters() {
    // audit-service.test.ts:101-126
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit",
        200,
        json!({
            "auditEntries": [audit_entry("created"), audit_entry("accessed")],
            "pagination": { "page": 1, "limit": 100, "total": 2, "totalPages": 1 }
        }),
    )
    .await;
    let result = AuditService::new(Arc::clone(&api.auth))
        .get_audit_entries(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"), &AuditFilters::new())
        .await
        .unwrap();
    assert_eq!(result.audit_entries.len(), 2);
    assert_eq!(result.audit_entries[1].action, "accessed");
    assert_eq!(
        api.server.received_requests().await.unwrap()[0].url.query(),
        None
    );
}

#[tokio::test]
async fn audit_should_fetch_audit_entries_with_filters_and_page_params() {
    // audit-service.test.ts:128-175
    let api = api().await;
    Mock::given(method("GET")).and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit"))
        .and(query_param("action", "accessed")).and(query_param("party", "party_xyz"))
        .and(query_param("page", "2")).and(query_param("limit", "50"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "auditEntries": [audit_entry("accessed")], "pagination": { "page": 2, "limit": 50, "total": 1, "totalPages": 1 } })))
        .mount(&api.server).await;
    let mut filters = AuditFilters::new();
    filters.action = Some("accessed".to_owned());
    filters.party = Some(pid("party_xyz"));
    filters.page = Some(2);
    filters.limit = Some(50);
    let result = AuditService::new(Arc::clone(&api.auth))
        .get_audit_entries(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"), &filters)
        .await
        .unwrap();
    assert_eq!(result.audit_entries.len(), 1);
}

#[tokio::test]
async fn audit_should_return_page_based_pagination_from_the_api_response() {
    // audit-service.test.ts:177-195
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit",
        200,
        json!({
            "auditEntries": [audit_entry("a"), audit_entry("b")],
            "pagination": { "page": 2, "limit": 2, "total": 5, "totalPages": 3 }
        }),
    )
    .await;
    let result = AuditService::new(Arc::clone(&api.auth))
        .get_audit_entries(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"), &AuditFilters::new())
        .await
        .unwrap();
    assert_eq!(result.audit_entries.len(), 2);
    let page = result.pagination;
    assert_eq!(
        (page.page, page.limit, page.total, page.total_pages),
        (Some(2), Some(2), Some(5), Some(3))
    );
}

#[tokio::test]
async fn audit_should_return_empty_pagination_when_there_are_no_entries() {
    // audit-service.test.ts:197-209
    let api = api().await;
    reply(&api.server, "GET", "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit", 200, json!({ "auditEntries": [], "pagination": { "page": 1, "limit": 100, "total": 0, "totalPages": 0 } })).await;
    let result = AuditService::new(Arc::clone(&api.auth))
        .get_audit_entries(&cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"), &AuditFilters::new())
        .await
        .unwrap();
    assert_eq!(result.audit_entries, []);
    assert_eq!(result.pagination.total, Some(0));
}

#[tokio::test]
async fn audit_should_fail_on_api_error() {
    // audit-service.test.ts:211-229
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/capsas/capsa_ZZZZZZZZZZZZZZZZZZZZZZ/audit",
        404,
        error_body("NOT_FOUND", "no"),
    )
    .await;
    let error = AuditService::new(Arc::clone(&api.auth))
        .get_audit_entries(&cid("capsa_ZZZZZZZZZZZZZZZZZZZZZZ"), &AuditFilters::new())
        .await
        .unwrap_err();
    assert_eq!(api_error(&error).domain, ApiDomain::Audit);
}

#[tokio::test]
async fn audit_should_create_audit_entries_for_processed_and_log_actions() {
    // audit-service.test.ts:233-289
    let api = api().await;
    Mock::given(method("POST"))
        .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit"))
        .and(body_json(json!({ "action": "processed" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .mount(&api.server)
        .await;
    let mut details = serde_json::Map::new();
    details.insert("system".to_owned(), json!("AMS"));
    Mock::given(method("POST"))
        .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit"))
        .and(body_json(
            json!({ "action": "log", "details": { "system": "AMS" } }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .mount(&api.server)
        .await;
    let service = AuditService::new(Arc::clone(&api.auth));
    assert!(
        service
            .create_audit_entry(
                &cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
                &CreateAuditEntry::new(AuditWriteAction::Processed)
            )
            .await
            .unwrap()
            .success
    );
    assert!(
        service
            .create_audit_entry(
                &cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
                &CreateAuditEntry::with_details(AuditWriteAction::Log, details)
            )
            .await
            .unwrap()
            .success
    );
}

#[tokio::test]
async fn audit_should_throw_error_for_log_action_without_or_with_empty_details() {
    // audit-service.test.ts:291-308
    let api = api().await;
    let service = AuditService::new(Arc::clone(&api.auth));
    let none = service
        .create_audit_entry(
            &cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
            &CreateAuditEntry::new(AuditWriteAction::Log),
        )
        .await
        .unwrap_err();
    assert_eq!(none.code(), "MISSING_DETAILS");
    let empty = service
        .create_audit_entry(
            &cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
            &CreateAuditEntry::with_details(AuditWriteAction::Log, serde_json::Map::new()),
        )
        .await
        .unwrap_err();
    assert_eq!(empty.code(), "MISSING_DETAILS");
    assert_eq!(count(&api.server).await, 0);
}

#[tokio::test]
async fn audit_should_fail_creating_an_entry_on_api_error() {
    // audit-service.test.ts:310-326
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit",
        403,
        error_body("FORBIDDEN", "no"),
    )
    .await;
    let error = AuditService::new(Arc::clone(&api.auth))
        .create_audit_entry(
            &cid("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
            &CreateAuditEntry::new(AuditWriteAction::Processed),
        )
        .await
        .unwrap_err();
    assert_eq!(api_error(&error).domain, ApiDomain::Audit);
}

// ============================ onBehalfOf on the requests ============================

#[tokio::test]
async fn on_behalf_of_audit_entries_send_a_list_or_the_all_flag_and_refuse_a_bad_value_first() {
    let api = api().await;
    Mock::given(method("POST"))
        .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit"))
        .and(body_json(
            json!({ "action": "processed", "onBehalfOfAll": true }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .mount(&api.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit"))
        .and(body_json(
            json!({ "action": "processed", "onBehalfOf": ["party_a"] }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .mount(&api.server)
        .await;
    let service = AuditService::new(Arc::clone(&api.auth));
    let id = cid("capsa_AAAAAAAAAAAAAAAAAAAAAA");
    let all = CreateAuditEntry::new(AuditWriteAction::Processed).on_behalf_of(OnBehalfOf::All);
    assert!(service.create_audit_entry(&id, &all).await.unwrap().success);
    let listed = CreateAuditEntry::new(AuditWriteAction::Processed)
        .on_behalf_of(OnBehalfOf::parties(["party_a"]));
    assert!(
        service
            .create_audit_entry(&id, &listed)
            .await
            .unwrap()
            .success
    );
    let empty = CreateAuditEntry::new(AuditWriteAction::Processed)
        .on_behalf_of(OnBehalfOf::Parties(Vec::new()));
    let error = service.create_audit_entry(&id, &empty).await.unwrap_err();
    assert_eq!(error.code(), "VALIDATION_ERROR");
    assert_eq!(count(&api.server).await, 2);
}

#[tokio::test]
async fn on_behalf_of_a_capsa_fetch_repeats_the_query_and_reads_the_stated_member() {
    let api = api().await;
    let mut stated = capsa_body("capsa_AAAAAAAAAAAAAAAAAAAAAA");
    stated["onBehalfOf"] = json!(["party_a", "party_b"]);
    Mock::given(method("GET"))
        .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .and(query_param("onBehalfOf", "party_a"))
        .respond_with(ResponseTemplate::new(200).set_body_json(stated))
        .mount(&api.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(capsa_body("capsa_AAAAAAAAAAAAAAAAAAAAAA")),
        )
        .mount(&api.server)
        .await;
    let service = CapsaService::new(Arc::clone(&api.auth));
    let id = cid("capsa_AAAAAAAAAAAAAAAAAAAAAA");
    let listed = OnBehalfOf::parties(["party_a", "party_b"]);
    let (taken, recorded) = service.fetch_capsa_value(&id, Some(&listed)).await.unwrap();
    assert_eq!(
        recorded,
        Some(vec![PartyId::from("party_a"), PartyId::from("party_b")])
    );
    assert!(taken.get("onBehalfOf").is_none());
    assert_eq!(taken, capsa_body("capsa_AAAAAAAAAAAAAAAAAAAAAA"));
    let requests = api.server.received_requests().await.unwrap();
    let query = requests[0].url.query().unwrap_or_default().to_owned();
    assert_eq!(query, "onBehalfOf=party_a&onBehalfOf=party_b");
    // Not given: no query, and no member means nothing recorded
    let (_, none) = service.fetch_capsa_value(&id, None).await.unwrap();
    assert_eq!(none, None);
    let requests = api.server.received_requests().await.unwrap();
    assert_eq!(requests[1].url.query(), None);
    // A bad value is refused before any request
    let error = service
        .fetch_capsa_value(&id, Some(&OnBehalfOf::parties(["bad id"])))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "VALIDATION_ERROR");
    assert_eq!(count(&api.server).await, 2);
}

// ============================ account-service.test.ts ============================

/// The key response the server sends for test key bundle `index`.
fn key_response(index: usize) -> Value {
    let (bundle, fingerprint) = test_bundle(index);
    json!({ "publicKeyBundle": bundle, "publicKeyFingerprint": fingerprint })
}

#[tokio::test]
async fn account_should_fetch_current_public_key() {
    // account-service.test.ts:185-206
    let api = api().await;
    reply(&api.server, "GET", "/api/account/key", 200, key_response(0)).await;
    let info = AccountService::new(Arc::clone(&api.auth))
        .get_current_public_key()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(info.key_fingerprint, test_bundle(0).1);
    assert_eq!(info.created_at, "");
    assert!(info.is_active);
    assert_eq!(
        info.public_key_bundle,
        PublicKeyBundle::from_json(test_bundle(0).0.clone())
    );
}

#[tokio::test]
async fn account_should_return_none_when_api_returns_a_null_public_key_bundle() {
    // account-service.test.ts:224-236 and the "returns null for an object with" cases
    for body in [
        json!({ "publicKeyBundle": null, "publicKeyFingerprint": null }),
        json!({ "publicKeyBundle": "", "publicKeyFingerprint": "" }),
        json!({}),
    ] {
        let api = api().await;
        reply(&api.server, "GET", "/api/account/key", 200, body.clone()).await;
        assert!(
            AccountService::new(Arc::clone(&api.auth))
                .get_current_public_key()
                .await
                .unwrap()
                .is_none(),
            "{body}"
        );
    }
}

#[tokio::test]
async fn account_should_throw_the_server_error_instead_of_returning_none() {
    // account-service.test.ts:202-218
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/account/key",
        401,
        error_body("INVALID_TOKEN", "Token expired"),
    )
    .await;
    let error = AccountService::new(Arc::clone(&api.auth))
        .get_current_public_key()
        .await
        .unwrap_err();
    let inner = api_error(&error);
    assert_eq!(
        (
            inner.code.as_str(),
            inner.status,
            inner.message.as_str(),
            inner.domain
        ),
        ("INVALID_TOKEN", 401, "Token expired", ApiDomain::Account)
    );
}

#[tokio::test]
async fn account_should_add_public_key_successfully() {
    // account-service.test.ts:265-290
    let api = api().await;
    let (bundle, fingerprint) = test_bundle(0);
    let mut response = key_response(0);
    response["message"] = json!("Key added successfully");
    Mock::given(method("POST"))
        .and(path("/api/account/key"))
        .and(body_json(
            json!({ "publicKeyBundle": bundle, "publicKeyFingerprint": fingerprint }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .mount(&api.server)
        .await;
    let info = AccountService::new(Arc::clone(&api.auth))
        .add_public_key(
            &PublicKeyBundle::from_json(bundle.clone()),
            fingerprint,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        info.public_key_bundle,
        PublicKeyBundle::from_json(bundle.clone())
    );
    assert_eq!(&info.key_fingerprint, fingerprint);
    assert!(info.is_active);
}

#[tokio::test]
async fn account_should_include_reason_when_provided() {
    // account-service.test.ts:292-311
    let api = api().await;
    let (bundle, fingerprint) = test_bundle(0);
    Mock::given(method("POST")).and(path("/api/account/key"))
        .and(body_json(json!({ "publicKeyBundle": bundle, "publicKeyFingerprint": fingerprint, "reason": "Scheduled key rotation" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(key_response(0)))
        .mount(&api.server).await;
    AccountService::new(Arc::clone(&api.auth))
        .add_public_key(
            &PublicKeyBundle::from_json(bundle.clone()),
            fingerprint,
            Some("Scheduled key rotation"),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn account_should_fail_adding_a_key_on_api_error() {
    // account-service.test.ts:313-336
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/account/key",
        400,
        error_body(
            "INVALID_PUBLIC_KEY",
            "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle.",
        ),
    )
    .await;
    let (bundle, fingerprint) = test_bundle(0);
    let error = AccountService::new(Arc::clone(&api.auth))
        .add_public_key(
            &PublicKeyBundle::from_json(bundle.clone()),
            fingerprint,
            None,
        )
        .await
        .unwrap_err();
    let inner = api_error(&error);
    assert_eq!(inner.domain, ApiDomain::Account);
    assert_eq!(
        (inner.code.as_str(), inner.status, inner.message.as_str()),
        (
            "INVALID_PUBLIC_KEY",
            400,
            "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle."
        )
    );
}

#[tokio::test]
async fn account_should_surface_the_server_refusing_a_fingerprint_that_is_not_the_bundles() {
    // account-service.test.ts:338-348
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/account/key",
        400,
        error_body(
            "FINGERPRINT_MISMATCH",
            "Public key fingerprint does not match the public key.",
        ),
    )
    .await;
    let error = AccountService::new(Arc::clone(&api.auth))
        .add_public_key(
            &PublicKeyBundle::from_json(test_bundle(0).0.clone()),
            &test_bundle(1).1,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("FINGERPRINT_MISMATCH", 400)
    );
}

#[tokio::test]
async fn account_key_responses_that_are_not_an_object_fail_with_invalid_response() {
    // account-service.test.ts:574-600 (every unusable key body, as the bytes that arrive)
    for body in [
        "<html>proxy</html>",
        "",
        "null",
        "[{\"publicKeyBundle\":{}}]",
        "42",
        "\"key\"",
    ] {
        let api = api().await;
        for verb in ["GET", "POST"] {
            Mock::given(method(verb))
                .and(path("/api/account/key"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(&api.server)
                .await;
        }
        let service = AccountService::new(Arc::clone(&api.auth));
        let error = service.get_current_public_key().await.unwrap_err();
        assert_eq!(
            (error.code(), error.status_code()),
            ("INVALID_RESPONSE", 0),
            "{body:?}"
        );
        let error = service
            .add_public_key(
                &PublicKeyBundle::from_json(test_bundle(0).0.clone()),
                &test_bundle(0).1,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(
            (error.code(), error.status_code()),
            ("INVALID_RESPONSE", 0),
            "{body:?}"
        );
    }
}

/// Key response text with one member name of the public key bundle written twice.
fn duplicate_inside_bundle() -> String {
    let text = key_response(0).to_string();
    let needle = "\"suite\":\"CAPSARA-PQ1\"";
    assert!(text.contains(needle));
    text.replacen(needle, &format!("{needle},{needle}"), 1)
}

/// Key response text with one member name of the response itself written twice.
fn duplicate_outside_bundle() -> String {
    format!(
        "{{\"publicKeyFingerprint\":\"{}\",{}",
        test_bundle(0).1,
        &key_response(0).to_string()[1..]
    )
}

async fn key_endpoint_answering(verb: &str, body: Vec<u8>) -> Api {
    let api = api().await;
    Mock::given(method(verb))
        .and(path("/api/account/key"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&api.server)
        .await;
    api
}

#[tokio::test]
async fn account_refuses_a_duplicate_member_name_in_a_key_response() {
    // account-service.test.ts:611-668: the fixtures hold a duplicate serde_json would silently
    // resolve; one inside publicKeyBundle is INVALID_PUBLIC_KEY, one elsewhere VALIDATION_ERROR
    for text in [duplicate_inside_bundle(), duplicate_outside_bundle()] {
        assert!(serde_json::from_str::<Value>(&text).is_ok());
    }
    assert_eq!(duplicate_inside_bundle().matches("\"suite\"").count(), 2);
    assert_eq!(
        duplicate_outside_bundle()
            .matches("\"publicKeyFingerprint\"")
            .count(),
        2
    );
    let cases = [
        (
            duplicate_inside_bundle(),
            "INVALID_PUBLIC_KEY",
            "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle.",
        ),
        (
            duplicate_outside_bundle(),
            "VALIDATION_ERROR",
            "Invalid JSON: duplicate member name.",
        ),
    ];
    for (text, code, message) in cases {
        let get = key_endpoint_answering("GET", text.clone().into_bytes()).await;
        let error = AccountService::new(Arc::clone(&get.auth))
            .get_current_public_key()
            .await
            .unwrap_err();
        assert_eq!((error.code(), error.status_code()), (code, 0), "get");
        assert_eq!(error.message(), message);
        assert!(matches!(&error, Error::Crypto(_) | Error::Validation(_)));

        let post = key_endpoint_answering("POST", text.into_bytes()).await;
        let error = AccountService::new(Arc::clone(&post.auth))
            .add_public_key(
                &PublicKeyBundle::from_json(test_bundle(0).0.clone()),
                &test_bundle(0).1,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!((error.code(), error.status_code()), (code, 0), "add");
        assert_eq!(error.message(), message);
    }
}

#[tokio::test]
async fn account_refuses_key_response_bytes_that_are_not_valid_utf8() {
    // account-service.test.ts:662-668
    let api = key_endpoint_answering("GET", vec![0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]).await;
    let error = AccountService::new(Arc::clone(&api.auth))
        .get_current_public_key()
        .await
        .unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("INVALID_RESPONSE", 0));
    assert_eq!(
        error.message(),
        "The server returned an unexpected response body."
    );
}

#[tokio::test]
async fn account_should_fetch_key_history() {
    // account-service.test.ts:314-362
    let api = api().await;
    reply(&api.server, "GET", "/api/account/key/history", 200, json!({
        "keyHistory": [
            { "keyFingerprint": "SHA256:key1", "rotatedAt": "2024-01-15T10:30:00Z", "rotatedBy": "party_abc", "envelopesAffected": 5 },
            { "keyFingerprint": "SHA256:key2", "rotatedAt": "2024-01-01T10:30:00Z", "rotatedBy": "party_abc", "reason": "Scheduled rotation", "envelopesAffected": 3 }
        ],
        "total": 2
    })).await;
    let history = AccountService::new(Arc::clone(&api.auth))
        .get_key_history()
        .await
        .unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].reason, None);
    assert_eq!(history[0].envelopes_affected, Some(5));
    assert_eq!(history[1].reason.as_deref(), Some("Scheduled rotation"));
}

#[tokio::test]
async fn account_should_return_an_empty_list_when_the_api_has_no_history() {
    // account-service.test.ts:364-369
    let api = api().await;
    reply(
        &api.server,
        "GET",
        "/api/account/key/history",
        200,
        json!({ "keyHistory": [], "total": 0 }),
    )
    .await;
    assert_eq!(
        AccountService::new(Arc::clone(&api.auth))
            .get_key_history()
            .await
            .unwrap(),
        []
    );
}

#[tokio::test]
async fn account_should_drop_a_null_reason_and_keep_nothing_beyond_the_api_fields() {
    // account-service.test.ts:371-387
    let api = api().await;
    reply(&api.server, "GET", "/api/account/key/history", 200, json!({
        "keyHistory": [{ "keyFingerprint": "aa", "rotatedAt": "2026-01-01T00:00:00Z", "rotatedBy": "party_x", "reason": null, "envelopesAffected": 0, "extra": "x" }],
        "total": 1
    })).await;
    let entry = AccountService::new(Arc::clone(&api.auth))
        .get_key_history()
        .await
        .unwrap()
        .remove(0);
    assert_eq!(
        (
            entry.key_fingerprint.as_str(),
            entry.reason,
            entry.envelopes_affected
        ),
        ("aa", None, Some(0))
    );
}

#[tokio::test]
async fn account_should_throw_the_server_error_instead_of_returning_an_empty_list() {
    // account-service.test.ts:389-403
    let api = api().await;
    Mock::given(method("GET"))
        .and(path("/api/account/key/history"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .mount(&api.server)
        .await;
    let error = AccountService::new(Arc::clone(&api.auth))
        .get_key_history()
        .await
        .unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("HTTP_500", 500));
    assert_eq!(error.message(), "Internal Server Error");
}

/// A `POST /api/account/key` that answers 200 with the bundle and fingerprint it was sent.
async fn echo_key_registration(api: &Api) {
    Mock::given(method("POST")).and(path("/api/account/key"))
        .respond_with(|request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            ResponseTemplate::new(200).set_body_json(json!({ "publicKeyBundle": body["publicKeyBundle"], "publicKeyFingerprint": body["publicKeyFingerprint"] }))
        })
        .mount(&api.server).await;
}

#[tokio::test]
async fn account_rotate_key_should_generate_a_key_bundle_and_register_its_public_key_bundle() {
    // account-service.test.ts:437-466
    let api = api().await;
    echo_key_registration(&api).await;
    let rotation = AccountService::new(Arc::clone(&api.auth))
        .rotate_key(RotateKeyOptions::new())
        .await
        .unwrap();
    assert_eq!(rotation.key_bundle.suite, "CAPSARA-PQ1");
    assert_eq!(
        rotation.server_info.public_key_bundle,
        rotation.key_bundle.public_key_bundle
    );
    assert_eq!(
        rotation.server_info.key_fingerprint,
        rotation.key_bundle.public_key_fingerprint
    );
    assert_eq!(
        rotation.key_bundle.public_key_bundle.fingerprint().unwrap(),
        rotation.key_bundle.public_key_fingerprint
    );
    assert!(rotation.server_info.is_active);
    let seen = api.server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(
        body["publicKeyBundle"],
        *rotation.key_bundle.public_key_bundle.as_json()
    );
    assert_eq!(
        body["publicKeyFingerprint"],
        rotation.key_bundle.public_key_fingerprint
    );
}

#[tokio::test]
async fn account_rotate_key_never_sends_the_private_key_bundle() {
    // account-service.test.ts:468-482
    let api = api().await;
    echo_key_registration(&api).await;
    let rotation = AccountService::new(Arc::clone(&api.auth))
        .rotate_key(RotateKeyOptions::new().with_reason("scheduled"))
        .await
        .unwrap();
    let seen = api.server.received_requests().await.unwrap();
    let sent = String::from_utf8(seen[0].body.clone()).unwrap();
    let body: Value = serde_json::from_str(&sent).unwrap();
    let mut names: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["publicKeyBundle", "publicKeyFingerprint", "reason"]);
    let private: Value =
        serde_json::from_str(rotation.key_bundle.private_key_bundle.as_str()).unwrap();
    for name in [
        "mlKem1024Seed",
        "ecdhP384PrivateKey",
        "mlDsa87Seed",
        "ecdsaP384PrivateKey",
    ] {
        let secret = private[name].as_str().unwrap();
        assert!(!secret.is_empty(), "{name}");
        assert!(!sent.contains(secret), "{name}");
    }
}

#[tokio::test]
async fn account_rotate_key_hands_the_new_key_bundle_to_the_caller_before_registering_it() {
    // account-service.test.ts:487-519
    let api = api().await;
    Mock::given(method("POST")).and(path("/api/account/key"))
        .respond_with(|request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["reason"], "scheduled");
            ResponseTemplate::new(200).set_body_json(json!({ "publicKeyBundle": body["publicKeyBundle"], "publicKeyFingerprint": body["publicKeyFingerprint"] }))
        })
        .mount(&api.server).await;
    let seen_before = Arc::new(Mutex::new(Vec::new()));
    let probe = Arc::clone(&seen_before);
    let server_handle = &api.server;
    let requests_at_callback = Arc::new(Mutex::new(usize::MAX));
    let recorder = Arc::clone(&requests_at_callback);
    let options = RotateKeyOptions::new()
        .with_reason("scheduled")
        .on_key_bundle_generated(move |bundle| {
            probe
                .lock()
                .unwrap()
                .push(bundle.public_key_fingerprint.clone());
            *recorder.lock().unwrap() = 0;
            Box::pin(async { Ok(()) })
        });
    let rotation = AccountService::new(Arc::clone(&api.auth))
        .rotate_key(options)
        .await
        .unwrap();
    assert_eq!(
        seen_before.lock().unwrap()[0],
        rotation.key_bundle.public_key_fingerprint
    );
    assert_eq!(
        *requests_at_callback.lock().unwrap(),
        0,
        "the callback ran before any request"
    );
    assert_eq!(count(server_handle).await, 1);
}

#[tokio::test]
async fn account_rotate_key_has_already_handed_over_the_key_bundle_when_registration_fails() {
    // account-service.test.ts:521-529
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/account/key",
        503,
        error_body("SERVICE_UNAVAILABLE", "down"),
    )
    .await;
    let handed = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&handed);
    let options = RotateKeyOptions::new().on_key_bundle_generated(move |_| {
        *flag.lock().unwrap() = true;
        Box::pin(async { Ok(()) })
    });
    let error = AccountService::new(Arc::clone(&api.auth))
        .rotate_key(options)
        .await
        .unwrap_err();
    assert_eq!(error.status_code(), 503);
    assert!(*handed.lock().unwrap());
}

#[tokio::test]
async fn account_rotate_key_does_not_register_the_key_when_the_caller_cannot_keep_it() {
    // account-service.test.ts:531-539
    let api = api().await;
    let options = RotateKeyOptions::new().on_key_bundle_generated(|_| {
        Box::pin(async { Err(Error::validation("vault unavailable")) })
    });
    let error = AccountService::new(Arc::clone(&api.auth))
        .rotate_key(options)
        .await
        .unwrap_err();
    assert!(error.message().contains("vault unavailable"));
    assert_eq!(count(&api.server).await, 0);
}

#[tokio::test]
async fn account_rotate_key_should_propagate_api_errors_from_add_public_key() {
    // account-service.test.ts:550-558
    let api = api().await;
    reply(
        &api.server,
        "POST",
        "/api/account/key",
        401,
        error_body("UNAUTHORIZED", "Not authenticated"),
    )
    .await;
    let error = AccountService::new(Arc::clone(&api.auth))
        .rotate_key(RotateKeyOptions::new())
        .await
        .unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("UNAUTHORIZED", 401));
    assert_eq!(error.message(), "Not authenticated");
}

#[tokio::test]
async fn account_rotate_key_refuses_a_duplicate_in_the_registration_response_after_the_callback() {
    // account-service.test.ts:652-660
    let api = key_endpoint_answering("POST", duplicate_inside_bundle().into_bytes()).await;
    let handed = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&handed);
    let options = RotateKeyOptions::new().on_key_bundle_generated(move |_| {
        *flag.lock().unwrap() = true;
        Box::pin(async { Ok(()) })
    });
    let error = AccountService::new(Arc::clone(&api.auth))
        .rotate_key(options)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "INVALID_PUBLIC_KEY");
    assert!(*handed.lock().unwrap());
}

#[tokio::test]
async fn account_rotate_key_fails_with_invalid_response_after_the_callback_when_the_body_is_unusable()
 {
    // account-service.test.ts:720-728
    let api = key_endpoint_answering("POST", b"not json".to_vec()).await;
    let handed = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&handed);
    let options = RotateKeyOptions::new().on_key_bundle_generated(move |_| {
        *flag.lock().unwrap() = true;
        Box::pin(async { Ok(()) })
    });
    let error = AccountService::new(Arc::clone(&api.auth))
        .rotate_key(options)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "INVALID_RESPONSE");
    assert!(*handed.lock().unwrap());
}

// ---- limits TTL cases, run through `with_ttls` and a moved clock ----

fn short_limits_service(api: &Api, cache_ms: u64, fallback_ms: u64) -> LimitsService {
    LimitsService::with_ttls(
        Arc::clone(&api.http),
        Logger::silent(),
        std::time::Duration::from_millis(cache_ms),
        std::time::Duration::from_millis(fallback_ms),
    )
}

async fn limits_first_then(api: &Api, first: (u16, Value), second: Value) {
    Mock::given(method("GET"))
        .and(path("/api/limits"))
        .respond_with(ResponseTemplate::new(first.0).set_body_json(first.1))
        .up_to_n_times(1)
        .mount(&api.server)
        .await;
    reply(&api.server, "GET", "/api/limits", 200, second).await;
}

#[tokio::test]
async fn limits_should_hold_fallback_limits_only_briefly_then_ask_the_api_again() {
    // limits-service.test.ts:163-187
    let api = api().await;
    limits_first_then(
        &api,
        (500, error_body("SERVER_ERROR", "down")),
        api_limits(),
    )
    .await;
    let service = short_limits_service(&api, 300_000, 60_000);
    assert_eq!(service.get_limits().await, SystemLimits::fallback());
    assert_eq!(service.get_limits().await, SystemLimits::fallback());
    assert_eq!(count(&api.server).await, 1);
    service
        .clock()
        .advance(std::time::Duration::from_millis(60_001));
    assert_eq!(service.get_limits().await.max_files_per_capsa, 200);
    assert_eq!(count(&api.server).await, 2);
}

#[tokio::test]
async fn limits_should_treat_an_unusable_2xx_body_as_a_failed_fetch_then_retry_after_the_fallback_window()
 {
    // limits-service.test.ts:189-228 (it.each over bodies, with the 60 s window shortened)
    for body in [
        json!("<html>maintenance</html>"),
        json!(""),
        Value::Null,
        json!([1, 2, 3]),
        json!(42),
    ] {
        let api = api().await;
        limits_first_then(&api, (200, body), api_limits()).await;
        let service = short_limits_service(&api, 300_000, 60_000);
        assert_eq!(service.get_limits().await, SystemLimits::fallback());
        assert_eq!(service.get_limits().await, SystemLimits::fallback());
        assert_eq!(count(&api.server).await, 1);
        service
            .clock()
            .advance(std::time::Duration::from_millis(60_001));
        assert_eq!(service.get_limits().await.max_files_per_capsa, 200);
        assert_eq!(count(&api.server).await, 2);
    }
}

#[tokio::test]
async fn limits_should_refresh_the_cache_after_the_ttl_expires() {
    // limits-service.test.ts:244-275
    let api = api().await;
    let mut second = api_limits();
    second["maxFilesPerCapsa"] = json!(2000);
    limits_first_then(&api, (200, api_limits()), second).await;
    let service = short_limits_service(&api, 300_000, 60_000);
    assert_eq!(service.get_limits().await.max_files_per_capsa, 200);
    service
        .clock()
        .advance(std::time::Duration::from_millis(300_001));
    assert_eq!(service.get_limits().await.max_files_per_capsa, 2000);
    assert_eq!(count(&api.server).await, 2);
}

#[tokio::test]
async fn limits_should_use_the_cache_within_the_ttl() {
    // limits-service.test.ts:277-296
    let api = api().await;
    reply(&api.server, "GET", "/api/limits", 200, api_limits()).await;
    let service = short_limits_service(&api, 5_000, 60_000);
    service.get_limits().await;
    service
        .clock()
        .advance(std::time::Duration::from_millis(300));
    service.get_limits().await;
    assert_eq!(count(&api.server).await, 1);
}

#[tokio::test]
async fn limits_should_clear_the_limits_cache() {
    // limits-service.test.ts:299-320
    let api = api().await;
    reply(&api.server, "GET", "/api/limits", 200, api_limits()).await;
    let service = limits_service(&api);
    service.get_limits().await;
    service.clear_cache();
    service.get_limits().await;
    assert_eq!(count(&api.server).await, 2);
}
