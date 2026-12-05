//! Ports of the client tests: `client/capsara-client.test.ts`, `logger.test.ts`,
//! `refresh-failure.test.ts`, `token-refresh-wiring.test.ts` and the `(d)` cases of
//! `user-agent.test.ts`.
//!
//! The TS tests mock every service; these run the whole `CapsaraClient` against wiremock, which
//! serves a capsa the real builder produced (a creator and a recipient with generated CAPSARA-PQ1
//! key bundles) with its encrypted file as the blob. The receive-path cases of `client-receive.test.ts`
//! are ported here too.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::support::{Held, TestParty, fake_jwt, in_days, response_capsa};
use crate::builder::{BuiltCapsa, CapsaBuilder, FileInput};
use crate::client::{CapsaraClient, ClientOptions};
use crate::crypto::suite::bundle::public_bundle_json;
use crate::error::Error;
use crate::ids::{CapsaId, FileId, PartyId};
use crate::logging::LogCallback;
use crate::secrets::{AccessToken, PrivateKeyBundle};
use crate::services::account::RotateKeyOptions;
use crate::types::{
    AuditFilters, AuthCredentials, CapsaListFilters, CreateAuditEntry, PublicKeyBundle,
    SystemLimits,
};
use crate::util::version::{SDK_VERSION, build_user_agent};

const RECIPIENT: &str = "party_recipient";

/// The creator and the recipient of the served capsa, with generated key bundles.
fn parties() -> &'static (TestParty, TestParty) {
    static PARTIES: OnceLock<(TestParty, TestParty)> = OnceLock::new();
    PARTIES.get_or_init(|| (TestParty::new("party_creator"), TestParty::new(RECIPIENT)))
}

fn creator() -> &'static TestParty {
    &parties().0
}

fn recipient() -> &'static TestParty {
    &parties().1
}

/// The private key bundle text of a test party.
fn key_of(party: &TestParty) -> PrivateKeyBundle {
    PrivateKeyBundle::new(party.bundle.private_text.as_str())
}

struct Served {
    built: BuiltCapsa,
    /// The capsa as the server returns it to the recipient.
    capsa: Value,
    id: String,
    file_id: String,
    blob: Vec<u8>,
}

impl Served {
    /// The capsa as the server returns it to `caller`.
    fn response_for(&self, caller: &str) -> Value {
        response_capsa(
            &self.built,
            &creator().id,
            &creator().bundle.public,
            Some(&PartyId::from(caller)),
        )
    }

    fn file_ids(&self) -> Vec<String> {
        self.built
            .capsa
            .files
            .iter()
            .map(|file| file.file_id.to_string())
            .collect()
    }
}

/// Builds a capsa from the creator to the recipient with `subject`, `files` (name and bytes) and
/// one delegate (party id and key bundle owner) per entry of `delegates`.
fn build_served(
    subject: &str,
    files: &[(&str, Vec<u8>)],
    delegates: &[(&str, &TestParty)],
) -> Served {
    build_served_with(|builder| builder.with_subject(subject), files, delegates)
}

/// As [`build_served`], with the content set by `configure`.
fn build_served_with(
    configure: impl FnOnce(CapsaBuilder) -> CapsaBuilder,
    files: &[(&str, Vec<u8>)],
    delegates: &[(&str, &TestParty)],
) -> Served {
    let mut keys = vec![creator().party_key(), recipient().party_key()];
    for (id, owner) in delegates {
        let mut key = owner.party_key();
        key.id = PartyId::from(*id);
        keys.push(key.acting_for(vec![recipient().id.clone()]));
    }
    let mut builder = configure(
        CapsaBuilder::new(
            creator().id.clone(),
            creator().loaded.clone(),
            SystemLimits::fallback(),
        )
        .unwrap()
        .with_expiration(in_days(400.0))
        .unwrap()
        .add_recipient(RECIPIENT)
        .unwrap(),
    );
    for (name, content) in files {
        builder = builder
            .add_file(FileInput::from_bytes(content.clone(), *name, None))
            .unwrap();
    }
    let built = builder.build(&keys).unwrap();
    let capsa = response_capsa(
        &built,
        &creator().id,
        &creator().bundle.public,
        Some(&recipient().id),
    );
    let id = capsa["id"].as_str().unwrap().to_owned();
    Served {
        id,
        file_id: built
            .capsa
            .files
            .first()
            .map(|f| f.file_id.to_string())
            .unwrap_or_default(),
        blob: built
            .files
            .first()
            .map(|f| f.data.clone())
            .unwrap_or_default(),
        capsa,
        built,
    }
}

/// A capsa as the server returns it, plus its one encrypted file.
fn served() -> &'static Served {
    static SERVED: OnceLock<Served> = OnceLock::new();
    SERVED.get_or_init(|| {
        build_served(
            "Client Subject",
            &[("client.txt", b"client file content".to_vec())],
            &[],
        )
    })
}

fn creds() -> AuthCredentials {
    AuthCredentials::new("party_recipient", "pw")
}

fn recipient_key_pem() -> PrivateKeyBundle {
    key_of(recipient())
}

fn creator_key_pem() -> PrivateKeyBundle {
    key_of(creator())
}

async fn reply(server: &MockServer, verb: &str, route: &str, status: u16, body: Value) {
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

/// A server that logs `party_recipient` in and serves the limits, the capsa and its blob.
async fn api() -> MockServer {
    let server = MockServer::start().await;
    reply(
        &server,
        "POST",
        "/api/auth/login",
        200,
        json!({
            "party": { "id": RECIPIENT, "email": "r@example.com", "name": "R", "type": "organization" },
            "accessToken": fake_jwt(3600), "refreshToken": "refresh-1", "expiresIn": 3600
        }),
    )
    .await;
    reply(
        &server,
        "GET",
        "/api/limits",
        200,
        json!({ "maxFileSize": 52_428_800, "maxFilesPerCapsa": 100, "maxTotalSize": 524_288_000 }),
    )
    .await;
    let s = served();
    reply(
        &server,
        "GET",
        &format!("/api/capsas/{}", s.id),
        200,
        s.capsa.clone(),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/capsas/{}/files/{}/download", s.id, s.file_id)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "downloadUrl": format!("{}/blob/f", server.uri()), "expiresAt": "2030-01-01T00:00:00Z" })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/blob/f"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(s.blob.clone()))
        .mount(&server)
        .await;
    server
}

fn fast_options() -> ClientOptions {
    let mut options = ClientOptions::new();
    options.retry.max_retries = 0;
    options.retry.base_delay = Duration::from_millis(1);
    options.retry.max_delay = Duration::from_millis(10);
    options
}

fn client(server: &MockServer) -> CapsaraClient {
    client_at(&server.uri())
}

fn client_at(uri: &str) -> CapsaraClient {
    CapsaraClient::with_options(uri, fast_options()).unwrap()
}

async fn ready(server: &MockServer) -> CapsaraClient {
    ready_at(&server.uri()).await
}

async fn ready_at(uri: &str) -> CapsaraClient {
    let client = client_at(uri);
    client.login(creds()).await.unwrap();
    client.set_private_key(recipient_key_pem()).unwrap();
    client
}

fn cid() -> CapsaId {
    CapsaId::from(served().id.as_str())
}

fn fid() -> FileId {
    FileId::from(served().file_id.as_str())
}

async fn count_path(server: &MockServer, route: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == route)
        .count()
}

fn capture() -> (LogCallback, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let callback: LogCallback =
        Arc::new(move |line: &str| sink.lock().unwrap().push(line.to_owned()));
    (callback, lines)
}

// ---- constructor (capsara-client.test.ts:345-387) ----

#[tokio::test]
async fn constructor_should_create_client_with_base_url_and_make_no_request() {
    // capsara-client.test.ts:346-350, 364-373 (login is explicit: nothing is sent at construction)
    let server = api().await;
    let client = CapsaraClient::new(server.uri()).unwrap();
    assert!(!client.is_authenticated());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn constructor_should_create_client_with_custom_options() {
    // capsara-client.test.ts:352-362
    let mut options = ClientOptions::new();
    options.timeout.api = Duration::from_secs(30);
    options.retry.max_retries = 5;
    options.max_batch_size = 200;
    options.cache_ttl = Duration::from_secs(600);
    options.user_agent = Some("MyApp/1.0".to_owned());
    let client = CapsaraClient::with_options("https://api.example.com", options).unwrap();
    assert!(client.user_agent().ends_with("MyApp/1.0"));
}

#[tokio::test]
async fn constructor_should_set_access_token_when_provided_and_send_it() {
    // capsara-client.test.ts:375-387, 980-1008 (the auth interceptor adds the held token)
    let server = api().await;
    Mock::given(method("GET"))
        .and(path("/api/account/key"))
        .and(header("authorization", "Bearer pre-existing-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "publicKeyBundle": null })))
        .mount(&server)
        .await;
    let mut options = fast_options();
    options.access_token = Some(AccessToken::new("pre-existing-token"));
    let client = CapsaraClient::with_options(server.uri(), options).unwrap();
    assert!(client.is_authenticated());
    assert!(client.get_current_public_key().await.unwrap().is_none());
}

#[tokio::test]
async fn constructor_should_not_add_an_auth_header_when_there_is_no_token() {
    // capsara-client.test.ts:993-1008
    let server = api().await;
    let client = client(&server);
    client.get_limits().await.unwrap();
    let seen = server.received_requests().await.unwrap();
    assert!(seen[0].headers.get("authorization").is_none());
}

#[tokio::test]
async fn constructor_rejects_a_user_agent_suffix_with_a_line_break() {
    // user-agent.test.ts:123-136 (c): refused at client construction
    let mut options = ClientOptions::new();
    options.user_agent = Some("bad\r\nX-Injected: 1".to_owned());
    let error = CapsaraClient::with_options("https://api.example.com", options).unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("VALIDATION_ERROR", 0));
}

// ---- authentication (capsara-client.test.ts:389-443) ----

#[tokio::test]
async fn auth_should_login_with_credentials() {
    // capsara-client.test.ts:390-404
    let server = api().await;
    let client = client(&server);
    let response = client.login(creds()).await.unwrap();
    assert_eq!(response.party.id, RECIPIENT);
    assert!(client.is_authenticated());
}

#[tokio::test]
async fn auth_should_logout_and_clear_cache() {
    // capsara-client.test.ts:406-413
    let server = api().await;
    reply(&server, "POST", "/api/auth/logout", 200, json!({})).await;
    let client = ready(&server).await;
    client.get_capsa(&cid()).await.unwrap();
    assert!(client.logout().await.unwrap());
    assert!(!client.is_authenticated());
    // the cache was cleared: a file download now has to fetch the capsa again
    client.login(creds()).await.unwrap();
    let before = count_path(&server, &format!("/api/capsas/{}", served().id)).await;
    client.download_file(&cid(), &fid()).await.unwrap();
    assert_eq!(
        count_path(&server, &format!("/api/capsas/{}", served().id)).await,
        before + 1
    );
}

#[tokio::test]
async fn auth_should_clear_the_cache_and_surface_a_failed_server_logout() {
    // capsara-client.test.ts:415-422
    let server = api().await;
    reply(
        &server,
        "POST",
        "/api/auth/logout",
        500,
        json!({ "error": { "code": "LOGOUT_FAILED", "message": "Failed to logout" } }),
    )
    .await;
    let client = ready(&server).await;
    let error = client.logout().await.unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("LOGOUT_FAILED", 500));
}

#[tokio::test]
async fn auth_should_not_fail_from_destroy_when_the_server_logout_fails() {
    // capsara-client.test.ts:424-429
    let server = api().await;
    reply(
        &server,
        "POST",
        "/api/auth/logout",
        500,
        json!({ "error": { "code": "LOGOUT_FAILED", "message": "x" } }),
    )
    .await;
    let client = ready(&server).await;
    client.destroy().await;
}

#[tokio::test]
async fn auth_should_check_authentication_status() {
    // capsara-client.test.ts:431-436
    let server = api().await;
    let client = client(&server);
    assert!(!client.is_authenticated());
    client.login(creds()).await.unwrap();
    assert!(client.is_authenticated());
}

#[tokio::test]
async fn auth_should_set_private_key() {
    // capsara-client.test.ts:438-442
    let server = api().await;
    assert!(client(&server).set_private_key(recipient_key_pem()).is_ok());
}

// ---- capsa operations (capsara-client.test.ts:445-580) ----

#[tokio::test]
async fn capsa_should_create_capsa_builder_with_limits() {
    // capsara-client.test.ts:446-460
    let server = api().await;
    let client = ready(&server).await;
    let builder = client.create_capsa_builder().await.unwrap();
    assert_eq!(builder.file_count(), 0);
    assert_eq!(count_path(&server, "/api/limits").await, 1);
}

#[tokio::test]
async fn capsa_should_throw_if_creating_builder_without_identity() {
    // capsara-client.test.ts:462-471
    let server = api().await;
    let error = client(&server).create_capsa_builder().await.unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("NOT_LOGGED_IN", 0));
    assert_eq!(
        error.message(),
        "Creator identity not set. Call login() first."
    );
}

#[tokio::test]
async fn capsa_should_throw_missing_private_key_when_creating_a_builder_after_login_without_a_key()
{
    // capsara-client.test.ts:536-541
    let server = api().await;
    let client = client(&server);
    client.login(creds()).await.unwrap();
    let error = client.create_capsa_builder().await.unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("MISSING_PRIVATE_KEY", 0)
    );
}

#[tokio::test]
async fn capsa_should_send_capsas() {
    // capsara-client.test.ts:473-493
    let server = api().await;
    // the logged-in party is the creator and also the recipient: its one key record is the key
    // bundle of the signing key set below
    reply(&server, "POST", "/api/party/keys", 200, json!({ "parties": [
        { "id": RECIPIENT, "publicKeyBundle": public_bundle_json(&creator().bundle.public), "fingerprint": creator().bundle.fingerprint },
    ] })).await;
    Mock::given(method("POST")).and(path("/api/capsas"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "batchId": "batch_123", "created": [{ "index": 0, "packageId": "capsa_AAAAAAAAAAAAAAAAAAAAAA" }] })))
        .mount(&server).await;
    let client = ready(&server).await;
    client.login(creds()).await.unwrap();
    client.set_private_key(creator_key_pem()).unwrap();
    // the logged-in party is the creator and also the recipient, so a self-send needs only its own key
    let builder = client
        .create_capsa_builder()
        .await
        .unwrap()
        .with_expiration(in_days(10.0))
        .unwrap()
        .add_recipient(RECIPIENT)
        .unwrap()
        .add_file(FileInput::from_bytes(b"x".to_vec(), "x.txt", None))
        .unwrap();
    let result = client.send_capsas(vec![builder]).await.unwrap();
    assert_eq!(result.batch_id.as_str(), "batch_123");
    assert_eq!(result.successful + result.failed, 1);
    // upload-service.test.ts (PQ1): each created capsa names the fingerprint every entry was built for
    assert_eq!(result.created.len(), 1);
    let fingerprints = &result.created[0].recipient_key_fingerprints;
    assert!(
        fingerprints
            .iter()
            .all(|entry| entry.fingerprint == creator().bundle.fingerprint),
        "{fingerprints:?}"
    );
    assert_ne!(fingerprints.as_slice(), []);
    assert!(fingerprints.iter().all(|entry| entry.party == RECIPIENT));
}

#[tokio::test]
async fn capsa_should_throw_if_sending_without_identity() {
    // capsara-client.test.ts:495-499
    let server = api().await;
    let error = client(&server).send_capsas(Vec::new()).await.unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("NOT_LOGGED_IN", 0));
}

#[tokio::test]
async fn capsa_should_get_the_encrypted_capsa_raw() {
    // capsara-client.test.ts:501-510 (getCapsa with decrypt: false)
    let server = api().await;
    let capsa = client(&server).get_capsa_raw(&cid()).await.unwrap();
    assert_eq!(capsa.id.as_str(), served().id);
    assert_eq!(capsa.status.as_deref(), Some("active"));
}

/// A server that serves the capsa with `onBehalfOf` stated next to it, and logs in.
async fn api_stating(member: Value) -> MockServer {
    let server = api().await;
    server.reset().await;
    reply(
        &server,
        "POST",
        "/api/auth/login",
        200,
        json!({
            "party": { "id": RECIPIENT, "email": "r@example.com", "name": "R", "type": "organization" },
            "accessToken": fake_jwt(3600), "refreshToken": "refresh-1", "expiresIn": 3600
        }),
    )
    .await;
    let mut body = served().capsa.clone();
    body["onBehalfOf"] = member;
    reply(
        &server,
        "GET",
        &format!("/api/capsas/{}", served().id),
        200,
        body,
    )
    .await;
    server
}

#[tokio::test]
async fn capsa_raw_does_not_carry_the_stated_on_behalf_of() {
    let server = api_stating(json!(["party_a", "party_b"])).await;
    let capsa = client(&server).get_capsa_raw(&cid()).await.unwrap();
    assert_eq!(capsa.id.as_str(), served().id);
    let text = serde_json::to_string(&capsa).unwrap();
    assert!(!text.contains("onBehalfOf"), "{text}");
}

#[tokio::test]
async fn capsa_decrypts_with_the_member_taken_off_and_reports_it() {
    let server = api_stating(json!(["party_a", "party_b"])).await;
    let client = ready(&server).await;
    let decrypted = client.get_capsa(&cid()).await.unwrap();
    assert_eq!(decrypted.subject.as_deref(), Some("Client Subject"));
    assert_eq!(
        decrypted.on_behalf_of,
        Some(vec![PartyId::from("party_a"), PartyId::from("party_b")])
    );
    let server = api_stating(json!([])).await;
    let decrypted = ready(&server).await.get_capsa(&cid()).await.unwrap();
    assert_eq!(decrypted.on_behalf_of, Some(Vec::new()));
}

#[tokio::test]
async fn capsa_without_the_member_leaves_on_behalf_of_unset() {
    let server = api().await;
    let decrypted = ready(&server).await.get_capsa(&cid()).await.unwrap();
    assert_eq!(decrypted.on_behalf_of, None);
}

#[tokio::test]
async fn capsa_with_a_member_that_is_not_a_list_of_party_ids_is_an_invalid_response() {
    for member in [json!("party_a"), json!(["bad id"]), json!([1]), json!(null)] {
        let server = api_stating(member).await;
        let client = ready(&server).await;
        assert_eq!(
            client.get_capsa(&cid()).await.unwrap_err().code(),
            "INVALID_RESPONSE"
        );
        assert_eq!(
            client.get_capsa_raw(&cid()).await.unwrap_err().code(),
            "INVALID_RESPONSE"
        );
    }
}

#[tokio::test]
async fn capsa_should_get_and_decrypt_capsa_by_default() {
    // capsara-client.test.ts:512-523
    let server = api().await;
    let client = ready(&server).await;
    let decrypted = client.get_capsa(&cid()).await.unwrap();
    assert_eq!(decrypted.subject.as_deref(), Some("Client Subject"));
    assert_eq!(decrypted.id, cid());
}

#[tokio::test]
async fn capsa_should_throw_if_decrypting_without_a_private_key() {
    // capsara-client.test.ts:525-534
    let server = api().await;
    let error = client(&server).get_capsa(&cid()).await.unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("MISSING_PRIVATE_KEY", 0)
    );
    assert_eq!(
        error.message(),
        "Private key required. Call setPrivateKey() first."
    );
}

#[tokio::test]
async fn capsa_should_deduplicate_concurrent_get_capsa_requests() {
    // capsara-client.test.ts:543-559
    let server = MockServer::start().await;
    let held = Held::start(&server, &format!("/api/capsas/{}", served().id)).await;
    reply(&server, "POST", "/api/auth/login", 200, json!({ "party": { "id": RECIPIENT, "email": "e", "name": "n", "type": "o" }, "accessToken": fake_jwt(3600), "refreshToken": "r", "expiresIn": 3600 })).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/capsas/{}", served().id)))
        .respond_with(ResponseTemplate::new(200).set_body_json(served().capsa.clone()))
        .mount(&server)
        .await;
    let client = ready_at(held.uri()).await;
    let id = cid();
    let (first, second, ()) = tokio::join!(client.get_capsa(&id), client.get_capsa(&id), async {
        held.arrived().await;
        held.release();
    });
    assert_eq!(first.unwrap().id, second.unwrap().id);
    assert_eq!(
        count_path(&server, &format!("/api/capsas/{}", served().id)).await,
        1
    );
}

#[tokio::test]
async fn capsa_should_list_capsas() {
    // capsara-client.test.ts:561-569
    let server = api().await;
    reply(
        &server,
        "GET",
        "/api/capsas",
        200,
        json!({ "capsas": [], "pagination": { "limit": 20, "hasMore": false } }),
    )
    .await;
    let mut filters = CapsaListFilters::new();
    filters.status = Some("active".to_owned());
    let result = client(&server).list_capsas(&filters).await.unwrap();
    assert_eq!(result.capsas, []);
    let seen = server.received_requests().await.unwrap();
    assert!(seen.iter().any(|r| r.url.query() == Some("status=active")));
}

#[tokio::test]
async fn capsa_should_delete_capsa_and_clear_cache() {
    // capsara-client.test.ts:571-580
    let server = api().await;
    reply(
        &server,
        "DELETE",
        &format!("/api/capsas/{}", served().id),
        200,
        json!({}),
    )
    .await;
    let client = ready(&server).await;
    client.get_capsa(&cid()).await.unwrap();
    client.delete_capsa(&cid()).await.unwrap();
    let before = count_path(&server, &format!("/api/capsas/{}", served().id)).await;
    client.download_file(&cid(), &fid()).await.unwrap();
    assert!(count_path(&server, &format!("/api/capsas/{}", served().id)).await > before);
}

// ---- file operations (capsara-client.test.ts:582-693) ----

#[tokio::test]
async fn files_should_download_file_using_cached_data() {
    // capsara-client.test.ts:583-602
    let server = api().await;
    let client = ready(&server).await;
    client.get_capsa(&cid()).await.unwrap();
    let before = count_path(&server, &format!("/api/capsas/{}", served().id)).await;
    let file = client.download_file(&cid(), &fid()).await.unwrap();
    assert_eq!(file.filename, "client.txt");
    assert_eq!(file.data, b"client file content");
    assert_eq!(
        count_path(&server, &format!("/api/capsas/{}", served().id)).await,
        before
    );
}

#[tokio::test]
async fn files_should_auto_fetch_capsa_if_not_cached() {
    // capsara-client.test.ts:604-635
    let server = api().await;
    let client = ready(&server).await;
    let file = client.download_file(&cid(), &fid()).await.unwrap();
    assert_eq!(file.data, b"client file content");
    assert_eq!(
        count_path(&server, &format!("/api/capsas/{}", served().id)).await,
        1
    );
}

#[tokio::test]
async fn files_should_stream_a_download_to_a_sink() {
    // capsara-client.test.ts:583-602 (the `download_file_to` form)
    let server = api().await;
    let client = ready(&server).await;
    let mut sink: Vec<u8> = Vec::new();
    let info = client
        .download_file_to(&cid(), &fid(), &mut sink)
        .await
        .unwrap();
    assert_eq!(sink, b"client file content");
    assert_eq!(info.filename, "client.txt");
}

#[tokio::test]
async fn files_should_throw_if_file_not_found_in_capsa() {
    // capsara-client.test.ts:673-693
    let server = api().await;
    let client = ready(&server).await;
    let error = client
        .download_file(&cid(), &FileId::from("file_missing.enc"))
        .await
        .unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("FILE_NOT_FOUND", 0));
    assert_eq!(
        error.message(),
        format!("File file_missing.enc not found in capsa {}", served().id)
    );
    assert_eq!(
        error.details(),
        Some(&json!({ "capsaId": served().id, "fileId": "file_missing.enc" }))
    );
}

// ---- audit, account and utilities (capsara-client.test.ts:695-808) ----

#[tokio::test]
async fn audit_should_get_audit_entries_and_create_an_entry() {
    // capsara-client.test.ts:696-718
    let server = api().await;
    reply(&server, "GET", "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit", 200, json!({ "auditEntries": [], "pagination": { "page": 1, "limit": 100, "total": 0, "totalPages": 0 } })).await;
    reply(
        &server,
        "POST",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit",
        200,
        json!({ "success": true }),
    )
    .await;
    let client = client(&server);
    let entries = client
        .get_audit_entries(
            &CapsaId::from("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
            &AuditFilters::new(),
        )
        .await
        .unwrap();
    assert_eq!(entries.pagination.total, Some(0));
    let created = client
        .create_audit_entry(
            &CapsaId::from("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
            CreateAuditEntry::new(crate::types::AuditWriteAction::Processed),
        )
        .await
        .unwrap();
    assert!(created.success);
}

#[tokio::test]
async fn account_should_get_current_public_key_add_public_key_and_get_key_history() {
    // capsara-client.test.ts:773-831
    let server = api().await;
    let bundle = recipient().party_key().public_key_bundle;
    let fingerprint = recipient().bundle.fingerprint.clone();
    reply(
        &server,
        "GET",
        "/api/account/key",
        200,
        json!({ "publicKeyBundle": bundle, "publicKeyFingerprint": fingerprint }),
    )
    .await;
    reply(
        &server,
        "POST",
        "/api/account/key",
        200,
        json!({ "publicKeyBundle": bundle, "publicKeyFingerprint": fingerprint }),
    )
    .await;
    reply(&server, "GET", "/api/account/key/history", 200, json!({ "keyHistory": [{ "keyFingerprint": "fp", "rotatedAt": "2024-01-01T00:00:00Z", "rotatedBy": "party_a", "envelopesAffected": 2 }], "total": 1 })).await;
    let client = client(&server);
    let current = client.get_current_public_key().await.unwrap().unwrap();
    assert_eq!(current.key_fingerprint, fingerprint);
    assert_eq!(current.public_key_bundle, bundle);
    let added = client
        .add_public_key(&bundle, &fingerprint, Some("reason"))
        .await
        .unwrap();
    assert_eq!(added.key_fingerprint, fingerprint);
    assert_eq!(added.public_key_bundle, bundle);
    let seen = server.received_requests().await.unwrap();
    let sent: Value = serde_json::from_slice(
        &seen
            .iter()
            .find(|r| r.method.as_str() == "POST")
            .unwrap()
            .body,
    )
    .unwrap();
    assert_eq!(
        sent,
        json!({ "publicKeyBundle": bundle, "publicKeyFingerprint": fingerprint, "reason": "reason" })
    );
    assert_eq!(
        client.get_key_history().await.unwrap()[0].envelopes_affected,
        Some(2)
    );
}

#[tokio::test]
async fn utilities_should_get_limits_generate_a_key_bundle_and_clear_the_cache() {
    // capsara-client.test.ts:855-870
    let server = api().await;
    let client = client(&server);
    assert_eq!(client.get_limits().await.unwrap().max_file_size, 52_428_800);
    let bundle = CapsaraClient::generate_key_bundle_async().await.unwrap();
    assert_eq!(bundle.suite, "CAPSARA-PQ1");
    assert_eq!(
        bundle.public_key_bundle.fingerprint().unwrap(),
        bundle.public_key_fingerprint
    );
    let other = CapsaraClient::generate_key_bundle().unwrap();
    assert_ne!(other.public_key_fingerprint, bundle.public_key_fingerprint);
    client.clear_cache();
}

#[tokio::test]
async fn utilities_should_destroy_client_and_cleanup() {
    // capsara-client.test.ts:799-808 (destroy logs out best-effort and forgets the keys)
    let server = api().await;
    reply(&server, "POST", "/api/auth/logout", 200, json!({})).await;
    let client = ready(&server).await;
    client.get_capsa(&cid()).await.unwrap();
    let kept = client.clone();
    client.destroy().await;
    assert!(!kept.is_authenticated());
    let error = kept.get_capsa(&cid()).await.unwrap_err();
    assert_eq!(error.code(), "MISSING_PRIVATE_KEY");
}

// ---- previous private keys (capsara-client.test.ts:810-978) ----

#[tokio::test]
async fn keys_passes_the_caller_party_id_and_previous_keys_to_decryption() {
    // capsara-client.test.ts:827-847: the capsa is encrypted to the recipient's key, which the
    // client only holds as a previous key (from options and from `add_previous_private_key`)
    let server = api().await;
    let mut options = fast_options();
    options.previous_private_keys = vec![recipient_key_pem()];
    let client = CapsaraClient::with_options(server.uri(), options).unwrap();
    client.login(creds()).await.unwrap();
    client.set_private_key(creator_key_pem()).unwrap();
    assert_eq!(
        client.get_capsa(&cid()).await.unwrap().subject.as_deref(),
        Some("Client Subject")
    );
}

#[tokio::test]
async fn keys_omits_the_party_id_when_the_client_only_has_an_access_token() {
    // capsara-client.test.ts:849-858: with only a token the single-entry keychain is used
    let server = MockServer::start().await;
    let mut capsa = served().capsa.clone();
    let entry = capsa["keychain"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["party"] == RECIPIENT)
        .unwrap()
        .clone();
    capsa["keychain"]["keys"] = json!([entry]);
    reply(
        &server,
        "GET",
        &format!("/api/capsas/{}", served().id),
        200,
        capsa,
    )
    .await;
    let mut options = fast_options();
    options.access_token = Some(AccessToken::new("token"));
    let client = CapsaraClient::with_options(server.uri(), options).unwrap();
    client.set_private_key(recipient_key_pem()).unwrap();
    assert_eq!(
        client.get_capsa(&cid()).await.unwrap().subject.as_deref(),
        Some("Client Subject")
    );
}

#[tokio::test]
async fn keys_ignores_a_duplicate_previous_key() {
    // capsara-client.test.ts:860-873
    let server = api().await;
    let client = client(&server);
    client.login(creds()).await.unwrap();
    client.set_private_key(creator_key_pem()).unwrap();
    client
        .add_previous_private_key(recipient_key_pem())
        .unwrap();
    client
        .add_previous_private_key(recipient_key_pem())
        .unwrap();
    assert_eq!(
        client.get_capsa(&cid()).await.unwrap().subject.as_deref(),
        Some("Client Subject")
    );
}

/// The one message of `INVALID_PRIVATE_KEY`.
const INVALID_PRIVATE_KEY_MESSAGE: &str =
    "Invalid private key bundle: not a valid CAPSARA-PQ1 private key bundle.";

fn invalid_private_key(error: &Error) {
    assert_eq!(
        (error.code(), error.status_code()),
        ("INVALID_PRIVATE_KEY", 0)
    );
}

#[tokio::test]
async fn keys_rejects_an_invalid_previous_key_and_keeps_the_existing_ones() {
    // capsara-client.test.ts:875-886
    let server = api().await;
    let client = client(&server);
    client.login(creds()).await.unwrap();
    client.set_private_key(creator_key_pem()).unwrap();
    client
        .add_previous_private_key(recipient_key_pem())
        .unwrap();
    let error = client
        .add_previous_private_key(PrivateKeyBundle::from("not a key"))
        .unwrap_err();
    invalid_private_key(&error);
    assert_eq!(error.message(), INVALID_PRIVATE_KEY_MESSAGE);
    assert!(client.get_capsa(&cid()).await.is_ok());
}

#[tokio::test]
async fn keys_rejects_an_invalid_previous_key_passed_in_options() {
    // capsara-client.test.ts:888-890
    let mut options = ClientOptions::new();
    options.previous_private_keys = vec![PrivateKeyBundle::from("nope")];
    invalid_private_key(
        &CapsaraClient::with_options("https://api.example.com", options).unwrap_err(),
    );
}

#[tokio::test]
async fn keys_rejects_an_invalid_current_key_and_keeps_the_one_already_set() {
    // capsara-client.test.ts:892-902
    let server = api().await;
    let client = ready(&server).await;
    invalid_private_key(
        &client
            .set_private_key(PrivateKeyBundle::from(
                "-----BEGIN PRIVATE KEY-----\nKey\n-----END PRIVATE KEY-----",
            ))
            .unwrap_err(),
    );
    let error = client
        .set_private_key(PrivateKeyBundle::from(""))
        .unwrap_err();
    assert_eq!(error.message(), INVALID_PRIVATE_KEY_MESSAGE);
    assert!(client.get_capsa(&cid()).await.is_ok());
}

#[tokio::test]
async fn keys_rejects_text_that_is_not_a_private_key_bundle() {
    // capsara-client.test.ts:985-1013 (it.each of four texts)
    let public_bundle = serde_json::to_string(&recipient().party_key().public_key_bundle).unwrap();
    for text in [
        "-----BEGIN PRIVATE KEY-----\nKey\n-----END PRIVATE KEY-----",
        "garbage",
        r#"{"type":"capsara-private-key-bundle","suite":"CAPSARA-PQ1"}"#,
        public_bundle.as_str(),
    ] {
        let server = api().await;
        let client = client(&server);
        let error = client
            .set_private_key(PrivateKeyBundle::from(text))
            .unwrap_err();
        invalid_private_key(&error);
        assert_eq!(error.message(), INVALID_PRIVATE_KEY_MESSAGE, "{text}");
        invalid_private_key(
            &client
                .add_previous_private_key(PrivateKeyBundle::from(text))
                .unwrap_err(),
        );
        let mut options = ClientOptions::new();
        options.previous_private_keys = vec![PrivateKeyBundle::from(text)];
        invalid_private_key(
            &CapsaraClient::with_options("https://api.example.com", options).unwrap_err(),
        );
    }
}

#[tokio::test]
async fn keys_throws_an_error_with_the_error_table_message_for_an_invalid_private_key_bundle() {
    // capsara-client.test.ts:1015-1027
    let server = api().await;
    let error = client(&server)
        .set_private_key(PrivateKeyBundle::from("garbage"))
        .unwrap_err();
    assert!(matches!(&error, Error::Crypto(_)), "{error:?}");
    assert_eq!(
        (error.code(), error.status_code(), error.message().as_str()),
        ("INVALID_PRIVATE_KEY", 0, INVALID_PRIVATE_KEY_MESSAGE)
    );
}

async fn rotation_server() -> MockServer {
    let server = api().await;
    Mock::given(method("POST")).and(path("/api/account/key"))
        .respond_with(|request: &Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            ResponseTemplate::new(200).set_body_json(json!({ "publicKeyBundle": body["publicKeyBundle"], "publicKeyFingerprint": body["publicKeyFingerprint"] }))
        })
        .mount(&server).await;
    server
}

#[tokio::test]
async fn keys_switches_to_the_rotated_key_and_keeps_the_old_one_as_a_previous_key() {
    // capsara-client.test.ts:923-934
    let server = rotation_server().await;
    let client = ready(&server).await; // the recipient key is current
    client.get_capsa(&cid()).await.unwrap(); // cached
    let rotation = client.rotate_key(RotateKeyOptions::new()).await.unwrap();
    assert_eq!(rotation.key_bundle.suite, "CAPSARA-PQ1");
    assert_eq!(
        rotation.server_info.key_fingerprint,
        rotation.key_bundle.public_key_fingerprint
    );
    // the old key stays usable as a previous key, so the capsa still decrypts after the rotation
    let before = count_path(&server, &format!("/api/capsas/{}", served().id)).await;
    assert!(client.get_capsa(&cid()).await.is_ok());
    assert_eq!(
        count_path(&server, &format!("/api/capsas/{}", served().id)).await,
        before + 1,
        "rotation cleared the cache"
    );
}

#[tokio::test]
async fn keys_passes_rotation_options_through_to_the_account_client() {
    // capsara-client.test.ts:936-943
    let server = rotation_server().await;
    let client = client(&server);
    let called = Arc::new(AtomicUsize::new(0));
    let flag = Arc::clone(&called);
    client
        .rotate_key(
            RotateKeyOptions::new()
                .with_reason("scheduled")
                .on_key_bundle_generated(move |_| {
                    flag.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Ok(()) })
                }),
        )
        .await
        .unwrap();
    assert_eq!(called.load(Ordering::SeqCst), 1);
    let seen = server.received_requests().await.unwrap();
    let body: Value = serde_json::from_slice(
        &seen
            .iter()
            .find(|r| r.url.path() == "/api/account/key")
            .unwrap()
            .body,
    )
    .unwrap();
    assert_eq!(body["reason"], "scheduled");
}

#[tokio::test]
async fn keys_sets_the_rotated_key_without_a_previous_key_when_none_was_set() {
    // capsara-client.test.ts:945-954
    let server = rotation_server().await;
    let client = client(&server);
    client.login(creds()).await.unwrap();
    client.rotate_key(RotateKeyOptions::new()).await.unwrap();
    // a new key is current; the capsa was encrypted to a different key, so decryption reports it
    let error = client.get_capsa(&cid()).await.unwrap_err();
    assert_eq!(error.code(), "PRIVATE_KEY_NOT_AVAILABLE");
}

#[tokio::test]
async fn keys_keeps_the_current_key_when_registering_the_new_key_fails() {
    // capsara-client.test.ts:956-966
    let server = api().await;
    reply(&server, "POST", "/api/account/key", 500, json!({ "error": { "code": "KEY_REGISTRATION_FAILED", "message": "Key registration failed" } })).await;
    let client = ready(&server).await;
    let error = client
        .rotate_key(RotateKeyOptions::new())
        .await
        .unwrap_err();
    assert_eq!(error.message(), "Key registration failed");
    assert_eq!(
        client.get_capsa(&cid()).await.unwrap().subject.as_deref(),
        Some("Client Subject")
    );
}

#[tokio::test]
async fn keys_forgets_previous_keys_on_destroy() {
    // capsara-client.test.ts:968-978
    let server = api().await;
    reply(&server, "POST", "/api/auth/logout", 200, json!({})).await;
    let mut options = fast_options();
    options.previous_private_keys = vec![recipient_key_pem()];
    let client = CapsaraClient::with_options(server.uri(), options).unwrap();
    let kept = client.clone();
    client.destroy().await;
    kept.set_private_key(creator_key_pem()).unwrap();
    let error = kept.get_capsa(&cid()).await.unwrap_err();
    assert_ne!(error.code(), "MISSING_PRIVATE_KEY");
    assert_ne!(error.status_code(), 200);
}

// ---- logger (logger.test.ts) ----

/// Drives the three message sources (a 503 retry, a failed refresh, the limits fallback) and a
/// capsa that is verified and decrypted, which emits no message.
async fn logging_server() -> MockServer {
    let server = MockServer::start().await;
    reply(&server, "POST", "/api/auth/login", 200, json!({ "party": { "id": RECIPIENT, "email": "e", "name": "n", "type": "o" }, "accessToken": "access-1", "refreshToken": "refresh-1", "expiresIn": 900 })).await;
    reply(
        &server,
        "POST",
        "/api/auth/refresh",
        401,
        json!({ "error": { "code": "INVALID_REFRESH_TOKEN", "message": "Refresh token revoked" } }),
    )
    .await;
    reply(
        &server,
        "GET",
        "/api/limits",
        500,
        json!({ "error": { "code": "INTERNAL_ERROR", "message": "boom" } }),
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/api/capsas"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    reply(
        &server,
        "GET",
        "/api/capsas",
        200,
        json!({ "capsas": [], "pagination": { "limit": 20, "hasMore": false } }),
    )
    .await;
    reply(
        &server,
        "GET",
        &format!("/api/capsas/{}", served().id),
        200,
        served().capsa.clone(),
    )
    .await;
    reply(
        &server,
        "GET",
        "/api/capsas/capsa_UUUUUUUUUUUUUUUUUUUUUU/audit",
        401,
        json!({ "error": { "code": "UNAUTHORIZED", "message": "Token expired" } }),
    )
    .await;
    server
}

async fn exercise_all_paths(client: &CapsaraClient) -> Option<String> {
    client.login(creds()).await.unwrap();
    client.set_private_key(recipient_key_pem()).unwrap();
    client.list_capsas(&CapsaListFilters::new()).await.unwrap();
    let decrypted = client.get_capsa(&cid()).await.unwrap();
    client.get_limits().await.unwrap();
    drop(
        client
            .get_audit_entries(
                &CapsaId::from("capsa_UUUUUUUUUUUUUUUUUUUUUU"),
                &AuditFilters::new(),
            )
            .await,
    );
    decrypted.subject
}

fn logging_options(logger: Option<LogCallback>, enable: bool) -> ClientOptions {
    let mut options = ClientOptions::new();
    options.retry.max_retries = 3;
    options.retry.base_delay = Duration::from_millis(1);
    options.retry.max_delay = Duration::from_millis(5);
    options.retry.enable_logging = enable;
    options.logger = logger;
    options
}

#[tokio::test]
async fn logger_routes_every_sdk_message_through_the_logger_option() {
    // logger.test.ts:128-142
    let server = logging_server().await;
    let (callback, lines) = capture();
    let client =
        CapsaraClient::with_options(server.uri(), logging_options(Some(callback), true)).unwrap();
    assert_eq!(
        exercise_all_paths(&client).await.as_deref(),
        Some("Client Subject")
    );
    let lines = lines.lock().unwrap().clone();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("[Capsara SDK] Retry 1/3 for 503 - waiting ")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("Token refresh failed: ")),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"Could not fetch system limits, using fallback values".to_owned()),
        "{lines:?}"
    );
    // Verifying and decrypting a capsa emits nothing: a capsa opens whole or fails with a code
    assert!(
        !lines.iter().any(|line| {
            let lower = line.to_lowercase();
            lower.contains("decrypt") || lower.contains("authtag") || lower.contains("signature")
        }),
        "{lines:?}"
    );
}

#[tokio::test]
async fn logger_writes_nothing_when_no_logger_is_set() {
    // logger.test.ts:117-126 (no sink is configured; the source scan in ported_tests::http
    // proves nothing prints)
    let server = logging_server().await;
    let client = CapsaraClient::with_options(server.uri(), logging_options(None, true)).unwrap();
    assert_eq!(
        exercise_all_paths(&client).await.as_deref(),
        Some("Client Subject")
    );
}

#[tokio::test]
async fn logger_does_not_emit_retry_messages_when_enable_logging_is_false() {
    // logger.test.ts:144-152
    let server = logging_server().await;
    let (callback, lines) = capture();
    let client =
        CapsaraClient::with_options(server.uri(), logging_options(Some(callback), false)).unwrap();
    exercise_all_paths(&client).await;
    let lines = lines.lock().unwrap().clone();
    assert!(
        !lines.iter().any(|l| l.starts_with("[Capsara SDK] Retry")),
        "{lines:?}"
    );
    assert!(lines.contains(&"Could not fetch system limits, using fallback values".to_owned()));
}

#[tokio::test]
async fn logger_survives_a_logger_that_throws() {
    // logger.test.ts:154-158
    let server = logging_server().await;
    let throwing: LogCallback = Arc::new(|_: &str| panic!("boom"));
    let client =
        CapsaraClient::with_options(server.uri(), logging_options(Some(throwing), false)).unwrap();
    assert!(client.get_limits().await.is_ok());
}

#[tokio::test]
async fn logger_sends_retry_messages_to_the_retry_logger_when_it_is_set() {
    // logger.test.ts:160-173
    let server = logging_server().await;
    let (retry_logger, retry_lines) = capture();
    let (client_logger, client_lines) = capture();
    let mut options = logging_options(Some(client_logger), true);
    options.retry.logger = Some(retry_logger);
    let client = CapsaraClient::with_options(server.uri(), options).unwrap();
    client.list_capsas(&CapsaListFilters::new()).await.unwrap();
    assert!(
        retry_lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("[Capsara SDK] Retry 1/3 for 503"))
    );
    assert!(
        !client_lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("[Capsara SDK] Retry"))
    );
}

#[tokio::test]
async fn logger_falls_back_to_the_client_logger_for_retry_messages_when_retry_logger_is_unset() {
    // logger.test.ts:175-181
    let server = logging_server().await;
    let (callback, lines) = capture();
    let client =
        CapsaraClient::with_options(server.uri(), logging_options(Some(callback), true)).unwrap();
    client.list_capsas(&CapsaListFilters::new()).await.unwrap();
    let lines = lines.lock().unwrap().clone();
    assert!(
        lines.iter().any(
            |l| l.starts_with("[Capsara SDK] Retry 1/3 for 503 - waiting ") && l.ends_with("ms")
        ),
        "{lines:?}"
    );
}

#[tokio::test]
async fn logger_keeps_warnings_on_the_client_logger_when_retry_logger_is_set() {
    // logger.test.ts:183-190
    let server = logging_server().await;
    let (retry_logger, retry_lines) = capture();
    let (client_logger, client_lines) = capture();
    let mut options = logging_options(Some(client_logger), false);
    options.retry.logger = Some(retry_logger);
    let client = CapsaraClient::with_options(server.uri(), options).unwrap();
    client.get_limits().await.unwrap();
    assert_eq!(
        *client_lines.lock().unwrap(),
        ["Could not fetch system limits, using fallback values"]
    );
    assert!(retry_lines.lock().unwrap().is_empty());
}

// ---- refresh failure and wiring (refresh-failure.test.ts, token-refresh-wiring.test.ts) ----

async fn expired_server(refresh_status: u16, refresh_body: Value) -> MockServer {
    let server = MockServer::start().await;
    reply(&server, "POST", "/api/auth/login", 200, json!({ "party": { "id": "party_self", "email": "e", "name": "n", "type": "o" }, "accessToken": "expired-token", "refreshToken": "refresh-1", "expiresIn": 900 })).await;
    reply(
        &server,
        "POST",
        "/api/auth/refresh",
        refresh_status,
        refresh_body,
    )
    .await;
    for route in [
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA",
        "/api/capsas",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit",
        "/api/account/key",
    ] {
        reply(
            &server,
            "GET",
            route,
            401,
            json!({ "error": { "code": "UNAUTHORIZED", "message": "Token expired" } }),
        )
        .await;
    }
    server
}

#[tokio::test]
async fn refresh_failure_surfaces_the_refresh_rejection_on_capsa_audit_and_account_calls() {
    // refresh-failure.test.ts:71-87
    let revoked =
        json!({ "error": { "code": "INVALID_REFRESH_TOKEN", "message": "Refresh token revoked" } });
    let server = expired_server(401, revoked).await;
    let client = client(&server);
    client
        .login(AuthCredentials::new("party_self", "pw"))
        .await
        .unwrap();
    let errors = [
        client
            .get_capsa_raw(&CapsaId::from("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
            .await
            .err(),
        client.list_capsas(&CapsaListFilters::new()).await.err(),
        client
            .get_audit_entries(
                &CapsaId::from("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
                &AuditFilters::new(),
            )
            .await
            .err(),
        client.get_current_public_key().await.err(),
    ];
    for error in errors {
        let error = error.unwrap();
        assert!(
            matches!(&error, Error::Api(inner) if inner.domain == crate::error::ApiDomain::Auth),
            "{error:?}"
        );
        assert_eq!(
            (error.code(), error.status_code(), error.message().as_str()),
            ("INVALID_REFRESH_TOKEN", 401, "Refresh token revoked")
        );
    }
}

#[tokio::test]
async fn refresh_failure_surfaces_an_unreachable_refresh_endpoint_as_an_auth_network_error() {
    // refresh-failure.test.ts:89-96: a raw server answers the login and the first 401, then stops
    // listening, so the refresh cannot connect
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let replies = [
            json!({ "party": { "id": "party_self", "email": "e", "name": "n", "type": "o" }, "accessToken": "expired-token", "refreshToken": "refresh-1", "expiresIn": 900 }).to_string(),
            json!({ "error": { "code": "UNAUTHORIZED", "message": "Token expired" } }).to_string(),
        ];
        for (index, body) in replies.iter().enumerate() {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 8192];
            let _ = stream.read(&mut buffer).unwrap();
            let status = if index == 0 {
                "200 OK"
            } else {
                "401 Unauthorized"
            };
            let reply = format!(
                "HTTP/1.1 {status}
Content-Type: application/json
Content-Length: {}
Connection: close

{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
        drop(listener);
    });
    let client =
        CapsaraClient::with_options(format!("http://127.0.0.1:{port}"), fast_options()).unwrap();
    client
        .login(AuthCredentials::new("party_self", "pw"))
        .await
        .unwrap();
    let error = client
        .get_capsa_raw(&CapsaId::from("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
        .await
        .unwrap_err();
    // Rust has one Network variant for every unreachable endpoint; TS reports an auth-class error
    assert!(matches!(&error, Error::Network(_)), "{error:?}");
    assert_eq!((error.code(), error.status_code()), ("NETWORK_ERROR", 0));
}

#[tokio::test]
async fn refresh_failure_surfaces_the_original_401_when_logout_wins_the_race_against_a_successful_refresh()
 {
    // refresh-failure.test.ts:98-111
    let server = expired_server(200, json!({})).await;
    let held = Held::start(&server, "/api/auth/refresh").await;
    server.reset().await;
    reply(&server, "POST", "/api/auth/login", 200, json!({ "party": { "id": "party_self", "email": "e", "name": "n", "type": "o" }, "accessToken": "expired-token", "refreshToken": "refresh-1", "expiresIn": 900 })).await;
    reply(
        &server,
        "GET",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA",
        401,
        json!({ "error": { "code": "UNAUTHORIZED", "message": "Token expired" } }),
    )
    .await;
    reply(&server, "POST", "/api/auth/logout", 200, json!({})).await;
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "accessToken": "fresh", "refreshToken": "r2", "expiresIn": 900 }),
        ))
        .mount(&server)
        .await;
    let client = client_at(held.uri());
    client
        .login(AuthCredentials::new("party_self", "pw"))
        .await
        .unwrap();
    let pending = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .get_capsa_raw(&CapsaId::from("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
                .await
        })
    };
    held.arrived().await;
    client.logout().await.unwrap();
    held.release();
    let error = pending.await.unwrap().unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("UNAUTHORIZED", 401));
}

#[tokio::test]
async fn wiring_shares_one_refresh_between_concurrent_401s_on_the_client_key_lookups_and_account_calls()
 {
    // token-refresh-wiring.test.ts:149-176
    let server = MockServer::start().await;
    let held = Held::start(&server, "/api/auth/refresh").await;
    reply(&server, "POST", "/api/auth/login", 200, json!({ "party": { "id": "party_self", "email": "e", "name": "n", "type": "o" }, "accessToken": "expired-token", "refreshToken": "refresh-1", "expiresIn": 900 })).await;
    for (verb, route, ok_body) in [
        (
            "GET",
            "/api/capsas",
            json!({ "capsas": [{ "id": "capsa_AAAAAAAAAAAAAAAAAAAAAA", "createdAt": "t", "creator": "p" }], "pagination": { "limit": 20, "hasMore": false } }),
        ),
        (
            "GET",
            "/api/account/key",
            json!({ "publicKeyBundle": public_bundle_json(&recipient().bundle.public), "publicKeyFingerprint": recipient().bundle.fingerprint }),
        ),
    ] {
        Mock::given(method(verb))
            .and(path(route))
            .and(header("authorization", "Bearer fresh-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ok_body))
            .mount(&server)
            .await;
        reply(
            &server,
            verb,
            route,
            401,
            json!({ "error": { "code": "UNAUTHORIZED", "message": "x" } }),
        )
        .await;
    }
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "accessToken": "fresh-token", "refreshToken": "refresh-2", "expiresIn": 900 }),
        ))
        .mount(&server)
        .await;
    let client = client_at(held.uri());
    client
        .login(AuthCredentials::new("party_self", "pw"))
        .await
        .unwrap();
    let filters = CapsaListFilters::new();
    let (list, own, ()) = tokio::join!(
        client.list_capsas(&filters),
        client.get_current_public_key(),
        async {
            held.arrived().await;
            // The answer is held until both callers wait on the one refresh, so that they
            // share it is certain, not a matter of timing.
            client.auth_service().refresh_waiters_reached(2).await;
            held.release();
        }
    );
    assert_eq!(list.unwrap().capsas.len(), 1);
    assert_eq!(
        own.unwrap().unwrap().public_key_bundle,
        PublicKeyBundle::from_json(public_bundle_json(&recipient().bundle.public))
    );
    assert_eq!(count_path(&server, "/api/auth/refresh").await, 1);
}

// ---- user-agent.test.ts (d) ----

#[tokio::test]
async fn user_agent_every_api_request_carries_x_sdk_version_and_the_user_agent() {
    // user-agent.test.ts:138-166 ((d): login, capsa, list, audit, limits, key, download URL)
    let server = api().await;
    reply(
        &server,
        "GET",
        "/api/capsas",
        200,
        json!({ "capsas": [], "pagination": { "limit": 20, "hasMore": false } }),
    )
    .await;
    reply(
        &server,
        "GET",
        "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit",
        200,
        json!({ "auditEntries": [], "pagination": {} }),
    )
    .await;
    reply(
        &server,
        "GET",
        "/api/account/key",
        200,
        json!({ "publicKeyBundle": null }),
    )
    .await;
    for suffix in [None, Some("MyApp/1.0".to_owned())] {
        server.reset().await;
        let server = api().await;
        reply(
            &server,
            "GET",
            "/api/capsas",
            200,
            json!({ "capsas": [], "pagination": { "limit": 20, "hasMore": false } }),
        )
        .await;
        reply(
            &server,
            "GET",
            "/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit",
            200,
            json!({ "auditEntries": [], "pagination": {} }),
        )
        .await;
        reply(
            &server,
            "GET",
            "/api/account/key",
            200,
            json!({ "publicKeyBundle": null }),
        )
        .await;
        let mut options = fast_options();
        options.user_agent = suffix.clone();
        let client = CapsaraClient::with_options(server.uri(), options).unwrap();
        client.login(creds()).await.unwrap();
        client.set_private_key(recipient_key_pem()).unwrap();
        client.get_capsa(&cid()).await.unwrap();
        client.list_capsas(&CapsaListFilters::new()).await.unwrap();
        client
            .get_audit_entries(
                &CapsaId::from("capsa_AAAAAAAAAAAAAAAAAAAAAA"),
                &AuditFilters::new(),
            )
            .await
            .unwrap();
        client.get_limits().await.unwrap();
        client.get_current_public_key().await.unwrap();
        client.download_file(&cid(), &fid()).await.unwrap();
        let expected = build_user_agent(suffix.as_deref());
        let seen = server.received_requests().await.unwrap();
        for request in seen.iter().filter(|r| r.url.path() != "/blob/f") {
            assert_eq!(
                request
                    .headers
                    .get("x-sdk-version")
                    .unwrap()
                    .to_str()
                    .unwrap(),
                SDK_VERSION,
                "{}",
                request.url.path()
            );
            assert_eq!(
                request.headers.get("user-agent").unwrap().to_str().unwrap(),
                expected,
                "{}",
                request.url.path()
            );
        }
        // blob storage is not an API request: it carries neither header
        let blob = seen.iter().find(|r| r.url.path() == "/blob/f").unwrap();
        assert!(blob.headers.get("x-sdk-version").is_none());
    }
}

// ---- the receive path on real capsas (client-receive.test.ts) ----

/// Another party that holds a key bundle no capsa here was wrapped to.
fn stranger() -> &'static TestParty {
    static STRANGER: OnceLock<TestParty> = OnceLock::new();
    STRANGER.get_or_init(|| TestParty::new("party_stranger"))
}

fn delegate() -> &'static TestParty {
    static DELEGATE: OnceLock<TestParty> = OnceLock::new();
    DELEGATE.get_or_init(|| TestParty::new("party_delegate"))
}

/// Serves `served` to `caller`: the login, the capsa (or `capsa_text` in its place), each file's
/// download URL and its blob (or the bytes in `blobs` in their place).
async fn receive_server(
    served: &Served,
    caller: &str,
    capsa_text: Option<Vec<u8>>,
    blobs: &[(String, Vec<u8>)],
) -> MockServer {
    let mock_api = MockServer::start().await;
    reply(
        &mock_api,
        "POST",
        "/api/auth/login",
        200,
        json!({
            "party": { "id": caller, "email": "r@example.com", "name": "R", "type": "organization" },
            "accessToken": fake_jwt(3600), "refreshToken": "refresh-1", "expiresIn": 3600
        }),
    )
    .await;
    let text =
        capsa_text.unwrap_or_else(|| serde_json::to_vec(&served.response_for(caller)).unwrap());
    Mock::given(method("GET"))
        .and(path(format!("/api/capsas/{}", served.id)))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(text))
        .mount(&mock_api)
        .await;
    for (index, file_id) in served.file_ids().iter().enumerate() {
        Mock::given(method("GET"))
            .and(path(format!("/api/capsas/{}/files/{file_id}/download", served.id)))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "downloadUrl": format!("{}/blob/{file_id}", mock_api.uri()), "expiresAt": "2030-01-01T00:00:00Z" })))
            .mount(&mock_api)
            .await;
        let data = blobs.iter().find(|(id, _)| id == file_id).map_or_else(
            || served.built.files[index].data.clone(),
            |(_, d)| d.clone(),
        );
        Mock::given(method("GET"))
            .and(path(format!("/blob/{file_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(data))
            .mount(&mock_api)
            .await;
    }
    mock_api
}

/// A client logged in as `caller` with `key` set, against a server answering as `receive_server`.
async fn receiving(
    served: &Served,
    caller: &str,
    key: &TestParty,
    capsa_text: Option<Vec<u8>>,
) -> (MockServer, CapsaraClient) {
    let mock_api = receive_server(served, caller, capsa_text, &[]).await;
    let client = client(&mock_api);
    client
        .login(AuthCredentials::new(caller, "pw"))
        .await
        .unwrap();
    client.set_private_key(key_of(key)).unwrap();
    (mock_api, client)
}

/// One string member of an error's details.
fn detail_of<'a>(error: &'a Error, name: &str) -> Option<&'a str> {
    error.details()?.get(name)?.as_str()
}

fn capsa_id_of(served: &Served) -> CapsaId {
    CapsaId::from(served.id.as_str())
}

fn text_of(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

#[tokio::test]
async fn receive_verifies_and_decrypts_the_capsa_for_the_logged_in_recipient() {
    // client-receive.test.ts:96-113
    let served = build_served_with(
        |builder| {
            builder
                .with_subject("Policy documents")
                .with_body("Please review.")
                .with_structured_field("policy", json!("POL-1"))
        },
        &[],
        &[],
    );
    let (_server, client) = receiving(&served, RECIPIENT, recipient(), None).await;
    let decrypted = client.get_capsa(&capsa_id_of(&served)).await.unwrap();
    assert_eq!(decrypted.id.as_str(), served.id);
    assert_eq!(decrypted.creator, creator().id);
    assert_eq!(decrypted.subject.as_deref(), Some("Policy documents"));
    assert_eq!(decrypted.body.as_deref(), Some("Please review."));
    assert_eq!(
        decrypted
            .structured
            .as_ref()
            .map(|m| Value::Object(m.clone())),
        Some(json!({ "policy": "POL-1" }))
    );
    assert_eq!(decrypted.version, "3.0.0");
    assert_eq!(decrypted.suite, "CAPSARA-PQ1");
    assert_eq!(
        decrypted
            .signatures
            .iter()
            .map(|s| s.algorithm.as_str())
            .collect::<Vec<_>>(),
        ["ML-DSA-87", "ECDSA-P384-SHA384"]
    );
    assert_eq!(
        decrypted.creator_key_fingerprint,
        creator().bundle.fingerprint
    );
    assert_eq!(
        decrypted
            .keychain
            .keys
            .iter()
            .map(|entry| entry.party.as_str())
            .collect::<Vec<_>>(),
        [RECIPIENT]
    );
}

#[tokio::test]
async fn receive_lets_the_creator_open_its_own_capsa() {
    // client-receive.test.ts:115-122
    let served = build_served("Sent by me", &[], &[]);
    let (_server, client) = receiving(&served, "party_creator", creator(), None).await;
    let decrypted = client.get_capsa(&capsa_id_of(&served)).await.unwrap();
    assert_eq!(decrypted.subject.as_deref(), Some("Sent by me"));
}

#[tokio::test]
async fn receive_opens_a_one_entry_keychain_without_a_party_id_when_the_client_has_not_logged_in() {
    // client-receive.test.ts:124-132
    let served = build_served("No login", &[], &[]);
    let mock_api = receive_server(&served, RECIPIENT, None, &[]).await;
    let client = client(&mock_api);
    client.set_private_key(key_of(recipient())).unwrap();
    let decrypted = client.get_capsa(&capsa_id_of(&served)).await.unwrap();
    assert_eq!(decrypted.subject.as_deref(), Some("No login"));
}

#[tokio::test]
async fn receive_gives_a_delegate_its_own_entry_acting_for_the_recipient() {
    // client-receive.test.ts:134-146
    let served = build_served("For the agency", &[], &[("party_delegate", delegate())]);
    let (_server, client) = receiving(&served, "party_delegate", delegate(), None).await;
    let decrypted = client.get_capsa(&capsa_id_of(&served)).await.unwrap();
    assert_eq!(decrypted.subject.as_deref(), Some("For the agency"));
    let own = decrypted
        .keychain
        .keys
        .iter()
        .find(|entry| entry.party == "party_delegate")
        .unwrap();
    assert_eq!(own.acting_for, Some(vec![recipient().id.clone()]));
    assert_eq!(own.fingerprint, delegate().bundle.fingerprint);
}

#[tokio::test]
async fn receive_returns_the_capsa_as_the_server_sent_it_without_decrypting() {
    // client-receive.test.ts:148-159 (decrypt: false is `get_capsa_raw`; no private key is set)
    let served = build_served("Raw", &[], &[]);
    let mock_api = receive_server(&served, RECIPIENT, None, &[]).await;
    let client = client(&mock_api);
    client.login(creds()).await.unwrap();
    let raw = client.get_capsa_raw(&capsa_id_of(&served)).await.unwrap();
    let sent = served.response_for(RECIPIENT);
    assert_eq!(raw.id.as_str(), served.id);
    assert_eq!(raw.keychain.digests.as_ref().map(Vec::len), Some(2));
    let keys = serde_json::to_value(raw.creator_signing_keys.as_ref().unwrap()).unwrap();
    assert_eq!(
        keys,
        crate::crypto::suite::bundle::creator_signing_keys_json(&creator().bundle.public)
    );
    let again = serde_json::to_value(&raw).unwrap();
    assert_eq!(again["keyCommitment"], sent["keyCommitment"]);
    assert_eq!(again["keychain"], sent["keychain"]);
    for member in ["creatorKeyBundle", "creatorPublicKey", "signature"] {
        assert!(again.get(member).is_none(), "{member}");
    }
}

#[tokio::test]
async fn receive_fails_with_private_key_not_available_when_no_configured_bundle_is_the_one_the_capsa_was_wrapped_to()
 {
    // client-receive.test.ts:171-184
    let served = build_served("Wrapped to someone else's key", &[], &[]);
    let (_server, client) = receiving(&served, RECIPIENT, stranger(), None).await;
    let error = client.get_capsa(&capsa_id_of(&served)).await.unwrap_err();
    assert!(matches!(&error, Error::Crypto(_)), "{error:?}");
    assert_eq!(
        (error.code(), error.status_code()),
        ("PRIVATE_KEY_NOT_AVAILABLE", 0)
    );
    assert_eq!(
        error.message(),
        "None of the configured private key bundles matches the key this capsa was encrypted to. If this account rotated its key, add the earlier private key bundle with addPreviousPrivateKey()."
    );
    assert_eq!(detail_of(&error, "capsaId"), Some(served.id.as_str()));
}

#[tokio::test]
async fn receive_opens_a_capsa_wrapped_to_an_earlier_key_bundle_added_or_given_in_options() {
    // client-receive.test.ts:186-203
    let served = build_served("Before the rotation", &[], &[]);
    let (_server, client) = receiving(&served, RECIPIENT, stranger(), None).await;
    client
        .add_previous_private_key(key_of(recipient()))
        .unwrap();
    assert_eq!(
        client
            .get_capsa(&capsa_id_of(&served))
            .await
            .unwrap()
            .subject
            .as_deref(),
        Some("Before the rotation")
    );

    let mock_api = receive_server(&served, RECIPIENT, None, &[]).await;
    let mut options = fast_options();
    options.previous_private_keys = vec![key_of(delegate()), key_of(recipient())];
    let client = CapsaraClient::with_options(mock_api.uri(), options).unwrap();
    client.login(creds()).await.unwrap();
    client.set_private_key(key_of(stranger())).unwrap();
    assert!(client.get_capsa(&capsa_id_of(&served)).await.is_ok());
}

#[tokio::test]
async fn receive_refuses_a_capsa_whose_signed_content_was_changed() {
    // client-receive.test.ts:206-219
    let served = build_served("Signed", &[], &[]);
    let mut response = served.response_for(RECIPIENT);
    response["keyCommitment"] = json!("f".repeat(64));
    let (_server, client) =
        receiving(&served, RECIPIENT, recipient(), Some(text_of(&response))).await;
    let error = client.get_capsa(&capsa_id_of(&served)).await.unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("SIGNATURE_VERIFICATION_FAILED", 0)
    );
    assert_eq!(error.message(), "Signature verification failed.");
}

#[tokio::test]
async fn receive_refuses_a_valid_capsa_served_under_another_capsa_id() {
    // client-receive.test.ts:221-234
    let asked = build_served("The one asked for", &[], &[]);
    let other = build_served("Another capsa", &[], &[]);
    let text = text_of(&other.response_for(RECIPIENT));
    let (_server, client) = receiving(&asked, RECIPIENT, recipient(), Some(text)).await;
    let error = client.get_capsa(&capsa_id_of(&asked)).await.unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("SIGNATURE_VERIFICATION_FAILED", 0)
    );
    assert_eq!(detail_of(&error, "capsaId"), Some(asked.id.as_str()));
}

#[tokio::test]
async fn receive_refuses_capsa_text_that_states_a_member_name_twice() {
    // client-receive.test.ts:236-250
    let served = build_served("Twice", &[], &[]);
    let text = serde_json::to_string(&served.response_for(RECIPIENT)).unwrap();
    let doubled = format!("{{\"creator\":\"party_creator\",{}", &text[1..]);
    assert!(serde_json::from_str::<Value>(&doubled).is_ok());
    let (_server, client) =
        receiving(&served, RECIPIENT, recipient(), Some(doubled.into_bytes())).await;
    let error = client.get_capsa(&capsa_id_of(&served)).await.unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("VALIDATION_ERROR", 0));
    let error = client
        .get_capsa_raw(&capsa_id_of(&served))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "VALIDATION_ERROR");
}

#[tokio::test]
async fn receive_reports_a_capsa_in_the_earlier_format_as_unsupported_suite() {
    // client-receive.test.ts:252-267
    let served = build_served("Old", &[], &[]);
    let mut response = served.response_for(RECIPIENT);
    response["signature"] =
        json!({ "algorithm": "RS256", "protected": "p", "payload": "q", "signature": "s" });
    let (_server, client) =
        receiving(&served, RECIPIENT, recipient(), Some(text_of(&response))).await;
    let error = client.get_capsa(&capsa_id_of(&served)).await.unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("UNSUPPORTED_SUITE", 0)
    );
    assert_eq!(
        error.message(),
        "This capsa uses a version or cryptographic suite that is not supported here. If you are using a Capsara SDK, upgrade to the latest version."
    );
}

#[tokio::test]
async fn receive_refuses_a_fetched_capsa_without_keychain_digests() {
    // client.getCapsa treats every server capsa as a fetched one: keychain.digests must be there
    let served = build_served("No digests", &[], &[]);
    let mut response = served.response_for(RECIPIENT);
    response["keychain"]
        .as_object_mut()
        .unwrap()
        .remove("digests");
    let (_server, client) =
        receiving(&served, RECIPIENT, recipient(), Some(text_of(&response))).await;
    let error = client.get_capsa(&capsa_id_of(&served)).await.unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("SIGNATURE_VERIFICATION_FAILED", 0)
    );
}

/// Counts the requests whose path holds `/files/` or `/blob/`.
async fn file_requests(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().contains("/files/") || r.url.path().starts_with("/blob/"))
        .count()
}

fn served_with_file(subject: &str) -> Served {
    build_served_with(
        |builder| builder.with_subject(subject).with_body("body"),
        &[("report.txt", b"a file of the capsa".to_vec())],
        &[],
    )
}

/// getCapsa is refused; a download of the same capsa must then fetch and verify the capsa again
/// (the client holds no key for it), fail the same way, and never ask for the file.
async fn expect_nothing_cached(mock_api: &MockServer, client: &CapsaraClient, served: &Served) {
    let route = format!("/api/capsas/{}", served.id);
    let id = capsa_id_of(served);
    let file_id = FileId::from(served.file_id.as_str());

    let refused = client.get_capsa(&id).await.unwrap_err();
    assert_eq!(
        (refused.code(), refused.status_code()),
        ("SIGNATURE_VERIFICATION_FAILED", 0)
    );
    assert_eq!(detail_of(&refused, "capsaId"), Some(served.id.as_str()));
    assert_eq!(count_path(mock_api, &route).await, 1);

    let download = client.download_file(&id, &file_id).await.unwrap_err();
    assert_eq!(download.code(), "SIGNATURE_VERIFICATION_FAILED");
    assert_eq!(detail_of(&download, "capsaId"), Some(served.id.as_str()));
    assert_eq!(count_path(mock_api, &route).await, 2);
    assert_eq!(file_requests(mock_api).await, 0);

    let again = client.download_file(&id, &file_id).await.unwrap_err();
    assert_eq!(again.code(), "SIGNATURE_VERIFICATION_FAILED");
    assert_eq!(count_path(mock_api, &route).await, 3);
    assert_eq!(file_requests(mock_api).await, 0);
}

#[tokio::test]
async fn receive_a_capsa_whose_signed_content_was_changed_leaves_no_key_or_file_metadata() {
    // client-receive.test.ts:271-317
    let served = served_with_file("Tampered in transit");
    let mut response = served.response_for(RECIPIENT);
    assert!(response["bodyIV"].is_string());
    let other_iv = "BwcHBwcHBwcHBwcH";
    assert_ne!(response["bodyIV"], other_iv);
    response["bodyIV"] = json!(other_iv);
    let (mock_api, client) =
        receiving(&served, RECIPIENT, recipient(), Some(text_of(&response))).await;
    expect_nothing_cached(&mock_api, &client, &served).await;
}

#[tokio::test]
async fn receive_a_valid_capsa_served_under_another_capsa_id_leaves_no_key_or_file_metadata() {
    // client-receive.test.ts:319-336
    let asked = served_with_file("The one asked for");
    let other = served_with_file("Another capsa");
    assert_ne!(asked.id, other.id);
    let text = text_of(&other.response_for(RECIPIENT));
    let (server, client) = receiving(&asked, RECIPIENT, recipient(), Some(text)).await;
    expect_nothing_cached(&server, &client, &asked).await;

    // Nothing was stored under the id the response stated either: the other capsa is fetched
    // again, and no file is
    let before = file_requests(&server).await;
    let result = client
        .download_file(&capsa_id_of(&other), &FileId::from(other.file_id.as_str()))
        .await;
    assert!(result.is_err());
    assert_eq!(file_requests(&server).await, before);
    assert_eq!(
        count_path(&server, &format!("/api/capsas/{}", other.id)).await,
        1
    );
}

#[tokio::test]
async fn receive_the_control_the_same_capsa_served_unchanged_is_cached_and_its_file_downloads_without_a_second_fetch()
 {
    // client-receive.test.ts:338-348
    let served = served_with_file("Unchanged");
    let (mock_api, client) = receiving(&served, RECIPIENT, recipient(), None).await;
    client.get_capsa(&capsa_id_of(&served)).await.unwrap();
    let file = client
        .download_file(
            &capsa_id_of(&served),
            &FileId::from(served.file_id.as_str()),
        )
        .await
        .unwrap();
    assert_eq!(file.data, b"a file of the capsa");
    assert_eq!(
        count_path(&mock_api, &format!("/api/capsas/{}", served.id)).await,
        1
    );
}

/// A capsa with a file that gzip makes smaller and one it does not.
fn served_with_two_files() -> (Served, Vec<u8>, Vec<u8>) {
    let large: Vec<u8> = "capsara ".repeat(512).into_bytes();
    let small = b"a small file".to_vec();
    let served = build_served_with(
        |builder| builder,
        &[("large.txt", large.clone()), ("small.txt", small.clone())],
        &[],
    );
    (served, large, small)
}

#[tokio::test]
async fn receive_downloads_checks_and_decrypts_each_file_of_the_capsa() {
    // client-receive.test.ts:363-385
    let (served, large, small) = served_with_two_files();
    let (mock_api, client) = receiving(&served, RECIPIENT, recipient(), None).await;
    let id = capsa_id_of(&served);
    let decrypted = client.get_capsa(&id).await.unwrap();
    let ids = served.file_ids();
    let first = client
        .download_file(&id, &FileId::from(ids[0].as_str()))
        .await
        .unwrap();
    let second = client
        .download_file(&id, &FileId::from(ids[1].as_str()))
        .await
        .unwrap();
    assert_eq!(decrypted.files[0].compressed, Some(true));
    assert_eq!(decrypted.stats.file_count, 2);
    assert_eq!(
        decrypted.stats.total_size,
        decrypted.files[0].size + decrypted.files[1].size
    );
    assert_eq!(first.data, large);
    assert_eq!(first.filename, "large.txt");
    assert_eq!(second.data, small);
    assert_eq!(second.filename, "small.txt");
    assert_eq!(second.safe_filename, "small.txt");
    // The capsa was fetched once: the downloads used the verified metadata the client cached
    assert_eq!(
        count_path(&mock_api, &format!("/api/capsas/{}", served.id)).await,
        1
    );
}

#[tokio::test]
async fn receive_fetches_and_verifies_the_capsa_first_when_it_is_not_cached() {
    // client-receive.test.ts:387-398
    let (served, large, _) = served_with_two_files();
    let (mock_api, client) = receiving(&served, RECIPIENT, recipient(), None).await;
    let result = client
        .download_file(
            &capsa_id_of(&served),
            &FileId::from(served.file_ids()[0].as_str()),
        )
        .await
        .unwrap();
    assert_eq!(result.data, large);
    assert_eq!(
        count_path(&mock_api, &format!("/api/capsas/{}", served.id)).await,
        1
    );
}

#[tokio::test]
async fn receive_refuses_bytes_that_are_not_the_signed_blob_with_file_hash_mismatch() {
    // client-receive.test.ts:400-421
    let (served, _, small) = served_with_two_files();
    let ids = served.file_ids();
    // Blob storage returns the other file of the same capsa: valid ciphertext, the wrong file
    let wrong = served.built.files[1].data.clone();
    let mock_api = receive_server(&served, RECIPIENT, None, &[(ids[0].clone(), wrong)]).await;
    let client = client(&mock_api);
    client.login(creds()).await.unwrap();
    client.set_private_key(key_of(recipient())).unwrap();
    let id = capsa_id_of(&served);
    let error = client
        .download_file(&id, &FileId::from(ids[0].as_str()))
        .await
        .unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("FILE_HASH_MISMATCH", 0)
    );
    assert_eq!(
        error.message(),
        "File content does not match its signed hash."
    );
    assert_eq!(detail_of(&error, "capsaId"), Some(served.id.as_str()));
    assert_eq!(detail_of(&error, "fileId"), Some(ids[0].as_str()));
    // The other file is untouched and still downloads
    let second = client
        .download_file(&id, &FileId::from(ids[1].as_str()))
        .await
        .unwrap();
    assert_eq!(second.data, small);
}

#[tokio::test]
async fn receive_refuses_a_compressed_file_larger_than_the_max_decompressed_size_option() {
    // client-receive.test.ts:423-437 and capsara-client.test.ts:399-409
    let (served, large, small) = served_with_two_files();
    let mock_api = receive_server(&served, RECIPIENT, None, &[]).await;
    let mut options = fast_options();
    options.max_decompressed_size = large.len() as u64 - 1;
    let client = CapsaraClient::with_options(mock_api.uri(), options).unwrap();
    client.login(creds()).await.unwrap();
    client.set_private_key(key_of(recipient())).unwrap();
    let ids = served.file_ids();
    let id = capsa_id_of(&served);
    let error = client
        .download_file(&id, &FileId::from(ids[0].as_str()))
        .await
        .unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("DOWNLOAD_FAILED", 0));
    assert_eq!(
        error.message(),
        "The file could not be downloaded, decrypted or decompressed."
    );
    // The limit is on decompressed size: the file that is not compressed still downloads
    let second = client
        .download_file(&id, &FileId::from(ids[1].as_str()))
        .await
        .unwrap();
    assert_eq!(second.data, small);
}

#[test]
fn constructor_gives_the_download_service_a_1_gib_decompression_limit_by_default() {
    // capsara-client.test.ts:399-409
    assert_eq!(ClientOptions::new().max_decompressed_size, 1_073_741_824);
}

#[tokio::test]
async fn keys_keeps_every_earlier_private_key_bundle_across_two_rotations() {
    // capsara-client.test.ts:1051-1064: the capsa is wrapped to the recipient key, which two
    // rotations later is still among the kept bundles
    let server = rotation_server().await;
    let client = ready(&server).await;
    client.rotate_key(RotateKeyOptions::new()).await.unwrap();
    let second = client.rotate_key(RotateKeyOptions::new()).await.unwrap();
    assert_ne!(
        second.key_bundle.public_key_fingerprint,
        recipient().bundle.fingerprint
    );
    assert_eq!(
        client.get_capsa(&cid()).await.unwrap().subject.as_deref(),
        Some("Client Subject")
    );
}

#[tokio::test]
async fn keys_returns_the_new_key_bundle_and_the_server_record_from_rotate_key() {
    // capsara-client.test.ts:1042-1052
    let server = rotation_server().await;
    let client = ready(&server).await;
    let rotation = client.rotate_key(RotateKeyOptions::new()).await.unwrap();
    // the new private key bundle loads, and its public half is what the server recorded
    assert_eq!(
        rotation.server_info.public_key_bundle,
        rotation.key_bundle.public_key_bundle
    );
    let other = client_for_loading();
    other
        .set_private_key(rotation.key_bundle.private_key_bundle)
        .unwrap();
}

fn client_for_loading() -> CapsaraClient {
    CapsaraClient::new("https://api.example.com").unwrap()
}

#[tokio::test]
async fn capsa_ids_that_are_not_capsa_ids_are_refused_by_the_client_before_any_request() {
    // capsa-service.test.ts:665-698 at the client: no request reaches the server
    let server = api().await;
    let client = ready(&server).await;
    let before = server.received_requests().await.unwrap().len();
    for id in [
        "capsa_123",
        "capsa_AAAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "capsa_AAAAAAAAAAAAAAAAAAAA/x",
        "../account/key",
        "capsa_AAAAAAAAAAAAAAAAAAAA?x",
        "capsa_AAAAAAAAAAAAAAAAAAAA#x",
        "capsa_AAAAAAAAAAAAAAAAAAAAAA\n",
        "",
    ] {
        let id = CapsaId::from(id);
        for error in [
            client.get_capsa(&id).await.unwrap_err(),
            client.get_capsa_raw(&id).await.unwrap_err(),
            client.delete_capsa(&id).await.unwrap_err(),
            client
                .get_audit_entries(&id, &AuditFilters::new())
                .await
                .unwrap_err(),
            client.download_file(&id, &fid()).await.unwrap_err(),
        ] {
            assert_eq!(
                (error.code(), error.status_code()),
                ("VALIDATION_ERROR", 0),
                "{id:?}"
            );
        }
    }
    assert_eq!(server.received_requests().await.unwrap().len(), before);
}

#[tokio::test]
async fn a_426_is_surfaced_as_sdk_upgrade_required_and_never_retried() {
    // upload-service.test.ts / retry-interceptor.test.ts (PQ1): a server that no longer accepts
    // this SDK version
    let server = MockServer::start().await;
    reply(
        &server,
        "GET",
        "/api/capsas",
        426,
        json!({ "error": { "code": "SDK_UPGRADE_REQUIRED", "message": "Upgrade the SDK to 3.0.0" } }),
    )
    .await;
    let mut options = fast_options();
    options.retry.max_retries = 3;
    let client = CapsaraClient::with_options(server.uri(), options).unwrap();
    let error = client
        .list_capsas(&CapsaListFilters::new())
        .await
        .unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("SDK_UPGRADE_REQUIRED", 426)
    );
    assert_eq!(error.message(), "Upgrade the SDK to 3.0.0");
    assert!(!error.is_retryable());
    assert_eq!(count_path(&server, "/api/capsas").await, 1);
}
