//! Ports of `internal/services/download-service.test.ts`.
//!
//! The TS test mocks axios and the decryptor. These run the real service against wiremock, which
//! serves both the API (`/api/capsas/{id}/files/{id}/download`) and the blob (`/blob/f`). The
//! blob is the real output of the builder, so the signed size and hash are the real ones, and the
//! verified file the service takes is the one the builder wrote.

use std::sync::Arc;
use std::time::Duration;

use capsara_crypto::aead as primitive_aead;
use capsara_crypto::encoding::base64url_encode;
use serde_json::{Value, json};
use wiremock::matchers::{header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::support::{both_keys, buildable, creator, master_key_for, recipient};
use crate::builder::FileInput;
use crate::crypto::random::generate_iv;
use crate::decrypt::{DEFAULT_MAX_DECOMPRESSED_SIZE, VerifiedFile};
use crate::error::Error;
use crate::http::{HttpClient, RetryConfig, RetryPolicy, TimeoutConfig};
use crate::ids::{CapsaId, FileId};
use crate::logging::Logger;
use crate::secrets::{AccessToken, MasterKey, RefreshToken};
use crate::services::auth::AuthService;
use crate::services::download::DownloadService;
use crate::util::on_behalf_of::OnBehalfOf;

const MAX: u64 = DEFAULT_MAX_DECOMPRESSED_SIZE;
/// Ids that pass the id patterns, for the requests that carry no built file.
const CAPSA: &str = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
const FILE: &str = "file_AAAAAAAAAAAAAAAA.enc";

struct Fixture {
    server: MockServer,
    service: DownloadService,
    auth: Arc<AuthService>,
    /// The retry policy of the client, a clone that shares its record of waits.
    retry: RetryPolicy,
}

async fn fixture(max_retries: u32) -> Fixture {
    let server = MockServer::start().await;
    let mut retry = RetryConfig::new();
    retry.max_retries = max_retries;
    retry.base_delay = Duration::from_millis(1);
    retry.max_delay = Duration::from_millis(20);
    let policy = RetryPolicy::from_config(&retry, &Logger::silent());
    let http = Arc::new(
        HttpClient::new(
            &server.uri(),
            "UA/1.0".to_owned(),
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
    auth.set_token(AccessToken::new("test-token"));
    Fixture {
        service: DownloadService::new(Arc::clone(&auth), http),
        auth,
        server,
        retry: policy,
    }
}

fn capsa() -> CapsaId {
    CapsaId::from(CAPSA)
}

fn file() -> FileId {
    FileId::from(FILE)
}

/// One file of a really built capsa: its ids, the master key, the verified file the service is
/// given and the encrypted body the blob endpoint serves.
struct Blob {
    capsa: CapsaId,
    file: FileId,
    key: MasterKey,
    verified: VerifiedFile,
    body: Vec<u8>,
}

impl Blob {
    /// The file name is sealed again under the same key, so a name the builder refuses (it has a
    /// path in it) can still be what the receiver finds in the capsa.
    fn with_name(mut self, name: &str) -> Self {
        let iv = generate_iv().unwrap();
        let sealed =
            primitive_aead::seal_owned(self.key.as_bytes(), &iv, &[], name.as_bytes().to_vec())
                .unwrap();
        self.verified.encrypted_filename = base64url_encode(&sealed.ciphertext);
        self.verified.filename_iv = base64url_encode(&iv);
        self.verified.filename_auth_tag = base64url_encode(&sealed.tag);
        self
    }
}

/// A sealed file body and the verified file that opens it, for `plain` (gzipped when it is
/// `compressed` and smaller that way).
fn sealed(plain: &[u8], name: &str, compressed: bool) -> Blob {
    let input = FileInput::from_bytes(plain.to_vec(), name, None);
    let input = if compressed {
        input
    } else {
        input.without_compression()
    };
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(input)
        .unwrap()
        .build(&both_keys())
        .unwrap();
    let metadata = &built.capsa.files[0];
    assert_eq!(metadata.compressed == Some(true), compressed);
    Blob {
        capsa: built.capsa.package_id.clone(),
        file: metadata.file_id.clone(),
        key: master_key_for(&built, creator(), recipient()),
        verified: VerifiedFile::from(metadata),
        body: built.files[0].data.clone(),
    }
}

async fn mount_url(server: &MockServer, blob: &Blob, blob_path: &str) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/capsas/{}/files/{}/download",
            blob.capsa, blob.file
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "fileId": blob.file.as_str(),
            "downloadUrl": format!("{}{blob_path}?sig=x", server.uri()),
            "expiresAt": "2025-12-31T23:59:59Z",
        })))
        .mount(server)
        .await;
}

async fn mount_blob(server: &MockServer, body: Vec<u8>) {
    Mock::given(method("GET"))
        .and(path("/blob/f"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(server)
        .await;
}

impl Fixture {
    async fn download(&self, blob: &Blob) -> crate::error::Result<crate::types::DecryptedFile> {
        self.service
            .download_and_decrypt(
                &blob.capsa,
                &blob.file,
                &blob.key,
                &blob.verified,
                MAX,
                None,
            )
            .await
    }
}

fn code(error: &Error) -> (&str, u16) {
    (error.code(), error.status_code())
}

async fn blob_hits(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/blob/f")
        .count()
}

// ---- getFileDownloadUrl (download-service.test.ts:100-210) ----

#[tokio::test]
async fn url_should_get_download_url_for_file() {
    // download-service.test.ts:101-127
    let f = fixture(0).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/capsas/{CAPSA}/files/{FILE}/download")))
        .and(query_param("expires", "60"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "fileId": FILE,
            "downloadUrl": "https://blob.storage.com/files/file_123",
            "expiresAt": "2025-12-31T23:59:59Z",
        })))
        .mount(&f.server)
        .await;
    let (url, expires) = f
        .service
        .get_file_download_url(&capsa(), &file(), None)
        .await
        .unwrap();
    assert_eq!(url, "https://blob.storage.com/files/file_123");
    assert_eq!(expires, "2025-12-31T23:59:59Z");
}

#[tokio::test]
async fn url_should_name_whom_it_is_for_in_the_query() {
    let f = fixture(0).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/capsas/{CAPSA}/files/{FILE}/download")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "downloadUrl": "https://blob.storage.com/files/file_123",
            "expiresAt": "2025-12-31T23:59:59Z",
        })))
        .mount(&f.server)
        .await;
    f.service
        .get_file_download_url(&capsa(), &file(), Some(&OnBehalfOf::All))
        .await
        .unwrap();
    f.service
        .get_file_download_url(&capsa(), &file(), Some(&OnBehalfOf::parties(["a", "b"])))
        .await
        .unwrap();
    let error = f
        .service
        .get_file_download_url(&capsa(), &file(), Some(&OnBehalfOf::Parties(Vec::new())))
        .await
        .unwrap_err();
    assert_eq!(code(&error), ("VALIDATION_ERROR", 0));
    let requests = f.server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].url.query(),
        Some("expires=60&onBehalfOfAll=true")
    );
    assert_eq!(
        requests[1].url.query(),
        Some("expires=60&onBehalfOf=a&onBehalfOf=b")
    );
}

#[tokio::test]
async fn url_should_expose_the_server_code_verbatim() {
    // download-service.test.ts:151-165
    let f = fixture(0).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404).set_body_json(
            json!({ "error": { "code": "FILE_NOT_FOUND", "message": "File not found" } }),
        ))
        .mount(&f.server)
        .await;
    let error = f
        .service
        .get_file_download_url(&capsa(), &file(), None)
        .await
        .unwrap_err();
    assert_eq!(code(&error), ("FILE_NOT_FOUND", 404));
    assert!(matches!(&error, Error::Api(inner) if inner.domain == crate::error::ApiDomain::Capsa));
}

#[tokio::test]
async fn url_throws_invalid_response_for_a_2xx_body_that_is_not_an_object() {
    // download-service.test.ts:167-186 (HTML text, JSON null, an array)
    for body in [
        "<html>gateway</html>",
        "null",
        "[{\"downloadUrl\":\"https://blob\"}]",
    ] {
        let f = fixture(0).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&f.server)
            .await;
        let error = f
            .service
            .get_file_download_url(&capsa(), &file(), None)
            .await
            .unwrap_err();
        assert_eq!(code(&error), ("INVALID_RESPONSE", 0), "{body}");
        assert_eq!(
            error.details(),
            Some(&json!({ "capsaId": CAPSA, "fileId": FILE }))
        );
    }
}

#[tokio::test]
async fn url_reports_a_missing_or_empty_download_url_as_invalid_response_when_downloading() {
    // download-service.test.ts:188-201: a download response without a URL is an unexpected
    // response body, not a failed download, and no blob request follows
    for body in [
        json!({ "fileId": FILE }),
        json!({ "downloadUrl": "", "expiresAt": "x" }),
        json!({ "downloadUrl": null }),
    ] {
        let f = fixture(0).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body))
            .mount(&f.server)
            .await;
        let blob = sealed(b"x", "a.txt", false);
        let error = f.download(&blob).await.unwrap_err();
        assert_eq!(code(&error), ("INVALID_RESPONSE", 0), "{body}");
        assert_eq!(
            error.details(),
            Some(&json!({ "capsaId": blob.capsa.as_str(), "fileId": blob.file.as_str() }))
        );
        assert_eq!(blob_hits(&f.server).await, 0);
    }
}

#[tokio::test]
async fn url_should_tolerate_a_body_that_is_not_in_the_standard_shape() {
    // download-service.test.ts:203-212
    let f = fixture(0).await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(json!({ "message": "File not found" })),
        )
        .mount(&f.server)
        .await;
    let error = f
        .service
        .get_file_download_url(&capsa(), &file(), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "HTTP_404");
    assert_eq!(error.message(), "Not Found");
}

#[tokio::test]
async fn url_refuses_a_capsa_or_file_id_that_is_not_one_before_any_request() {
    // The ids are asserted before they are placed in a URL path: VALIDATION_ERROR, no HTTP call
    let cases = [
        ("capsa_123", FILE),
        (CAPSA, "file_123"),
        ("capsa_../../etc/passwdAAAA", FILE),
        (CAPSA, "file_a/b.enc"),
        ("", FILE),
        (CAPSA, ""),
    ];
    for (capsa_id, file_id) in cases {
        let f = fixture(0).await;
        let error = f
            .service
            .get_file_download_url(&CapsaId::from(capsa_id), &FileId::from(file_id), None)
            .await
            .unwrap_err();
        assert_eq!(
            code(&error),
            ("VALIDATION_ERROR", 0),
            "{capsa_id} {file_id}"
        );
        assert!(f.server.received_requests().await.unwrap().is_empty());

        let blob = sealed(b"x", "a.txt", false);
        let error = f
            .service
            .download_and_decrypt(
                &CapsaId::from(capsa_id),
                &FileId::from(file_id),
                &blob.key,
                &blob.verified,
                MAX,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(
            code(&error),
            ("VALIDATION_ERROR", 0),
            "{capsa_id} {file_id}"
        );
        let mut sink: Vec<u8> = Vec::new();
        let error = f
            .service
            .download_and_decrypt_to(
                &CapsaId::from(capsa_id),
                &FileId::from(file_id),
                &blob.key,
                &blob.verified,
                MAX,
                None,
                &mut sink,
            )
            .await
            .unwrap_err();
        assert_eq!(
            code(&error),
            ("VALIDATION_ERROR", 0),
            "{capsa_id} {file_id}"
        );
        assert_eq!(sink, [] as [u8; 0]);
        assert!(f.server.received_requests().await.unwrap().is_empty());
    }
}

// ---- downloadAndDecryptFile (download-service.test.ts:244-475) ----

#[tokio::test]
async fn decrypt_should_return_a_safe_file_name_alongside_the_original() {
    // download-service.test.ts:245-267
    let f = fixture(0).await;
    let blob = sealed(b"plain", "a.txt", false).with_name("../../.ssh/authorized_keys");
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, blob.body.clone()).await;
    let result = f.download(&blob).await.unwrap();
    assert_eq!(result.filename, "../../.ssh/authorized_keys");
    assert_eq!(result.safe_filename, "authorized_keys");
}

#[tokio::test]
async fn decrypt_should_download_and_decrypt_file() {
    // download-service.test.ts:269-312
    let f = fixture(0).await;
    let blob = sealed(b"decrypted-content", "original-filename.txt", false);
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, blob.body.clone()).await;
    let result = f.download(&blob).await.unwrap();
    assert_eq!(result.data, b"decrypted-content");
    assert_eq!(result.filename, "original-filename.txt");
    // the blob request carries no SDK headers or credentials of its own
    let seen = f.server.received_requests().await.unwrap();
    let blob_request = seen.iter().find(|r| r.url.path() == "/blob/f").unwrap();
    assert!(blob_request.headers.get("authorization").is_none());
    assert!(blob_request.headers.get("x-sdk-version").is_none());
    assert_eq!(blob_request.url.query(), Some("sig=x"));
}

#[tokio::test]
async fn decrypt_should_handle_compressed_files() {
    // download-service.test.ts:314-346
    let f = fixture(0).await;
    let plain = vec![b'a'; 4000];
    let blob = sealed(&plain, "file.txt", true);
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, blob.body.clone()).await;
    let result = f.download(&blob).await.unwrap();
    assert_eq!(result.data, plain);
}

#[tokio::test]
async fn decrypt_refuses_a_changed_blob_as_file_hash_mismatch_before_decrypting() {
    // download-service.test.ts:348-372: the bytes are checked against the signed hash first
    let f = fixture(0).await;
    let mut blob = sealed(b"secret", "a.txt", false);
    blob.body[0] ^= 1;
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, blob.body.clone()).await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("FILE_HASH_MISMATCH", 0));
    assert_eq!(
        error.details(),
        Some(&json!({ "capsaId": blob.capsa.as_str(), "fileId": blob.file.as_str() }))
    );
}

#[tokio::test]
async fn decrypt_refuses_a_shorter_blob_as_file_hash_mismatch() {
    let f = fixture(0).await;
    let blob = sealed(b"a longer secret", "a.txt", false);
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, blob.body[..blob.body.len() - 1].to_vec()).await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("FILE_HASH_MISMATCH", 0));
}

#[tokio::test]
async fn decrypt_refuses_a_body_longer_than_the_signed_size_as_file_hash_mismatch() {
    // A blob longer than the signed size cannot be the signed blob: FILE_HASH_MISMATCH, not
    // DOWNLOAD_FAILED, and nothing is written to a sink
    let f = fixture(0).await;
    let blob = sealed(b"secret", "a.txt", false);
    let mut longer = blob.body.clone();
    longer.push(0);
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, longer).await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("FILE_HASH_MISMATCH", 0));
    assert_eq!(
        error.details(),
        Some(&json!({ "capsaId": blob.capsa.as_str(), "fileId": blob.file.as_str() }))
    );
    let mut sink: Vec<u8> = Vec::new();
    let error = f
        .service
        .download_and_decrypt_to(
            &blob.capsa,
            &blob.file,
            &blob.key,
            &blob.verified,
            MAX,
            None,
            &mut sink,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), "FILE_HASH_MISMATCH");
    assert_eq!(sink, [] as [u8; 0]);
}

#[tokio::test]
async fn decrypt_reports_the_right_blob_under_another_master_key_as_download_failed() {
    let f = fixture(0).await;
    let mut blob = sealed(b"secret", "a.txt", false);
    blob.key = MasterKey::from_slice(&[0x42; 32]).unwrap();
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, blob.body.clone()).await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("DOWNLOAD_FAILED", 0));
}

#[tokio::test]
async fn decrypt_should_keep_410_errors_from_the_download_url_request_as_is() {
    // download-service.test.ts:374-424 (ENVELOPE_EXPIRED, FILE_EXPIRED, ENVELOPE_DELETED)
    for (error_code, details) in [
        (
            "ENVELOPE_EXPIRED",
            json!({ "status": "expired", "expiredAt": "2026-01-01T00:00:00.000Z" }),
        ),
        (
            "FILE_EXPIRED",
            json!({ "fileId": "file_123", "expiredAt": "2026-01-01T00:00:00.000Z" }),
        ),
        (
            "ENVELOPE_DELETED",
            json!({ "status": "soft_deleted", "deletedAt": "2026-01-01T00:00:00.000Z" }),
        ),
    ] {
        let f = fixture(0).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(410).set_body_json(
                json!({ "error": { "code": error_code, "message": "gone", "details": details } }),
            ))
            .mount(&f.server)
            .await;
        let blob = sealed(b"x", "a.txt", false);
        let error = f.download(&blob).await.unwrap_err();
        assert_eq!(code(&error), (error_code, 410));
        assert_eq!(error.details(), Some(&details));
        assert_eq!(blob_hits(&f.server).await, 0);
    }
}

#[tokio::test]
async fn decrypt_should_wrap_a_blob_storage_failure_as_download_failed() {
    // download-service.test.ts:426-439
    let f = fixture(0).await;
    let blob = sealed(b"x", "a.txt", false);
    mount_url(&f.server, &blob, "/blob/f").await;
    Mock::given(method("GET"))
        .and(path("/blob/f"))
        .respond_with(ResponseTemplate::new(403).set_body_string("AuthenticationFailed"))
        .mount(&f.server)
        .await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("DOWNLOAD_FAILED", 0));
}

#[tokio::test]
async fn decrypt_reports_network_error_not_download_failed_when_the_url_request_cannot_reach_the_api()
 {
    // download-service.test.ts:447-461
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
    let auth = Arc::new(AuthService::new(
        Arc::clone(&http),
        None,
        None,
        Logger::silent(),
    ));
    auth.set_token(AccessToken::new("t"));
    let service = DownloadService::new(auth, http);
    let blob = sealed(b"x", "a.txt", false);
    let error = service
        .download_and_decrypt(
            &blob.capsa,
            &blob.file,
            &blob.key,
            &blob.verified,
            MAX,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(code(&error), ("NETWORK_ERROR", 0));
    assert!(error.details().unwrap()["originalError"].is_string());
}

#[tokio::test]
async fn decrypt_passes_an_auth_error_from_the_download_url_request_through_unchanged() {
    // download-service.test.ts:472-483
    let f = fixture(0).await;
    f.auth
        .set_tokens(AccessToken::new("expired"), RefreshToken::new("revoked"));
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({ "error": { "code": "UNAUTHORIZED", "message": "x" } })),
        )
        .mount(&f.server)
        .await;
    Mock::given(method("POST")).and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({ "error": { "code": "INVALID_REFRESH_TOKEN", "message": "Refresh token revoked" } })))
        .mount(&f.server).await;
    let blob = sealed(b"x", "a.txt", false);
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("INVALID_REFRESH_TOKEN", 401));
}

#[tokio::test]
async fn decrypt_reports_a_blob_non_2xx_as_download_failed_with_the_status_only_in_original_error()
{
    // download-service.test.ts:485-507
    let f = fixture(0).await;
    let blob = sealed(b"x", "a.txt", false);
    mount_url(&f.server, &blob, "/blob/f").await;
    Mock::given(method("GET"))
        .and(path("/blob/f"))
        .respond_with(ResponseTemplate::new(403).set_body_string("AuthenticationFailed"))
        .mount(&f.server)
        .await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("DOWNLOAD_FAILED", 0));
    let details = error.details().unwrap();
    assert_eq!(details["capsaId"], blob.capsa.as_str());
    assert_eq!(details["fileId"], blob.file.as_str());
    assert_eq!(
        details["originalError"],
        "Request failed with status code 403"
    );
}

#[tokio::test]
async fn decrypt_reports_a_non_2xx_blob_body_larger_than_the_signed_size_as_the_status_not_a_hash_mismatch()
 {
    // The cap on the body applies to a success only: an error document longer than the signed
    // size is cut by the transport and reported as the status
    let f = fixture(0).await;
    let blob = sealed(b"x", "a.txt", false);
    mount_url(&f.server, &blob, "/blob/f").await;
    Mock::given(method("GET"))
        .and(path("/blob/f"))
        .respond_with(ResponseTemplate::new(403).set_body_bytes(vec![b'e'; 4096]))
        .mount(&f.server)
        .await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("DOWNLOAD_FAILED", 0));
    assert_eq!(
        error.details().unwrap()["originalError"],
        "Request failed with status code 403"
    );
}

#[tokio::test]
async fn decrypt_reports_a_blob_network_failure_as_download_failed_not_network_error() {
    // download-service.test.ts:509-528
    let f = fixture(0).await;
    let blob = sealed(b"x", "a.txt", false);
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/capsas/{}/files/{}/download",
            blob.capsa, blob.file
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "downloadUrl": format!("http://127.0.0.1:{port}/blob/f"), "expiresAt": "x" }),
        ))
        .mount(&f.server)
        .await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("DOWNLOAD_FAILED", 0));
    let details = error.details().unwrap();
    assert_eq!(
        (details["capsaId"].as_str(), details["fileId"].as_str()),
        (Some(blob.capsa.as_str()), Some(blob.file.as_str()))
    );
    assert!(details["originalError"].is_string());
}

#[tokio::test]
async fn decrypt_reports_a_decompression_failure_as_download_failed() {
    // download-service.test.ts:530-547 (a body that decrypts but is not gzip, flagged compressed)
    let f = fixture(0).await;
    let mut blob = sealed(b"not gzip at all", "a.txt", false);
    blob.verified.compressed = true;
    blob.verified.original_size = Some(15);
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, blob.body.clone()).await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("DOWNLOAD_FAILED", 0));
    assert_eq!(
        error.details(),
        Some(&json!({ "capsaId": blob.capsa.as_str(), "fileId": blob.file.as_str() }))
    );
}

#[tokio::test]
async fn decrypt_refuses_a_compressed_file_whose_signed_original_size_is_above_the_maximum() {
    // max_decompressed_size is the receiver's own limit, checked against the signed size
    let f = fixture(0).await;
    let blob = sealed(&vec![b'a'; 4000], "big.txt", true);
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, blob.body.clone()).await;
    let error = f
        .service
        .download_and_decrypt(
            &blob.capsa,
            &blob.file,
            &blob.key,
            &blob.verified,
            3999,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(code(&error), ("DOWNLOAD_FAILED", 0));
    let mut sink: Vec<u8> = Vec::new();
    let error = f
        .service
        .download_and_decrypt_to(
            &blob.capsa,
            &blob.file,
            &blob.key,
            &blob.verified,
            3999,
            None,
            &mut sink,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), "DOWNLOAD_FAILED");
    assert_eq!(sink, [] as [u8; 0]);
    let exact = f
        .service
        .download_and_decrypt(
            &blob.capsa,
            &blob.file,
            &blob.key,
            &blob.verified,
            4000,
            None,
        )
        .await
        .unwrap();
    assert_eq!(exact.data.len(), 4000);
}

#[tokio::test]
async fn decrypt_to_a_sink_streams_the_decompressed_bytes_and_reports_the_size() {
    // download-service.test.ts:269-346: the `download_file_to` form of the same flow
    let f = fixture(0).await;
    let plain = vec![b'z'; 5000];
    let blob = sealed(&plain, "streamed.txt", true);
    mount_url(&f.server, &blob, "/blob/f").await;
    mount_blob(&f.server, blob.body.clone()).await;
    let mut sink: Vec<u8> = Vec::new();
    let info = f
        .service
        .download_and_decrypt_to(
            &blob.capsa,
            &blob.file,
            &blob.key,
            &blob.verified,
            MAX,
            None,
            &mut sink,
        )
        .await
        .unwrap();
    assert_eq!(sink, plain);
    assert_eq!(info.filename, "streamed.txt");
    assert_eq!(info.size, 5000);
}

// ---- retry logic (download-service.test.ts:550-790) ----

#[tokio::test]
async fn retry_should_retry_on_503_and_429_statuses() {
    // download-service.test.ts:551-619
    for status in [503u16, 429] {
        let f = fixture(3).await;
        let blob = sealed(b"retry-me", "a.txt", false);
        mount_url(&f.server, &blob, "/blob/f").await;
        Mock::given(method("GET"))
            .and(path("/blob/f"))
            .respond_with(ResponseTemplate::new(status))
            .up_to_n_times(1)
            .mount(&f.server)
            .await;
        mount_blob(&f.server, blob.body.clone()).await;
        let result = f.download(&blob).await.unwrap();
        assert_eq!(result.data, b"retry-me", "{status}");
        assert_eq!(blob_hits(&f.server).await, 2);
    }
}

#[tokio::test]
async fn retry_should_stop_retrying_after_max_retries_exceeded() {
    // download-service.test.ts:621-663 (initial request plus 2 retries)
    let f = fixture(2).await;
    let blob = sealed(b"x", "a.txt", false);
    mount_url(&f.server, &blob, "/blob/f").await;
    Mock::given(method("GET"))
        .and(path("/blob/f"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&f.server)
        .await;
    let error = f.download(&blob).await.unwrap_err();
    assert_eq!(code(&error), ("DOWNLOAD_FAILED", 0));
    assert_eq!(blob_hits(&f.server).await, 3);
}

#[tokio::test]
async fn retry_should_not_retry_on_non_retryable_errors() {
    // download-service.test.ts:665-698
    let f = fixture(3).await;
    let blob = sealed(b"x", "a.txt", false);
    mount_url(&f.server, &blob, "/blob/f").await;
    Mock::given(method("GET"))
        .and(path("/blob/f"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&f.server)
        .await;
    assert!(f.download(&blob).await.is_err());
    assert_eq!(blob_hits(&f.server).await, 1);
}

#[tokio::test]
async fn retry_should_use_retry_after_from_the_response_body_and_header() {
    // download-service.test.ts:700-790 (server hints; the capped delay is asserted on the policy
    // in ported_tests::http)
    for answer in [
        ResponseTemplate::new(503).set_body_json(json!({ "error": { "retryAfter": 0 } })),
        ResponseTemplate::new(503).insert_header("retry-after", "0"),
    ] {
        let f = fixture(3).await;
        let blob = sealed(b"hinted", "a.txt", false);
        mount_url(&f.server, &blob, "/blob/f").await;
        Mock::given(method("GET"))
            .and(path("/blob/f"))
            .respond_with(answer)
            .up_to_n_times(1)
            .mount(&f.server)
            .await;
        mount_blob(&f.server, blob.body.clone()).await;
        let result = f.download(&blob).await.unwrap();
        assert_eq!(result.data, b"hinted");
        assert_eq!(
            f.retry.recorded_waits(),
            [Duration::ZERO],
            "the hint of 0 s is used instead of the backoff"
        );
    }
}

#[tokio::test]
async fn retry_should_retry_a_dropped_blob_connection() {
    // download-service.test.ts:790-805
    let f = fixture(3).await;
    let blob = sealed(b"after-drop", "a.txt", false);
    // a raw server drops the first connection, then serves the blob
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let body = blob.body.clone();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let mut index = 0;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            index += 1;
            if index == 1 {
                drop(stream);
                continue;
            }
            let mut buffer = [0u8; 2048];
            let mut seen = Vec::new();
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buffer[..n]),
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            drop(stream.write_all(head.as_bytes()));
            drop(stream.write_all(&body));
        }
    });
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/capsas/{}/files/{}/download",
            blob.capsa, blob.file
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "downloadUrl": format!("http://127.0.0.1:{port}/blob/f"), "expiresAt": "x" }),
        ))
        .mount(&f.server)
        .await;
    let result = f.download(&blob).await.unwrap();
    assert_eq!(result.data, b"after-drop");
}

#[tokio::test]
async fn blob_requests_carry_no_credentials_while_api_requests_do() {
    // download-service.test.ts:101-127 and the blob client note at :60: only the API call is
    // authenticated
    let f = fixture(0).await;
    let blob = sealed(b"x", "a.txt", false);
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/capsas/{}/files/{}/download",
            blob.capsa, blob.file
        )))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "downloadUrl": format!("{}/blob/f", f.server.uri()), "expiresAt": "x" }),
        ))
        .mount(&f.server)
        .await;
    mount_blob(&f.server, blob.body.clone()).await;
    f.download(&blob).await.unwrap();
    let seen: Vec<Value> = f
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| json!({ "path": r.url.path(), "auth": r.headers.get("authorization").is_some() }))
        .collect();
    assert_eq!(seen[0]["auth"], true);
    assert_eq!(seen[1]["auth"], false);
}
