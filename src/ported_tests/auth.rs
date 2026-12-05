//! Ports of `internal/services/auth-service.test.ts`, `auth-jwt-claims.test.ts` and
//! `internal/config/token-refresh.test.ts`.
//!
//! The TS tests mock the axios instance; these run the real `AuthService` against wiremock. The
//! auth-state callbacks (`onAuthChange`, `offAuthChange` and the login, refresh and logout
//! events) do not exist in the Rust SDK and are not ported.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::support::{Held, parity_vectors};
use crate::error::{ApiDomain, Error};
use crate::http::{ApiRequest, HttpClient, RetryConfig, RetryPolicy, TimeoutConfig};
use crate::logging::{LogCallback, Logger};
use crate::secrets::{AccessToken, RefreshToken};
use crate::services::auth::AuthService;
use crate::types::AuthCredentials;
use crate::util::time::now_ms;
use capsara_crypto::encoding::base64url_encode;

struct Env {
    server: MockServer,
    auth: Arc<AuthService>,
    logged: Arc<Mutex<Vec<String>>>,
}

fn quiet_retry() -> RetryConfig {
    let mut config = RetryConfig::new();
    config.max_retries = 0;
    config
}

fn http_for(base_url: &str) -> Arc<HttpClient> {
    Arc::new(
        HttpClient::new(
            base_url,
            "UA/1.0".to_owned(),
            TimeoutConfig::new(),
            RetryPolicy::from_config(&quiet_retry(), &Logger::silent()),
        )
        .unwrap(),
    )
}

fn capture_logger() -> (Logger, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let callback: LogCallback =
        Arc::new(move |line: &str| sink.lock().unwrap().push(line.to_owned()));
    (Logger::new(Some(callback)), lines)
}

async fn env() -> Env {
    let server = MockServer::start().await;
    let (sink_logger, logged) = capture_logger();
    let auth = Arc::new(AuthService::new(
        http_for(&server.uri()),
        None,
        None,
        sink_logger,
    ));
    Env {
        server,
        auth,
        logged,
    }
}

/// Like `env`, but the service reaches the server through a gate that holds the refresh answer.
async fn env_holding_refresh() -> (Env, Held) {
    let server = MockServer::start().await;
    let held = Held::start(&server, "/api/auth/refresh").await;
    let (sink_logger, logged) = capture_logger();
    let auth = Arc::new(AuthService::new(
        http_for(held.uri()),
        None,
        None,
        sink_logger,
    ));
    (
        Env {
            server,
            auth,
            logged,
        },
        held,
    )
}

/// A JWT with the default one-hour expiry and the expected claims, overridable per field.
fn jwt(extra: &Value, expires_in_secs: i64) -> String {
    let now = now_ms() / 1000;
    let mut payload = json!({
        "exp": now + expires_in_secs,
        "iat": now,
        "iss": "capsara.api",
        "aud": "capsara.api:app",
    });
    if let Some(map) = extra.as_object() {
        for (key, value) in map {
            payload[key] = value.clone();
        }
    }
    let header = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    format!(
        "{header}.{}.{}",
        base64url_encode(payload.to_string().as_bytes()),
        base64url_encode(b"mock-signature")
    )
}

fn party() -> Value {
    json!({ "id": "party_123", "email": "test@example.com", "name": "Test User", "type": "person" })
}

fn auth_body(access: &str, refresh: &str, expires_in: Value) -> Value {
    let mut body = json!({ "party": party(), "accessToken": access, "refreshToken": refresh });
    if !expires_in.is_null() {
        body["expiresIn"] = expires_in;
    }
    body
}

fn credentials(password: &str) -> AuthCredentials {
    AuthCredentials::new("party_abcdefghijklmnopqrstu", password)
}

async fn mount_json(server: &MockServer, verb: &str, route: &str, status: u16, body: Value) {
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

fn error_body(code: &str, message: &str) -> Value {
    json!({ "error": { "code": code, "message": message } })
}

async fn request_paths(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| r.url.path().to_owned())
        .collect()
}

fn api_error(error: &Error) -> &crate::error::ApiError {
    match error {
        Error::Api(inner) => inner,
        other => panic!("expected an API error, got {other:?}"),
    }
}

// ---- login (auth-service.test.ts:93-231) ----

#[tokio::test]
async fn login_should_login_with_valid_credentials() {
    // auth-service.test.ts:94-125
    let env = env().await;
    let token = jwt(&json!({ "sub": "party_123" }), 3600);
    Mock::given(method("POST"))
        .and(path("/api/auth/login"))
        .and(body_json(
            json!({ "partyId": "party_abcdefghijklmnopqrstu", "password": "password123" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_body(
            &token,
            "refresh_token",
            json!(3600),
        )))
        .mount(&env.server)
        .await;
    let result = env.auth.login(&credentials("password123")).await.unwrap();
    assert_eq!(result.party.id, "party_123");
    assert_eq!(env.auth.token().unwrap().as_str(), token);
    assert_eq!(env.auth.refresh_token().unwrap().as_str(), "refresh_token");
    assert!(env.auth.is_authenticated());
}

#[tokio::test]
async fn login_refuses_a_body_missing_access_or_refresh_token_as_invalid_response() {
    // The server always sends both tokens; a body without them is malformed, the same rule in every SDK
    for body in [
        json!({ "party": party(), "accessToken": "a", "expiresIn": 900 }),
        json!({ "party": party(), "accessToken": "a", "refreshToken": "", "expiresIn": 900 }),
        json!({ "party": party(), "refreshToken": "r", "expiresIn": 900 }),
        json!("ok"),
        json!([]),
    ] {
        let env = env().await;
        mount_json(&env.server, "POST", "/api/auth/login", 200, body.clone()).await;
        let error = env.auth.login(&credentials("pw")).await.unwrap_err();
        assert_eq!(error.code(), "INVALID_RESPONSE", "{body}");
        assert_eq!(error.status_code(), 0);
        assert_eq!(
            error.message(),
            "The server returned an unexpected authentication response body."
        );
        assert!(!env.auth.is_authenticated());
    }
}

#[tokio::test]
async fn login_should_extract_expiry_from_token_when_expires_in_is_not_provided() {
    // auth-service.test.ts:127-146 (expiresIn 0 is falsy and the token's exp is used)
    let env = env().await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/login",
        200,
        auth_body(&jwt(&json!({}), 7200), "r", json!(0)),
    )
    .await;
    env.auth.login(&credentials("pass")).await.unwrap();
    assert!(env.auth.is_authenticated());
    assert!(!env.auth.is_token_expired(30));
}

#[tokio::test]
async fn login_should_throw_an_error_on_login_failure() {
    // auth-service.test.ts:175-187
    let env = env().await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/login",
        401,
        error_body("AUTHENTICATION_FAILED", "Invalid credentials"),
    )
    .await;
    assert!(env.auth.login(&credentials("wrong")).await.is_err());
}

#[tokio::test]
async fn login_should_surface_authentication_failed_from_the_api() {
    // auth-service.test.ts:189-209
    let env = env().await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/login",
        401,
        error_body("AUTHENTICATION_FAILED", "Invalid party ID or password"),
    )
    .await;
    let error = env.auth.login(&credentials("wrong")).await.unwrap_err();
    let api = api_error(&error);
    assert_eq!(api.domain, ApiDomain::Auth);
    assert_eq!(api.code, "AUTHENTICATION_FAILED");
    assert_eq!(api.status, 401);
    assert_eq!(api.message, "Invalid party ID or password");
}

#[tokio::test]
async fn login_should_surface_a_malformed_login_as_validation_error_not_invalid_credentials() {
    // auth-service.test.ts:211-231
    let env = env().await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/login",
        400,
        error_body("VALIDATION_ERROR", "Invalid request"),
    )
    .await;
    let error = env
        .auth
        .login(&AuthCredentials::new("not-a-party-id", "pass"))
        .await
        .unwrap_err();
    let api = api_error(&error);
    assert_eq!(api.domain, ApiDomain::Base);
    assert_eq!(api.code, "VALIDATION_ERROR");
    assert_eq!(api.status, 400);
    assert_eq!(api.message, "Invalid request");
}

// ---- refresh (auth-service.test.ts:233-473) ----

fn logged_in(env: &Env, refresh: &str) {
    env.auth.set_tokens(
        AccessToken::new(jwt(&json!({}), 3600)),
        RefreshToken::new(refresh),
    );
}

#[tokio::test]
async fn refresh_should_refresh_token_when_refresh_token_exists() {
    // auth-service.test.ts:234-271
    let env = env().await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/login",
        200,
        auth_body(&jwt(&json!({}), 3600), "refresh_token", json!(3600)),
    )
    .await;
    env.auth.login(&credentials("pass")).await.unwrap();
    let new_token = jwt(&json!({}), 7200);
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .and(body_json(json!({ "refreshToken": "refresh_token" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_body(
            &new_token,
            "new_refresh_token",
            json!(7200),
        )))
        .mount(&env.server)
        .await;
    assert!(env.auth.refresh().await);
    assert_eq!(env.auth.token().unwrap().as_str(), new_token);
    assert_eq!(
        env.auth.refresh_token().unwrap().as_str(),
        "new_refresh_token"
    );
}

#[tokio::test]
async fn refresh_should_return_false_when_no_refresh_token_exists() {
    // auth-service.test.ts:273-278
    let env = env().await;
    assert!(!env.auth.refresh().await);
    assert!(env.server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn refresh_should_keep_existing_refresh_token_if_new_one_not_provided() {
    // auth-service.test.ts:280-300
    let env = env().await;
    logged_in(&env, "original_refresh");
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        auth_body(&jwt(&json!({}), 3600), "", json!(3600)),
    )
    .await;
    env.auth.refresh().await;
    assert_eq!(
        env.auth.refresh_token().unwrap().as_str(),
        "original_refresh"
    );
}

#[tokio::test]
async fn refresh_should_return_false_on_refresh_error_and_log_it() {
    // auth-service.test.ts:329-342
    let env = env().await;
    logged_in(&env, "refresh_token");
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        500,
        error_body("SERVER_ERROR", "Refresh failed"),
    )
    .await;
    assert!(!env.auth.refresh().await);
    assert_eq!(
        *env.logged.lock().unwrap(),
        ["Token refresh failed: Refresh failed"]
    );
}

#[tokio::test]
async fn refresh_should_store_last_refresh_error() {
    // auth-service.test.ts:344-354
    let env = env().await;
    logged_in(&env, "refresh_token");
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        500,
        error_body("SERVER_ERROR", "Refresh failed"),
    )
    .await;
    env.auth.refresh().await;
    assert_eq!(
        env.auth.last_refresh_error().unwrap().message(),
        "Refresh failed"
    );
}

#[tokio::test]
async fn refresh_stores_the_refresh_failure_as_an_auth_error_with_the_server_code_and_status() {
    // auth-service.test.ts:356-367
    let env = env().await;
    logged_in(&env, "refresh_token");
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        401,
        error_body("INVALID_REFRESH_TOKEN", "Revoked"),
    )
    .await;
    env.auth.refresh().await;
    let stored = env.auth.last_refresh_error().unwrap();
    let api = api_error(&stored);
    assert_eq!(
        (
            api.domain,
            api.code.as_str(),
            api.status,
            api.message.as_str()
        ),
        (ApiDomain::Auth, "INVALID_REFRESH_TOKEN", 401, "Revoked")
    );
}

#[tokio::test]
async fn refresh_stores_an_unreachable_refresh_endpoint_as_a_network_error() {
    // auth-service.test.ts:369-381
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
    let (sink_logger, _) = capture_logger();
    let auth = AuthService::new(
        http_for(&format!("http://127.0.0.1:{port}")),
        None,
        None,
        sink_logger,
    );
    auth.set_tokens(
        AccessToken::new(jwt(&json!({}), 3600)),
        RefreshToken::new("refresh_token"),
    );
    auth.refresh().await;
    let stored = auth.last_refresh_error().unwrap();
    assert_eq!(stored.code(), "NETWORK_ERROR");
    assert_eq!(stored.status_code(), 0);
    assert!(stored.details().unwrap()["originalError"].is_string());
}

#[tokio::test]
async fn refresh_stores_no_error_when_logout_supersedes_a_failing_refresh() {
    // auth-service.test.ts:383-396
    let (env, held) = env_holding_refresh().await;
    logged_in(&env, "refresh_token");
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(
            ResponseTemplate::new(500).set_body_json(error_body("SERVER_ERROR", "late failure")),
        )
        .mount(&env.server)
        .await;
    mount_json(&env.server, "POST", "/api/auth/logout", 200, json!({})).await;
    let auth = Arc::clone(&env.auth);
    let pending = tokio::spawn(async move { auth.refresh().await });
    held.arrived().await;
    env.auth.logout().await.unwrap();
    held.release();
    assert!(!pending.await.unwrap());
    assert!(env.auth.last_refresh_error().is_none());
}

#[tokio::test]
async fn refresh_clears_a_stale_refresh_error_when_a_new_refresh_starts() {
    // auth-service.test.ts:398-413
    let (env, held) = env_holding_refresh().await;
    logged_in(&env, "refresh_token");
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(500).set_body_json(error_body("SERVER_ERROR", "first")))
        .up_to_n_times(1)
        .mount(&env.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_body(
            &jwt(&json!({}), 3600),
            "r2",
            json!(60),
        )))
        .mount(&env.server)
        .await;
    // The first refresh runs through an open gate; the second is held.
    held.release();
    env.auth.refresh().await;
    assert!(env.auth.last_refresh_error().is_some());
    held.hold();
    let auth = Arc::clone(&env.auth);
    let pending = tokio::spawn(async move { auth.refresh().await });
    held.arrived_count(2).await;
    assert!(env.auth.last_refresh_error().is_none());
    held.release();
    assert!(pending.await.unwrap());
}

#[tokio::test]
async fn refresh_should_clear_last_refresh_error_on_successful_refresh() {
    // auth-service.test.ts:425-450
    let env = env().await;
    logged_in(&env, "refresh_token");
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(500).set_body_json(error_body("X", "First error")))
        .up_to_n_times(1)
        .mount(&env.server)
        .await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        auth_body(&jwt(&json!({}), 3600), "new_refresh", json!(3600)),
    )
    .await;
    env.auth.refresh().await;
    assert!(env.auth.last_refresh_error().is_some());
    assert!(env.auth.refresh().await);
    assert!(env.auth.last_refresh_error().is_none());
}

#[tokio::test]
async fn refresh_should_extract_expiry_from_token_when_expires_in_not_provided() {
    // auth-service.test.ts:452-472
    let env = env().await;
    logged_in(&env, "refresh_token");
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        auth_body(&jwt(&json!({}), 7200), "new_refresh", json!(0)),
    )
    .await;
    assert!(env.auth.refresh().await);
    assert!(!env.auth.is_token_expired(30));
}

// ---- logout (auth-service.test.ts:474-684) ----

#[tokio::test]
async fn logout_should_logout_and_call_server_endpoint() {
    // auth-service.test.ts:475-495
    let env = env().await;
    logged_in(&env, "refresh_token");
    Mock::given(method("POST"))
        .and(path("/api/auth/logout"))
        .and(body_json(json!({ "refreshToken": "refresh_token" })))
        .and(wiremock::matchers::header_exists("authorization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "success": true })))
        .mount(&env.server)
        .await;
    assert!(env.auth.logout().await.unwrap());
    assert!(!env.auth.is_authenticated());
    assert!(env.auth.token().is_none());
    assert!(env.auth.refresh_token().is_none());
    let seen = env.server.received_requests().await.unwrap();
    assert!(
        seen[0]
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("Bearer ")
    );
}

#[tokio::test]
async fn logout_should_clear_tokens_first_and_return_the_server_error_code_on_a_non_2xx() {
    // auth-service.test.ts:538-551
    let env = env().await;
    logged_in(&env, "refresh_token");
    mount_json(
        &env.server,
        "POST",
        "/api/auth/logout",
        500,
        error_body("LOGOUT_FAILED", "Failed to logout"),
    )
    .await;
    let error = env.auth.logout().await.unwrap_err();
    let api = api_error(&error);
    assert_eq!(
        (api.domain, api.code.as_str(), api.status),
        (ApiDomain::Auth, "LOGOUT_FAILED", 500)
    );
    assert!(!env.auth.is_authenticated());
    assert!(env.auth.token().is_none() && env.auth.refresh_token().is_none());
}

#[tokio::test]
async fn logout_should_throw_network_error_when_the_server_cannot_be_reached() {
    // auth-service.test.ts:553-559
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
    let auth = AuthService::new(
        http_for(&format!("http://127.0.0.1:{port}")),
        None,
        None,
        Logger::silent(),
    );
    auth.set_tokens(
        AccessToken::new(jwt(&json!({}), 3600)),
        RefreshToken::new("refresh_token"),
    );
    let error = auth.logout().await.unwrap_err();
    assert_eq!(error.code(), "NETWORK_ERROR");
    assert_eq!(error.status_code(), 0);
    assert!(auth.token().is_none());
}

#[tokio::test]
async fn logout_should_succeed_without_server_call_when_not_authenticated() {
    // auth-service.test.ts:572-577
    let env = env().await;
    assert!(env.auth.logout().await.unwrap());
    assert!(env.server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn logout_should_revoke_the_access_token_alone_when_there_is_no_refresh_token() {
    // auth-service.test.ts:579-588
    let env = env().await;
    let token = jwt(&json!({}), 3600);
    env.auth.set_token(AccessToken::new(token.clone()));
    Mock::given(method("POST"))
        .and(path("/api/auth/logout"))
        .and(body_json(json!({})))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&env.server)
        .await;
    assert!(env.auth.logout().await.unwrap());
    assert_eq!(env.server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn logout_should_return_a_401_when_there_is_no_refresh_token_to_recover_with() {
    // auth-service.test.ts:590-596
    let env = env().await;
    env.auth.set_token(AccessToken::new(jwt(&json!({}), 3600)));
    mount_json(
        &env.server,
        "POST",
        "/api/auth/logout",
        401,
        error_body("UNAUTHORIZED", "failed"),
    )
    .await;
    let error = env.auth.logout().await.unwrap_err();
    assert_eq!((error.code(), error.status_code()), ("UNAUTHORIZED", 401));
    assert_eq!(env.server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn logout_should_refresh_once_on_a_401_and_retry_logout_with_the_new_pair() {
    // auth-service.test.ts:598-615
    let env = env().await;
    logged_in(&env, "refresh_old");
    Mock::given(method("POST"))
        .and(path("/api/auth/logout"))
        .and(header("authorization", "Bearer access_new"))
        .and(body_json(json!({ "refreshToken": "refresh_new" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&env.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/auth/logout"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(error_body("TOKEN_EXPIRED", "expired")),
        )
        .mount(&env.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .and(body_json(json!({ "refreshToken": "refresh_old" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_body(
            "access_new",
            "refresh_new",
            json!(3600),
        )))
        .mount(&env.server)
        .await;
    assert!(env.auth.logout().await.unwrap());
    assert_eq!(
        request_paths(&env.server).await,
        ["/api/auth/logout", "/api/auth/refresh", "/api/auth/logout"]
    );
    assert!(env.auth.token().is_none() && env.auth.refresh_token().is_none());
}

#[tokio::test]
async fn logout_should_not_refresh_twice_when_the_retried_logout_also_returns_401() {
    // auth-service.test.ts:617-626
    let env = env().await;
    logged_in(&env, "refresh_old");
    mount_json(
        &env.server,
        "POST",
        "/api/auth/logout",
        401,
        error_body("UNAUTHORIZED", "no"),
    )
    .await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        auth_body("access_new", "refresh_new", json!(3600)),
    )
    .await;
    let error = env.auth.logout().await.unwrap_err();
    assert_eq!(error.code(), "UNAUTHORIZED");
    assert_eq!(env.server.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn logout_should_refresh_first_when_the_access_token_has_expired_locally() {
    // auth-service.test.ts:628-642
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new(jwt(&json!({}), -60)),
        RefreshToken::new("refresh_old"),
    );
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        auth_body("access_new", "refresh_new", json!(3600)),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/api/auth/logout"))
        .and(header("authorization", "Bearer access_new"))
        .and(body_json(json!({ "refreshToken": "refresh_new" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&env.server)
        .await;
    assert!(env.auth.logout().await.unwrap());
    assert_eq!(
        request_paths(&env.server).await,
        ["/api/auth/refresh", "/api/auth/logout"]
    );
}

#[tokio::test]
async fn logout_should_refresh_first_when_only_a_refresh_token_is_held() {
    // auth-service.test.ts:644-657
    let env = env().await;
    env.auth
        .set_refresh_token(RefreshToken::new("refresh_only"));
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        auth_body("access_new", "refresh_only", json!(3600)),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/api/auth/logout"))
        .and(header("authorization", "Bearer access_new"))
        .and(body_json(json!({ "refreshToken": "refresh_only" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&env.server)
        .await;
    assert!(env.auth.logout().await.unwrap());
}

#[tokio::test]
async fn logout_should_return_the_refresh_failure_and_not_call_logout_when_the_refresh_is_rejected()
{
    // auth-service.test.ts:659-666
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new(jwt(&json!({}), -60)),
        RefreshToken::new("refresh_old"),
    );
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        401,
        error_body("INVALID_REFRESH_TOKEN", "no"),
    )
    .await;
    let error = env.auth.logout().await.unwrap_err();
    assert_eq!(
        (error.code(), error.status_code()),
        ("INVALID_REFRESH_TOKEN", 401)
    );
    assert_eq!(env.server.received_requests().await.unwrap().len(), 1);
    assert!(env.auth.token().is_none());
}

#[tokio::test]
async fn logout_should_not_let_a_refresh_that_was_in_flight_restore_tokens_after_logout() {
    // auth-service.test.ts:668-684
    let (env, held) = env_holding_refresh().await;
    logged_in(&env, "refresh_old");
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_body(
            "access_late",
            "refresh_late",
            json!(3600),
        )))
        .mount(&env.server)
        .await;
    mount_json(&env.server, "POST", "/api/auth/logout", 200, json!({})).await;
    let auth = Arc::clone(&env.auth);
    let refreshing = tokio::spawn(async move { auth.refresh().await });
    held.arrived().await;
    env.auth.logout().await.unwrap();
    held.release();
    assert!(!refreshing.await.unwrap());
    assert!(env.auth.token().is_none() && env.auth.refresh_token().is_none());
    assert!(!env.auth.is_authenticated());
}

// ---- token management, expiry and getters (auth-service.test.ts:686-890) ----

#[tokio::test]
async fn tokens_should_set_access_token_and_extract_expiry() {
    // auth-service.test.ts:688-695
    let env = env().await;
    let token = jwt(&json!({ "sub": "party_123" }), 3600);
    env.auth.set_token(AccessToken::new(token.clone()));
    assert_eq!(env.auth.token().unwrap().as_str(), token);
    assert!(env.auth.is_authenticated());
}

#[tokio::test]
async fn tokens_should_set_refresh_token() {
    // auth-service.test.ts:698-704
    let env = env().await;
    env.auth
        .set_refresh_token(RefreshToken::new("refresh_token_123"));
    assert_eq!(
        env.auth.refresh_token().unwrap().as_str(),
        "refresh_token_123"
    );
    assert!(env.auth.can_refresh());
}

#[tokio::test]
async fn tokens_should_set_both_access_and_refresh_tokens() {
    // auth-service.test.ts:707-716
    let env = env().await;
    let token = jwt(&json!({}), 3600);
    env.auth.set_tokens(
        AccessToken::new(token.clone()),
        RefreshToken::new("refresh_token_456"),
    );
    assert_eq!(env.auth.token().unwrap().as_str(), token);
    assert_eq!(
        env.auth.refresh_token().unwrap().as_str(),
        "refresh_token_456"
    );
    assert!(env.auth.is_authenticated() && env.auth.can_refresh());
}

#[tokio::test]
async fn expiry_should_return_true_when_no_token_set() {
    // auth-service.test.ts:720-722
    assert!(env().await.auth.is_token_expired(30));
}

#[tokio::test]
async fn expiry_should_return_false_when_token_is_not_expired() {
    // auth-service.test.ts:724-729
    let env = env().await;
    env.auth.set_token(AccessToken::new(jwt(&json!({}), 3600)));
    assert!(!env.auth.is_token_expired(30));
}

#[tokio::test]
async fn expiry_should_return_true_when_token_is_expired() {
    // auth-service.test.ts:731-736
    let env = env().await;
    env.auth.set_token(AccessToken::new(jwt(&json!({}), -60)));
    assert!(env.auth.is_token_expired(30));
}

#[tokio::test]
async fn expiry_should_use_buffer_for_expiry_check() {
    // auth-service.test.ts:738-747
    let env = env().await;
    env.auth.set_token(AccessToken::new(jwt(&json!({}), 20)));
    assert!(env.auth.is_token_expired(30));
    assert!(!env.auth.is_token_expired(10));
}

#[tokio::test]
async fn jwt_should_handle_invalid_jwt_format() {
    // auth-service.test.ts:751-756
    let env = env().await;
    env.auth.set_token(AccessToken::new("not-a-valid-jwt"));
    assert!(env.auth.is_token_expired(30));
}

#[tokio::test]
async fn jwt_should_handle_jwt_with_wrong_number_of_parts() {
    // auth-service.test.ts:758-762
    let env = env().await;
    env.auth.set_token(AccessToken::new("only.two"));
    assert!(env.auth.is_token_expired(30));
}

#[tokio::test]
async fn jwt_should_not_warn_for_the_default_issuer_and_audience() {
    // auth-service.test.ts:764-769
    let env = env().await;
    env.auth.set_token(AccessToken::new(jwt(&json!({}), 3600)));
    assert!(env.logged.lock().unwrap().is_empty());
}

#[tokio::test]
async fn jwt_should_warn_when_issuer_mismatches() {
    // auth-service.test.ts:771-781
    let env = env().await;
    env.auth.set_token(AccessToken::new(jwt(
        &json!({ "iss": "wrong-issuer" }),
        3600,
    )));
    let lines = env.logged.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("JWT issuer mismatch"));
}

#[tokio::test]
async fn jwt_should_warn_when_audience_mismatches() {
    // auth-service.test.ts:783-793
    let env = env().await;
    env.auth.set_token(AccessToken::new(jwt(
        &json!({ "aud": "wrong-audience" }),
        3600,
    )));
    let lines = env.logged.lock().unwrap().clone();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("JWT audience mismatch"));
}

#[tokio::test]
async fn jwt_should_handle_jwt_without_exp_claim() {
    // auth-service.test.ts:795-805
    let env = env().await;
    let header = base64url_encode(br#"{"alg":"HS256"}"#);
    let payload = base64url_encode(br#"{"sub":"party_123"}"#);
    env.auth.set_token(AccessToken::new(format!(
        "{header}.{payload}.{}",
        base64url_encode(b"sig")
    )));
    assert!(env.auth.is_token_expired(30));
}

#[tokio::test]
async fn getters_should_report_an_unauthenticated_service() {
    // auth-service.test.ts:868-888 (getToken, getRefreshToken, isAuthenticated, canRefresh,
    // getLastRefreshError on a fresh service)
    let env = env().await;
    assert!(env.auth.token().is_none());
    assert!(env.auth.refresh_token().is_none());
    assert!(!env.auth.is_authenticated());
    assert!(!env.auth.can_refresh());
    assert!(env.auth.last_refresh_error().is_none());
}

// ---- auth-jwt-claims.test.ts: the shared vectors against login and refresh ----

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
        members.push(format!("\"exp\":{}", now_ms() / 1000 + 3600));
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

fn expected_messages(case: &Value) -> Vec<String> {
    case["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_owned())
        .collect()
}

/// The two cases the Rust parser cannot read: a lone surrogate makes the payload invalid JSON
/// (`serde_json` refuses it, JavaScript keeps it), so no claim is checked.
fn is_lone_surrogate(case: &Value) -> bool {
    case.get("issRaw").is_some() || case.get("audRaw").is_some()
}

#[tokio::test]
async fn jwt_claims_login_with_expires_in_matches_every_shared_vector() {
    // auth-jwt-claims.test.ts:113-125 (one login per vector case)
    let cases = parity_vectors()["jwt"]["cases"].as_array().unwrap().clone();
    assert!(cases.len() > 20);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let env = env().await;
        let token = token_for(case);
        mount_json(
            &env.server,
            "POST",
            "/api/auth/login",
            200,
            auth_body(&token, "refresh-1", json!(900)),
        )
        .await;
        env.auth
            .login(&AuthCredentials::new("party_1", "pw"))
            .await
            .unwrap();
        if !is_lone_surrogate(case) {
            assert_eq!(
                *env.logged.lock().unwrap(),
                expected_messages(case),
                "login, jwt: {name}"
            );
        }
        assert_eq!(env.auth.token().unwrap().as_str(), token, "{name}");
        assert!(
            !env.auth.is_token_expired(30),
            "{name}: expiresIn 900 wins over the claim"
        );
    }
}

#[tokio::test]
async fn jwt_claims_refresh_with_expires_in_matches_every_shared_vector() {
    // auth-jwt-claims.test.ts:127-140
    let cases = parity_vectors()["jwt"]["cases"].as_array().unwrap().clone();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let env = env().await;
        env.auth.set_tokens(
            AccessToken::new(jwt(&json!({}), 3600)),
            RefreshToken::new("refresh-1"),
        );
        env.logged.lock().unwrap().clear();
        let token = token_for(case);
        mount_json(
            &env.server,
            "POST",
            "/api/auth/refresh",
            200,
            json!({ "accessToken": token, "refreshToken": "refresh-2", "expiresIn": 900 }),
        )
        .await;
        assert!(env.auth.refresh().await, "{name}");
        if !is_lone_surrogate(case) {
            assert_eq!(
                *env.logged.lock().unwrap(),
                expected_messages(case),
                "refresh, jwt: {name}"
            );
        }
        assert_eq!(env.auth.token().unwrap().as_str(), token, "{name}");
        assert!(!env.auth.is_token_expired(30), "{name}");
    }
}

/// The vector's `expectedExpiresAtMs` (JSON null means no expiry), when the case pins one.
// reason: the outer Option is whether the case pins an expiry, the inner is the pinned value (null = none)
#[allow(clippy::option_option)]
fn pinned_expiry(case: &Value) -> Option<Option<i64>> {
    case.get("expectedExpiresAtMs").map(Value::as_i64)
}

#[tokio::test]
async fn jwt_claims_login_without_expires_in_stores_the_vector_expiry() {
    // parity-vectors.json jwt.cases[].expectedExpiresAtMs, from a login with no expiresIn
    let cases = parity_vectors()["jwt"]["cases"].as_array().unwrap().clone();
    let mut pinned = 0;
    for case in &cases {
        let Some(expected) = pinned_expiry(case) else {
            continue;
        };
        pinned += 1;
        let name = case["name"].as_str().unwrap();
        let env = env().await;
        mount_json(
            &env.server,
            "POST",
            "/api/auth/login",
            200,
            auth_body(&token_for(case), "refresh-1", Value::Null),
        )
        .await;
        env.auth
            .login(&AuthCredentials::new("party_1", "pw"))
            .await
            .unwrap();
        assert_eq!(env.auth.token_expires_at_ms(), expected, "login: {name}");
    }
    assert!(pinned >= 8, "the vector pins {pinned} expiries");
}

#[tokio::test]
async fn jwt_claims_refresh_without_expires_in_stores_the_vector_expiry() {
    // the same pinned expiries, from a refresh with no expiresIn
    let cases = parity_vectors()["jwt"]["cases"].as_array().unwrap().clone();
    for case in &cases {
        let Some(expected) = pinned_expiry(case) else {
            continue;
        };
        let name = case["name"].as_str().unwrap();
        let env = env().await;
        env.auth.set_tokens(
            AccessToken::new(jwt(&json!({}), 3600)),
            RefreshToken::new("refresh-1"),
        );
        mount_json(
            &env.server,
            "POST",
            "/api/auth/refresh",
            200,
            json!({ "accessToken": token_for(case), "refreshToken": "refresh-2" }),
        )
        .await;
        assert!(env.auth.refresh().await, "{name}");
        assert_eq!(env.auth.token_expires_at_ms(), expected, "refresh: {name}");
    }
}

#[tokio::test]
async fn jwt_claims_compares_against_the_configured_issuer() {
    // auth-jwt-claims.test.ts:143-150
    let server = MockServer::start().await;
    let (sink_logger, logged) = capture_logger();
    let auth = AuthService::new(
        http_for(&server.uri()),
        Some("custom".to_owned()),
        None,
        sink_logger,
    );
    auth.set_token(AccessToken::new(jwt(&json!({}), 3600)));
    assert_eq!(
        *logged.lock().unwrap(),
        ["JWT issuer mismatch: expected 'custom', got 'capsara.api'"]
    );
    assert!(auth.is_authenticated());
}

#[tokio::test]
async fn jwt_claims_stays_silent_with_no_logger_configured() {
    // auth-jwt-claims.test.ts:164-170
    let server = MockServer::start().await;
    let auth = AuthService::new(http_for(&server.uri()), None, None, Logger::silent());
    auth.set_token(AccessToken::new(jwt(
        &json!({ "iss": "other", "aud": "other" }),
        3600,
    )));
    assert!(auth.is_authenticated());
}

// ---- token-refresh.test.ts (the refresh-and-replay path of `send_authenticated`) ----

async fn replay_env(accepted: &str) -> Env {
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new("expired-token"),
        RefreshToken::new("refresh-1"),
    );
    Mock::given(method("GET"))
        .and(path("/api/capsas"))
        .and(header(
            "authorization",
            format!("Bearer {accepted}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .mount(&env.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/capsas"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(error_body("UNAUTHORIZED", "expired")),
        )
        .mount(&env.server)
        .await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        json!({ "accessToken": "fresh-token", "refreshToken": "refresh-2", "expiresIn": 900 }),
    )
    .await;
    env
}

fn bearer_of(request: &wiremock::Request) -> String {
    request
        .headers
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

#[tokio::test]
async fn token_refresh_refreshes_on_a_401_and_retries_the_request_with_the_new_token() {
    // token-refresh.test.ts:70-79
    let env = replay_env("fresh-token").await;
    let response = env
        .auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    let seen = env.server.received_requests().await.unwrap();
    let gets: Vec<String> = seen
        .iter()
        .filter(|r| r.method.as_str() == "GET")
        .map(bearer_of)
        .collect();
    assert_eq!(gets, ["Bearer expired-token", "Bearer fresh-token"]);
    assert_eq!(
        seen.iter()
            .filter(|r| r.url.path() == "/api/auth/refresh")
            .count(),
        1
    );
}

#[tokio::test]
async fn token_refresh_resends_the_same_body_when_retrying_a_post() {
    // token-refresh.test.ts:81-90
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new("expired-token"),
        RefreshToken::new("refresh-1"),
    );
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .and(header("authorization", "Bearer fresh-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&env.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(ResponseTemplate::new(401).set_body_json(error_body("UNAUTHORIZED", "x")))
        .mount(&env.server)
        .await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        json!({ "accessToken": "fresh-token", "refreshToken": "refresh-2", "expiresIn": 900 }),
    )
    .await;
    env.auth
        .send_authenticated(ApiRequest::post(
            "/api/party/keys",
            json!({ "ids": ["party_1"] }),
        ))
        .await
        .unwrap();
    let seen = env.server.received_requests().await.unwrap();
    let posts: Vec<&wiremock::Request> = seen
        .iter()
        .filter(|r| r.url.path() == "/api/party/keys")
        .collect();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0].body, posts[1].body);
    assert_eq!(
        serde_json::from_slice::<Value>(&posts[1].body).unwrap(),
        json!({ "ids": ["party_1"] })
    );
}

#[tokio::test]
async fn token_refresh_does_not_refresh_when_the_request_succeeds() {
    // token-refresh.test.ts:92-100
    let env = replay_env("fresh-token").await;
    env.auth.set_token(AccessToken::new("fresh-token"));
    env.auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    assert!(
        !request_paths(&env.server)
            .await
            .contains(&"/api/auth/refresh".to_owned())
    );
}

#[tokio::test]
async fn token_refresh_returns_the_refresh_error_when_the_refresh_fails() {
    // token-refresh.test.ts:104-112
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new("expired-token"),
        RefreshToken::new("refresh-1"),
    );
    mount_json(
        &env.server,
        "GET",
        "/api/capsas",
        401,
        error_body("UNAUTHORIZED", "expired"),
    )
    .await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        401,
        error_body("INVALID_REFRESH_TOKEN", "Invalid or expired refresh token"),
    )
    .await;
    let error = env
        .auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "INVALID_REFRESH_TOKEN");
    assert_eq!(error.message(), "Invalid or expired refresh token");
    assert_eq!(
        request_paths(&env.server).await,
        ["/api/capsas", "/api/auth/refresh"]
    );
}

#[tokio::test]
async fn token_refresh_returns_the_original_401_when_the_refresh_fails_without_an_error() {
    // token-refresh.test.ts:114-119 (a refresh token that has no refresh to run: can_refresh is
    // false, so the 401 comes back unchanged; see the next case)
    let env = env().await;
    env.auth.set_token(AccessToken::new("expired-token"));
    mount_json(
        &env.server,
        "GET",
        "/api/capsas",
        401,
        error_body("UNAUTHORIZED", "expired"),
    )
    .await;
    let response = env
        .auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    assert_eq!(response.status, 401);
}

#[tokio::test]
async fn token_refresh_does_not_refresh_without_a_refresh_token() {
    // token-refresh.test.ts:121-127
    let env = env().await;
    env.auth.set_token(AccessToken::new("expired-token"));
    mount_json(
        &env.server,
        "GET",
        "/api/capsas",
        401,
        error_body("UNAUTHORIZED", "expired"),
    )
    .await;
    let response = env
        .auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    assert_eq!(response.status, 401);
    assert_eq!(env.server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn token_refresh_passes_other_error_statuses_through_without_refreshing() {
    // token-refresh.test.ts:129-135
    let env = replay_env("fresh-token").await;
    mount_json(
        &env.server,
        "GET",
        "/api/other",
        403,
        error_body("FORBIDDEN", "no"),
    )
    .await;
    let response = env
        .auth
        .send_authenticated(ApiRequest::get("/api/other"))
        .await
        .unwrap();
    assert_eq!(response.status, 403);
    assert!(
        !request_paths(&env.server)
            .await
            .contains(&"/api/auth/refresh".to_owned())
    );
}

#[tokio::test]
async fn token_refresh_shares_one_refresh_between_concurrent_401s() {
    // token-refresh.test.ts:149-166
    let (env, held) = env_holding_refresh().await;
    env.auth.set_tokens(
        AccessToken::new("expired-token"),
        RefreshToken::new("refresh-1"),
    );
    for route in ["/a", "/b", "/c"] {
        Mock::given(method("GET"))
            .and(path(route))
            .and(header("authorization", "Bearer fresh-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&env.server)
            .await;
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(401).set_body_json(error_body("UNAUTHORIZED", "x")))
            .mount(&env.server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "accessToken": "fresh-token", "refreshToken": "refresh-2", "expiresIn": 900 }),
        ))
        .mount(&env.server)
        .await;
    let (a, b, c, ()) = tokio::join!(
        env.auth.send_authenticated(ApiRequest::get("/a")),
        env.auth.send_authenticated(ApiRequest::get("/b")),
        env.auth.send_authenticated(ApiRequest::get("/c")),
        async {
            held.arrived().await;
            // The answer is held until all three callers wait on the one refresh, so that
            // they share it is certain, not a matter of timing.
            env.auth.refresh_waiters_reached(3).await;
            held.release();
        },
    );
    assert_eq!(
        [a.unwrap().status, b.unwrap().status, c.unwrap().status],
        [200, 200, 200]
    );
    let refreshes = request_paths(&env.server)
        .await
        .iter()
        .filter(|p| *p == "/api/auth/refresh")
        .count();
    assert_eq!(refreshes, 1);
}

#[tokio::test]
async fn token_refresh_does_not_refresh_again_when_the_retried_request_is_still_rejected() {
    // token-refresh.test.ts:191-198
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new("expired-token"),
        RefreshToken::new("refresh-1"),
    );
    mount_json(
        &env.server,
        "GET",
        "/api/capsas",
        401,
        error_body("UNAUTHORIZED", "x"),
    )
    .await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        json!({ "accessToken": "fresh-token", "refreshToken": "refresh-2", "expiresIn": 900 }),
    )
    .await;
    let response = env
        .auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    assert_eq!(response.status, 401);
    assert_eq!(
        request_paths(&env.server).await,
        ["/api/capsas", "/api/auth/refresh", "/api/capsas"]
    );
}

#[tokio::test]
async fn token_refresh_refreshes_again_for_a_later_expiry_once_the_earlier_refresh_has_settled() {
    // token-refresh.test.ts:200-209
    let env = replay_env("fresh-token").await;
    env.auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    env.auth.set_token(AccessToken::new("expired-again"));
    env.auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    let refreshes = request_paths(&env.server)
        .await
        .iter()
        .filter(|p| *p == "/api/auth/refresh")
        .count();
    assert_eq!(refreshes, 2);
}

#[tokio::test]
async fn token_refresh_allows_a_new_refresh_after_a_failed_one() {
    // token-refresh.test.ts:211-221
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new("expired-token"),
        RefreshToken::new("refresh-1"),
    );
    Mock::given(method("GET"))
        .and(path("/api/capsas"))
        .and(header("authorization", "Bearer fresh-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&env.server)
        .await;
    mount_json(
        &env.server,
        "GET",
        "/api/capsas",
        401,
        error_body("UNAUTHORIZED", "x"),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/api/auth/refresh"))
        .respond_with(ResponseTemplate::new(500).set_body_json(error_body("SERVER_ERROR", "down")))
        .up_to_n_times(1)
        .mount(&env.server)
        .await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        json!({ "accessToken": "fresh-token", "refreshToken": "refresh-2", "expiresIn": 900 }),
    )
    .await;
    assert!(
        env.auth
            .send_authenticated(ApiRequest::get("/api/capsas"))
            .await
            .is_err()
    );
    let response = env
        .auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    assert_eq!(response.status, 200);
}

#[tokio::test]
async fn token_refresh_does_not_refresh_on_a_401_whose_body_code_is_sdk_upgrade_required() {
    // token-refresh.test.ts (PQ1): "a server that no longer accepts this SDK version"
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new("expired-token"),
        RefreshToken::new("refresh-1"),
    );
    mount_json(
        &env.server,
        "GET",
        "/api/capsas",
        401,
        json!({ "error": { "code": "SDK_UPGRADE_REQUIRED", "message": "Upgrade the SDK to 3.0.0" } }),
    )
    .await;
    let response = env
        .auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    assert_eq!(response.status, 401);
    let seen = env.server.received_requests().await.unwrap();
    assert_eq!(
        seen.iter().map(bearer_of).collect::<Vec<_>>(),
        ["Bearer expired-token"]
    );
    assert!(
        !request_paths(&env.server)
            .await
            .contains(&"/api/auth/refresh".to_owned())
    );
}

#[tokio::test]
async fn token_refresh_does_not_refresh_on_a_426() {
    // token-refresh.test.ts (PQ1): "does not refresh on a 426"
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new("expired-token"),
        RefreshToken::new("refresh-1"),
    );
    mount_json(
        &env.server,
        "GET",
        "/api/capsas",
        426,
        json!({ "error": { "code": "SDK_UPGRADE_REQUIRED", "message": "Upgrade the SDK to 3.0.0" } }),
    )
    .await;
    let response = env
        .auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    assert_eq!(response.status, 426);
    assert!(
        !request_paths(&env.server)
            .await
            .contains(&"/api/auth/refresh".to_owned())
    );
}

#[tokio::test]
async fn token_refresh_still_refreshes_on_a_401_with_another_body_code() {
    // token-refresh.test.ts (PQ1): "still refreshes on a 401 with another body code"
    let env = env().await;
    env.auth.set_tokens(
        AccessToken::new("expired-token"),
        RefreshToken::new("refresh-1"),
    );
    Mock::given(method("GET"))
        .and(path("/api/capsas"))
        .and(header("authorization", "Bearer fresh-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .mount(&env.server)
        .await;
    mount_json(
        &env.server,
        "GET",
        "/api/capsas",
        401,
        json!({ "error": { "code": "TOKEN_EXPIRED", "message": "Token expired" } }),
    )
    .await;
    mount_json(
        &env.server,
        "POST",
        "/api/auth/refresh",
        200,
        json!({ "accessToken": "fresh-token", "refreshToken": "refresh-2", "expiresIn": 900 }),
    )
    .await;
    let response = env
        .auth
        .send_authenticated(ApiRequest::get("/api/capsas"))
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    let seen = env.server.received_requests().await.unwrap();
    let gets: Vec<String> = seen
        .iter()
        .filter(|r| r.method.as_str() == "GET")
        .map(bearer_of)
        .collect();
    assert_eq!(gets, ["Bearer expired-token", "Bearer fresh-token"]);
}
