//! Real-time tests of the HTTP transport. See the parent module for the rules.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::http::{ApiRequest, Fetched, HttpClient, RetryConfig, RetryPolicy, TimeoutConfig};
use crate::logging::Logger;
use crate::ported_tests::http::{
    Behaviour, client_for, config, get, policy, raw_server, script, status,
};
use crate::util::version::default_user_agent;

#[tokio::test]
async fn network_should_retry_a_timeout_on_get() {
    // retry-interceptor.test.ts:798-808
    let _serial = super::one_at_a_time().await;
    tokio::time::timeout(super::HANG_GUARD, async {
        let raw = raw_server(vec![Behaviour::Hang, Behaviour::Ok]);
        let client = client_for(
            &format!("http://127.0.0.1:{}", raw.port),
            &config(3, 10, 100),
        );
        let mut budget = 0;
        let request = ApiRequest::get("/test").timeout(Duration::from_millis(300));
        let response = client.send(&request, &mut budget).await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(budget, 1);
        assert_eq!(raw.hits.load(Ordering::SeqCst), 2);
    })
    .await
    .expect("the test hung");
}

#[tokio::test]
async fn network_should_not_retry_a_timeout_on_post() {
    // retry-interceptor.test.ts:810-819
    let _serial = super::one_at_a_time().await;
    tokio::time::timeout(super::HANG_GUARD, async {
        let raw = raw_server(vec![Behaviour::Hang]);
        let client = client_for(
            &format!("http://127.0.0.1:{}", raw.port),
            &config(3, 10, 100),
        );
        let mut budget = 0;
        let request = ApiRequest::post("/test", json!({})).timeout(Duration::from_millis(300));
        let error = client.send(&request, &mut budget).await.unwrap_err();
        assert_eq!(error.code(), "NETWORK_ERROR");
        assert_eq!(budget, 0);
        assert_eq!(raw.hits.load(Ordering::SeqCst), 1);
    })
    .await
    .expect("the test hung");
}

#[tokio::test]
async fn connect_timeout_surfaces_as_network_error_on_api_calls() {
    // connect-timeout.test.ts:141-155 (a TLS handshake that never completes, 150 ms limit)
    let _serial = super::one_at_a_time().await;
    tokio::time::timeout(super::HANG_GUARD, async {
        let raw = raw_server(vec![Behaviour::Hang]);
        let mut timeouts = TimeoutConfig::new();
        timeouts.connect = Duration::from_millis(150);
        let client = HttpClient::new(
            &format!("https://127.0.0.1:{}", raw.port),
            default_user_agent(),
            timeouts,
            policy(&config(0, 1, 10)),
        )
        .unwrap();
        let (result, budget) = get(&client).await;
        assert_eq!(result.unwrap_err().code(), "NETWORK_ERROR");
        assert_eq!(budget, 0);
    })
    .await
    .expect("the test hung");
}

#[tokio::test]
async fn connect_timeout_does_not_limit_a_request_once_the_socket_has_connected() {
    // connect-timeout.test.ts:121-127: a response slower than the connect limit still arrives
    let _serial = super::one_at_a_time().await;
    tokio::time::timeout(super::HANG_GUARD, async {
        let server = MockServer::start().await;
        script(
            &server,
            &[status(200)
                .set_delay(Duration::from_millis(450))
                .set_body_json(json!({ "ok": true }))],
        )
        .await;
        let mut timeouts = TimeoutConfig::new();
        timeouts.connect = Duration::from_millis(150);
        let client = HttpClient::new(
            &server.uri(),
            default_user_agent(),
            timeouts,
            policy(&RetryConfig::new()),
        )
        .unwrap();
        let (result, budget) = get(&client).await;
        assert_eq!(result.unwrap().json().unwrap(), json!({ "ok": true }));
        assert_eq!(budget, 0);
    })
    .await
    .expect("the test hung");
}

#[tokio::test]
async fn blob_downloads_time_out_waiting_for_headers_and_retry_as_get_timeouts() {
    let _serial = super::one_at_a_time().await;
    tokio::time::timeout(super::HANG_GUARD, async {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/blob"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(b"ciphertext".to_vec())
                    .set_delay(Duration::from_millis(400)),
            )
            .mount(&server)
            .await;
        let timeouts = TimeoutConfig {
            download: Duration::from_millis(100),
            ..TimeoutConfig::default()
        };
        let retry_config = RetryConfig {
            max_retries: 2,
            base_delay: Duration::from_millis(1),
            ..RetryConfig::default()
        };
        let client = HttpClient::new(
            &server.uri(),
            "UA".to_owned(),
            timeouts,
            RetryPolicy::from_config(&retry_config, &Logger::silent()),
        )
        .unwrap();
        let mut budget = 0;
        let error = client
            .send_blob_of_size(
                &format!("{}/blob?sig=SECRET", server.uri()),
                &mut budget,
                1024,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(error.code(), "NETWORK_ERROR");
        assert_eq!(error.status_code(), 0);
        assert_eq!(error.message(), "Network error: Unable to reach the API");
        assert_eq!(
            error.details().unwrap()["originalError"],
            "timeout of 100ms exceeded",
            "the axios wording the download service lifts into DOWNLOAD_FAILED"
        );
        assert_eq!(budget, 2, "a GET timeout is retried like the other SDKs do");
        assert_eq!(server.received_requests().await.unwrap().len(), 3);

        // A slow but moving transfer is not bounded by the download timeout as a whole: the
        // same body answered promptly succeeds however long the overall request may take.
        let quick = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/blob"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![7u8; 256 * 1024]))
            .mount(&quick)
            .await;
        let mut budget = 0;
        let Fetched::Response(response) = client
            .send_blob_of_size(&format!("{}/blob", quick.uri()), &mut budget, 1024 * 1024)
            .await
            .unwrap()
        else {
            panic!("a body within the signed size is a response");
        };
        assert_eq!(response.body.len(), 256 * 1024);
        assert_eq!(budget, 0);
    })
    .await
    .expect("the test hung");
}
