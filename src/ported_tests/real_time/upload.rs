//! Real-time tests of the upload. See the parent module for the rules.

use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, Request, ResponseTemplate};

use super::super::upload::{Options, created_all, record_for, rig, run, simple};

#[tokio::test]
async fn errors_should_report_an_idle_upload_as_upload_timeout() {
    let _serial = super::one_at_a_time().await;
    tokio::time::timeout(super::HANG_GUARD, async {
        // upload-service.test.ts:763-783 and 1967-1973 (a server that does not answer within the idle limit)
        let rig = rig(Options {
            retries: 0,
            upload_timeout: Duration::from_millis(400),
            ..Options::default()
        })
        .await;
        // replace the scripted answers with ones where the upload's answer only arrives long
        // after the idle limit; the test never waits that out
        rig.server.reset().await;
        Mock::given(method("POST"))
            .and(path("/api/party/keys"))
            .respond_with(|request: &Request| {
                let ids: Vec<String> =
                    serde_json::from_slice::<Value>(&request.body).unwrap()["ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|i| i.as_str().unwrap().to_owned())
                        .collect();
                let parties: Vec<Value> = ids.iter().map(|id| record_for(id)).collect();
                ResponseTemplate::new(200).set_body_json(json!({ "parties": parties }))
            })
            .mount(&rig.server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/limits"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&rig.server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/capsas"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(created_all(1))
                    .set_delay(Duration::from_secs(3)),
            )
            .mount(&rig.server)
            .await;
        let result = run(&rig, vec![simple()]).await;
        let row = &result.errors.unwrap()[0];
        assert_eq!(row.code, "UPLOAD_TIMEOUT");
        assert!(row.error.contains("timeout"), "{}", row.error);
    })
    .await
    .expect("the test hung");
}
