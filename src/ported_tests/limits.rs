//! Ports of the limits cases in `typescript/tests/unit/internal/services/limits-service.test.ts`.

use serde_json::{Value, json};

use crate::services::limits::parse_limits;
use crate::types::SystemLimits;

fn parity() -> Value {
    serde_json::from_str(include_str!("../../tests/fixtures/parity-vectors.json")).unwrap()
}

#[test]
fn parse_limits_matches_every_shared_vector() {
    // limits-service.test.ts:345-351 (one assertion block per vector case)
    let vectors = parity();
    let fallback: SystemLimits =
        serde_json::from_value(vectors["limits"]["fallback"].clone()).unwrap();
    let cases = vectors["limits"]["cases"].as_array().unwrap();
    assert!(!cases.is_empty(), "the limits vectors have no cases");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let expected: SystemLimits = serde_json::from_value(case["expected"].clone()).unwrap();
        assert_eq!(
            parse_limits(&case["body"]).unwrap_or(fallback),
            expected,
            "{name}"
        );
    }
}

#[test]
fn parse_limits_rejects_non_finite_and_non_positive_numbers_per_field() {
    // limits-service.test.ts:352-358
    let limits = parse_limits(&json!({
        "maxFileSize": -1, "maxFilesPerCapsa": 0, "maxTotalSize": 5
    }))
    .unwrap();
    assert_eq!(limits.max_file_size, 50 * 1024 * 1024);
    assert_eq!(limits.max_files_per_capsa, 500);
    assert_eq!(limits.max_total_size, 5);
}

#[test]
fn parse_limits_returns_none_for_a_non_object_body() {
    // limits-service.test.ts:359-363
    assert!(parse_limits(&Value::Null).is_none());
    assert!(parse_limits(&json!("x")).is_none());
    assert!(parse_limits(&json!([1])).is_none());
}

#[test]
fn get_fallback_limits_should_return_fallback_limits() {
    // limits-service.test.ts:313-325
    let fallback = SystemLimits::fallback();
    assert_eq!(fallback.max_file_size, 50 * 1024 * 1024);
    assert_eq!(fallback.max_files_per_capsa, 500);
    assert_eq!(fallback.max_total_size, 1024 * 1024 * 1024);
    assert_eq!(fallback.max_request_size, 2 * 1024 * 1024 * 1024);
    assert_eq!(fallback.max_request_field_bytes, 64 * 1024 * 1024);
    assert_eq!(fallback.max_files_per_request, 500);
    assert!((fallback.max_expiration_days - 3650.0).abs() < f64::EPSILON);
}

#[test]
fn get_fallback_limits_should_return_a_copy_of_fallback_limits() {
    // limits-service.test.ts:327-333
    assert_eq!(SystemLimits::fallback(), SystemLimits::fallback());
}

#[test]
fn get_fallback_limits_should_not_allow_modification_of_internal_fallback() {
    // limits-service.test.ts:335-341
    let mut fallback = SystemLimits::fallback();
    fallback.max_file_size = 0;
    assert_eq!(fallback.max_file_size, 0);
    assert_eq!(SystemLimits::fallback().max_file_size, 50 * 1024 * 1024);
}
