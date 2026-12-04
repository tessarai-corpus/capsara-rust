//! Ports of `suite.test.ts`: the parts of the CAPSARA-PQ1 composition that the vector tests do
//! not reach directly. `shapeRule` is `shape_rule`, `parseJsonBody` is `parse_json_body`
//! (bytes) and `parse_json_text` (text), `capsaFaultCode` is `capsa_fault_code`,
//! `normalizeMimeType` is `normalize_mime_type` and `allIvs` is `all_ivs`.

use std::cell::RefCell;

use serde_json::{Value, json};

use super::support::path;
use crate::builder::normalize_mime_type;
use crate::crypto::suite::digest::all_ivs;
use crate::crypto::suite::json_text::{
    Refused, Step, capsa_fault_code, parse_json_body, parse_json_text,
};
use crate::crypto::suite::shape::{NotThisFormat, shape_rule};
use crate::crypto::suite::{SuiteCode, validation_message};

// ---- shapeRule ----

fn rule(capsa: &Value) -> Result<(), NotThisFormat> {
    shape_rule(capsa.as_object().unwrap())
}

fn current_with(changes: &[(&str, Value)]) -> Value {
    let mut capsa = json!({ "version": "3.0.0", "suite": "CAPSARA-PQ1" });
    for (name, value) in changes {
        capsa
            .as_object_mut()
            .unwrap()
            .insert((*name).to_owned(), value.clone());
    }
    capsa
}

#[test]
fn shape_rule_should_accept_version_3_0_0_of_capsara_pq1() {
    // suite.test.ts: shapeRule, "should return null for version 3.0.0 of CAPSARA-PQ1"
    assert_eq!(rule(&current_with(&[])), Ok(()));
    let with_members = current_with(&[
        ("id", json!("capsa_AAAAAAAAAAAAAAAAAAAAAA")),
        ("signatures", json!([])),
    ]);
    assert_eq!(rule(&with_members), Ok(()));
}

#[test]
fn should_return_old_for_a_legacy_signature_member_whatever_its_value() {
    // suite.test.ts: shapeRule, "Check 1: a legacy signature member" (right version and suite;
    // any value; null; before every later check)
    assert_eq!(
        rule(&current_with(&[(
            "signature",
            json!({ "algorithm": "RS256" })
        )])),
        Err(NotThisFormat::Old)
    );
    assert_eq!(
        rule(&current_with(&[("signature", Value::Null)])),
        Err(NotThisFormat::Old)
    );
    assert_eq!(
        rule(&json!({ "version": 3, "suite": "CAPSARA-PQ1", "signature": {} })),
        Err(NotThisFormat::Old)
    );
    assert_eq!(
        rule(&json!({ "version": "4.0.0", "suite": "OTHER", "signature": {} })),
        Err(NotThisFormat::Old)
    );
}

#[test]
fn should_return_old_when_there_is_no_version() {
    // suite.test.ts: shapeRule, "Checks 2 to 5: the version", "old when there is no version"
    assert_eq!(
        rule(&json!({ "suite": "CAPSARA-PQ1" })),
        Err(NotThisFormat::Old)
    );
    assert_eq!(rule(&json!({})), Err(NotThisFormat::Old));
}

#[test]
fn should_return_malformed_for_a_version_that_is_not_a_string() {
    // suite.test.ts: "malformed for a numeric version", "another non-string value"
    for version in [json!(3), Value::Null, json!(["3.0.0"])] {
        assert_eq!(
            rule(&current_with(&[("version", version.clone())])),
            Err(NotThisFormat::Malformed),
            "{version}"
        );
    }
}

#[test]
fn should_return_old_for_an_earlier_version() {
    // suite.test.ts: "old for the earlier version" (2.0.1, 1.0.0, 0.9.0, 2.99999.99999), also
    // without a suite or with another suite
    for version in ["2.0.1", "1.0.0", "0.9.0", "2.99999.99999"] {
        assert_eq!(
            rule(&current_with(&[("version", json!(version))])),
            Err(NotThisFormat::Old),
            "{version}"
        );
    }
    assert_eq!(
        rule(&json!({ "version": "2.0.1" })),
        Err(NotThisFormat::Old)
    );
    assert_eq!(
        rule(&json!({ "version": "2.0.1", "suite": "OTHER" })),
        Err(NotThisFormat::Old)
    );
}

#[test]
fn should_return_unsupported_for_another_version() {
    // suite.test.ts: "unsupported for the version" (3.1.0, 4.0.0, banana, 3.0.1, 3.0, the empty
    // string, 3.0.0 with a trailing space), before it looks at the suite
    for version in ["3.1.0", "4.0.0", "banana", "3.0.1", "3.0", "", "3.0.0 "] {
        assert_eq!(
            rule(&current_with(&[("version", json!(version))])),
            Err(NotThisFormat::Unsupported),
            "{version:?}"
        );
    }
    assert_eq!(
        rule(&json!({ "version": "3.1.0" })),
        Err(NotThisFormat::Unsupported)
    );
    assert_eq!(
        rule(&json!({ "version": "banana", "suite": 7 })),
        Err(NotThisFormat::Unsupported)
    );
}

#[test]
fn should_return_old_for_version_3_0_0_without_a_suite() {
    // suite.test.ts: shapeRule, "Checks 6 to 8: the suite", "old for version 3.0.0 without a suite"
    assert_eq!(
        rule(&json!({ "version": "3.0.0" })),
        Err(NotThisFormat::Old)
    );
}

#[test]
fn should_return_malformed_for_a_suite_that_is_not_a_string() {
    // suite.test.ts: "malformed for a numeric suite", "another non-string value"
    for suite in [json!(1), Value::Null] {
        assert_eq!(
            rule(&current_with(&[("suite", suite.clone())])),
            Err(NotThisFormat::Malformed),
            "{suite}"
        );
    }
}

#[test]
fn should_return_unsupported_for_another_suite() {
    // suite.test.ts: "unsupported for the suite" (CAPSARA-PQ2, capsara-pq1, RSA-4096, empty)
    for suite in ["CAPSARA-PQ2", "capsara-pq1", "RSA-4096", ""] {
        assert_eq!(
            rule(&current_with(&[("suite", json!(suite))])),
            Err(NotThisFormat::Unsupported),
            "{suite:?}"
        );
    }
}

// ---- parseJsonBody ----

const TEXT: &str = r#"{"id":"capsa_AAAAAAAAAAAAAAAAAAAAAA","files":[{"size":1}],"label":"café"}"#;

fn expected() -> Value {
    json!({ "id": "capsa_AAAAAAAAAAAAAAAAAAAAAA", "files": [{ "size": 1 }], "label": "café" })
}

fn capsa_code(holder: &[Step]) -> SuiteCode {
    capsa_fault_code(holder)
}

fn body_fault(body: &[u8]) -> crate::crypto::suite::SuiteError {
    match parse_json_body(body, &capsa_code) {
        Err(Refused::Fault(error)) => error,
        other => panic!("expected a fault, got {other:?}"),
    }
}

#[test]
fn parse_json_body_should_parse_bytes_and_text() {
    // suite.test.ts: parseJsonBody, "Accepted Inputs" (a Buffer, a string, an ArrayBuffer and a
    // Uint8Array are all bytes or text here)
    assert_eq!(
        parse_json_body(TEXT.as_bytes(), &capsa_code).unwrap(),
        expected()
    );
    assert_eq!(parse_json_text(TEXT, &capsa_code).unwrap(), expected());
}

#[test]
fn parse_json_body_should_parse_json_that_is_not_an_object() {
    // suite.test.ts: parseJsonBody, "JSON that is not an object"
    assert_eq!(
        parse_json_text("[1,2]", &capsa_code).unwrap(),
        json!([1, 2])
    );
    assert_eq!(parse_json_body(b"null", &capsa_code).unwrap(), Value::Null);
}

#[test]
fn parse_json_body_should_say_not_json_for_text_that_is_not_json_and_not_ask_for_a_fault_code() {
    // suite.test.ts: parseJsonBody, "Text That Is Not JSON" (not json, truncated, empty, html);
    // such text is no fault of any object, so no fault code is asked for
    let asked = RefCell::new(0usize);
    let code_for = |holder: &[Step]| {
        *asked.borrow_mut() += 1;
        capsa_fault_code(holder)
    };
    for body in [&b"not json"[..], b"{\"a\":1,", b"", b"<html></html>"] {
        assert_eq!(
            parse_json_body(body, &code_for),
            Err(Refused::NotJson),
            "{body:?}"
        );
    }
    assert_eq!(*asked.borrow(), 0);
}

#[test]
fn parse_json_body_invalid_utf8_should_leave_the_code_to_the_reader_and_ask_for_none() {
    // Bytes that are not valid UTF-8 are no fault of any object, so the parser says so and
    // asks for no fault code; each reader decides the code.
    let invalid = [b"{\"a\":\"".as_slice(), &[0xff], b"\"}"].concat();
    let asked = RefCell::new(0usize);
    let code_for = |holder: &[Step]| {
        *asked.borrow_mut() += 1;
        capsa_fault_code(holder)
    };
    assert_eq!(parse_json_body(&invalid, &code_for), Err(Refused::NotUtf8));
    assert_eq!(*asked.borrow(), 0);
}

#[test]
fn parse_json_body_duplicates_should_refuse_a_duplicate_at_the_root_with_validation_error() {
    // suite.test.ts: parseJsonBody, "Duplicate Member Names and Unpaired Surrogates", "duplicate at
    // the root with VALIDATION_ERROR and the duplicate-member message"
    let error = body_fault(br#"{"id":"a","id":"b"}"#);
    assert_eq!(error.code, SuiteCode::ValidationError);
    assert_eq!(error.message, validation_message::DUPLICATE_MEMBER);
}

#[test]
fn parse_json_body_duplicates_should_give_code_for_the_path_of_the_object_that_holds_the_fault() {
    // suite.test.ts: "give codeFor the path of the object that holds the fault"
    let paths: RefCell<Vec<Vec<Step>>> = RefCell::new(Vec::new());
    let code_for = |holder: &[Step]| {
        paths.borrow_mut().push(holder.to_vec());
        SuiteCode::InvalidKeychain
    };
    let body = br#"{"keychain":{"keys":[{"party":"a"},{"iv":"x","iv":"y"}]}}"#;
    match parse_json_body(body, &code_for) {
        Err(Refused::Fault(error)) => {
            assert_eq!(error.code, SuiteCode::InvalidKeychain);
            assert_eq!(error.message, SuiteCode::InvalidKeychain.message());
        }
        other => panic!("expected a fault, got {other:?}"),
    }
    assert_eq!(*paths.borrow(), vec![path(&["keychain", "keys", "1"])]);
}

#[test]
fn parse_json_body_duplicates_should_refuse_a_duplicate_inside_the_creator_key_object() {
    // suite.test.ts: "duplicate inside creatorKeyBundle with INVALID_PUBLIC_KEY". A capsa now
    // carries its creator's keys in creatorSigningKeys, the one object inside a capsa whose
    // duplicate is that object's own error.
    let body = br#"{"creatorSigningKeys":{"encryptionKeysHash":"00","encryptionKeysHash":"00"}}"#;
    let error = body_fault(body);
    assert_eq!(error.code, SuiteCode::InvalidPublicKey);
    assert_eq!(error.message, SuiteCode::InvalidPublicKey.message());
    // The member of the earlier format is like any other part of a capsa.
    let old = br#"{"creatorKeyBundle":{"suite":"CAPSARA-PQ1","suite":"CAPSARA-PQ1"}}"#;
    assert_eq!(body_fault(old).code, SuiteCode::ValidationError);
}

#[test]
fn parse_json_body_duplicates_should_refuse_a_duplicate_inside_a_signatures_element() {
    // suite.test.ts: "duplicate inside a signatures element with INVALID_SIGNATURE_SET"
    let body = br#"{"signatures":[{"algorithm":"ML-DSA-87","signature":"a"},{"algorithm":"x","algorithm":"y"}]}"#;
    let error = body_fault(body);
    assert_eq!(error.code, SuiteCode::InvalidSignatureSet);
    assert_eq!(error.message, SuiteCode::InvalidSignatureSet.message());
}

#[test]
fn parse_json_body_duplicates_should_refuse_a_duplicate_signatures_or_creator_key_member_of_the_capsa_itself()
 {
    // suite.test.ts: "duplicate signatures or creatorKeyBundle member of the capsa itself with
    // VALIDATION_ERROR"
    for body in [
        &br#"{"signatures":[],"signatures":[]}"#[..],
        br#"{"creatorKeyBundle":{},"creatorKeyBundle":{}}"#,
        br#"{"creatorSigningKeys":{},"creatorSigningKeys":{}}"#,
    ] {
        assert_eq!(body_fault(body).code, SuiteCode::ValidationError);
    }
}

#[test]
fn parse_json_body_duplicates_should_refuse_an_unpaired_surrogate_the_same_way() {
    // suite.test.ts: "unpaired surrogate the same way as a duplicate"
    let error = body_fault(br#"{"metadata":{"label":"\ud800"}}"#);
    assert_eq!(error.code, SuiteCode::ValidationError);
    assert_eq!(error.message, validation_message::NOT_WELL_FORMED);
    assert_ne!(error.message, validation_message::DUPLICATE_MEMBER);
}

#[test]
fn parse_json_body_duplicates_should_accept_a_valid_surrogate_pair() {
    // suite.test.ts: "accept a valid surrogate pair"
    assert_eq!(
        parse_json_body("{\"label\":\"\u{1F600}\"}".as_bytes(), &capsa_code).unwrap(),
        json!({ "label": "\u{1F600}" })
    );
}

// ---- capsaFaultCode ----

#[test]
fn capsa_fault_code_should_be_validation_error_for_the_capsa_itself_and_most_of_its_objects() {
    // suite.test.ts: capsaFaultCode, "VALIDATION_ERROR for the capsa itself and for most ..."
    assert_eq!(capsa_fault_code(&path(&[])), SuiteCode::ValidationError);
    assert_eq!(
        capsa_fault_code(&path(&["metadata"])),
        SuiteCode::ValidationError
    );
    assert_eq!(
        capsa_fault_code(&path(&["keychain", "keys", "0"])),
        SuiteCode::ValidationError
    );
    assert_eq!(
        capsa_fault_code(&path(&["files", "2"])),
        SuiteCode::ValidationError
    );
}

#[test]
fn capsa_fault_code_should_be_invalid_public_key_inside_the_creator_key_object() {
    // suite.test.ts: capsaFaultCode, "INVALID_PUBLIC_KEY inside creatorKeyBundle"; the object
    // is now creatorSigningKeys, and the earlier name is like any other part of a capsa
    assert_eq!(
        capsa_fault_code(&path(&["creatorSigningKeys"])),
        SuiteCode::InvalidPublicKey
    );
    assert_eq!(
        capsa_fault_code(&path(&["creatorSigningKeys", "nested"])),
        SuiteCode::InvalidPublicKey
    );
    assert_eq!(
        capsa_fault_code(&path(&["creatorKeyBundle"])),
        SuiteCode::ValidationError
    );
}

#[test]
fn capsa_fault_code_should_be_invalid_signature_set_inside_an_element_of_signatures_not_for_signatures_itself()
 {
    // suite.test.ts: capsaFaultCode, "INVALID_SIGNATURE_SET inside an element of signatures"
    assert_eq!(
        capsa_fault_code(&path(&["signatures", "0"])),
        SuiteCode::InvalidSignatureSet
    );
    assert_eq!(
        capsa_fault_code(&path(&["signatures", "1", "nested"])),
        SuiteCode::InvalidSignatureSet
    );
    assert_eq!(
        capsa_fault_code(&path(&["signatures"])),
        SuiteCode::ValidationError
    );
    assert_eq!(
        capsa_fault_code(&path(&["signatures", "nested"])),
        SuiteCode::ValidationError
    );
}

// ---- normalizeMimeType ----

#[test]
fn normalize_mime_type_should_lowercase_a_media_type_and_drop_its_parameters() {
    // suite.test.ts: normalizeMimeType, "lowercase a media type and drop its parameters"
    assert_eq!(
        normalize_mime_type("Text/Plain; charset=UTF-8").as_deref(),
        Some("text/plain")
    );
    assert_eq!(
        normalize_mime_type("APPLICATION/PDF").as_deref(),
        Some("application/pdf")
    );
    assert_eq!(
        normalize_mime_type("text/html;charset=utf-8;boundary=x").as_deref(),
        Some("text/html")
    );
}

#[test]
fn normalize_mime_type_should_leave_a_media_type_that_is_already_normal_unchanged() {
    // suite.test.ts: normalizeMimeType, "already normal unchanged"
    for normal in [
        "application/pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.api+json",
        "image/svg+xml",
    ] {
        assert_eq!(normalize_mime_type(normal).as_deref(), Some(normal));
    }
}

#[test]
fn normalize_mime_type_should_trim_spaces_and_tabs_around_the_type() {
    // suite.test.ts: normalizeMimeType, "trim spaces and tabs around the type"
    assert_eq!(
        normalize_mime_type("  application/pdf\t").as_deref(),
        Some("application/pdf")
    );
    assert_eq!(
        normalize_mime_type("text/plain ; charset=utf-8").as_deref(),
        Some("text/plain")
    );
    assert_eq!(
        normalize_mime_type("\ttext/plain;").as_deref(),
        Some("text/plain")
    );
}

#[test]
fn normalize_mime_type_should_return_none_for_text_that_is_not_a_media_type() {
    // suite.test.ts: normalizeMimeType, "undefined for %s" (twelve cases)
    for mimetype in [
        "",
        "; charset=utf-8",
        "text",
        "text/",
        "/plain",
        "text/plain/extra",
        "text/pl ain",
        "text /plain",
        "text/plain\n",
        "*/*",
        "text/caf\u{e9}",
        ".text/plain",
    ] {
        assert_eq!(normalize_mime_type(mimetype), None, "{mimetype:?}");
    }
}

#[test]
fn normalize_mime_type_should_accept_a_type_and_a_subtype_of_up_to_127_characters_each() {
    // suite.test.ts: normalizeMimeType, "up to 127 characters each and refuse a longer one"
    let longest = format!("{}/{}", "a".repeat(127), "b".repeat(127));
    assert_eq!(longest.len(), 255);
    assert_eq!(
        normalize_mime_type(&longest).as_deref(),
        Some(longest.as_str())
    );
    assert_eq!(normalize_mime_type(&format!("{}/b", "a".repeat(128))), None);
    assert_eq!(normalize_mime_type(&format!("a/{}", "b".repeat(128))), None);
}

#[test]
fn normalize_mime_type_should_judge_the_length_after_the_parameters_are_dropped() {
    // suite.test.ts: normalizeMimeType, "length after the parameters are dropped"
    assert_eq!(
        normalize_mime_type(&format!("text/plain; note={}", "x".repeat(300))).as_deref(),
        Some("text/plain")
    );
}

// ---- allIvs ----

#[test]
fn all_ivs_should_list_file_ivs_and_filename_ivs_then_the_text_ivs_then_the_keychain_entry_ivs() {
    // suite.test.ts: allIvs, "list file IVs and filename IVs, then the three text IVs, then ..."
    let capsa = json!({
        "files": [
            { "iv": "file1", "filenameIV": "name1" },
            { "iv": "file2", "filenameIV": "name2" },
        ],
        "structuredIV": "structured",
        "subjectIV": "subject",
        "bodyIV": "body",
        "keychain": { "keys": [{ "iv": "entry1" }, { "iv": "entry2" }] },
    });
    assert_eq!(
        all_ivs(&capsa),
        [
            "file1",
            "name1",
            "file2",
            "name2",
            "structured",
            "subject",
            "body",
            "entry1",
            "entry2"
        ]
    );
}

#[test]
fn all_ivs_should_leave_out_text_ivs_that_are_missing_or_empty() {
    // suite.test.ts: allIvs, "leave out text IVs that are missing or empty"
    let capsa = json!({
        "files": [],
        "subjectIV": "subject",
        "bodyIV": "",
        "keychain": { "keys": [{ "iv": "entry1" }] },
    });
    assert_eq!(all_ivs(&capsa), ["subject", "entry1"]);
}

#[test]
fn all_ivs_should_accept_a_capsa_without_a_files_member() {
    // suite.test.ts: allIvs, "capsa without a files member"
    assert_eq!(
        all_ivs(&json!({ "keychain": { "keys": [{ "iv": "entry1" }] } })),
        ["entry1"]
    );
    assert_eq!(
        all_ivs(&json!({ "keychain": { "keys": [] } })),
        [] as [&str; 0]
    );
}

#[test]
fn all_ivs_should_keep_equal_ivs_so_that_a_caller_can_find_the_duplicate() {
    // suite.test.ts: allIvs, "keep equal IVs"
    let capsa = json!({
        "files": [{ "iv": "same", "filenameIV": "name1" }],
        "subjectIV": "same",
        "keychain": { "keys": [{ "iv": "same" }] },
    });
    let ivs = all_ivs(&capsa);
    assert_eq!(ivs, ["same", "name1", "same", "same"]);
    assert!(crate::crypto::suite::has_duplicate(&ivs));
}

#[test]
fn all_ivs_should_leave_out_an_entry_iv_that_is_empty() {
    // suite.test.ts: allIvs, "leave out an entry IV that is empty"
    let capsa = json!({ "keychain": { "keys": [{ "iv": "" }, { "iv": "entry2" }] } });
    assert_eq!(all_ivs(&capsa), ["entry2"]);
}
