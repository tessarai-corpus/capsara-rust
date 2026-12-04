//! Ports of `typescript/tests/unit/builder/filename-check.test.ts`.

use serde_json::Value;

use super::support::builder;
use crate::builder::FileInput;
use crate::error::Error;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/safe-filename-vectors.json"
    ))
    .unwrap()
}

fn fixture_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/safe-filename-vectors.json")
}

fn validation(error: &Error) {
    assert_eq!(error.code(), "VALIDATION_ERROR");
}

#[test]
fn file_name_check_every_shared_vector_is_accepted_or_rejected_as_listed() {
    // filename-check.test.ts:43-51 (it.each over the shared vectors)
    let vectors = vectors();
    let cases = vectors["vectors"].as_array().unwrap();
    assert!(!cases.is_empty(), "the filename vectors have no cases");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let result = builder().add_file(FileInput::from_bytes(b"x".to_vec(), input, None));
        if case["rejectOnSend"].as_bool().unwrap() {
            validation(&result.unwrap_err());
        } else {
            assert!(result.is_ok(), "{name}");
        }
    }
}

#[test]
fn file_name_check_does_not_echo_the_rejected_name_in_the_message() {
    // filename-check.test.ts:53-58
    let error = builder()
        .add_file(FileInput::from_bytes(
            b"x".to_vec(),
            "../../.ssh/authorized_keys",
            None,
        ))
        .unwrap_err();
    validation(&error);
    assert!(!error.message().contains("authorized_keys"));
    assert!(error.message().contains("path separator"));
}

#[test]
fn file_name_check_rejects_before_adding_the_file() {
    // filename-check.test.ts:60-64 (the failed call consumes the builder, so the unchanged
    // file count cannot be read back; a good name added afterwards counts from zero instead)
    assert!(builder().add_text_file("../x.txt", "content").is_err());
    assert_eq!(
        builder()
            .add_text_file("x.txt", "content")
            .unwrap()
            .file_count(),
        1
    );
}

#[test]
fn file_name_check_checks_every_add_file_entry_point() {
    // filename-check.test.ts:66-72
    let bytes = || FileInput::from_bytes(b"x".to_vec(), "../x.txt", None);
    validation(&builder().add_file(bytes()).unwrap_err());
    validation(&builder().add_text_file("a/b.txt", "x").unwrap_err());
    validation(
        &builder()
            .add_json_file(r"a\b.json", &serde_json::json!({}))
            .unwrap_err(),
    );
    let dots = FileInput::from_bytes(b"x".to_vec(), "..", None);
    validation(&builder().add_files_from_inputs([dots]).unwrap_err());
    validation(
        &builder()
            .add_file_from_path(fixture_path(), Some("../x.txt"), None)
            .unwrap_err(),
    );
}

#[test]
fn file_name_check_takes_the_file_name_part_of_a_path() {
    // filename-check.test.ts:74-79
    let builder = builder()
        .add_file_from_path(fixture_path(), None, None)
        .unwrap()
        .add_files([fixture_path()])
        .unwrap();
    assert_eq!(builder.file_count(), 2);
}
