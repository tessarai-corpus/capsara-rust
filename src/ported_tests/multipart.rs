//! Ports of `typescript/tests/unit/internal/upload/multipart-builder.test.ts`.
//!
//! `MultipartBody::new` writes the `metadata` part itself, so the TS ordering errors ("Must call
//! `addMetadata()` first", "Metadata already set") cannot occur. The TS tests also push
//! `file_*.json` parts through a private field; Rust has no such part, so the assertions about
//! those parts are dropped and the binary-part assertions kept.

use serde_json::json;

use crate::http::multipart::MultipartBody;
use crate::ids::{FileId, PartyId};

fn body_with(count: usize, creator: &str) -> MultipartBody {
    MultipartBody::new(count, &PartyId::from(creator)).unwrap()
}

fn text(body: Vec<u8>) -> String {
    String::from_utf8(body)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

fn boundary_of(body: &MultipartBody) -> String {
    body.content_type()
        .split("boundary=")
        .nth(1)
        .unwrap()
        .to_owned()
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn capsa(body: &mut MultipartBody, value: &serde_json::Value, index: usize) {
    body.add_capsa_json(serde_json::to_vec(value).unwrap(), index);
}

fn file(body: &mut MultipartBody, data: &[u8], name: &str) {
    body.add_file(data.to_vec(), &FileId::from(name));
}

// ---- Constructor and boundary generation (multipart-builder.test.ts:40-92) ----

#[test]
fn boundary_should_create_instance_with_unique_boundary() {
    // multipart-builder.test.ts:41-47
    assert_ne!(boundary_of(&body_with(1, "creator")), "");
}

#[test]
fn boundary_should_generate_boundary_with_correct_prefix() {
    // multipart-builder.test.ts:49-54
    assert!(boundary_of(&body_with(1, "creator")).starts_with("----CapsaBoundary"));
}

#[test]
fn boundary_should_generate_boundary_with_hex_suffix() {
    // multipart-builder.test.ts:56-65
    let boundary = boundary_of(&body_with(1, "creator"));
    assert_eq!(boundary.len(), 17 + 32);
    let suffix = &boundary[17..];
    assert!(
        suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
}

#[test]
fn boundary_should_generate_unique_boundaries_for_different_instances() {
    // multipart-builder.test.ts:67-77
    let boundaries: std::collections::HashSet<String> = (0..100)
        .map(|_| boundary_of(&body_with(1, "creator")))
        .collect();
    assert_eq!(boundaries.len(), 100);
}

#[test]
fn boundary_should_maintain_same_boundary_throughout_instance_lifecycle() {
    // multipart-builder.test.ts:79-91
    let mut body = body_with(1, "creator-123");
    let first = boundary_of(&body);
    capsa(&mut body, &json!({ "test": "data" }), 0);
    assert_eq!(first, boundary_of(&body));
    assert_eq!(first, body.boundary());
}

// ---- getContentType (multipart-builder.test.ts:94-109) ----

#[test]
fn content_type_should_return_correct_content_type_format() {
    // multipart-builder.test.ts:95-100
    assert!(
        body_with(1, "c")
            .content_type()
            .starts_with("multipart/form-data; boundary=")
    );
}

#[test]
fn content_type_should_include_boundary_in_content_type() {
    // multipart-builder.test.ts:102-108
    let body = body_with(1, "c");
    assert_eq!(
        body.content_type(),
        format!("multipart/form-data; boundary={}", boundary_of(&body))
    );
}

// ---- addMetadata (multipart-builder.test.ts:111-164) ----

#[test]
fn metadata_should_include_metadata_in_built_output() {
    // multipart-builder.test.ts:134-143
    let body = text(body_with(5, "party_xyz").build());
    assert!(body.contains("\"capsaCount\":5"));
    assert!(body.contains("\"creator\":\"party_xyz\""));
}

#[test]
fn metadata_should_set_metadata_part_with_correct_name() {
    // multipart-builder.test.ts:145-153
    let body = text(body_with(1, "test-creator").build());
    assert!(body.contains("Content-Disposition: form-data; name=\"metadata\""));
}

#[test]
fn metadata_should_set_metadata_part_with_json_content_type() {
    // multipart-builder.test.ts:155-163
    let body = text(body_with(1, "test-creator").build());
    assert!(body.contains("Content-Type: application/json"));
}

#[test]
fn metadata_is_written_first_with_exactly_the_typescript_bytes() {
    // multipart-builder.test.ts:111-132 (byte-exact body)
    let body = MultipartBody::with_boundary("----X".to_owned(), 3, &PartyId::from("party_abc123"));
    assert_eq!(
        text(body.build()),
        "------X\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n{\"capsaCount\":3,\"creator\":\"party_abc123\"}\r\n------X--\r\n"
    );
}

// ---- addCapsaMetadata (multipart-builder.test.ts:166-264) ----

#[test]
fn capsa_metadata_should_add_capsa_metadata_successfully_after_metadata() {
    // multipart-builder.test.ts:173-180
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({ "subject": "Test Capsa" }), 0);
    assert_eq!(body.part_count(), 2);
}

#[test]
fn capsa_metadata_should_serialize_capsa_object_to_json() {
    // multipart-builder.test.ts:191-207
    let mut body = body_with(1, "creator");
    let data = json!({
        "subject": "Important Document",
        "keychain": [{ "party": "party_1", "encryptedKey": "encrypted..." }],
        "files": [],
    });
    capsa(&mut body, &data, 0);
    let out = text(body.build());
    assert!(out.contains("\"subject\":\"Important Document\""));
    assert!(
        out.contains("\"keychain\":[{\"party\":\"party_1\",\"encryptedKey\":\"encrypted...\"}]")
    );
}

#[test]
fn capsa_metadata_should_use_capsa_index_in_part_name() {
    // multipart-builder.test.ts:209-223
    let mut body = body_with(3, "creator");
    for index in 0..3 {
        capsa(&mut body, &json!({}), index);
    }
    let out = text(body.build());
    for index in 0..3 {
        assert!(out.contains(&format!("name=\"capsa_{index}\"")));
    }
}

#[test]
fn capsa_metadata_should_set_json_content_type_for_capsa_metadata() {
    // multipart-builder.test.ts:225-237
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({ "data": "test" }), 0);
    let out = text(body.build());
    assert!(out.matches("Content-Type: application/json").count() >= 2);
}

#[test]
fn capsa_metadata_should_handle_complex_nested_objects() {
    // multipart-builder.test.ts:239-263
    let mut body = body_with(1, "creator");
    let data = json!({
        "nested": { "deep": { "value": "test", "array": [1, 2, 3] } },
        "nullValue": null,
        "boolValue": true,
        "numValue": 42.5,
    });
    capsa(&mut body, &data, 0);
    let out = text(body.build());
    assert!(out.contains("\"nested\":{\"deep\":{\"value\":\"test\",\"array\":[1,2,3]}}"));
    assert!(out.contains("\"nullValue\":null"));
    assert!(out.contains("\"boolValue\":true"));
    assert!(out.contains("\"numValue\":42.5"));
}

// ---- addFileBinary (multipart-builder.test.ts:266-367) ----

#[test]
fn file_binary_should_add_binary_file_successfully_after_metadata() {
    // multipart-builder.test.ts:274-282
    let mut body = body_with(1, "creator");
    file(&mut body, b"encrypted content here", "file_abc.enc");
    assert_eq!(body.part_count(), 2);
}

#[test]
fn file_binary_should_use_provided_file_id_as_filename() {
    // multipart-builder.test.ts:293-302
    let mut body = body_with(1, "creator");
    file(&mut body, b"data", "my_custom_file.enc");
    assert!(text(body.build()).contains("filename=\"my_custom_file.enc\""));
}

#[test]
fn file_binary_should_set_octet_stream_content_type_for_binary() {
    // multipart-builder.test.ts:304-313
    let mut body = body_with(1, "creator");
    file(&mut body, b"binary data", "file.enc");
    assert!(text(body.build()).contains("Content-Type: application/octet-stream"));
}

#[test]
fn file_binary_should_use_file_as_part_name_for_binary() {
    // multipart-builder.test.ts:315-325
    let mut body = body_with(1, "creator");
    file(&mut body, b"data", "file.enc");
    assert!(
        text(body.build())
            .contains("Content-Disposition: form-data; name=\"file\"; filename=\"file.enc\"")
    );
}

#[test]
fn file_binary_should_include_binary_content_in_body() {
    // multipart-builder.test.ts:327-338
    let mut body = body_with(1, "creator");
    let data = [0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0xFD];
    file(&mut body, &data, "data.enc");
    assert!(contains_bytes(&body.build(), &data));
}

#[test]
fn file_binary_should_handle_empty_buffer() {
    // multipart-builder.test.ts:340-349
    let mut body = body_with(1, "creator");
    file(&mut body, b"", "empty.enc");
    assert!(text(body.build()).contains("filename=\"empty.enc\""));
}

#[test]
fn file_binary_should_handle_large_binary_data() {
    // multipart-builder.test.ts:351-366
    let mut body = body_with(1, "creator");
    let large: Vec<u8> = (0..1024 * 1024).map(|i| (i % 256) as u8).collect();
    file(&mut body, &large, "large.enc");
    let built = body.build();
    assert!(contains_bytes(&built, &large));
    assert!(built.len() > large.len());
}

// ---- build (multipart-builder.test.ts:369-533) ----

#[test]
fn build_should_start_each_part_with_boundary() {
    // multipart-builder.test.ts:385-394
    let body = body_with(1, "creator");
    let boundary = boundary_of(&body);
    assert!(text(body.build()).contains(&format!("--{boundary}\r\n")));
}

#[test]
fn build_should_end_with_closing_boundary() {
    // multipart-builder.test.ts:396-406
    let body = body_with(1, "creator");
    let boundary = boundary_of(&body);
    let out = text(body.build());
    assert!(out.contains(&format!("--{boundary}--\r\n")));
    assert!(out.ends_with(&format!("--{boundary}--\r\n")));
}

#[test]
fn build_should_separate_headers_from_content_with_blank_line() {
    // multipart-builder.test.ts:408-417
    assert!(text(body_with(1, "creator").build()).contains("application/json\r\n\r\n"));
}

#[test]
fn build_should_end_each_part_content_with_crlf() {
    // multipart-builder.test.ts:419-434
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({ "test": "value" }), 0);
    let boundary = boundary_of(&body);
    let out = text(body.build());
    let parts: Vec<&str> = out.split(&format!("--{boundary}")).collect();
    for part in &parts[1..parts.len() - 1] {
        assert!(part.ends_with("\r\n"));
    }
}

#[test]
fn build_should_build_complete_multipart_with_all_part_types() {
    // multipart-builder.test.ts:436-456 (the file_1.json metadata part has no Rust form)
    let mut body = body_with(1, "creator_party");
    capsa(&mut body, &json!({ "subject": "Test" }), 0);
    file(&mut body, b"encrypted data", "file_1.enc");
    let boundary = boundary_of(&body);
    let out = text(body.build());
    assert!(out.contains(&format!("--{boundary}\r\n")));
    assert!(out.contains("name=\"metadata\""));
    assert!(out.contains("name=\"capsa_0\""));
    assert!(out.contains("filename=\"file_1.enc\""));
    assert!(out.contains("Content-Type: application/json"));
    assert!(out.contains("Content-Type: application/octet-stream"));
    assert!(out.contains(&format!("--{boundary}--\r\n")));
}

#[test]
fn build_should_maintain_part_order_as_added() {
    // multipart-builder.test.ts:458-476 (metadata, capsa, then the binary part)
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({ "order": "second" }), 0);
    file(&mut body, b"fourth", "fourth.enc");
    let out = text(body.build());
    let metadata = out.find("name=\"metadata\"").unwrap();
    let capsa = out.find("name=\"capsa_0\"").unwrap();
    let binary = out.find("filename=\"fourth.enc\"").unwrap();
    assert!(metadata < capsa);
    assert!(capsa < binary);
}

#[test]
fn build_should_handle_multiple_capsas_with_multiple_files() {
    // multipart-builder.test.ts:478-506 (binary parts only)
    let mut body = body_with(2, "creator");
    capsa(&mut body, &json!({ "id": "capsa_0" }), 0);
    file(&mut body, b"c0f0 data", "c0f0.enc");
    file(&mut body, b"c0f1 data", "c0f1.enc");
    capsa(&mut body, &json!({ "id": "capsa_1" }), 1);
    file(&mut body, b"c1f0 data", "c1f0.enc");
    let out = text(body.build());
    for needle in [
        "name=\"capsa_0\"",
        "name=\"capsa_1\"",
        "filename=\"c0f0.enc\"",
        "filename=\"c0f1.enc\"",
        "filename=\"c1f0.enc\"",
    ] {
        assert!(out.contains(needle), "{needle}");
    }
}

#[test]
fn build_should_produce_valid_multipart_structure_parseable_by_standards() {
    // multipart-builder.test.ts:508-532
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({ "test": true }), 0);
    let boundary = boundary_of(&body);
    let out = text(body.build());
    assert!(out.starts_with(&format!("--{boundary}\r\n")));
    let parts: Vec<&str> = out.split(&format!("--{boundary}")).collect();
    assert_eq!(parts[0], "");
    assert_eq!(parts[parts.len() - 1], "--\r\n");
    for part in &parts[1..parts.len() - 1] {
        assert!(part.contains("\r\n\r\n"));
    }
}

// ---- Method chaining (multipart-builder.test.ts:535-562) ----

#[test]
fn chaining_should_support_a_full_build_sequence() {
    // multipart-builder.test.ts:536-547
    let mut body = body_with(1, "party_creator");
    capsa(&mut body, &json!({ "subject": "Chained Test" }), 0);
    file(&mut body, b"chained data", "chained_file.enc");
    assert!(text(body.build()).contains("\"subject\":\"Chained Test\""));
}

#[test]
fn chaining_should_allow_getting_content_type_before_building() {
    // multipart-builder.test.ts:549-561 (build consumes the body, so the type is read first)
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({}), 0);
    let content_type = body.content_type();
    let built = body.build();
    assert_ne!(built, b"");
    assert!(content_type.contains("multipart/form-data"));
}

// ---- Content-Disposition header format (multipart-builder.test.ts:564-611) ----

#[test]
fn disposition_should_format_disposition_without_filename_for_metadata() {
    // multipart-builder.test.ts:565-575
    let out = text(body_with(1, "creator").build());
    let after = out.split("name=\"metadata\"").nth(1).unwrap();
    assert_eq!(after.split("\r\n").next().unwrap(), "");
}

#[test]
fn disposition_should_format_disposition_without_filename_for_capsa_metadata() {
    // multipart-builder.test.ts:577-588
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({}), 0);
    let out = text(body.build());
    let after = out.split("name=\"capsa_0\"").nth(1).unwrap();
    assert_eq!(after.split("\r\n").next().unwrap(), "");
}

#[test]
fn disposition_should_format_disposition_with_filename_for_binary_file() {
    // multipart-builder.test.ts:601-610
    let mut body = body_with(1, "creator");
    file(&mut body, b"data", "binary_file.enc");
    assert!(
        text(body.build()).contains(
            "Content-Disposition: form-data; name=\"file\"; filename=\"binary_file.enc\""
        )
    );
}

// ---- Edge cases (multipart-builder.test.ts:613-744) ----

#[test]
fn edge_should_handle_empty_capsa_object() {
    // multipart-builder.test.ts:614-623
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({}), 0);
    assert!(text(body.build()).contains("{}"));
}

#[test]
fn edge_should_handle_null_values_in_capsa_object() {
    // multipart-builder.test.ts:625-634
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({ "value": null }), 0);
    assert!(text(body.build()).contains("\"value\":null"));
}

#[test]
fn edge_should_handle_special_characters_in_string_values() {
    // multipart-builder.test.ts:636-652
    let mut body = body_with(1, "creator");
    capsa(
        &mut body,
        &json!({
            "special": "quotes\"and\\backslash",
            "unicode": "Hello",
            "newlines": "line1\nline2\r\nline3",
        }),
        0,
    );
    let out = text(body.build());
    assert!(out.contains("\"special\":\"quotes\\\"and\\\\backslash\""));
    assert!(out.contains("\"unicode\":\"Hello\""));
    assert!(out.contains("\"newlines\":\"line1\\nline2\\r\\nline3\""));
}

#[test]
fn edge_should_handle_very_long_creator_id() {
    // multipart-builder.test.ts:654-663
    let creator = format!("party_{}", "x".repeat(1000));
    assert!(text(body_with(1, &creator).build()).contains(&creator));
}

#[test]
fn edge_should_handle_large_capsa_count() {
    // multipart-builder.test.ts:665-673
    assert!(text(body_with(500, "creator").build()).contains("\"capsaCount\":500"));
}

#[test]
fn edge_should_handle_zero_capsa_count() {
    // multipart-builder.test.ts:675-683
    assert!(text(body_with(0, "creator").build()).contains("\"capsaCount\":0"));
}

#[test]
fn edge_should_handle_binary_data_with_all_byte_values() {
    // multipart-builder.test.ts:685-700
    let mut body = body_with(1, "creator");
    let all: Vec<u8> = (0..=255u8).collect();
    file(&mut body, &all, "allbytes.enc");
    assert!(contains_bytes(&body.build(), &all));
}

#[test]
fn edge_should_handle_file_id_with_special_characters_in_filename() {
    // multipart-builder.test.ts:702-711
    let mut body = body_with(1, "creator");
    file(&mut body, b"data", "file-with_special.chars.enc");
    assert!(text(body.build()).contains("filename=\"file-with_special.chars.enc\""));
}

#[test]
fn edge_should_handle_empty_string_creator() {
    // multipart-builder.test.ts:713-721
    assert!(text(body_with(1, "").build()).contains("\"creator\":\"\""));
}

#[test]
fn edge_should_produce_consistent_output_for_same_input() {
    // multipart-builder.test.ts:723-743
    let make = || {
        let mut body = body_with(1, "creator");
        capsa(&mut body, &json!({ "key": "value" }), 0);
        let boundary = boundary_of(&body);
        text(body.build()).replace(&boundary, "BOUNDARY")
    };
    assert_eq!(make(), make());
}

// ---- Real-world usage scenarios (multipart-builder.test.ts:793-888) ----

#[test]
fn scenario_should_handle_typical_single_capsa_upload() {
    // multipart-builder.test.ts:794-836 (binary parts only)
    let mut body = body_with(1, "party_abc123");
    capsa(
        &mut body,
        &json!({
            "subject": "Insurance Claim Documents",
            "keychain": [
                { "party": "party_abc123", "encryptedKey": "base64key1" },
                { "party": "party_xyz789", "encryptedKey": "base64key2" },
            ],
            "expiresAt": "2025-12-31T23:59:59Z",
        }),
        0,
    );
    file(&mut body, b"encrypted pdf content", "file_001.enc");
    file(&mut body, b"encrypted image content", "file_002.enc");
    let content_type = body.content_type();
    let out = text(body.build());
    assert!(content_type.contains("multipart/form-data"));
    assert!(out.contains("\"capsaCount\":1"));
    assert!(out.contains("\"party_abc123\""));
    assert!(out.contains("Insurance Claim Documents"));
}

#[test]
fn scenario_should_handle_batch_upload_of_multiple_capsas() {
    // multipart-builder.test.ts:838-863
    let mut body = body_with(5, "bulk_uploader");
    for index in 0..5 {
        capsa(
            &mut body,
            &json!({ "subject": format!("Batch Capsa {index}"), "batchId": "batch_123" }),
            index,
        );
        file(
            &mut body,
            format!("Content for capsa {index}").as_bytes(),
            &format!("batch_file_{index}.enc"),
        );
    }
    let out = text(body.build());
    assert!(out.contains("\"capsaCount\":5"));
    for index in 0..5 {
        assert!(out.contains(&format!("name=\"capsa_{index}\"")));
        assert!(out.contains(&format!("Batch Capsa {index}")));
    }
}

#[test]
fn scenario_should_handle_capsa_with_many_files() {
    // multipart-builder.test.ts:865-887
    let mut body = body_with(1, "creator");
    capsa(&mut body, &json!({ "subject": "Many Files" }), 0);
    for index in 0..20 {
        file(
            &mut body,
            format!("File {index} content").as_bytes(),
            &format!("multifile_{index}.enc"),
        );
    }
    let out = text(body.build());
    for index in 0..20 {
        assert!(out.contains(&format!("filename=\"multifile_{index}.enc\"")));
    }
}

// ---- Buffer handling (multipart-builder.test.ts:890-938) ----

#[test]
fn buffer_should_build_equal_bodies_for_equal_input_and_report_their_length() {
    // multipart-builder.test.ts:891-902, 923-937: `build` consumes the body in Rust, so two
    // bodies with the same boundary and parts stand in for two build calls on one builder
    let make = || {
        let mut body =
            MultipartBody::with_boundary("----B".to_owned(), 1, &PartyId::from("creator"));
        capsa(&mut body, &json!({ "test": "concurrent" }), 0);
        body
    };
    let first = make();
    let length = first.content_length();
    let first = first.build();
    assert_eq!(first, make().build());
    assert_eq!(first.len(), length);
}

#[test]
fn buffer_should_not_mutate_added_buffer_data() {
    // multipart-builder.test.ts:904-921 (the body owns the bytes it was given)
    let mut body = body_with(1, "creator");
    let mut original = b"original content".to_vec();
    let copy = original.clone();
    body.add_file(original.clone(), &FileId::from("file.enc"));
    original[0] = 0xFF;
    assert!(contains_bytes(&body.build(), &copy));
}

#[test]
fn chunks_join_to_the_same_bytes_as_build() {
    // multipart-builder.test.ts:369-533: the streaming form frames the same body
    let make = || {
        let mut body =
            MultipartBody::with_boundary("----C".to_owned(), 1, &PartyId::from("creator"));
        capsa(&mut body, &json!({ "k": 1 }), 0);
        body.add_file(vec![1, 2, 3], &FileId::from("f.enc"));
        body
    };
    let joined: Vec<u8> = make().into_chunks().concat();
    assert_eq!(joined, make().build());
}
