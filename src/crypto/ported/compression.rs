//! Ports of `compression.test.ts` and `gzip-vectors.test.ts`.

use std::io::Write as _;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;

use super::support::{all_bytes, random_bytes};
use crate::crypto::compression::{compress, compress_if_beneficial, decompress, should_compress};
use capsara_crypto::encoding::base64url_decode;

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// Standard-alphabet base64 (as the parity vectors write it) through the strict base64url reader.
fn base64_decode(text: &str) -> Vec<u8> {
    let url_safe: String = text
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    base64url_decode(&url_safe).unwrap()
}

/// What `decompress` says about input that is not a whole gzip stream. The receiver's limits
/// are tested through `decrypt_file_blob`; here only that the decoder refuses the input.
fn decompress_error(data: &[u8]) -> String {
    decompress(data).unwrap_err().to_string()
}

// ---- compressData: output (compression.test.ts:22-84) ----

#[test]
fn compress_data_should_return_original_size_matching_input_length() {
    // compression.test.ts:40-45
    let data = vec![b'q'; 400];
    assert_eq!(compress_if_beneficial(data).unwrap().original_size, 400);
}

#[test]
fn compress_data_should_return_valid_gzip_that_an_independent_decoder_reads() {
    // compression.test.ts:56-65
    let data = b"data that should be valid gzip";
    assert_eq!(decompress(&compress(data).unwrap()).unwrap(), data);
}

#[test]
fn compress_data_should_produce_output_starting_with_gzip_magic_bytes() {
    // compression.test.ts:67-74
    let out = compress(b"data for magic byte verification").unwrap();
    assert_eq!(&out[..2], [0x1f, 0x8b]);
}

#[test]
fn compress_data_should_compress_identical_data_to_same_output() {
    // compression.test.ts:76-84
    let data = b"identical data for determinism test";
    assert_eq!(compress(data).unwrap(), compress(data).unwrap());
}

// ---- compressData: effectiveness (compression.test.ts:86-145) ----

#[test]
fn compress_data_should_reduce_size_for_highly_repetitive_text_data() {
    // compression.test.ts:87-93
    let data = "AAAAAAAAAA".repeat(100);
    assert!(compress(data.as_bytes()).unwrap().len() < data.len());
}

#[test]
fn compress_data_should_reduce_size_for_plain_english_text() {
    // compression.test.ts:95-105
    let text = "The quick brown fox jumps over the lazy dog. \
        This is a common English sentence used for typing practice. \
        It contains all letters of the alphabet and demonstrates typical \
        compression ratios for natural language text content.";
    assert!(compress(text.as_bytes()).unwrap().len() < text.len());
}

#[test]
fn compress_data_should_reduce_size_for_json_data_with_repeated_keys() {
    // compression.test.ts:107-123
    let rows: Vec<String> = (0..50)
        .map(|i| format!(r#"{{"id":{i},"name":"user","email":"test@example.com","active":true}}"#))
        .collect();
    let json = format!("[{}]", rows.join(","));
    assert!(compress(json.as_bytes()).unwrap().len() < json.len());
}

#[test]
fn compress_data_should_not_significantly_reduce_size_for_random_binary_data() {
    // compression.test.ts:125-133 (allow up to 10 percent expansion)
    let data = random_bytes(1000);
    assert!(compress(&data).unwrap().len() <= 1100);
}

#[test]
fn compress_data_should_handle_already_compressed_data_without_crashing() {
    // compression.test.ts:135-144
    let first = compress(b"test data").unwrap();
    let second = compress(&first).unwrap();
    assert_eq!(decompress(&second).unwrap(), first);
}

// ---- compressData: edge cases (compression.test.ts:147-213) ----

#[test]
fn compress_data_should_handle_empty_buffer() {
    // compression.test.ts:148-156 (compressed size is above zero because of the gzip header)
    assert_ne!(compress(b"").unwrap(), b"");
}

#[test]
fn compress_data_should_handle_single_byte_buffer() {
    // compression.test.ts:158-164
    assert_eq!(decompress(&compress(&[0x42]).unwrap()).unwrap(), [0x42]);
}

#[test]
fn compress_data_should_handle_buffer_with_all_zero_bytes() {
    // compression.test.ts:166-173
    assert!(compress(&[0u8; 1000]).unwrap().len() < 1000);
}

#[test]
fn compress_data_should_handle_buffer_with_all_possible_byte_values() {
    // compression.test.ts:175-184
    let data = all_bytes();
    assert_eq!(decompress(&compress(&data).unwrap()).unwrap(), data);
}

#[test]
fn compress_data_should_handle_large_data_1mb() {
    // compression.test.ts:186-192
    let data = random_bytes(1024 * 1024);
    assert_eq!(decompress(&compress(&data).unwrap()).unwrap(), data);
}

#[test]
fn compress_data_should_handle_utf8_text_with_multibyte_characters() {
    // compression.test.ts:194-202
    let text = "Unicode test: \u{4E2D}\u{6587} \u{65E5}\u{672C}\u{8A9E} \u{1F600} \u{E9}\u{E8}\u{EA} \u{411}\u{443}\u{43A}\u{432}\u{430}";
    assert_eq!(
        decompress(&compress(text.as_bytes()).unwrap()).unwrap(),
        text.as_bytes()
    );
}

#[test]
fn compress_data_should_handle_buffer_containing_null_bytes_interspersed_with_data() {
    // compression.test.ts:204-212
    let data = [
        0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00, 0x00, 0x00, 0x57, 0x6f, 0x72, 0x6c, 0x64,
    ];
    assert_eq!(decompress(&compress(&data).unwrap()).unwrap(), data);
}

#[test]
fn compress_data_should_return_consistent_results_across_multiple_compressions() {
    // compression.test.ts:216-231
    let data = b"consistency test data";
    let first = compress(data).unwrap();
    for _ in 0..10 {
        assert_eq!(compress(data).unwrap(), first);
    }
}

// ---- decompressData: success (compression.test.ts:235-288) ----

#[test]
fn decompress_data_should_decompress_valid_gzip_data_to_original_content() {
    // compression.test.ts:237-243
    let original = b"test data for decompression";
    assert_eq!(decompress(&gzip(original)).unwrap(), original);
}

#[test]
fn decompress_data_should_decompress_empty_gzip_stream_correctly() {
    // compression.test.ts:253-260
    assert_eq!(decompress(&gzip(b"")).unwrap(), b"");
}

#[test]
fn decompress_data_should_decompress_large_data_correctly() {
    // compression.test.ts:262-268
    let data = random_bytes(100 * 1024);
    assert_eq!(decompress(&gzip(&data)).unwrap(), data);
}

#[test]
fn decompress_data_should_decompress_utf8_text_with_special_characters_correctly() {
    // compression.test.ts:270-276
    let text = "Unicode: \u{1F600} \u{4E2D}\u{6587} \u{E9}\u{E8}\u{EA}";
    assert_eq!(decompress(&gzip(text.as_bytes())).unwrap(), text.as_bytes());
}

#[test]
fn decompress_data_should_decompress_binary_data_with_all_byte_values_correctly() {
    // compression.test.ts:278-287
    assert_eq!(decompress(&gzip(&all_bytes())).unwrap(), all_bytes());
}

// ---- Round trips (compression.test.ts:290-367) ----

#[test]
fn round_trip_should_round_trip_simple_text_data() {
    // compression.test.ts:291-297
    assert_eq!(
        decompress(&compress(b"Hello, World!").unwrap()).unwrap(),
        b"Hello, World!"
    );
}

#[test]
fn round_trip_should_round_trip_empty_buffer() {
    // compression.test.ts:299-305
    assert_eq!(decompress(&compress(b"").unwrap()).unwrap(), b"");
}

#[test]
fn round_trip_should_round_trip_single_byte() {
    // compression.test.ts:307-313
    assert_eq!(decompress(&compress(&[0xff]).unwrap()).unwrap(), [0xff]);
}

#[test]
fn round_trip_should_round_trip_random_binary_data() {
    // compression.test.ts:315-321
    let data = random_bytes(10_000);
    assert_eq!(decompress(&compress(&data).unwrap()).unwrap(), data);
}

#[test]
fn round_trip_should_round_trip_highly_compressible_data() {
    // compression.test.ts:323-329
    let data = vec![b'A'; 10_000];
    assert_eq!(decompress(&compress(&data).unwrap()).unwrap(), data);
}

#[test]
fn round_trip_should_round_trip_json_data() {
    // compression.test.ts:331-343
    let json = br#"{"id":12345,"name":"Test User","email":"user@example.com","nested":{"key":"value","array":[1,2,3]}}"#;
    let back = decompress(&compress(json).unwrap()).unwrap();
    let parsed: Value = serde_json::from_slice(&back).unwrap();
    assert_eq!(parsed["nested"]["array"][2], 3);
    assert_eq!(parsed["name"], "Test User");
}

#[test]
fn round_trip_should_round_trip_multiple_different_data_types() {
    // compression.test.ts:345-366
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"a".to_vec(),
        b"short string".to_vec(),
        vec![b'A'; 1000],
        vec![0u8; 100],
        vec![0xffu8; 100],
        random_bytes(500),
        vec![0, 1, 2, 3],
    ];
    for data in cases {
        assert_eq!(
            decompress(&compress(&data).unwrap()).unwrap(),
            data,
            "round-trip failed for data of length {}",
            data.len()
        );
    }
}

// ---- decompressData: errors (compression.test.ts:369-447) ----
// `decompress` is test-only now and returns `std::io::Result`: there is no "Failed to
// decompress data:" text and no empty-input special case, so the cases that asserted that text
// or the empty-buffer error are not ported.

#[test]
fn decompress_error_should_refuse_non_gzip_data() {
    // compression.test.ts:370-374
    decompress_error(b"this is not gzip compressed data");
}

#[test]
fn decompress_error_should_refuse_truncated_gzip_data() {
    // compression.test.ts:376-383
    let compressed = gzip(b"test data");
    decompress_error(&compressed[..compressed.len() / 2]);
}

#[test]
fn decompress_error_should_refuse_corrupted_gzip_data() {
    // compression.test.ts:385-394
    let mut corrupted = gzip(b"test data");
    let mid = corrupted.len() / 2;
    corrupted[mid] = corrupted[mid].wrapping_add(1);
    decompress_error(&corrupted);
}

#[test]
fn decompress_error_should_refuse_gzip_magic_bytes_only() {
    // compression.test.ts:402-407
    decompress_error(&[0x1f, 0x8b]);
}

#[test]
fn decompress_error_should_refuse_a_partial_gzip_header() {
    // compression.test.ts:409-414
    decompress_error(&[0x1f, 0x8b, 0x08, 0x00]);
}

#[test]
fn decompress_error_should_say_something_about_input_that_is_not_gzip() {
    // compression.test.ts:416-430 (the original error is kept in the message)
    assert_ne!(decompress_error(b"not gzip"), "");
}

#[test]
fn decompress_error_should_refuse_short_arbitrary_bytes() {
    // compression.test.ts:432-439
    decompress_error(&[0x00, 0x01, 0x02]);
}

#[test]
fn decompress_error_should_refuse_random_bytes_that_start_with_gzip_magic() {
    // compression.test.ts:441-446
    let mut fake = vec![0x1f, 0x8b];
    fake.extend(random_bytes(100));
    decompress_error(&fake);
}

// ---- shouldCompress (compression.test.ts:450-532) ----

#[test]
fn should_compress_threshold_behaviour() {
    // compression.test.ts:452-477
    assert!(!should_compress(0));
    assert!(!should_compress(1));
    assert!(!should_compress(149));
    assert!(should_compress(150));
    assert!(should_compress(151));
    for size in [1000, 10_000, 1_000_000] {
        assert!(should_compress(size));
    }
}

#[test]
fn should_compress_boundary_values() {
    // compression.test.ts:480-490
    for size in 0..150 {
        assert!(!should_compress(size), "size {size} should return false");
    }
    for size in 150..=300 {
        assert!(should_compress(size), "size {size} should return true");
    }
}

#[test]
fn should_compress_should_handle_very_large_numbers() {
    // compression.test.ts:494-496
    assert!(should_compress(usize::MAX));
}

// ---- Integration (compression.test.ts:534-627) ----

#[test]
fn integration_should_not_compress_when_should_compress_returns_false() {
    // compression.test.ts:536-545
    let small = b"tiny";
    assert!(!should_compress(small.len()));
    assert!(compress(small).unwrap().len() >= small.len());
}

#[test]
fn integration_should_compress_when_should_compress_returns_true() {
    // compression.test.ts:547-555
    let data = vec![b'A'; 500];
    assert!(should_compress(data.len()));
    assert!(compress(&data).unwrap().len() < data.len());
}

#[test]
fn integration_should_demonstrate_compression_overhead_for_small_files() {
    // compression.test.ts:557-585
    let ratio = |size: usize| {
        let data = vec![b'A'; size];
        compress(&data).unwrap().len() as f64 / size as f64
    };
    assert!(ratio(10) > 1.0);
    assert!(ratio(500) < 1.0);
}

#[test]
fn integration_should_support_full_compression_workflow_check_compress_decompress() {
    // compression.test.ts:589-611
    let original = "This is a document with enough content to be worth compressing. \
        It contains repeated phrases and common English words that compress well. \
        Adding more text to ensure we exceed the 150-byte compression threshold."
        .as_bytes()
        .to_vec();
    assert!(should_compress(original.len()));
    let outcome = compress_if_beneficial(original.clone()).unwrap();
    assert!(outcome.compressed);
    assert_eq!(outcome.original_size, original.len());
    assert!(outcome.data.len() < original.len());
    assert_eq!(decompress(&outcome.data).unwrap(), original);
}

#[test]
fn integration_should_handle_workflow_with_data_just_at_compression_threshold() {
    // compression.test.ts:613-625
    let data = vec![b'X'; 150];
    assert!(should_compress(data.len()));
    let outcome = compress_if_beneficial(data.clone()).unwrap();
    assert_eq!(outcome.original_size, 150);
    let restored = if outcome.compressed {
        decompress(&outcome.data).unwrap()
    } else {
        outcome.data
    };
    assert_eq!(restored, data);
}

// ---- 2.0.1 keep-if-smaller (replaces the "always gzip at 150" cases) ----

#[test]
fn keep_if_smaller_should_not_touch_data_below_the_threshold() {
    // Replaces compression.test.ts "always gzip at 150"; CompressionProviderTest.java:72-82.
    let outcome = compress_if_beneficial(vec![b'A'; 149]).unwrap();
    assert!(!outcome.compressed);
    assert_eq!(outcome.data, vec![b'A'; 149]);
    assert_eq!(outcome.original_size, 149);
}

#[test]
fn keep_if_smaller_should_return_the_original_when_gzip_does_not_help() {
    // CompressionGoldenTest.java:31-69: incompressible data stays as is.
    let data = random_bytes(1024);
    let outcome = compress_if_beneficial(data.clone()).unwrap();
    assert!(!outcome.compressed);
    assert_eq!(outcome.data, data);
}

#[test]
fn keep_if_smaller_should_keep_gzip_when_it_is_smaller() {
    // CompressionGoldenTests.cs:49-59
    let data = vec![b'A'; 1024];
    let outcome = compress_if_beneficial(data.clone()).unwrap();
    assert!(outcome.compressed);
    assert!(outcome.data.len() < data.len());
    assert_eq!(decompress(&outcome.data).unwrap(), data);
}

// ---- gzip-vectors.test.ts (parity vectors) ----

fn case_data(case: &Value) -> Vec<u8> {
    if case["kind"] == "repeat" {
        let byte = u8::try_from(case["byte"].as_u64().unwrap()).unwrap();
        vec![byte; usize::try_from(case["length"].as_u64().unwrap()).unwrap()]
    } else {
        base64_decode(case["data"].as_str().unwrap())
    }
}

fn parity() -> Value {
    serde_json::from_str(include_str!("../../../tests/fixtures/parity-vectors.json")).unwrap()
}

#[test]
fn gzip_vectors_threshold_matches_the_constant() {
    // parity-vectors.json gzip.threshold
    let threshold = usize::try_from(parity()["gzip"]["threshold"].as_u64().unwrap()).unwrap();
    assert_eq!(threshold, crate::crypto::compression::MIN_COMPRESSION_SIZE);
}

#[test]
fn gzip_vectors_every_case_matches_the_expected_outcome() {
    // gzip-vectors.test.ts:39-48 (one assertion block per vector case)
    let vectors = parity();
    let cases = vectors["gzip"]["cases"].as_array().unwrap();
    assert!(!cases.is_empty(), "the gzip vectors have no cases");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let data = case_data(case);
        let outcome = compress_if_beneficial(data.clone()).unwrap();
        assert_eq!(
            outcome.compressed,
            case["compressed"].as_bool().unwrap(),
            "{name}"
        );
        assert_eq!(outcome.original_size, data.len(), "{name}");
        if outcome.compressed {
            assert!(outcome.data.len() < data.len(), "{name}");
        } else {
            assert_eq!(outcome.data, data, "{name}");
        }
    }
}

#[test]
fn gzip_vectors_random_1_kib_really_is_incompressible() {
    // gzip-vectors.test.ts:50-53 (fixture sanity)
    let vectors = parity();
    let case = vectors["gzip"]["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "random 1 KiB")
        .unwrap();
    let data = case_data(case);
    assert!(compress(&data).unwrap().len() >= data.len());
}
