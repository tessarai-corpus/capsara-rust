//! Ports of `json-text.test.ts`: the JSON text checks.
//!
//! `duplicateMemberPath` is `parse_json_text` with a `code_for` that records the path of the
//! object that holds the fault (`None` when the text parses cleanly or is not JSON), and
//! `decodeUtf8Strict` is the UTF-8 step of `parse_json_body`.

use std::cell::RefCell;

use super::support::path;
use crate::crypto::suite::SuiteCode;
use crate::crypto::suite::json_text::{Refused, Step, parse_json_body, parse_json_text};

/// The path of the object that holds the first fault of `text`, or `None` when the text has no
/// fault or is not JSON.
fn fault_path(text: &str) -> Option<Vec<Step>> {
    let seen: RefCell<Vec<Vec<Step>>> = RefCell::new(Vec::new());
    let code_for = |holder: &[Step]| {
        seen.borrow_mut().push(holder.to_vec());
        SuiteCode::ValidationError
    };
    match parse_json_text(text, &code_for) {
        Err(Refused::Fault(_)) => {
            let seen = seen.into_inner();
            assert_eq!(seen.len(), 1, "one fault is reported");
            seen.into_iter().next()
        }
        Ok(_) | Err(Refused::NotJson | Refused::NotUtf8) => None,
    }
}

fn expect_fault(text: &str, expected: &[&str]) {
    assert_eq!(fault_path(text), Some(path(expected)), "{text}");
}

fn expect_clean(text: &str) {
    assert_eq!(fault_path(text), None, "{text}");
}

// ---- duplicateMemberPath: text without a fault (json-text.test.ts) ----

#[test]
fn text_without_a_fault_should_give_no_path() {
    // json-text.test.ts: "Text Without a Fault", "should return null for %s" (eight texts)
    for text in [
        r#"{"a":1,"b":2}"#,
        "{}",
        "[]",
        "42",
        r#""text""#,
        "null",
        r#"{"a":{"b":[1,2,{"c":null}],"d":"x"},"e":[[],{}]}"#,
        "{\n  \"a\": 1,\r\n\t\"b\": [ true , false ]\n}\n",
    ] {
        expect_clean(text);
    }
}

#[test]
fn text_without_a_fault_should_not_take_the_same_name_in_different_objects_for_a_duplicate() {
    // json-text.test.ts: "same name in different objects"
    expect_clean(r#"{"a":{"k":1},"b":{"k":2},"k":3}"#);
    expect_clean(r#"[{"k":1},{"k":2}]"#);
}

#[test]
fn text_without_a_fault_should_not_take_a_member_name_that_equals_a_string_value_for_a_duplicate() {
    // json-text.test.ts: "member name that equals a string value"
    expect_clean(r#"{"a":"a","b":["a","a"]}"#);
}

#[test]
fn text_without_a_fault_should_compare_names_exactly_case_and_surrounding_spaces_matter() {
    // json-text.test.ts: "compare names exactly"
    expect_clean(r#"{"a":1,"A":2," a":3}"#);
}

// ---- duplicateMemberPath: duplicate member names ----

#[test]
fn duplicates_should_give_the_empty_path_for_a_duplicate_at_the_root() {
    // json-text.test.ts: "Duplicate Member Names", "[] for a duplicate at the root"
    expect_fault(r#"{"a":1,"a":2}"#, &[]);
}

#[test]
fn duplicates_should_find_a_duplicate_whose_two_occurrences_are_not_adjacent() {
    // json-text.test.ts: "two occurrences are not adjacent"
    expect_fault(r#"{"a":1,"b":2,"c":3,"a":4}"#, &[]);
}

#[test]
fn duplicates_should_find_a_duplicate_whatever_the_two_values_are() {
    // json-text.test.ts: "whatever the two values are"
    expect_fault(r#"{"a":1,"a":1}"#, &[]);
    expect_fault(r#"{"a":{"x":1},"a":[1,2]}"#, &[]);
}

#[test]
fn duplicates_should_give_the_path_of_the_nested_object_that_holds_the_duplicate() {
    // json-text.test.ts: "path of the nested object that holds the duplicate"
    expect_fault(r#"{"x":{"y":{"k":1,"k":2}}}"#, &["x", "y"]);
    expect_fault(
        r#"{"creatorKeyBundle":{"suite":"a","suite":"b"}}"#,
        &["creatorKeyBundle"],
    );
}

#[test]
fn duplicates_should_give_array_indexes_as_numbers_in_the_path() {
    // json-text.test.ts: "array indexes as numbers in the path"
    expect_fault(r#"{"list":[{"a":1},{"b":1,"b":2}]}"#, &["list", "1"]);
    expect_fault(r#"[{"a":1,"a":2}]"#, &["0"]);
    expect_fault(r#"[[0],[{"k":[{"n":1,"n":2}]}]]"#, &["1", "0", "k", "0"]);
}

#[test]
fn duplicates_should_compare_names_after_unescaping() {
    // json-text.test.ts: "compare names after unescaping" (a and \u0061, a/b and a\/b, a
    // line break written two ways)
    expect_fault(r#"{"a":1,"\u0061":2}"#, &[]);
    expect_fault(r#"{"x":{"a":1,"\u0061":2}}"#, &["x"]);
    expect_fault(r#"{"a/b":1,"a\/b":2}"#, &[]);
    expect_fault(r#"{"line\nbreak":1,"line\u000abreak":2}"#, &[]);
}

#[test]
fn duplicates_should_not_be_misled_by_an_escaped_quote_or_backslash_in_a_name() {
    // json-text.test.ts: "escaped quote or backslash in a name"
    expect_clean(r#"{"a\"b":1,"a":2,"b":3}"#);
    expect_clean(r#"{"a\\":1,"a":2}"#);
    expect_fault(r#"{"a\"b":1,"a\"b":2}"#, &[]);
}

#[test]
fn duplicates_should_find_a_duplicate_of_a_name_that_json_parse_treats_specially() {
    // json-text.test.ts: "a name JSON.parse treats specially" (__proto__ and the empty name)
    expect_fault(r#"{"__proto__":1,"__proto__":2}"#, &[]);
    expect_fault(r#"{"":1,"":2}"#, &[]);
}

#[test]
fn duplicates_should_find_a_duplicate_in_indented_text() {
    // json-text.test.ts: "duplicate in indented text"
    expect_fault(
        "{\n  \"a\": 1,\n  \"b\": {\n    \"c\": 1,\n    \"c\": 2\n  }\n}\n",
        &["b"],
    );
}

// ---- duplicateMemberPath: unpaired surrogates ----

#[test]
fn surrogates_should_report_a_lone_surrogate_in_a_member_name_with_the_path_of_its_object() {
    // json-text.test.ts: "lone surrogate in a member name"
    expect_fault(r#"{"\ud800":1}"#, &[]);
    expect_fault(r#"{"outer":{"\ud800":1}}"#, &["outer"]);
    expect_fault(r#"{"outer":{"name\udc00":1}}"#, &["outer"]);
}

#[test]
fn surrogates_should_report_a_lone_surrogate_in_a_string_value_with_the_path_of_its_object() {
    // json-text.test.ts: "lone surrogate in a string value"
    expect_fault(r#"{"k":"\ud800"}"#, &[]);
    expect_fault(r#"{"outer":{"k":"\ud800"}}"#, &["outer"]);
    expect_fault(r#"{"outer":{"k":"text \udfff text"}}"#, &["outer"]);
}

#[test]
fn surrogates_should_report_a_lone_surrogate_in_an_array_of_strings_with_the_object_holding_the_array()
 {
    // json-text.test.ts: "lone surrogate in an array of strings"
    expect_fault(r#"{"outer":{"list":["ok","\udc00"]}}"#, &["outer"]);
    expect_fault(r#"{"list":[{"inner":["\ud800"]}]}"#, &["list", "0"]);
}

#[test]
fn surrogates_should_report_a_lone_surrogate_in_a_string_that_is_the_whole_text() {
    // json-text.test.ts: "string that is the whole text"
    expect_fault(r#""\ud800""#, &[]);
}

#[test]
fn surrogates_should_report_a_pair_written_in_the_wrong_order() {
    // json-text.test.ts: "pair written in the wrong order"
    expect_fault(r#"{"k":"\ude00\ud83d"}"#, &[]);
}

#[test]
fn surrogates_should_report_a_high_surrogate_followed_by_something_other_than_a_low_one() {
    // json-text.test.ts: "high surrogate that is followed by something other than a low one"
    expect_fault(r#"{"k":"\ud83dx"}"#, &[]);
    expect_fault("{\"k\":\"\\ud83d\u{1F600}\"}", &[]);
}

#[test]
fn surrogates_should_not_report_a_valid_surrogate_pair_escaped_or_literal() {
    // json-text.test.ts: "valid surrogate pair, escaped or literal"
    expect_clean("{\"k\":\"\u{1F600}\"}");
    expect_clean("{\"\u{1F600}\":\"\u{1F600}\"}");
    expect_clean(r#"{"k":"\ud83d\ude00"}"#);
}

// ---- duplicateMemberPath: text that is not JSON ----

#[test]
fn not_json_should_give_no_path() {
    // json-text.test.ts: "Text That Is Not JSON" (the case with a duplicate before an
    // unterminated end is not ported)
    for text in [
        "",
        "  \n",
        r#"{"a":1,"#,
        r#"{"a":"text"#,
        r#"{"a" 1}"#,
        r#"{"a":1 "b":2}"#,
        "{a:1,a:2}",
        r#"[{"a":1},"#,
        r#"{"\x":1}"#,
    ] {
        expect_clean(text);
    }
}

// ---- duplicateMemberPath: first fault in text order ----

#[test]
fn first_fault_should_report_the_earlier_of_two_duplicates() {
    // json-text.test.ts: "First Fault in Text Order", "earlier of two duplicates"
    expect_fault(r#"{"a":{"x":1,"x":2},"b":1,"b":2}"#, &["a"]);
    expect_fault(r#"{"b":1,"b":2,"a":{"x":1,"x":2}}"#, &[]);
}

#[test]
fn first_fault_should_place_a_duplicate_where_its_second_occurrence_starts() {
    // json-text.test.ts: "where its second occurrence starts"
    expect_fault(r#"{"a":1,"a":{"x":1,"x":2}}"#, &[]);
    expect_fault(r#"{"a":{"x":1,"x":2},"a":1}"#, &["a"]);
}

#[test]
fn first_fault_should_report_a_surrogate_that_comes_before_a_duplicate_and_the_reverse() {
    // json-text.test.ts: "surrogate that comes before a duplicate, and the reverse"
    expect_fault(r#"{"p":{"k":"\ud800"},"q":1,"q":2}"#, &["p"]);
    expect_fault(r#"{"q":1,"q":2,"p":{"k":"\ud800"}}"#, &[]);
}

#[test]
fn first_fault_should_report_the_first_of_two_faults_in_different_array_elements() {
    // json-text.test.ts: "first of two faults in different array elements"
    expect_fault(r#"[{"a":1},{"b":1,"b":2},{"c":1,"c":2}]"#, &["1"]);
}

// ---- decodeUtf8Strict ----

/// `Ok` when the bytes parse, `Err` with the refusal when they are not valid UTF-8.
fn body_code(bytes: &[u8]) -> Result<(), Refused> {
    match parse_json_body(bytes, &|_| SuiteCode::ValidationError) {
        Ok(_) => Ok(()),
        Err(Refused::NotUtf8) => Err(Refused::NotUtf8),
        Err(other) => {
            panic!("expected the bytes to parse or not be UTF-8, got {other:?}: {bytes:?}")
        }
    }
}

#[test]
fn decode_utf8_should_decode_ascii_and_multi_byte_text() {
    // json-text.test.ts: decodeUtf8Strict, "Valid UTF-8" (ASCII, multi-byte characters)
    assert_eq!(body_code(br#"{"a":1}"#), Ok(()));
    let text = "{\"k\":\"Unicode: \u{e9} \u{4e2d}\u{6587} \u{1F600}\"}";
    let value = parse_json_body(text.as_bytes(), &|_| SuiteCode::ValidationError).unwrap();
    assert_eq!(value["k"], "Unicode: \u{e9} \u{4e2d}\u{6587} \u{1F600}");
}

#[test]
fn decode_utf8_should_not_remove_a_leading_byte_order_mark() {
    // json-text.test.ts: decodeUtf8Strict, "keep a leading byte order mark in the decoded text":
    // it is text, not JSON whitespace, so a body that starts with one is not JSON
    let refused = parse_json_body(&[0xef, 0xbb, 0xbf, 0x7b, 0x7d], &|_| {
        SuiteCode::ValidationError
    });
    assert_eq!(refused, Err(Refused::NotJson));
}

#[test]
fn decode_utf8_should_refuse_bytes_that_are_not_utf8() {
    // json-text.test.ts: decodeUtf8Strict, "Invalid UTF-8" (the eight byte strings, and text in
    // another encoding)
    let invalid: [&[u8]; 9] = [
        &[0xff],
        &[0x80],
        &[0xc3, 0x28],
        &[0xe2, 0x82],
        &[0xc0, 0xaf],
        &[0xed, 0xa0, 0x80],
        &[0xf4, 0x90, 0x80, 0x80],
        &[0x7b, 0x7d, 0xfe],
        b"caf\xe9",
    ];
    for bytes in invalid {
        assert_eq!(body_code(bytes), Err(Refused::NotUtf8), "{bytes:?}");
    }
}
