//! Ports of `internal/version.test.ts`, the `(a)` to `(c)` cases of `client/user-agent.test.ts`
//! and `utils/safe-filename.test.ts`.
//!
//! "Node.js" in the TS expectations becomes "Rust": the User-Agent is
//! `Capsara-SDK-rust/<version> (Rust <rustc>; <os>)`. The `(d)` cases (every API request carries
//! the headers) run against the client in `client.rs`.

use serde_json::Value;

use super::support::parity_vectors;
use crate::error::Error;
use crate::sanitize_filename;
use crate::util::version::{
    SDK_NAME, SDK_VERSION, assert_valid_user_agent_suffix, build_user_agent, default_user_agent,
};

fn ua() -> String {
    default_user_agent()
}

// ---- SDK_VERSION (version.test.ts:23-47) ----

#[test]
fn sdk_version_should_equal_the_version_in_the_manifest() {
    // version.test.ts:28-34
    assert_eq!(SDK_VERSION, env!("CARGO_PKG_VERSION"));
    assert!(ua().contains(&format!("/{SDK_VERSION} ")));
    assert!(build_user_agent(Some("App/2")).contains(&format!("/{SDK_VERSION} ")));
}

#[test]
fn sdk_version_should_follow_semantic_versioning_format() {
    // version.test.ts:36-39
    // Three numbers, then for a pre-release a `-` and its identifiers.
    let (core, pre_release) = SDK_VERSION
        .split_once('-')
        .map_or((SDK_VERSION, None), |(core, rest)| (core, Some(rest)));
    assert!(pre_release.is_none_or(|rest| {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
    }));
    let parts: Vec<&str> = core.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert!(
        parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    );
}

#[test]
fn sdk_version_should_not_be_empty() {
    // version.test.ts:41-43
    assert_ne!(SDK_VERSION, "");
}

#[test]
fn sdk_version_should_not_contain_leading_or_trailing_whitespace() {
    // version.test.ts:45-47
    assert_eq!(SDK_VERSION, SDK_VERSION.trim());
}

// ---- SDK_NAME (version.test.ts:49-70) ----

#[test]
fn sdk_name_should_have_expected_value_of_capsara_sdk_rust() {
    // version.test.ts:55-57
    assert_eq!(SDK_NAME, "Capsara-SDK-rust");
}

#[test]
fn sdk_name_should_not_be_empty() {
    // version.test.ts:59-61
    assert_ne!(SDK_NAME, "");
}

#[test]
fn sdk_name_should_not_contain_leading_or_trailing_whitespace() {
    // version.test.ts:63-65
    assert_eq!(SDK_NAME, SDK_NAME.trim());
}

#[test]
fn sdk_name_should_not_contain_spaces_url_safe_format() {
    // version.test.ts:67-69
    assert!(!SDK_NAME.contains(' '));
}

// ---- DEFAULT_USER_AGENT (version.test.ts:72-118) ----

#[test]
fn default_user_agent_should_include_sdk_name_and_version() {
    // version.test.ts:77-83
    assert!(ua().contains(SDK_NAME));
    assert!(ua().contains(SDK_VERSION));
}

#[test]
fn default_user_agent_should_include_runtime_indicator_and_actual_compiler_version() {
    // version.test.ts:85-91 ("Node.js" and process.version become "Rust" and the rustc version)
    let agent = ua();
    assert!(agent.contains("Rust "));
    let rustc = agent
        .split("(Rust ")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert!(rustc.split('.').count() >= 3, "{rustc}");
}

#[test]
fn default_user_agent_should_follow_expected_format() {
    // version.test.ts:93-96
    let agent = ua();
    let prefix = format!("{SDK_NAME}/{SDK_VERSION} (Rust ");
    assert!(agent.starts_with(&prefix), "{agent}");
    let os = ["Windows", "Linux", "macOS", "unknown"];
    assert!(
        os.iter().any(|name| agent.ends_with(&format!("; {name})"))),
        "{agent}"
    );
}

#[test]
fn default_user_agent_should_not_be_empty() {
    // version.test.ts:98-100
    assert_ne!(ua(), "");
}

#[test]
fn default_user_agent_should_not_contain_leading_or_trailing_whitespace() {
    // version.test.ts:102-104
    assert_eq!(ua(), ua().trim());
}

#[test]
fn default_user_agent_should_start_with_sdk_name() {
    // version.test.ts:106-108
    assert!(ua().starts_with(SDK_NAME));
}

#[test]
fn default_user_agent_should_contain_slash_separator_between_name_and_version() {
    // version.test.ts:110-112
    assert!(ua().contains(&format!("{SDK_NAME}/{SDK_VERSION}")));
}

#[test]
fn default_user_agent_should_contain_runtime_version_and_platform_in_parentheses() {
    // version.test.ts:114-117 (`(Rust x.y.z; os)`: one parenthesised group, two `;`-separated parts)
    let agent = ua();
    let group = agent.split('(').nth(1).unwrap().trim_end_matches(')');
    let parts: Vec<&str> = group.split("; ").collect();
    assert_eq!(parts.len(), 2, "{agent}");
    assert!(parts[0].starts_with("Rust "));
    assert!(parts[1].bytes().all(|b| b.is_ascii_alphanumeric()));
}

// ---- buildUserAgent: without a custom agent (version.test.ts:121-144) ----

#[test]
fn build_user_agent_should_return_the_default_when_called_without_a_suffix() {
    // version.test.ts:122-130
    assert_eq!(build_user_agent(None), ua());
}

#[test]
fn build_user_agent_should_return_consistent_results_on_multiple_calls() {
    // version.test.ts:137-143
    assert_eq!(build_user_agent(None), build_user_agent(None));
}

// ---- buildUserAgent: with a custom agent (version.test.ts:146-195) ----

fn appended(suffix: &str) {
    assert_eq!(build_user_agent(Some(suffix)), format!("{} {suffix}", ua()));
}

#[test]
fn build_user_agent_should_append_custom_agent_with_space_separator() {
    // version.test.ts:147-151
    appended("MyApp/1.0.0");
}

#[test]
fn build_user_agent_should_include_default_user_agent_as_prefix() {
    // version.test.ts:153-157
    assert!(build_user_agent(Some("SimpleAgent")).starts_with(&ua()));
}

#[test]
fn build_user_agent_should_include_custom_agent_at_the_end() {
    // version.test.ts:159-163
    assert!(build_user_agent(Some("CustomApp/3.2.1")).ends_with("CustomApp/3.2.1"));
}

#[test]
fn build_user_agent_should_handle_simple_custom_agent_strings() {
    // version.test.ts:165-169
    appended("SimpleAgent");
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_version() {
    // version.test.ts:171-175
    appended("CustomApp/3.2.1");
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_complex_version() {
    // version.test.ts:177-181
    appended("EnterpriseApp/1.0.0-beta.1");
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_platform_info() {
    // version.test.ts:183-187
    appended("MyApp/1.0.0 (Windows; x64)");
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_multiple_components() {
    // version.test.ts:189-193
    appended("MyApp/1.0.0 MyLib/2.0.0 Platform/Linux");
}

// ---- buildUserAgent: empty and whitespace strings (version.test.ts:196-224) ----

#[test]
fn build_user_agent_should_return_the_default_for_empty_string() {
    // version.test.ts:197-200
    assert_eq!(build_user_agent(Some("")), ua());
}

#[test]
fn build_user_agent_should_not_return_the_default_for_whitespace_only_string() {
    // version.test.ts:202-206 (a truthy check: whitespace is appended)
    assert_eq!(build_user_agent(Some("   ")), format!("{}    ", ua()));
}

#[test]
fn build_user_agent_should_handle_single_space_custom_agent() {
    // version.test.ts:208-211
    assert_eq!(build_user_agent(Some(" ")), format!("{}  ", ua()));
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_leading_whitespace() {
    // version.test.ts:213-217
    appended("  LeadingSpace/1.0");
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_trailing_whitespace() {
    // version.test.ts:219-223
    appended("TrailingSpace/1.0  ");
}

// ---- buildUserAgent: special characters and length (version.test.ts:226-285) ----

#[test]
fn build_user_agent_should_handle_custom_agent_with_special_characters() {
    // version.test.ts:227-231
    appended("App_Name-v1.0+build.123");
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_parentheses() {
    // version.test.ts:233-237
    appended("MyApp/1.0 (Linux; Ubuntu 22.04)");
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_semicolons() {
    // version.test.ts:239-243
    appended("Agent/1.0; Component/2.0");
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_unicode_characters() {
    // version.test.ts:245-249
    appended("MyApp/1.0 (Japanese; UTF-8)");
}

#[test]
fn build_user_agent_should_handle_custom_agent_with_slashes() {
    // version.test.ts:251-255
    appended("Org/Team/App/1.0.0");
}

#[test]
fn build_user_agent_should_handle_very_long_custom_agent_strings() {
    // version.test.ts:259-264
    let long = "A".repeat(1000);
    appended(&long);
    assert_eq!(build_user_agent(Some(&long)).len(), ua().len() + 1 + 1000);
}

#[test]
fn build_user_agent_should_handle_moderately_long_realistic_custom_agent() {
    // version.test.ts:266-272
    appended(
        "MyEnterpriseApplication/12.34.56 (Linux x86_64; en-US) Gecko/20100101 Chrome/120.0.0.0",
    );
}

#[test]
fn build_user_agent_should_handle_numeric_only_custom_agent() {
    // version.test.ts:275-279
    appended("12345");
}

#[test]
fn build_user_agent_should_handle_version_like_numeric_string() {
    // version.test.ts:281-285
    appended("1.0.0");
}

// ---- buildUserAgent: immutability and concurrency (version.test.ts:306-360) ----

#[test]
fn build_user_agent_should_not_modify_the_default_when_a_suffix_is_provided() {
    // version.test.ts:307-325
    let before = ua();
    let _ = build_user_agent(Some("Custom/1.0"));
    assert_eq!(ua(), before);
}

#[test]
fn build_user_agent_should_handle_multiple_concurrent_calls_correctly() {
    // version.test.ts:327-349
    // reason: every thread must be running before the first join, so the spawns are collected
    #[allow(clippy::needless_collect)]
    let handles: Vec<_> = [
        Some("App1/1.0"),
        Some("App2/2.0"),
        Some("App3/3.0"),
        None,
        Some("App4/4.0"),
        Some(""),
    ]
    .into_iter()
    .map(|suffix| std::thread::spawn(move || build_user_agent(suffix)))
    .collect();
    let results: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results[0], format!("{} App1/1.0", ua()));
    assert_eq!(results[1], format!("{} App2/2.0", ua()));
    assert_eq!(results[2], format!("{} App3/3.0", ua()));
    assert_eq!(results[3], ua());
    assert_eq!(results[4], format!("{} App4/4.0", ua()));
    assert_eq!(results[5], ua());
}

#[test]
fn build_user_agent_should_produce_consistent_results_for_same_input_across_many_calls() {
    // version.test.ts:351-358
    let expected = format!("{} TestApp/1.0.0", ua());
    for _ in 0..100 {
        assert_eq!(build_user_agent(Some("TestApp/1.0.0")), expected);
    }
}

// ---- Integration (version.test.ts:362-385) ----

#[test]
fn integration_should_have_consistent_relationship_between_constants_and_function_output() {
    // version.test.ts:363-368
    let result = build_user_agent(None);
    assert!(result.contains(SDK_NAME));
    assert!(result.contains(SDK_VERSION));
    assert_eq!(result, ua());
}

#[test]
fn integration_should_maintain_sdk_name_version_order_in_all_outputs() {
    // version.test.ts:370-375
    let result = build_user_agent(Some("custom"));
    assert!(result.find(SDK_NAME).unwrap() < result.find(SDK_VERSION).unwrap());
}

#[test]
fn integration_should_place_custom_agent_after_the_runtime_version_info() {
    // version.test.ts:377-383
    let result = build_user_agent(Some("CustomApp/1.0"));
    assert!(result.find("Rust ").unwrap() < result.find("CustomApp/1.0").unwrap());
}

// ---- user-agent.test.ts (a), (b), (c) against the parity vectors ----

/// The shared pattern with `rust` added to the SDK alternatives, as 2.0.1 will ship it.
fn matches_pattern(agent: &str) -> bool {
    let rest = agent.strip_prefix("Capsara-SDK-").unwrap_or("");
    let Some((sdk, rest)) = rest.split_once('/') else {
        return false;
    };
    let sdks = [
        "typescript",
        "java",
        "dotnet",
        "python",
        "ruby",
        "swift",
        "rust",
    ];
    let Some((version, rest)) = rest.split_once(" (") else {
        return false;
    };
    let Some((group, tail)) = rest.split_once(')') else {
        return false;
    };
    // Three dot-separated runs of digits, then optionally `-` and one or more of [0-9A-Za-z.]
    let (numbers, pre_release) = match version.split_once('-') {
        Some((numbers, pre_release)) => (numbers, Some(pre_release)),
        None => (version, None),
    };
    let version_ok = numbers.split('.').count() == 3
        && numbers
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && pre_release.is_none_or(|p| {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        });
    let group_ok = group.split_once("; ").is_some_and(|(a, b)| {
        !a.is_empty()
            && !b.is_empty()
            && !a.contains([';', '(', ')'])
            && ["Windows", "Linux", "macOS", "unknown"].contains(&b)
    });
    sdks.contains(&sdk) && version_ok && group_ok && (tail.is_empty() || tail.starts_with(' '))
}

#[test]
fn the_hand_matcher_accepts_an_optional_pre_release_part_after_the_version() {
    assert!(matches_pattern(
        "Capsara-SDK-rust/3.0.0-rc.2 (Rust 1.91.0; Linux)"
    ));
    assert!(matches_pattern(
        "Capsara-SDK-rust/3.0.0 (Rust 1.91.0; Linux)"
    ));
    assert!(!matches_pattern(
        "Capsara-SDK-rust/3.0.0- (Rust 1.91.0; Linux)"
    ));
    assert!(!matches_pattern(
        "Capsara-SDK-rust/3.0.0-rc_2 (Rust 1.91.0; Linux)"
    ));
    assert!(!matches_pattern(
        "Capsara-SDK-rust/3.0-rc.2 (Rust 1.91.0; Linux)"
    ));
}

#[test]
fn user_agent_a_the_default_user_agent_matches_the_shared_pattern() {
    // user-agent.test.ts:109-115 ((a); the fixture's regex lists `rust` since parity e09041e,
    // and matches_pattern above is that regex by hand)
    let pattern = parity_vectors()["userAgent"]["pattern"].as_str().unwrap();
    assert!(pattern.contains("|rust)/"), "{pattern}");
    assert!(matches_pattern(&ua()), "{}", ua());
    assert_eq!(build_user_agent(None), ua());
}

#[test]
fn user_agent_b_a_custom_suffix_is_appended_after_one_space_and_still_matches() {
    // user-agent.test.ts:117-121 ((b))
    let suffix = parity_vectors()["userAgent"]["customSuffix"]
        .as_str()
        .unwrap();
    let agent = build_user_agent(Some(suffix));
    assert_eq!(agent, format!("{} {suffix}", ua()));
    assert!(matches_pattern(&agent));
}

#[test]
fn user_agent_c_refuses_the_rejected_suffixes_with_validation_error() {
    // user-agent.test.ts:123-136 ((c): refused at client construction; the check itself here)
    let suffixes = parity_vectors()["userAgent"]["rejectedSuffixes"]
        .as_array()
        .unwrap();
    assert!(
        !suffixes.is_empty(),
        "the user-agent vectors have no rejected suffixes"
    );
    for suffix in suffixes {
        let error: Error = assert_valid_user_agent_suffix(suffix.as_str()).unwrap_err();
        assert_eq!(error.code(), "VALIDATION_ERROR");
        assert_eq!(error.status_code(), 0);
    }
}

// ---- safe-filename.test.ts ----

fn safe_vectors() -> Vec<Value> {
    let parsed: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/safe-filename-vectors.json"
    ))
    .unwrap();
    parsed["vectors"].as_array().unwrap().clone()
}

#[test]
fn sanitize_filename_loads_the_shared_vectors() {
    // safe-filename.test.ts:30-32
    assert!(safe_vectors().len() >= 25);
}

#[test]
fn sanitize_filename_matches_every_vector_and_stays_within_255_bytes() {
    // safe-filename.test.ts:34-37
    for vector in safe_vectors() {
        let result = sanitize_filename(vector["input"].as_str().unwrap());
        assert_eq!(
            result,
            vector["expected"].as_str().unwrap(),
            "{}",
            vector["name"]
        );
        assert!(result.len() <= 255, "{}", vector["name"]);
    }
}

#[test]
fn sanitize_filename_stays_inside_the_target_directory_for_every_vector() {
    // safe-filename.test.ts:39-43
    let dir = std::env::temp_dir().join("capsara-downloads");
    for vector in safe_vectors() {
        let name = sanitize_filename(vector["input"].as_str().unwrap());
        let target = dir.join(&name);
        assert_eq!(target.parent(), Some(dir.as_path()), "{}", vector["name"]);
    }
}
