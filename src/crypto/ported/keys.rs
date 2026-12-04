//! Ports of `key-generator.test.ts` (CAPSARA-PQ1 key bundles): generation, the private bundle
//! text (writer and reader), public bundle validation and fingerprints.
//!
//! The TS file calls the reader `loadPrivateKeyBundle`, the fingerprint of a private text
//! `calculatePrivateKeyFingerprint` and the validator `checkPublicKeyBundle`; here they are
//! `parse_private_bundle`, the `fingerprint` of its result, and `check_public_bundle`.

use capsara_crypto::encoding::{base64url_decode, base64url_encode, hex_decode, hex_encode};
use serde_json::{Map, Value, json};

use super::support::{
    BOM, IDEOGRAPHIC_SPACE, LINE_SEPARATOR, NBSP, OTHER_FINGERPRINT, bundle, expect_code,
};
use crate::crypto::suite::SuiteCode;
use crate::crypto::suite::bundle::{
    RawPublic, check_public_bundle, fingerprint_of, generate_bundle, parse_private_bundle,
    public_bundle_json, validate_public_bundle_text,
};

/// The members of a private key bundle text, in the order the writer gives them.
const PRIVATE_MEMBER_ORDER: [&str; 7] = [
    "type",
    "suite",
    "fingerprint",
    "mlKem1024Seed",
    "ecdhP384PrivateKey",
    "mlDsa87Seed",
    "ecdsaP384PrivateKey",
];

const PUBLIC_MEMBERS: [&str; 5] = [
    "ecdhP384PublicKey",
    "ecdsaP384PublicKey",
    "mlDsa87PublicKey",
    "mlKem1024PublicKey",
    "suite",
];

/// The P-384 group order n: the smallest 48-byte value that is not a valid scalar.
const P384_ORDER_HEX: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

const PUBLIC_KEY_NAMES: [&str; 4] = [
    "mlKem1024PublicKey",
    "ecdhP384PublicKey",
    "mlDsa87PublicKey",
    "ecdsaP384PublicKey",
];

const PRIVATE_VALUE_NAMES: [&str; 4] = [
    "mlKem1024Seed",
    "ecdhP384PrivateKey",
    "mlDsa87Seed",
    "ecdsaP384PrivateKey",
];

fn text() -> &'static str {
    &bundle(0).generated.private_text
}

fn fingerprint() -> &'static str {
    &bundle(0).generated.fingerprint
}

fn second_fingerprint() -> &'static str {
    &bundle(1).generated.fingerprint
}

fn public_json() -> Value {
    public_bundle_json(&bundle(0).generated.public)
}

fn decoded(text: &str) -> Vec<u8> {
    base64url_decode(text).unwrap()
}

/// The private key bundle text of the first bundle as a parsed object, for building changed texts.
fn private_members() -> Map<String, Value> {
    serde_json::from_str(text()).unwrap()
}

fn written(members: &Map<String, Value>) -> String {
    format!("{}\n", serde_json::to_string_pretty(members).unwrap())
}

/// A private key bundle text with some members replaced, written in the writer's layout.
fn private_text_with(changes: &[(&str, Value)]) -> String {
    let mut members = private_members();
    for (name, value) in changes {
        members.insert((*name).to_owned(), value.clone());
    }
    written(&members)
}

/// A private key bundle text without the named member.
fn private_text_without(name: &str) -> String {
    let mut members = private_members();
    members.remove(name);
    written(&members)
}

/// A private key bundle text with some members replaced and no stated fingerprint.
fn unstated_private_text_with(changes: &[(&str, Value)]) -> String {
    let mut members = private_members();
    for (name, value) in changes {
        members.insert((*name).to_owned(), value.clone());
    }
    members.remove("fingerprint");
    written(&members)
}

/// The public key bundle of the first bundle with some members replaced.
fn public_with(changes: &[(&str, Value)]) -> Value {
    let mut members = public_json();
    for (name, value) in changes {
        members
            .as_object_mut()
            .unwrap()
            .insert((*name).to_owned(), value.clone());
    }
    members
}

fn expect_private_refused(text: &str) {
    expect_code(parse_private_bundle(text), SuiteCode::InvalidPrivateKey);
}

fn expect_public_refused(value: &Value) {
    expect_code(
        check_public_bundle(value, None),
        SuiteCode::InvalidPublicKey,
    );
}

fn member_str(name: &str) -> String {
    private_members()[name].as_str().unwrap().to_owned()
}

/// A text wrapped in something the trimming rule accepts; `case` is 0 to 2.
fn accepted_wrap(case: usize, text: &str) -> String {
    match case {
        0 => format!("\r\n\t {text} \t\r\n"),
        1 => format!("{BOM}{text}"),
        _ => format!("{BOM}\r\n\t {text}\r\n\t "),
    }
}

const ACCEPTED_WRAPS: usize = 3;

/// A text with something added that the trimming rule does not remove; `case` is 0 to 8.
fn refused_wrap(case: usize, text: &str) -> String {
    match case {
        0 => format!("{text}{NBSP}"),
        1 => format!("{text}{LINE_SEPARATOR}"),
        2 => format!("{text}{IDEOGRAPHIC_SPACE}"),
        3 => format!("{BOM}{BOM}{text}"),
        4 => format!("{NBSP}{text}"),
        5 => format!("{text}{BOM}"),
        6 => format!(" {BOM}{text}"),
        7 => format!("{text}\u{000b}"),
        _ => format!("{text}\u{000c}"),
    }
}

const REFUSED_WRAPS: usize = 9;

// ---- generateKeyBundle: return value (key-generator.test.ts) ----

#[test]
fn generate_key_bundle_should_name_the_suite_capsara_pq1() {
    // key-generator.test.ts
    assert_eq!(public_json()["suite"], "CAPSARA-PQ1");
    assert_eq!(private_members()["suite"], "CAPSARA-PQ1");
}

// ---- generateKeyBundle: public key bundle (key-generator.test.ts) ----

#[test]
fn generate_key_bundle_public_should_have_exactly_the_suite_and_the_four_public_keys() {
    // key-generator.test.ts
    let mut names: Vec<String> = public_json().as_object().unwrap().keys().cloned().collect();
    names.sort();
    assert_eq!(names, PUBLIC_MEMBERS);
}

#[test]
fn generate_key_bundle_public_should_hold_public_keys_of_1568_97_2592_and_97_bytes() {
    // key-generator.test.ts
    let public = &bundle(0).generated.public;
    assert_eq!(public.ml_kem.len(), 1568);
    assert_eq!(public.ecdh.len(), 97);
    assert_eq!(public.ml_dsa.len(), 2592);
    assert_eq!(public.ecdsa.len(), 97);
    let json = public_json();
    assert_eq!(
        decoded(json["mlKem1024PublicKey"].as_str().unwrap()).len(),
        1568
    );
    assert_eq!(
        decoded(json["ecdhP384PublicKey"].as_str().unwrap()).len(),
        97
    );
    assert_eq!(
        decoded(json["mlDsa87PublicKey"].as_str().unwrap()).len(),
        2592
    );
    assert_eq!(
        decoded(json["ecdsaP384PublicKey"].as_str().unwrap()).len(),
        97
    );
}

#[test]
fn generate_key_bundle_public_should_encode_every_public_key_as_unpadded_base64url() {
    // key-generator.test.ts
    let json = public_json();
    for name in PUBLIC_KEY_NAMES {
        let key = json[name].as_str().unwrap();
        assert!(
            key.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "{name}"
        );
        assert_eq!(base64url_encode(&decoded(key)), key, "{name}");
    }
}

#[test]
fn generate_key_bundle_public_should_hold_two_different_p384_keys_both_uncompressed_points() {
    // key-generator.test.ts
    let public = &bundle(0).generated.public;
    assert_eq!(public.ecdh[0], 0x04);
    assert_eq!(public.ecdsa[0], 0x04);
    assert_ne!(public.ecdh, public.ecdsa);
}

#[test]
fn generate_key_bundle_public_should_pass_its_own_validation() {
    // key-generator.test.ts
    check_public_bundle(&public_json(), None).unwrap();
}

// ---- generateKeyBundle: fingerprint (key-generator.test.ts) ----

#[test]
fn generate_key_bundle_fingerprint_should_be_64_lowercase_hex_characters() {
    // key-generator.test.ts
    assert!(
        fingerprint().len() == 64
            && fingerprint()
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
}

#[test]
fn generate_key_bundle_fingerprint_should_equal_the_fingerprint_of_the_public_key_bundle() {
    // key-generator.test.ts
    assert_eq!(fingerprint(), fingerprint_of(&bundle(0).generated.public));
}

#[test]
fn generate_key_bundle_fingerprint_should_equal_the_fingerprint_the_private_key_bundle_derives() {
    // key-generator.test.ts
    assert_eq!(
        parse_private_bundle(text()).unwrap().fingerprint,
        fingerprint()
    );
}

// ---- generateKeyBundle: private key bundle text, writer format (key-generator.test.ts) ----

#[test]
fn private_text_should_be_json_with_the_members_in_the_writer_order() {
    // key-generator.test.ts
    let names: Vec<String> = private_members().keys().cloned().collect();
    assert_eq!(names, PRIVATE_MEMBER_ORDER);
}

#[test]
fn private_text_should_use_two_space_indentation_lf_only_and_one_trailing_newline() {
    // key-generator.test.ts
    let text = text();
    assert_eq!(text, written(&private_members()));
    assert!(text.starts_with(
        "{\n  \"type\": \"capsara-private-key-bundle\",\n  \"suite\": \"CAPSARA-PQ1\",\n  \"fingerprint\": \""
    ));
    assert!(!text.contains('\r'));
    assert!(!text.contains('\t'));
    assert!(text.ends_with("\"\n}\n"));
    assert!(!text.ends_with("\n\n"));
    assert!(text.starts_with('{'), "no byte order mark");
    assert_eq!(text.split('\n').count(), PRIVATE_MEMBER_ORDER.len() + 3);
}

#[test]
fn private_text_should_state_the_type_the_suite_and_the_fingerprint_of_the_public_key_bundle() {
    // key-generator.test.ts
    let members = private_members();
    assert_eq!(members["type"], "capsara-private-key-bundle");
    assert_eq!(members["suite"], "CAPSARA-PQ1");
    assert_eq!(members["fingerprint"], fingerprint());
}

#[test]
fn private_text_should_hold_seeds_and_scalars_of_64_48_32_and_48_bytes_as_unpadded_base64url() {
    // key-generator.test.ts
    let lengths = [64usize, 48, 32, 48];
    for (name, length) in PRIVATE_VALUE_NAMES.into_iter().zip(lengths) {
        let value = member_str(name);
        assert!(
            value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "{name}"
        );
        assert_eq!(decoded(&value).len(), length, "{name}");
        assert_eq!(base64url_encode(&decoded(&value)), value, "{name}");
    }
}

#[test]
fn private_text_should_hold_two_different_p384_scalars() {
    // key-generator.test.ts
    let members = private_members();
    assert_ne!(
        members["ecdhP384PrivateKey"],
        members["ecdsaP384PrivateKey"]
    );
}

// ---- generateKeyBundle: uniqueness (key-generator.test.ts) ----

#[test]
fn uniqueness_should_generate_a_different_bundle_on_each_call() {
    // key-generator.test.ts
    assert_ne!(fingerprint(), second_fingerprint());
    assert_ne!(
        *bundle(0).generated.private_text,
        *bundle(1).generated.private_text
    );
    assert_ne!(bundle(0).generated.public, bundle(1).generated.public);
}

#[test]
fn uniqueness_should_share_no_key_between_two_bundles() {
    // key-generator.test.ts
    let (a, b) = (&bundle(0).generated.public, &bundle(1).generated.public);
    assert_ne!(a.ml_kem, b.ml_kem);
    assert_ne!(a.ecdh, b.ecdh);
    assert_ne!(a.ml_dsa, b.ml_dsa);
    assert_ne!(a.ecdsa, b.ecdsa);
}

#[test]
fn generate_bundle_should_give_a_fresh_bundle_whose_two_halves_derive_one_fingerprint() {
    // key-generator.test.ts (generateKeyBundleSync: shape, both halves, fresh each call)
    let fresh = generate_bundle().unwrap();
    let again = generate_bundle().unwrap();
    assert_eq!(fresh.fingerprint, fingerprint_of(&fresh.public));
    assert_eq!(
        parse_private_bundle(&fresh.private_text)
            .unwrap()
            .fingerprint,
        fresh.fingerprint
    );
    let members: Map<String, Value> = serde_json::from_str(&fresh.private_text).unwrap();
    let names: Vec<String> = members.keys().cloned().collect();
    assert_eq!(names, PRIVATE_MEMBER_ORDER);
    assert_ne!(fresh.fingerprint, again.fingerprint);
}

// ---- loadPrivateKeyBundle: round trip (key-generator.test.ts) ----

#[test]
fn load_round_trip_should_derive_the_public_key_bundle_and_the_fingerprint_that_were_generated_with_it()
 {
    // key-generator.test.ts
    let loaded = parse_private_bundle(text()).unwrap();
    assert_eq!(loaded.fingerprint, fingerprint());
    assert_eq!(loaded.public, bundle(0).generated.public);
}

#[test]
fn load_round_trip_should_keep_no_copy_of_the_text_and_print_no_secret() {
    // key-generator.test.ts. The loaded value is a struct of decoded values and the
    // fingerprint: no field can hold the text. What is left to check is what it prints.
    let loaded = parse_private_bundle(text()).unwrap();
    let debug = format!("{loaded:?}");
    assert_eq!(
        debug,
        format!("LoadedPrivateBundle(fingerprint: {})", fingerprint())
    );
    assert_eq!(format!("{:?}", loaded.keys), "RawPrivate(<redacted>)");
    for name in PRIVATE_VALUE_NAMES {
        assert!(!debug.contains(&member_str(name)), "{name}");
    }
}

#[test]
fn load_round_trip_should_return_the_four_raw_private_values_the_text_states() {
    // key-generator.test.ts
    let loaded = parse_private_bundle(text()).unwrap();
    let members = private_members();
    let values = [
        loaded.keys.ml_kem_seed.as_bytes(),
        loaded.keys.ecdh_scalar.as_bytes(),
        loaded.keys.ml_dsa_seed.as_bytes(),
        loaded.keys.ecdsa_scalar.as_bytes(),
    ];
    for (name, value) in PRIVATE_VALUE_NAMES.into_iter().zip(values) {
        assert_eq!(
            base64url_encode(value),
            members[name].as_str().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn load_round_trip_should_load_two_bundles_to_different_keys() {
    // key-generator.test.ts
    let loaded = parse_private_bundle(&bundle(1).generated.private_text).unwrap();
    assert_eq!(loaded.fingerprint, second_fingerprint());
    assert_ne!(loaded.fingerprint, fingerprint());
}

// ---- loadPrivateKeyBundle: accepted variations (key-generator.test.ts) ----

#[test]
fn load_accepted_should_accept_a_leading_byte_order_mark() {
    // key-generator.test.ts
    let with_mark = format!("{BOM}{}", text());
    assert_eq!(with_mark.chars().next(), Some(BOM));
    let loaded = parse_private_bundle(&with_mark).unwrap();
    let plain = parse_private_bundle(text()).unwrap();
    assert_eq!(loaded.fingerprint, fingerprint());
    assert_eq!(
        loaded.keys.ml_kem_seed.as_bytes(),
        plain.keys.ml_kem_seed.as_bytes()
    );
    assert_eq!(loaded.public.ecdsa, plain.public.ecdsa);
}

#[test]
fn load_accepted_should_accept_surrounding_whitespace() {
    // key-generator.test.ts
    let padded = format!("  \r\n\t{}\n\n  ", text());
    assert_eq!(
        parse_private_bundle(&padded).unwrap().fingerprint,
        fingerprint()
    );
}

#[test]
fn load_accepted_should_accept_a_byte_order_mark_followed_by_whitespace() {
    // key-generator.test.ts
    let padded = format!("{BOM} \n{}", text());
    assert_eq!(
        parse_private_bundle(&padded).unwrap().fingerprint,
        fingerprint()
    );
}

#[test]
fn load_accepted_should_accept_a_bundle_without_the_fingerprint_member() {
    // key-generator.test.ts
    let loaded = parse_private_bundle(&private_text_without("fingerprint")).unwrap();
    assert_eq!(loaded.fingerprint, fingerprint());
}

#[test]
fn load_accepted_should_accept_another_layout_of_the_same_json() {
    // key-generator.test.ts (compact, CRLF, other member order)
    let members = private_members();
    let compact = serde_json::to_string(&members).unwrap();
    let crlf = text().replace('\n', "\r\n");
    let reversed: Map<String, Value> = members
        .iter()
        .rev()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    for layout in [compact, crlf, serde_json::to_string(&reversed).unwrap()] {
        assert_eq!(
            parse_private_bundle(&layout).unwrap().fingerprint,
            fingerprint()
        );
    }
}

// ---- loadPrivateKeyBundle: text trimming (key-generator.test.ts) ----

#[test]
fn text_trimming_should_load_a_text_with_what_the_rule_removes() {
    // key-generator.test.ts (three wraps, writer text and compact text)
    let compact = serde_json::to_string(&private_members()).unwrap();
    for case in 0..ACCEPTED_WRAPS {
        for plain in [text(), compact.as_str()] {
            let loaded = parse_private_bundle(&accepted_wrap(case, plain)).unwrap();
            assert_eq!(loaded.fingerprint, fingerprint(), "wrap {case}");
            assert_eq!(
                base64url_encode(loaded.keys.ml_dsa_seed.as_bytes()),
                member_str("mlDsa87Seed"),
                "wrap {case}"
            );
        }
    }
}

#[test]
fn text_trimming_should_refuse_a_text_with_what_the_rule_does_not_remove() {
    // key-generator.test.ts (nine additions, writer text and compact text; the same text
    // without the addition loads)
    let compact = serde_json::to_string(&private_members()).unwrap();
    for case in 0..REFUSED_WRAPS {
        for plain in [text(), compact.as_str()] {
            assert_eq!(
                parse_private_bundle(plain).unwrap().fingerprint,
                fingerprint()
            );
            let wrapped = refused_wrap(case, plain);
            assert!(
                parse_private_bundle(&wrapped).is_err(),
                "addition {case} was accepted"
            );
            expect_private_refused(&wrapped);
        }
    }
}

// ---- loadPrivateKeyBundle: INVALID_PRIVATE_KEY (key-generator.test.ts) ----

#[test]
fn invalid_private_key_should_refuse_text_that_is_not_json() {
    // key-generator.test.ts
    for text in [
        "",
        "not a private key bundle",
        "{\"type\":\"capsara-private-key-bundle\",",
    ] {
        expect_private_refused(text);
    }
}

#[test]
fn invalid_private_key_should_refuse_json_that_is_not_a_private_key_bundle() {
    // key-generator.test.ts
    for text in ["[]", "\"capsara-private-key-bundle\"", "null", "{}"] {
        expect_private_refused(text);
    }
}

#[test]
fn invalid_private_key_should_refuse_a_public_key_bundle_given_as_the_private_one() {
    // key-generator.test.ts
    expect_private_refused(&public_json().to_string());
}

#[test]
fn invalid_private_key_should_refuse_an_extra_member() {
    // key-generator.test.ts
    expect_private_refused(&private_text_with(&[("comment", json!("backup copy"))]));
}

#[test]
fn invalid_private_key_should_refuse_a_bundle_without_one_of_its_required_members() {
    // key-generator.test.ts
    for name in [
        "type",
        "suite",
        "mlKem1024Seed",
        "ecdhP384PrivateKey",
        "mlDsa87Seed",
        "ecdsaP384PrivateKey",
    ] {
        expect_private_refused(&private_text_without(name));
    }
}

#[test]
fn invalid_private_key_should_refuse_a_wrong_type() {
    // key-generator.test.ts
    expect_private_refused(&private_text_with(&[(
        "type",
        json!("capsara-public-key-bundle"),
    )]));
    expect_private_refused(&private_text_with(&[("type", json!(1))]));
}

#[test]
fn invalid_private_key_should_refuse_a_wrong_suite() {
    // key-generator.test.ts
    expect_private_refused(&private_text_with(&[("suite", json!("CAPSARA-PQ2"))]));
    expect_private_refused(&private_text_with(&[("suite", json!("capsara-pq1"))]));
}

#[test]
fn invalid_private_key_should_refuse_a_stated_fingerprint_that_is_not_the_one_the_keys_derive() {
    // key-generator.test.ts
    expect_private_refused(&private_text_with(&[(
        "fingerprint",
        json!(OTHER_FINGERPRINT),
    )]));
    expect_private_refused(&private_text_with(&[(
        "fingerprint",
        json!(second_fingerprint()),
    )]));
}

#[test]
fn invalid_private_key_should_refuse_a_stated_fingerprint_that_is_not_64_lowercase_hex_characters()
{
    // key-generator.test.ts
    expect_private_refused(&private_text_with(&[(
        "fingerprint",
        json!(fingerprint().to_uppercase()),
    )]));
    expect_private_refused(&private_text_with(&[("fingerprint", json!(""))]));
    expect_private_refused(&private_text_with(&[("fingerprint", Value::Null)]));
}

#[test]
fn invalid_private_key_should_refuse_a_duplicate_member_name_in_the_text() {
    // key-generator.test.ts (a parser that keeps one of the two would load the bundle)
    let duplicated = text().replacen('{', "{\n  \"suite\": \"CAPSARA-PQ1\",", 1);
    let reread: Map<String, Value> = serde_json::from_str(&duplicated).unwrap();
    assert_eq!(reread, private_members());
    expect_private_refused(&duplicated);
}

#[test]
fn invalid_private_key_should_refuse_a_duplicate_member_name_written_with_an_escape() {
    // key-generator.test.ts
    let duplicated = text().replacen(
        "{\n",
        "{\n  \"\\u0074ype\": \"capsara-private-key-bundle\",\n",
        1,
    );
    let reread: Map<String, Value> = serde_json::from_str(&duplicated).unwrap();
    assert_eq!(reread, private_members());
    expect_private_refused(&duplicated);
}

#[test]
fn invalid_private_key_should_refuse_a_zero_scalar() {
    // key-generator.test.ts
    let zero = json!(base64url_encode(&[0u8; 48]));
    expect_private_refused(&unstated_private_text_with(&[(
        "ecdhP384PrivateKey",
        zero.clone(),
    )]));
    expect_private_refused(&unstated_private_text_with(&[(
        "ecdsaP384PrivateKey",
        zero.clone(),
    )]));
    expect_private_refused(&private_text_with(&[("ecdhP384PrivateKey", zero)]));
}

#[test]
fn invalid_private_key_should_refuse_a_scalar_that_is_not_less_than_the_group_order() {
    // key-generator.test.ts
    let order = json!(base64url_encode(&hex_decode(P384_ORDER_HEX).unwrap()));
    let all_ones = json!(base64url_encode(&[0xffu8; 48]));
    expect_private_refused(&unstated_private_text_with(&[(
        "ecdhP384PrivateKey",
        order,
    )]));
    expect_private_refused(&unstated_private_text_with(&[(
        "ecdsaP384PrivateKey",
        all_ones,
    )]));
}

#[test]
fn invalid_private_key_should_refuse_equal_ecdh_and_ecdsa_scalars() {
    // key-generator.test.ts (each scalar is valid alone and no fingerprint is stated, so
    // only their equality is at fault)
    let members = private_members();
    expect_private_refused(&unstated_private_text_with(&[(
        "ecdsaP384PrivateKey",
        members["ecdhP384PrivateKey"].clone(),
    )]));
    expect_private_refused(&unstated_private_text_with(&[(
        "ecdhP384PrivateKey",
        members["ecdsaP384PrivateKey"].clone(),
    )]));
}

#[test]
fn invalid_private_key_should_load_other_valid_scalars_when_no_fingerprint_is_stated() {
    // key-generator.test.ts (the control for the scalar refusals above)
    let other: Map<String, Value> =
        serde_json::from_str(&bundle(1).generated.private_text).unwrap();
    let loaded = parse_private_bundle(&unstated_private_text_with(&[(
        "ecdhP384PrivateKey",
        other["ecdhP384PrivateKey"].clone(),
    )]))
    .unwrap();
    assert_ne!(loaded.fingerprint, fingerprint());
    assert_eq!(loaded.public.ecdh, bundle(1).generated.public.ecdh);
}

#[test]
fn invalid_private_key_should_refuse_a_seed_or_scalar_of_the_wrong_length() {
    // key-generator.test.ts
    for name in PRIVATE_VALUE_NAMES {
        let shorter = base64url_encode(&decoded(&member_str(name))[1..]);
        expect_private_refused(&private_text_with(&[(name, json!(shorter))]));
    }
}

#[test]
fn invalid_private_key_should_refuse_a_seed_in_padded_or_hex_form() {
    // key-generator.test.ts (32 bytes carry one padding character in standard base64)
    let seed = decoded(&member_str("mlDsa87Seed"));
    let padded = format!("{}=", member_str("mlDsa87Seed"));
    expect_private_refused(&private_text_with(&[("mlDsa87Seed", json!(padded))]));
    expect_private_refused(&private_text_with(&[(
        "mlDsa87Seed",
        json!(hex_encode(&seed)),
    )]));
}

#[test]
fn invalid_private_key_should_refuse_a_seed_that_is_not_a_string() {
    // key-generator.test.ts
    expect_private_refused(&private_text_with(&[("mlKem1024Seed", json!(12345))]));
    expect_private_refused(&private_text_with(&[("mlKem1024Seed", Value::Null)]));
}

// ---- calculatePrivateKeyFingerprint (key-generator.test.ts) ----

#[test]
fn private_fingerprint_should_give_a_private_key_bundle_the_fingerprint_of_its_public_key_bundle() {
    // key-generator.test.ts
    let (value, _) = check_public_bundle(&public_json(), None).unwrap();
    assert_eq!(
        parse_private_bundle(text()).unwrap().fingerprint,
        fingerprint_of(&value)
    );
    assert_eq!(
        parse_private_bundle(&bundle(1).generated.private_text)
            .unwrap()
            .fingerprint,
        second_fingerprint()
    );
}

#[test]
fn private_fingerprint_should_derive_the_fingerprint_when_the_text_does_not_state_one() {
    // key-generator.test.ts
    assert_eq!(
        parse_private_bundle(&private_text_without("fingerprint"))
            .unwrap()
            .fingerprint,
        fingerprint()
    );
}

#[test]
fn private_fingerprint_should_refuse_anything_that_is_not_a_private_key_bundle_text() {
    // key-generator.test.ts
    expect_private_refused("not a private key bundle");
    expect_private_refused(&public_json().to_string());
}

// ---- calculateKeyFingerprint (key-generator.test.ts) ----

#[test]
fn key_fingerprint_should_return_the_same_fingerprint_for_the_same_bundle() {
    // key-generator.test.ts
    let (_, first) = check_public_bundle(&public_json(), None).unwrap();
    let (_, second) = check_public_bundle(&public_json(), None).unwrap();
    assert_eq!(first, second);
    assert_eq!(first, fingerprint());
}

#[test]
fn key_fingerprint_should_return_different_fingerprints_for_different_bundles() {
    // key-generator.test.ts
    let other = public_bundle_json(&bundle(1).generated.public);
    let (_, second) = check_public_bundle(&other, None).unwrap();
    assert_ne!(second, fingerprint());
}

#[test]
fn key_fingerprint_should_not_depend_on_the_order_of_the_bundle_members() {
    // key-generator.test.ts
    let reversed: Map<String, Value> = public_json()
        .as_object()
        .unwrap()
        .iter()
        .rev()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let (_, fingerprint_of_reordered) =
        check_public_bundle(&Value::Object(reversed), None).unwrap();
    assert_eq!(fingerprint_of_reordered, fingerprint());
}

#[test]
fn key_fingerprint_should_change_when_any_one_key_of_the_bundle_is_replaced() {
    // key-generator.test.ts
    let (a, b) = (&bundle(0).generated.public, &bundle(1).generated.public);
    let mixes = [
        RawPublic {
            ml_kem: b.ml_kem.clone(),
            ..a.clone()
        },
        RawPublic {
            ecdh: b.ecdh.clone(),
            ..a.clone()
        },
        RawPublic {
            ml_dsa: b.ml_dsa.clone(),
            ..a.clone()
        },
        RawPublic {
            ecdsa: b.ecdsa.clone(),
            ..a.clone()
        },
    ];
    for (index, mixed) in mixes.iter().enumerate() {
        assert_ne!(fingerprint_of(mixed), fingerprint(), "key {index}");
    }
}

#[test]
fn key_fingerprint_should_refuse_an_invalid_bundle_with_invalid_public_key() {
    // key-generator.test.ts
    expect_public_refused(&json!("hello"));
    expect_public_refused(&public_with(&[("suite", json!("RSA-4096"))]));
}

// ---- validatePublicBundleText (key-generator.test.ts) ----

#[test]
fn validate_public_bundle_text_should_validate_the_json_text_of_a_public_key_bundle() {
    // key-generator.test.ts
    let keys = validate_public_bundle_text(&public_json().to_string()).unwrap();
    assert_eq!(fingerprint_of(&keys), fingerprint());
    assert_eq!(keys.ml_kem, bundle(0).generated.public.ml_kem);
}

#[test]
fn validate_public_bundle_text_should_accept_what_the_trimming_rule_removes() {
    // key-generator.test.ts
    let plain = public_json().to_string();
    for case in 0..ACCEPTED_WRAPS {
        let keys = validate_public_bundle_text(&accepted_wrap(case, &plain)).unwrap();
        assert_eq!(fingerprint_of(&keys), fingerprint(), "wrap {case}");
    }
}

#[test]
fn validate_public_bundle_text_should_refuse_what_the_trimming_rule_does_not_remove() {
    // key-generator.test.ts (also when the text ends in a line feed before the addition)
    let plain = public_json().to_string();
    for case in 0..REFUSED_WRAPS {
        expect_code(
            validate_public_bundle_text(&refused_wrap(case, &plain)),
            SuiteCode::InvalidPublicKey,
        );
        expect_code(
            validate_public_bundle_text(&refused_wrap(case, &format!("{plain}\n"))),
            SuiteCode::InvalidPublicKey,
        );
    }
}

#[test]
fn validate_public_bundle_text_should_refuse_text_that_is_not_json_and_a_duplicate_member_name() {
    // key-generator.test.ts
    expect_code(
        validate_public_bundle_text("not a public key bundle"),
        SuiteCode::InvalidPublicKey,
    );
    expect_code(validate_public_bundle_text(""), SuiteCode::InvalidPublicKey);
    let duplicated = public_json()
        .to_string()
        .replacen('{', "{\"suite\":\"CAPSARA-PQ1\",", 1);
    let reread: Value = serde_json::from_str(&duplicated).unwrap();
    assert_eq!(reread, public_json());
    expect_code(
        validate_public_bundle_text(&duplicated),
        SuiteCode::InvalidPublicKey,
    );
}

/// A value of `depth` arrays inside one another, around the number 1.
fn nested_arrays(depth: usize) -> Value {
    let mut value = json!(1);
    for _ in 0..depth {
        value = json!([value]);
    }
    value
}

#[test]
fn a_bundle_text_with_an_extra_member_nested_too_deeply_is_refused_with_the_bundle_code() {
    // The code is the same as for any extra member; the point is that text nested too
    // deeply is not reported with some other code.
    let private = private_text_with(&[("extra", nested_arrays(65))]);
    expect_private_refused(&private);
    let mut members = public_json();
    members["extra"] = nested_arrays(65);
    expect_code(
        validate_public_bundle_text(&members.to_string()),
        SuiteCode::InvalidPublicKey,
    );
}

// ---- checkPublicKeyBundle: a valid bundle (key-generator.test.ts) ----

#[test]
fn check_public_bundle_valid_should_return_the_four_decoded_keys_and_the_computed_fingerprint() {
    // key-generator.test.ts
    let (keys, computed) = check_public_bundle(&public_json(), None).unwrap();
    assert_eq!(computed, fingerprint());
    assert_eq!(keys.ml_kem.len(), 1568);
    assert_eq!(keys.ecdh.len(), 97);
    assert_eq!(keys.ml_dsa.len(), 2592);
    assert_eq!(keys.ecdsa.len(), 97);
    assert_eq!(keys, bundle(0).generated.public);
}

#[test]
fn check_public_bundle_valid_should_accept_the_right_stated_fingerprint() {
    // key-generator.test.ts
    let (_, computed) = check_public_bundle(&public_json(), Some(fingerprint())).unwrap();
    assert_eq!(computed, fingerprint());
}

#[test]
fn check_public_bundle_valid_should_accept_a_bundle_that_went_through_json() {
    // key-generator.test.ts
    let copy: Value = serde_json::from_str(&public_json().to_string()).unwrap();
    let (_, computed) = check_public_bundle(&copy, Some(fingerprint())).unwrap();
    assert_eq!(computed, fingerprint());
}

// ---- checkPublicKeyBundle: INVALID_PUBLIC_KEY (key-generator.test.ts) ----

#[test]
fn check_public_bundle_invalid_should_refuse_a_string_even_the_json_text_of_a_valid_bundle() {
    // key-generator.test.ts
    expect_public_refused(&json!("hello"));
    expect_public_refused(&Value::String(public_json().to_string()));
}

#[test]
fn check_public_bundle_invalid_should_refuse_values_that_are_not_a_bundle() {
    // key-generator.test.ts
    for value in [Value::Null, json!(7), json!([]), json!({})] {
        expect_public_refused(&value);
    }
}

#[test]
fn check_public_bundle_invalid_should_refuse_a_bundle_without_one_of_its_members() {
    // key-generator.test.ts
    for name in [
        "suite",
        "mlKem1024PublicKey",
        "ecdhP384PublicKey",
        "mlDsa87PublicKey",
        "ecdsaP384PublicKey",
    ] {
        let mut incomplete = public_json();
        incomplete.as_object_mut().unwrap().remove(name);
        expect_public_refused(&incomplete);
    }
}

#[test]
fn check_public_bundle_invalid_should_refuse_an_extra_member() {
    // key-generator.test.ts
    expect_public_refused(&public_with(&[("fingerprint", json!(fingerprint()))]));
    expect_public_refused(&public_with(&[("extra", Value::Null)]));
}

#[test]
fn check_public_bundle_invalid_should_refuse_a_wrong_suite() {
    // key-generator.test.ts
    expect_public_refused(&public_with(&[("suite", json!("CAPSARA-PQ2"))]));
    expect_public_refused(&public_with(&[("suite", json!("capsara-pq1"))]));
    expect_public_refused(&public_with(&[("suite", json!(1))]));
}

#[test]
fn check_public_bundle_invalid_should_refuse_a_key_of_the_wrong_length() {
    // key-generator.test.ts (one byte shorter, one byte longer, empty; all four keys)
    let json = public_json();
    for name in PUBLIC_KEY_NAMES {
        let key = decoded(json[name].as_str().unwrap());
        let shorter = base64url_encode(&key[..key.len() - 1]);
        let mut longer = key;
        longer.push(0);
        let longer = base64url_encode(&longer);
        expect_public_refused(&public_with(&[(name, json!(shorter))]));
        expect_public_refused(&public_with(&[(name, json!(longer))]));
        expect_public_refused(&public_with(&[(name, json!(""))]));
    }
}

#[test]
fn check_public_bundle_invalid_should_refuse_a_key_that_is_not_a_string() {
    // key-generator.test.ts
    expect_public_refused(&public_with(&[("mlDsa87PublicKey", Value::Null)]));
    expect_public_refused(&public_with(&[("mlDsa87PublicKey", json!(5))]));
    expect_public_refused(&public_with(&[("mlDsa87PublicKey", json!([1, 2, 3]))]));
}

#[test]
fn check_public_bundle_invalid_should_refuse_base64_with_padding() {
    // key-generator.test.ts (97 bytes carry two padding characters in standard base64)
    let ecdh = public_json()["ecdhP384PublicKey"]
        .as_str()
        .unwrap()
        .to_owned();
    expect_public_refused(&public_with(&[(
        "ecdhP384PublicKey",
        json!(format!("{ecdh}==")),
    )]));
    expect_public_refused(&public_with(&[(
        "ecdhP384PublicKey",
        json!(format!("{ecdh}=")),
    )]));
}

#[test]
fn check_public_bundle_invalid_should_refuse_a_key_with_whitespace_around_its_base64url_text() {
    // key-generator.test.ts
    let ecdsa = public_json()["ecdsaP384PublicKey"]
        .as_str()
        .unwrap()
        .to_owned();
    expect_public_refused(&public_with(&[(
        "ecdsaP384PublicKey",
        json!(format!("{ecdsa}\n")),
    )]));
    expect_public_refused(&public_with(&[(
        "ecdsaP384PublicKey",
        json!(format!(" {ecdsa}")),
    )]));
}

#[test]
fn check_public_bundle_invalid_should_refuse_the_ecdh_key_copied_into_ecdsa_p384_public_key() {
    // key-generator.test.ts
    let ecdh = public_json()["ecdhP384PublicKey"].clone();
    expect_public_refused(&public_with(&[("ecdsaP384PublicKey", ecdh)]));
}

#[test]
fn check_public_bundle_invalid_should_refuse_a_p384_key_that_is_not_an_uncompressed_point() {
    // key-generator.test.ts
    let mut wrong_prefix = bundle(0).generated.public.ecdh.clone();
    wrong_prefix[0] = 0x02;
    let text = json!(base64url_encode(&wrong_prefix));
    expect_public_refused(&public_with(&[("ecdhP384PublicKey", text.clone())]));
    expect_public_refused(&public_with(&[("ecdsaP384PublicKey", text)]));
}

#[test]
fn check_public_bundle_invalid_should_refuse_a_p384_key_that_is_not_a_point_on_the_curve() {
    // key-generator.test.ts
    let mut off_curve = bundle(0).generated.public.ecdsa.clone();
    off_curve[96] ^= 0x01;
    let mut too_large = vec![0x04];
    too_large.extend([0xffu8; 96]);
    expect_public_refused(&public_with(&[(
        "ecdsaP384PublicKey",
        json!(base64url_encode(&off_curve)),
    )]));
    expect_public_refused(&public_with(&[(
        "ecdhP384PublicKey",
        json!(base64url_encode(&too_large)),
    )]));
}

#[test]
fn check_public_bundle_invalid_should_refuse_the_private_key_bundle_given_as_the_public_one() {
    // key-generator.test.ts
    expect_public_refused(&Value::Object(private_members()));
    expect_public_refused(&Value::String(text().to_owned()));
}

#[test]
fn check_public_bundle_invalid_should_report_an_invalid_bundle_before_a_wrong_stated_fingerprint() {
    // key-generator.test.ts
    expect_code(
        check_public_bundle(
            &public_with(&[("suite", json!("CAPSARA-PQ2"))]),
            Some(OTHER_FINGERPRINT),
        ),
        SuiteCode::InvalidPublicKey,
    );
}

// ---- checkPublicKeyBundle: FINGERPRINT_MISMATCH (key-generator.test.ts) ----

#[test]
fn fingerprint_mismatch_should_refuse_a_stated_fingerprint_that_no_bundle_has() {
    // key-generator.test.ts
    expect_code(
        check_public_bundle(&public_json(), Some(OTHER_FINGERPRINT)),
        SuiteCode::FingerprintMismatch,
    );
}

#[test]
fn fingerprint_mismatch_should_refuse_the_fingerprint_of_another_bundle() {
    // key-generator.test.ts
    expect_code(
        check_public_bundle(&public_json(), Some(second_fingerprint())),
        SuiteCode::FingerprintMismatch,
    );
}

#[test]
fn fingerprint_mismatch_should_refuse_the_right_fingerprint_in_another_form() {
    // key-generator.test.ts
    expect_code(
        check_public_bundle(&public_json(), Some(fingerprint().to_uppercase().as_str())),
        SuiteCode::FingerprintMismatch,
    );
    expect_code(
        check_public_bundle(&public_json(), Some("")),
        SuiteCode::FingerprintMismatch,
    );
}
