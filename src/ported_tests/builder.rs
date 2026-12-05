//! Ports of `typescript/tests/unit/builder/capsa-builder.test.ts`.
//!
//! The TS file mocks the crypto module; these run against the real primitives with freshly
//! generated CAPSARA-PQ1 key bundles and prove the same behaviour by opening what the builder
//! produced with the receiver.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use capsara_crypto::encoding::{base64url_decode, base64url_encode};
use serde_json::{Value, json};

use super::support::{
    TestParty, as_build, base64_decode, both_keys, build_error, buildable, builder, builder_with,
    creator, creator_key, default_limits, delegate_key, in_days, master_key_for, open_file,
    open_name, open_text, parity_vectors, recipient, recipient_key, response_capsa, ring_of,
    scratch_file,
};
use crate::builder::{BuiltCapsa, CapsaBuilder, ExpiresAt, FileInput};
use crate::crypto::hash::sha256_hex;
use crate::crypto::suite::bundle::public_bundle_json;
use crate::crypto::suite::{SuiteCode, validation_message};
use crate::decrypt::{DecryptedCapsa, KeychainSource, decrypt_capsa};
use crate::error::{BuildReason, Error};
use crate::ids::PartyId;
use crate::secrets::MasterKey;
use crate::types::{CapsaMetadata, PartyKey, PublicKeyBundle, SystemLimits};
use crate::util::time::{DAY_MS, RFC3339_RULE, floor_to_minute, format_iso_ms, parse_date_ms};

fn bytes(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}

fn file(name: &str, content: &str) -> FileInput {
    FileInput::from_bytes(bytes(content), name, None)
}

fn assert_build_failed(error: &Error, reason: BuildReason) {
    assert_eq!(error.code(), "BUILD_FAILED");
    assert_eq!(error.status_code(), 0);
    assert_eq!(as_build(error).reason, Some(reason));
    assert_eq!(
        error.details(),
        Some(&json!({ "reason": reason.as_str() })),
        "{error}"
    );
}

/// A refusal with a code of its own (not `BUILD_FAILED`), status 0, and `details.reason` only
/// when `reason` is given.
fn assert_coded(error: &Error, code: &str, reason: Option<BuildReason>) {
    assert_eq!(error.code(), code, "{error}");
    assert_eq!(error.status_code(), 0);
    match reason {
        Some(reason) => assert_eq!(
            error.details(),
            Some(&json!({ "reason": reason.as_str() })),
            "{error}"
        ),
        None => assert!(error.details().is_none(), "{error}"),
    }
}

/// A `VALIDATION_ERROR` whose `details.reason` names the limit that was passed.
fn assert_validation_reason(error: &Error, reason: BuildReason) {
    assert_eq!(error.code(), "VALIDATION_ERROR", "{error}");
    assert_eq!(error.status_code(), 0);
    assert_eq!(
        error.details(),
        Some(&json!({ "reason": reason.as_str() })),
        "{error}"
    );
}

fn assert_validation(error: &Error) {
    assert_eq!(error.code(), "VALIDATION_ERROR");
    assert_eq!(error.status_code(), 0);
}

fn ready(limits: SystemLimits) -> crate::builder::CapsaBuilder {
    builder_with(limits)
        .with_expiration(in_days(400.0))
        .unwrap()
        .add_recipient("party_recipient")
        .unwrap()
}

fn one_file() -> crate::builder::CapsaBuilder {
    buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(file("test.txt", "content"))
        .unwrap()
}

/// A key record for `id` that carries the recipient's bundle: the builder binds each entry to
/// its party, so distinct parties may share a bundle in these tests.
fn key_of(id: &str) -> PartyKey {
    let mut key = recipient_key();
    key.id = PartyId::from(id);
    key
}

/// The recipient's record with its bundle replaced by `bundle`.
fn recipient_with_bundle(bundle: Value) -> PartyKey {
    let mut key = recipient_key();
    key.public_key_bundle = PublicKeyBundle::from_json(bundle);
    key
}

/// The recipient's public bundle with `member` cut by four characters.
fn truncated_bundle(party: &TestParty, member: &str) -> Value {
    let mut bundle = public_bundle_json(&party.bundle.public);
    let text = bundle[member].as_str().unwrap().to_owned();
    bundle[member] = Value::from(&text[..text.len() - 4]);
    bundle
}

fn ready_with_file() -> CapsaBuilder {
    ready(default_limits())
        .add_file(file("a.txt", "a"))
        .unwrap()
}

fn assert_key_failure(error: &Error, code: SuiteCode, party: &str) {
    assert_eq!(error.code(), code.as_str());
    assert_eq!(error.status_code(), 0);
    assert_eq!(error.message(), code.message());
    assert_eq!(error.details(), Some(&json!({ "partyId": party })));
}

/// The capsa as `party` receives it, opened with the party's own bundle.
fn open_as(built: &BuiltCapsa, party: &TestParty) -> crate::error::Result<DecryptedCapsa> {
    let response = response_capsa(
        built,
        &creator().id,
        &creator().bundle.public,
        Some(&party.id),
    );
    decrypt_capsa(
        &response,
        built.capsa.package_id.as_str(),
        &ring_of(party),
        Some(&party.id),
        KeychainSource::Fetched,
    )
}

fn recipient_master_key(built: &BuiltCapsa) -> MasterKey {
    master_key_for(built, creator(), recipient())
}

// ---- constructor (capsa-builder.test.ts:126-132) ----

#[test]
fn constructor_should_create_builder_with_creator_info_and_limits() {
    // capsa-builder.test.ts:127-131
    let builder = builder();
    assert_eq!(builder.file_count(), 0);
    assert_eq!(builder.recipient_ids(), [] as [PartyId; 0]);
}

// ---- addRecipient (capsa-builder.test.ts:134-162) ----

#[test]
fn add_recipient_should_add_recipient_and_return_the_builder_for_chaining() {
    // capsa-builder.test.ts:135-139
    let builder = builder().add_recipient("party_recipient").unwrap();
    assert_eq!(builder.recipient_ids(), ["party_recipient"]);
}

#[test]
fn add_recipient_should_add_a_second_recipient() {
    let builder = builder()
        .add_recipient("party_1")
        .unwrap()
        .add_recipient("party_2")
        .unwrap();
    assert_eq!(
        builder.recipient_ids(),
        [PartyId::from("party_1"), PartyId::from("party_2")]
    );
}

#[test]
fn add_recipient_should_count_the_same_recipient_added_twice_once() {
    let builder = builder()
        .add_recipient("party_1")
        .unwrap()
        .add_recipient("party_1")
        .unwrap();
    assert_eq!(builder.recipient_ids(), [PartyId::from("party_1")]);
}

#[test]
fn add_recipients_should_add_several_recipients_in_order_counting_each_once() {
    let builder = builder()
        .add_recipients(["party_1", "party_2", "party_1", "party_3"])
        .unwrap();
    assert_eq!(
        builder.recipient_ids(),
        [
            PartyId::from("party_1"),
            PartyId::from("party_2"),
            PartyId::from("party_3")
        ]
    );
}

#[test]
fn add_recipients_should_add_nothing_when_one_party_id_is_invalid() {
    // The builder is consumed by a failed call: the error is the only observable result
    assert_validation(&builder().add_recipients(["party_1", ""]).unwrap_err());
    assert_validation(
        &builder()
            .add_recipients(["party_1".to_owned(), "p".repeat(101)])
            .unwrap_err(),
    );
}

// ---- getRecipientIds (capsa-builder.test.ts:164-175) ----

#[test]
fn get_recipient_ids_should_return_empty_array_when_no_recipients() {
    // capsa-builder.test.ts:165-168
    assert_eq!(builder().recipient_ids(), [] as [PartyId; 0]);
}

#[test]
fn get_recipient_ids_should_return_the_recipient_id() {
    // capsa-builder.test.ts:170-174
    let builder = builder().add_recipient("party_1").unwrap();
    assert_eq!(builder.recipient_ids(), [PartyId::from("party_1")]);
}

// ---- addFile (capsa-builder.test.ts:177-230) ----

#[test]
fn add_file_should_add_file_from_buffer() {
    // capsa-builder.test.ts:178-186
    let builder = builder()
        .add_file(file("test.txt", "test content"))
        .unwrap();
    assert_eq!(builder.file_count(), 1);
}

#[test]
fn add_file_should_add_file_from_path() {
    // capsa-builder.test.ts:188-198
    let path = scratch_file("document.pdf", &[7u8; 1024]);
    let builder = builder()
        .add_file(FileInput::from_path(&path, Some("document.pdf"), None))
        .unwrap();
    assert_eq!(builder.file_count(), 1);
}

#[test]
fn add_file_should_throw_if_file_exceeds_size_limit() {
    // capsa-builder.test.ts:200-210
    let error = builder()
        .add_file(FileInput::from_bytes(
            vec![0u8; 60 * 1024 * 1024],
            "large.bin",
            None,
        ))
        .unwrap_err();
    assert!(error.message().contains("exceeds maximum size"), "{error}");
}

#[test]
fn add_file_should_throw_if_file_count_exceeds_limit() {
    // capsa-builder.test.ts:212-222
    let limits = SystemLimits {
        max_files_per_capsa: 2,
        ..default_limits()
    };
    let error = builder_with(limits)
        .add_file(file("file1.txt", "1"))
        .unwrap()
        .add_file(file("file2.txt", "2"))
        .unwrap()
        .add_file(file("file3.txt", "3"))
        .unwrap_err();
    assert!(error.message().contains("already has 2 files"), "{error}");
}

// ---- caller errors are VALIDATION_ERROR (capsa-builder.test.ts:232-287) ----

#[test]
fn caller_errors_rejects_an_empty_recipient_id() {
    // capsa-builder.test.ts:239-241
    assert_validation(&builder().add_recipient("").unwrap_err());
}

#[test]
fn caller_errors_rejects_a_recipient_id_over_100_characters_but_accepts_exactly_100() {
    // capsa-builder.test.ts:243-246
    assert_validation(&builder().add_recipient("p".repeat(101)).unwrap_err());
    assert!(builder().add_recipient("p".repeat(100)).is_ok());
}

#[test]
fn caller_errors_rejects_a_file_over_the_size_limit() {
    // capsa-builder.test.ts:253-255
    let size = usize::try_from(default_limits().max_file_size).unwrap() + 1;
    let error = builder()
        .add_file(FileInput::from_bytes(vec![0u8; size], "big.bin", None))
        .unwrap_err();
    assert_validation(&error);
}

#[test]
fn caller_errors_rejects_a_file_beyond_the_file_count_limit() {
    // capsa-builder.test.ts:257-260
    let limits = SystemLimits {
        max_files_per_capsa: 1,
        ..default_limits()
    };
    let error = builder_with(limits)
        .add_file(file("a", "a"))
        .unwrap()
        .add_file(file("b", "b"))
        .unwrap_err();
    assert_validation(&error);
}

#[test]
fn caller_errors_rejects_a_creator_id_over_100_characters() {
    // The server refuses a party id over 100 characters; the builder refuses it before anything is encrypted
    let key = || creator().loaded.clone();
    let error = CapsaBuilder::new(
        PartyId::from("p".repeat(101).as_str()),
        key(),
        default_limits(),
    )
    .unwrap_err();
    assert_validation(&error);
    assert!(error.message().contains("Party ID (101 chars)"), "{error}");
    assert!(
        CapsaBuilder::new(
            PartyId::from("p".repeat(100).as_str()),
            key(),
            default_limits()
        )
        .is_ok()
    );
}

#[test]
fn caller_errors_rejects_a_mimetype_over_255_characters() {
    let too_long = format!("text/{}", "x".repeat(251));
    let error = builder()
        .add_file(FileInput::from_bytes(bytes("a"), "a.txt", Some(&too_long)))
        .unwrap_err();
    assert_validation(&error);
    assert!(error.message().contains("MIME type (256 chars)"), "{error}");
    let exact = format!("text/{}", "x".repeat(250));
    assert!(
        builder()
            .add_file(FileInput::from_bytes(bytes("a"), "a.txt", Some(&exact)))
            .is_ok()
    );
}

#[test]
fn caller_errors_rejects_a_transform_that_is_neither_a_url_nor_a_reference() {
    for transform in [
        "not-a-reference",
        "@party_x",
        "@party x/id",
        "ftp://example.com/x",
    ] {
        let error = builder()
            .add_file(file("a.txt", "a").with_transform(transform))
            .unwrap_err();
        assert_validation(&error);
        assert!(
            error.message().contains("Transform must be"),
            "{transform}: {error}"
        );
    }
    assert!(
        builder()
            .add_file(file("a.txt", "a").with_transform("https://example.com/transform?x=1"))
            .unwrap()
            .add_file(file("b.txt", "b").with_transform("@party_abc-1/tr_9"))
            .is_ok()
    );
    let too_long = format!("https://example.com/{}", "x".repeat(2029));
    let error = builder()
        .add_file(file("c.txt", "c").with_transform(too_long))
        .unwrap_err();
    assert_validation(&error);
    assert!(
        error.message().contains("Transform (2049 chars)"),
        "{error}"
    );
}

#[test]
fn caller_errors_rejects_a_file_path_that_cannot_be_read() {
    // capsa-builder.test.ts:266-274
    let missing = std::env::temp_dir().join("capsara-ported-definitely-missing/missing.pdf");
    let error = builder()
        .add_file(FileInput::from_path(&missing, Some("missing.pdf"), None))
        .unwrap_err();
    assert_validation(&error);
    assert!(error.message().contains("Cannot read file"), "{error}");
}

#[test]
fn caller_errors_rejects_an_invalid_expiration_date() {
    // capsa-builder.test.ts:276-279 (the NaN `Date` half has no Rust form: a SystemTime is
    // always a point in time)
    assert_validation(&builder().with_expiration("not a date").unwrap_err());
}

#[test]
fn caller_errors_rounds_the_expiration_without_changing_the_callers_value() {
    // capsa-builder.test.ts:281-286 (the value passed in is moved or copied, so only the
    // rounded result can be observed)
    let ms = parse_date_ms("2030-01-01T10:20:30.400Z").unwrap();
    let at = UNIX_EPOCH + Duration::from_millis(u64::try_from(ms).unwrap());
    let builder = builder().with_expiration(ExpiresAt::At(at)).unwrap();
    assert_eq!(
        builder.expires_at().as_deref(),
        Some("2030-01-01T10:20:00.000Z")
    );
}

// ---- key bundle refusals carry the suite code and the party (capsa-builder.test.ts:1026-1118) ----

#[test]
fn a_party_public_key_bundle_with_a_truncated_key_is_invalid_public_key() {
    // capsa-builder.test.ts:1044-1050
    let bundle = truncated_bundle(recipient(), "mlKem1024PublicKey");
    let error =
        build_error(ready_with_file().build(&[creator_key(), recipient_with_bundle(bundle)]));
    assert_key_failure(&error, SuiteCode::InvalidPublicKey, "party_recipient");
}

#[test]
fn a_party_public_key_bundle_that_is_not_a_bundle_is_invalid_public_key() {
    // capsa-builder.test.ts:1052-1061
    let mut other_suite = public_bundle_json(&creator().bundle.public);
    other_suite["suite"] = Value::from("OTHER");
    let mut extra_member = public_bundle_json(&creator().bundle.public);
    extra_member["extra"] = Value::from("x");
    let cases = [
        json!("not a bundle"),
        json!({ "suite": "CAPSARA-PQ1", "mlKem1024PublicKey": "AAAA" }),
        other_suite,
        extra_member,
    ];
    for bundle in cases {
        let error =
            build_error(ready_with_file().build(&[creator_key(), recipient_with_bundle(bundle)]));
        assert_key_failure(&error, SuiteCode::InvalidPublicKey, "party_recipient");
    }
}

#[test]
fn an_unusable_creator_public_key_bundle_names_the_creator_as_the_party() {
    // capsa-builder.test.ts:1063-1069
    let mut creator_record = creator_key();
    creator_record.public_key_bundle =
        PublicKeyBundle::from_json(truncated_bundle(creator(), "ecdsaP384PublicKey"));
    let error = build_error(ready_with_file().build(&[creator_record, recipient_key()]));
    assert_key_failure(&error, SuiteCode::InvalidPublicKey, "party_creator");
}

#[test]
fn a_party_record_with_a_stated_fingerprint_its_bundle_does_not_have_is_fingerprint_mismatch() {
    // capsa-builder.test.ts:1071-1074
    let mut record = recipient_key();
    record.fingerprint = creator().bundle.fingerprint.clone();
    let error = build_error(ready_with_file().build(&[creator_key(), record]));
    assert_key_failure(&error, SuiteCode::FingerprintMismatch, "party_recipient");
}

#[test]
fn an_unusable_bundle_is_reported_before_a_wrong_stated_fingerprint() {
    // capsa-builder.test.ts:1076-1082
    let mut record = recipient_with_bundle(truncated_bundle(recipient(), "mlDsa87PublicKey"));
    record.fingerprint = creator().bundle.fingerprint.clone();
    let error = build_error(ready_with_file().build(&[creator_key(), record]));
    assert_key_failure(&error, SuiteCode::InvalidPublicKey, "party_recipient");
}

#[test]
fn a_creator_record_that_is_another_bundle_is_fingerprint_mismatch_and_nothing_is_encrypted() {
    // The creator's record against the local fingerprint: the record is a valid
    // bundle with its own correct fingerprint, but not the creator's own
    let draws = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&draws);
    let impostor = TestParty::new("party_creator");
    let error = build_error(
        ready_with_file()
            .with_iv_allocator(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                [9u8; 12]
            })
            .build(&[impostor.party_key(), recipient_key()]),
    );
    assert_key_failure(&error, SuiteCode::FingerprintMismatch, "party_creator");
    assert_eq!(draws.load(Ordering::SeqCst), 0, "an IV was drawn");
}

#[test]
fn the_creator_entry_carries_the_local_fingerprint_and_the_creator_opens_the_capsa() {
    // The creator's own entry is built from the keys the creator holds
    let built = one_file().with_subject("mine").build(&both_keys()).unwrap();
    let entry = &built.capsa.keychain.keys[0];
    assert_eq!(entry.party, "party_creator");
    assert_eq!(entry.fingerprint, creator().loaded.fingerprint);
    assert_eq!(entry.fingerprint, creator().bundle.fingerprint);
    let opened = open_as(&built, creator()).unwrap();
    assert_eq!(opened.subject.as_deref(), Some("mine"));
}

/// The parties of a built capsa's keychain, in order.
fn keychain_parties(built: &BuiltCapsa) -> Vec<String> {
    built
        .capsa
        .keychain
        .keys
        .iter()
        .map(|entry| entry.party.to_string())
        .collect()
}

#[test]
fn without_a_creator_record_the_creator_gets_the_first_entry_built_from_its_own_bundle() {
    let built = one_file()
        .with_subject("mine")
        .build(&[recipient_key()])
        .unwrap();
    let keys = &built.capsa.keychain.keys;
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].party, "party_creator");
    assert_eq!(keys[0].fingerprint, creator().bundle.fingerprint);
    assert_eq!(keys[0].fingerprint, creator().loaded.fingerprint);
    assert_eq!(keys[0].permissions, [] as [String; 0]);
    assert!(!keys[0].encrypted_key.is_empty(), "no wrapped key");
    assert!(!keys[0].kem_ciphertext.is_empty(), "no encapsulation");
    assert_eq!(keys[1].party, "party_recipient");
    assert_eq!(keys[1].fingerprint, recipient().bundle.fingerprint);
    let listed: Vec<(String, String)> = built
        .recipient_key_fingerprints
        .iter()
        .map(|r| (r.party.to_string(), r.fingerprint.clone()))
        .collect();
    assert_eq!(
        listed,
        [
            (
                "party_creator".to_owned(),
                creator().bundle.fingerprint.clone()
            ),
            (
                "party_recipient".to_owned(),
                recipient().bundle.fingerprint.clone()
            ),
        ]
    );
    let by_creator = open_as(&built, creator()).unwrap();
    assert_eq!(by_creator.subject.as_deref(), Some("mine"));
    let by_recipient = open_as(&built, recipient()).unwrap();
    assert_eq!(by_recipient.subject.as_deref(), Some("mine"));
}

#[test]
fn a_creator_record_after_the_recipient_keeps_the_creator_entry_at_the_position_of_its_record() {
    let built = one_file().build(&[recipient_key(), creator_key()]).unwrap();
    assert_eq!(
        keychain_parties(&built),
        ["party_recipient", "party_creator"]
    );
}

#[test]
fn a_creator_record_before_the_recipient_keeps_the_creator_entry_first() {
    let built = one_file().build(&[creator_key(), recipient_key()]).unwrap();
    assert_eq!(
        keychain_parties(&built),
        ["party_creator", "party_recipient"]
    );
}

#[test]
fn without_a_creator_record_the_creator_comes_first_and_the_others_follow_in_record_order() {
    let keys = vec![
        recipient_key(),
        delegate_key("party_delegate", &["party_recipient"]),
    ];
    let built = one_file().build(&keys).unwrap();
    assert_eq!(
        keychain_parties(&built),
        ["party_creator", "party_recipient", "party_delegate"]
    );
}

#[test]
fn a_capsa_sent_only_to_oneself_needs_no_key_record_for_the_creator() {
    let built = buildable()
        .add_recipient("party_creator")
        .unwrap()
        .with_subject("note to self")
        .build(&[])
        .unwrap();
    let keys = &built.capsa.keychain.keys;
    assert_eq!(keys.len(), 1, "{:?}", keychain_parties(&built));
    assert_eq!(keys[0].party, "party_creator");
    assert_eq!(keys[0].fingerprint, creator().loaded.fingerprint);
    // The entry is the creator's own, built from its local bundle: it carries no permissions
    assert_eq!(keys[0].permissions, [] as [String; 0]);
    assert!(!keys[0].encrypted_key.is_empty(), "no wrapped key");
    assert!(!keys[0].kem_ciphertext.is_empty(), "no encapsulation");
    let listed: Vec<(String, String)> = built
        .recipient_key_fingerprints
        .iter()
        .map(|r| (r.party.to_string(), r.fingerprint.clone()))
        .collect();
    assert_eq!(
        listed,
        [(
            "party_creator".to_owned(),
            creator().loaded.fingerprint.clone()
        )]
    );
    let opened = open_as(&built, creator()).unwrap();
    assert_eq!(opened.subject.as_deref(), Some("note to self"));
}

#[test]
fn a_recipient_other_than_the_creator_with_no_key_record_is_still_refused() {
    let error = build_error(one_file().build(&[]));
    assert_eq!(error.code(), "RECIPIENT_KEY_NOT_FOUND");
    assert_eq!(
        error.details(),
        Some(&json!({ "partyId": "party_recipient" }))
    );
}

#[test]
fn a_party_key_record_with_an_empty_fingerprint_is_invalid_response() {
    // The key service always states a fingerprint
    let mut record = recipient_key();
    record.fingerprint = String::new();
    let error = build_error(ready_with_file().build(&[creator_key(), record]));
    assert_eq!(error.code(), "INVALID_RESPONSE");
    assert_eq!(error.status_code(), 0);
    assert_eq!(
        error.message(),
        "The server returned an unexpected party keys response body."
    );
    assert_eq!(
        error.details(),
        Some(&json!({ "partyId": "party_recipient" }))
    );
}

#[test]
fn an_empty_fingerprint_is_refused_before_any_other_build_check() {
    // The record is refused before the duplicate-value check, the empty file and the keys
    let mut record = recipient_key();
    record.fingerprint = String::new();
    let error = build_error(
        buildable()
            .with_recipient_config(
                PartyId::from("party_recipient"),
                vec!["read".to_owned(), "read".to_owned()],
                None,
            )
            .add_file(FileInput::from_bytes(
                Vec::new(),
                "e.txt",
                Some("not a media type"),
            ))
            .unwrap()
            .build(&[creator_key(), record]),
    );
    assert_eq!(error.code(), "INVALID_RESPONSE");
}

#[test]
fn the_recipient_key_not_found_check_comes_before_the_empty_fingerprint_check() {
    let mut record = creator_key();
    record.fingerprint = String::new();
    let error = build_error(one_file().build(&[record]));
    assert_eq!(error.code(), "RECIPIENT_KEY_NOT_FOUND");
}

#[test]
fn an_empty_fingerprint_on_a_party_outside_the_keychain_is_ignored() {
    let mut unrelated = key_of("party_unrelated");
    unrelated.fingerprint = String::new();
    let built = one_file()
        .build(&[creator_key(), recipient_key(), unrelated])
        .unwrap();
    assert_eq!(built.capsa.keychain.keys.len(), 2);
}

#[test]
fn a_value_listed_twice_in_permissions_or_acting_for_is_a_validation_error() {
    // Checked first, via the test-only recipient configuration; capsa-builder.test.ts:1099-1110
    let party = PartyId::from("party_recipient");
    let cases = [
        (vec!["read".to_owned(), "read".to_owned()], None),
        (
            vec!["delegate".to_owned()],
            Some(vec![party.clone(), party.clone()]),
        ),
    ];
    for (permissions, acting_for) in cases {
        let error = build_error(
            buildable()
                .with_recipient_config(party.clone(), permissions, acting_for)
                .add_file(file("a.txt", "a"))
                .unwrap()
                .build(&both_keys()),
        );
        assert_validation(&error);
        assert_eq!(error.message(), validation_message::DUPLICATE_VALUE);
    }
}

#[test]
fn permissions_stated_for_the_recipient_must_be_those_of_its_role() {
    // `read`, or none for a delegated recipient; `delegate` with an
    // `actingFor`. Anything else is INVALID_PERMISSIONS, status 0, no reason.
    let party = PartyId::from("party_recipient");
    let refused = [
        (vec!["admin".to_owned()], None),
        (vec!["read".to_owned(), "delegate".to_owned()], None),
        (vec!["delegate".to_owned()], None),
        (
            vec!["read".to_owned()],
            Some(vec![PartyId::from("party_creator")]),
        ),
    ];
    for (permissions, acting_for) in refused {
        let error = build_error(
            buildable()
                .with_recipient_config(party.clone(), permissions, acting_for)
                .add_file(file("a.txt", "a"))
                .unwrap()
                .build(&both_keys()),
        );
        assert_coded(&error, "INVALID_PERMISSIONS", None);
    }
    // A direct recipient (`read`) and a delegated recipient (none) are both valid.
    for permissions in [vec!["read".to_owned()], Vec::new()] {
        buildable()
            .with_recipient_config(party.clone(), permissions, None)
            .add_file(file("a.txt", "a"))
            .unwrap()
            .build(&both_keys())
            .unwrap();
    }
}

#[test]
fn permissions_are_checked_on_a_self_send_too_and_a_valid_set_is_ignored_there() {
    // The permissions check comes first: an invalid set is INVALID_PERMISSIONS even when the recipient is the
    // creator; a valid one is ignored and the creator's entry carries none
    let creator_id = PartyId::from("party_creator");
    for permissions in [
        vec!["admin".to_owned()],
        vec!["read".to_owned(), "delegate".to_owned()],
    ] {
        let error = build_error(
            buildable()
                .with_recipient_config(creator_id.clone(), permissions, None)
                .add_file(file("a.txt", "a"))
                .unwrap()
                .build(&[creator_key()]),
        );
        assert_coded(&error, "INVALID_PERMISSIONS", None);
    }
    let built = buildable()
        .with_recipient_config(creator_id, vec!["read".to_owned()], None)
        .add_file(file("a.txt", "a"))
        .unwrap()
        .build(&[creator_key()])
        .unwrap();
    assert_eq!(built.capsa.keychain.keys.len(), 1);
    let own = built.capsa.keychain.keys.first().unwrap();
    assert_eq!(own.permissions.len(), 0);
}

#[test]
fn structured_data_nested_deeper_than_64_is_a_validation_error() {
    // An object holding 63 arrays is 64 open at once: built. One more is refused.
    let nested = |arrays: usize| {
        let mut value = json!([]);
        for _ in 1..arrays {
            value = json!([value]);
        }
        value
    };
    let build = |arrays: usize| {
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .with_structured_field("x", nested(arrays))
            .build(&both_keys())
    };
    build(63).unwrap();
    let error = build_error(build(64));
    assert_validation_reason(&error, BuildReason::StructuredTooDeep);
}

#[test]
fn the_subject_and_file_name_caps_are_validation_errors_with_a_reason() {
    // 49153 bytes seal to 65538 base64url characters, over the 65536 cap
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .with_subject("s".repeat(49_153))
            .build(&both_keys()),
    );
    assert_validation_reason(&error, BuildReason::SubjectTooLarge);
    // A name of 1540 bytes seals to 2054 characters, over the 2048 cap
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .add_file(file(&"n".repeat(1540), "a"))
            .unwrap()
            .build(&both_keys()),
    );
    assert_validation_reason(&error, BuildReason::FilenameTooLong);
}

#[test]
fn a_body_or_structured_value_over_its_cap_is_field_too_large() {
    // The 1 MiB capsa JSON limit trips first, so the code is the capsa JSON's
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .with_body("b".repeat(786_433))
            .build(&both_keys()),
    );
    assert_coded(
        &error,
        "FIELD_TOO_LARGE",
        Some(BuildReason::CapsaJsonTooLarge),
    );
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .with_structured_field("x", json!("c".repeat(786_433)))
            .build(&both_keys()),
    );
    assert_coded(
        &error,
        "FIELD_TOO_LARGE",
        Some(BuildReason::CapsaJsonTooLarge),
    );
}

#[test]
fn a_capsa_built_without_creator_access_opens_for_the_recipient_and_not_for_the_sender() {
    // The sender still signs, but has no keychain entry, so only the recipient opens it
    let record_for_the_creator = creator_key();
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("for the recipient only")
        .without_creator_access()
        .build(&[record_for_the_creator, recipient_key()])
        .unwrap();
    let parties: Vec<&str> = built
        .capsa
        .keychain
        .keys
        .iter()
        .map(|entry| entry.party.as_str())
        .collect();
    assert_eq!(parties, ["party_recipient"]);
    // The recipient decrypts it (the signature verifies against the creator's keys)
    let opened = open_as(&built, recipient()).unwrap();
    assert_eq!(opened.subject.as_deref(), Some("for the recipient only"));
    // The sender has no entry and cannot
    let error = open_as(&built, creator()).unwrap_err();
    assert_eq!(error.code(), "NOT_IN_KEYCHAIN");
    // The same without any record for the creator in the key service's answer
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("again")
        .without_creator_access()
        .build(&[recipient_key()])
        .unwrap();
    assert_eq!(built.capsa.keychain.keys.len(), 1);
    open_as(&built, recipient()).unwrap();
}

#[test]
fn without_creator_access_on_a_self_send_is_refused_with_creator_is_recipient() {
    // The self-send refusal comes after the permissions check
    let error = build_error(
        buildable()
            .add_recipient("party_creator")
            .unwrap()
            .with_subject("to myself")
            .without_creator_access()
            .build(&[creator_key()]),
    );
    assert_validation_reason(&error, BuildReason::CreatorIsRecipient);
    let error = build_error(
        buildable()
            .with_recipient_config(
                PartyId::from("party_creator"),
                vec!["admin".to_owned()],
                None,
            )
            .with_subject("to myself")
            .without_creator_access()
            .build(&[creator_key()]),
    );
    assert_coded(&error, "INVALID_PERMISSIONS", None);
}

#[test]
fn structured_data_alone_is_content() {
    // No files, no subject and no body, but structured data: built, with only the
    // structured members
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_structured_field("claimNumber", json!("CLM-1"))
        .build(&both_keys())
        .unwrap();
    assert!(built.capsa.encrypted_structured.is_some());
    assert!(built.capsa.encrypted_subject.is_none());
    assert!(built.capsa.encrypted_body.is_none());
    assert_eq!(built.capsa.files.len(), 0);
    // An empty subject and body are omitted: they are not content
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .with_subject("")
            .with_body("")
            .build(&both_keys()),
    );
    assert_coded(&error, "NO_CONTENT", None);
}

#[test]
fn a_party_named_twice_in_the_records_is_refused_with_the_repeated_id() {
    // Never the first or the last record; INVALID_RESPONSE, details.partyId
    let error = build_error(one_file().build(&[creator_key(), recipient_key(), recipient_key()]));
    assert_eq!(error.code(), "INVALID_RESPONSE");
    assert_eq!(
        error.details(),
        Some(&json!({ "partyId": "party_recipient" }))
    );
}

#[test]
fn a_duplicate_value_is_refused_before_the_empty_file_and_before_any_key_bundle() {
    // capsa-builder.test.ts:1112-1117, and duplicates are checked first
    let error = build_error(
        buildable()
            .with_recipient_config(
                PartyId::from("party_recipient"),
                vec!["read".to_owned(), "read".to_owned()],
                None,
            )
            .add_file(FileInput::from_bytes(
                Vec::new(),
                "e.txt",
                Some("not a media type"),
            ))
            .unwrap()
            .build(&[
                creator_key(),
                recipient_with_bundle(truncated_bundle(recipient(), "mlKem1024PublicKey")),
            ]),
    );
    assert_validation(&error);
    assert_eq!(error.message(), validation_message::DUPLICATE_VALUE);
}

#[test]
fn a_media_type_that_cannot_be_normalized_is_invalid_mimetype() {
    // capsa-builder.test.ts:826-834
    for mimetype in [
        "not a media type",
        "text",
        "text/",
        "/plain",
        "; charset=utf-8",
    ] {
        let error = build_error(
            buildable()
                .add_recipient("party_recipient")
                .unwrap()
                .add_file(FileInput::from_bytes(bytes("a"), "a.txt", Some(mimetype)))
                .unwrap()
                .build(&both_keys()),
        );
        assert_build_failed(&error, BuildReason::InvalidMimetype);
    }
}

#[test]
fn an_empty_file_is_reported_before_a_media_type_that_cannot_be_normalized() {
    // capsa-builder.test.ts:836-842
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .add_file(FileInput::from_bytes(
                Vec::new(),
                "e.txt",
                Some("not a media type"),
            ))
            .unwrap()
            .build(&both_keys()),
    );
    assert_build_failed(&error, BuildReason::EmptyFile);
}

#[test]
fn the_files_are_checked_in_the_order_given_for_empty_content_then_media_type() {
    // The first file's media type is reported before a later empty file
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .add_file(FileInput::from_bytes(bytes("a"), "a.txt", Some("text")))
            .unwrap()
            .add_file(FileInput::from_bytes(Vec::new(), "e.txt", None))
            .unwrap()
            .build(&both_keys()),
    );
    assert_build_failed(&error, BuildReason::InvalidMimetype);
}

#[test]
fn the_media_type_is_normalized_in_the_metadata() {
    // capsa-builder.test.ts:703-716
    for (stated, expected) in [
        ("Text/Plain; charset=UTF-8", "text/plain"),
        ("  APPLICATION/JSON\t", "application/json"),
        ("image/svg+xml;q=1", "image/svg+xml"),
    ] {
        let built = buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .add_file(FileInput::from_bytes(
                bytes("content"),
                "test.txt",
                Some(stated),
            ))
            .unwrap()
            .build(&both_keys())
            .unwrap();
        assert_eq!(built.files[0].metadata.mimetype, expected, "{stated:?}");
        assert_eq!(built.capsa.files[0].mimetype, expected, "{stated:?}");
    }
}

#[test]
fn an_empty_file_name_is_refused_at_add_file() {
    // capsa-builder.test.ts:194-196
    let error = builder()
        .add_file(FileInput::from_bytes(bytes("a"), "", None))
        .unwrap_err();
    assert_validation(&error);
}

#[test]
fn a_transform_with_a_space_or_a_non_ascii_character_is_refused_at_add_file() {
    // capsa-builder.test.ts:231-243: a transform is signed, so it is printable ASCII with no space
    for transform in [
        "https://example.com/a transform",
        "https://example.com/caf\u{e9}",
        "https://example.com/\u{4e2d}",
    ] {
        let error = builder()
            .add_file(file("a.txt", "a").with_transform(transform))
            .unwrap_err();
        assert_validation(&error);
        assert!(
            error
                .message()
                .contains("printable ASCII characters and no spaces"),
            "{transform}: {error}"
        );
    }
}

#[test]
fn a_related_package_that_is_not_a_capsa_id_is_a_validation_error() {
    // capsa-builder.test.ts:1121-1135
    let related_id = format!("capsa_{}", "R".repeat(22));
    let bad = [
        "pkg_123".to_owned(),
        "capsa_short".to_owned(),
        // (`capsa_` and 23 characters is 29 long, over a capsa ID's length: its own reason,
        // RELATED_PACKAGE_TOO_LONG, tested below)
        format!("Capsa_{}", "A".repeat(22)),
        format!("capsa_{}|", "A".repeat(21)),
    ];
    for related in bad {
        let mut metadata = CapsaMetadata::new();
        metadata.related_packages = Some(vec![related_id.clone(), related.clone()]);
        let error = build_error(
            buildable()
                .add_recipient("party_recipient")
                .unwrap()
                .with_subject("related")
                .with_metadata(metadata)
                .build(&both_keys()),
        );
        assert_validation(&error);
        assert!(
            error.message().contains("is not a capsa ID"),
            "{related}: {error}"
        );
    }
}

#[test]
fn a_related_package_longer_than_a_capsa_id_is_a_validation_error_with_a_reason() {
    let mut metadata = CapsaMetadata::new();
    metadata.related_packages = Some(vec![format!("capsa_{}", "A".repeat(23))]);
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .with_subject("related")
            .with_metadata(metadata)
            .build(&both_keys()),
    );
    assert_validation_reason(&error, BuildReason::RelatedPackageTooLong);
}

#[test]
fn related_packages_that_are_capsa_ids_are_kept_in_order() {
    // capsa-builder.test.ts:1137-1145
    let first = format!("capsa_{}", "R".repeat(22));
    let other = format!("capsa_{}_-", "b".repeat(20));
    let mut metadata = CapsaMetadata::new();
    metadata.related_packages = Some(vec![first.clone(), other.clone()]);
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("related")
        .with_metadata(metadata)
        .build(&both_keys())
        .unwrap();
    assert_eq!(
        built.capsa.metadata.unwrap().related_packages,
        Some(vec![first, other])
    );
}

#[test]
fn expiration_strings_follow_the_shared_rfc_3339_vectors() {
    // The one date form every SDK accepts and the server checks (parity-vectors.json `dates`)
    let dates = &parity_vectors()["dates"];
    assert_eq!(dates["rule"].as_str().unwrap(), RFC3339_RULE);
    for case in dates["accepted"].as_array().unwrap() {
        let text = case["text"].as_str().unwrap();
        let ms = case["ms"].as_i64().unwrap();
        assert_eq!(parse_date_ms(text), Some(ms), "{text}");
        assert_eq!(
            builder()
                .with_expiration(text)
                .unwrap()
                .expires_at()
                .as_deref(),
            Some(format_iso_ms(floor_to_minute(ms)).as_str()),
            "{text}"
        );
    }
    for case in dates["rejected"].as_array().unwrap() {
        let text = case.as_str().unwrap();
        let error = builder().with_expiration(text).unwrap_err();
        assert_validation(&error);
        assert_eq!(
            error.message(),
            format!("Invalid expiration date: {text}. {RFC3339_RULE}"),
            "{text:?}"
        );
        // A file date format error is VALIDATION_ERROR at add_file, never a build reason
        let error = ready(default_limits())
            .add_file(file("a.txt", "a").with_expiration(text))
            .unwrap_err();
        assert_validation(&error);
        assert_eq!(
            error.message(),
            format!("Expiration for \"a.txt\" is not a valid date: {text}. {RFC3339_RULE}"),
            "{text:?}"
        );
    }
}

// ---- getFileCount (capsa-builder.test.ts:289-301) ----

#[test]
fn get_file_count_should_return_0_when_no_files() {
    // capsa-builder.test.ts:290-293
    assert_eq!(builder().file_count(), 0);
}

#[test]
fn get_file_count_should_return_correct_count_after_adding_files() {
    // capsa-builder.test.ts:295-300
    let builder = builder()
        .add_file(file("file1.txt", "1"))
        .unwrap()
        .add_file(file("file2.txt", "2"))
        .unwrap();
    assert_eq!(builder.file_count(), 2);
}

// ---- expiresAt property (capsa-builder.test.ts:303-335) ----

#[test]
fn expires_at_should_set_and_get_expiration_date_normalized_to_the_minute() {
    // capsa-builder.test.ts:304-313
    let builder = builder()
        .with_expiration("2025-12-31T23:59:30.500Z")
        .unwrap();
    assert_eq!(
        builder.expires_at().as_deref(),
        Some("2025-12-31T23:59:00.000Z")
    );
}

#[test]
fn expires_at_should_accept_string_date() {
    // capsa-builder.test.ts:315-322
    let builder = builder().with_expiration("2025-06-15T10:30:45Z").unwrap();
    assert_eq!(
        builder.expires_at().as_deref(),
        Some("2025-06-15T10:30:00.000Z")
    );
}

#[test]
fn expires_at_should_return_none_when_not_set() {
    // capsa-builder.test.ts:324-327
    assert_eq!(builder().expires_at(), None);
}

// ---- subject, body, structured, metadata properties (capsa-builder.test.ts:337-369) ----

#[test]
fn subject_should_allow_setting_subject() {
    // capsa-builder.test.ts:338-342
    assert_eq!(
        builder().with_subject("Test Subject").subject(),
        Some("Test Subject")
    );
}

#[test]
fn body_should_allow_setting_body() {
    // capsa-builder.test.ts:344-348
    let builder = builder().with_body("This is the body content");
    assert_eq!(builder.body(), Some("This is the body content"));
}

#[test]
fn structured_should_allow_setting_structured_data() {
    // capsa-builder.test.ts:352-356
    let builder = builder()
        .with_structured_field("key", json!("value"))
        .with_structured_field("nested", json!({ "data": 123 }));
    assert_eq!(
        Value::Object(builder.structured().clone()),
        json!({ "key": "value", "nested": { "data": 123 } })
    );
}

#[test]
fn metadata_should_allow_setting_metadata_fields() {
    // capsa-builder.test.ts:360-368
    let mut metadata = CapsaMetadata::new();
    metadata.label = Some("Important Document".to_owned());
    metadata.tags = Some(vec!["urgent".to_owned(), "legal".to_owned()]);
    metadata.notes = Some("Please review".to_owned());
    let builder = builder().with_metadata(metadata);
    assert_eq!(
        builder.metadata().label.as_deref(),
        Some("Important Document")
    );
    assert_eq!(
        builder.metadata().tags.as_deref(),
        Some(["urgent".to_owned(), "legal".to_owned()].as_slice())
    );
}

// ---- build (capsa-builder.test.ts:371-1077) ----

#[test]
fn build_should_build_capsa_with_files() {
    // capsa-builder.test.ts:414-427
    let built = one_file().build(&both_keys()).unwrap();
    let id = built.capsa.package_id.as_str();
    assert!(id.starts_with("capsa_"));
    assert_eq!(id.len(), "capsa_".len() + 22);
    assert_eq!(built.capsa.version, "3.0.0");
    assert_eq!(built.capsa.suite, "CAPSARA-PQ1");
    let commitment = &built.capsa.key_commitment;
    assert_eq!(commitment.len(), 64);
    assert!(
        commitment
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let algorithms: Vec<&str> = built
        .capsa
        .signatures
        .iter()
        .map(|s| s.algorithm.as_str())
        .collect();
    assert_eq!(algorithms, ["ML-DSA-87", "ECDSA-P384-SHA384"]);
    assert_eq!(built.files.len(), 1);
}

#[test]
fn build_should_not_write_the_members_of_the_earlier_capsa_format() {
    // capsa-builder.test.ts:429-440
    let built = one_file().build(&both_keys()).unwrap();
    let upload = serde_json::to_value(&built.capsa).unwrap();
    assert!(upload.get("signature").is_none());
    assert!(upload.get("deliveryPriority").is_none());
    assert!(upload["keychain"].get("algorithm").is_none());
    let members: Vec<&str> = upload["keychain"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(members, ["keys"]);
}

#[test]
fn build_should_write_two_signatures_of_the_exact_lengths_of_the_suite() {
    // capsa-builder.test.ts:442-457
    let built = one_file().build(&both_keys()).unwrap();
    let upload = serde_json::to_value(&built.capsa).unwrap();
    let signatures = upload["signatures"].as_array().unwrap();
    assert_eq!(signatures.len(), 2);
    for (entry, length) in signatures.iter().zip([4627_usize, 96]) {
        let members: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(members, ["algorithm", "signature"]);
        let bytes = base64url_decode(entry["signature"].as_str().unwrap()).unwrap();
        assert_eq!(bytes.len(), length);
    }
}

#[test]
fn build_should_write_a_wrapped_key_a_kem_ciphertext_an_iv_a_salt_and_the_bundle_fingerprint_in_each_entry()
 {
    // capsa-builder.test.ts:459-486
    let built = one_file().build(&both_keys()).unwrap();
    let keys = &built.capsa.keychain.keys;
    assert_eq!(keys[0].party, "party_creator");
    assert_eq!(keys[1].party, "party_recipient");
    for entry in keys {
        assert_eq!(entry.encrypted_key.len(), 64);
        assert_eq!(entry.kem_ciphertext.len(), 2220);
        assert_eq!(entry.iv.len(), 16);
        assert_eq!(entry.salt.len(), 22);
        for text in [
            &entry.encrypted_key,
            &entry.kem_ciphertext,
            &entry.iv,
            &entry.salt,
        ] {
            assert!(base64url_decode(text).is_ok());
        }
    }
    assert_eq!(keys[0].fingerprint, creator().bundle.fingerprint);
    assert_eq!(keys[1].fingerprint, recipient().bundle.fingerprint);
    assert_eq!(keys[0].permissions, [] as [String; 0]);
    assert_eq!(keys[1].permissions, ["read"]);
    // Every entry has its own salt, IV, encapsulation and wrapped key
    assert_ne!(keys[0].salt, keys[1].salt);
    assert_ne!(keys[0].iv, keys[1].iv);
    assert_ne!(keys[0].kem_ciphertext, keys[1].kem_ciphertext);
    assert_ne!(keys[0].encrypted_key, keys[1].encrypted_key);
}

#[test]
fn build_should_return_recipient_key_fingerprints_that_mirror_the_keychain_in_order() {
    // capsa-builder.test.ts:488-503
    let delegate = TestParty::new("party_delegate");
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate
            .party_key()
            .acting_for(vec![PartyId::from("party_recipient")]),
    ];
    let built = one_file().build(&keys).unwrap();
    let listed: Vec<(String, String)> = built
        .recipient_key_fingerprints
        .iter()
        .map(|r| (r.party.to_string(), r.fingerprint.clone()))
        .collect();
    assert_eq!(
        listed,
        [
            (
                "party_creator".to_owned(),
                creator().bundle.fingerprint.clone()
            ),
            (
                "party_recipient".to_owned(),
                recipient().bundle.fingerprint.clone()
            ),
            ("party_delegate".to_owned(), delegate.bundle.fingerprint),
        ]
    );
    let from_keychain: Vec<(String, String)> = built
        .capsa
        .keychain
        .keys
        .iter()
        .map(|e| (e.party.to_string(), e.fingerprint.clone()))
        .collect();
    assert_eq!(listed, from_keychain);
}

#[test]
fn a_delegated_recipient_entry_has_no_key_and_the_delegate_has_one() {
    // A recipient without permissions is delegated; its entry carries no key
    let delegate = TestParty::new("party_delegate");
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate
            .party_key()
            .acting_for(vec![PartyId::from("party_recipient")]),
    ];
    let built = buildable()
        .with_recipient_config(PartyId::from("party_recipient"), Vec::new(), None)
        .add_file(file("a.txt", "a"))
        .unwrap()
        .build(&keys)
        .unwrap();
    let entries = &built.capsa.keychain.keys;
    assert_eq!(entries.len(), 3);
    let delegated = &entries[1];
    assert_eq!(delegated.party, "party_recipient");
    assert_eq!(delegated.encrypted_key, "");
    assert_eq!(delegated.kem_ciphertext, "");
    assert_eq!(delegated.permissions, [] as [String; 0]);
    assert_eq!(delegated.acting_for, None);
    assert_eq!(delegated.fingerprint, recipient().bundle.fingerprint);
    assert_eq!(delegated.iv.len(), 16);
    assert_eq!(delegated.salt.len(), 22);
    let with_key = &entries[2];
    assert_eq!(with_key.party, "party_delegate");
    assert_ne!(with_key.encrypted_key, "");
    assert_ne!(with_key.kem_ciphertext, "");
    assert_eq!(
        with_key.acting_for,
        Some(vec![PartyId::from("party_recipient")])
    );
}

#[test]
fn build_should_encrypt_subject_and_body_when_set() {
    // capsa-builder.test.ts:527-545
    let built = one_file()
        .with_subject("Test Subject")
        .with_body("Test Body")
        .build(&both_keys())
        .unwrap();
    let key = recipient_master_key(&built);
    let capsa = &built.capsa;
    let subject = open_text(
        &key,
        capsa.encrypted_subject.as_deref().unwrap(),
        capsa.subject_iv.as_deref().unwrap(),
        capsa.subject_auth_tag.as_deref().unwrap(),
    );
    assert_eq!(subject, "Test Subject");
    let body = open_text(
        &key,
        capsa.encrypted_body.as_deref().unwrap(),
        capsa.body_iv.as_deref().unwrap(),
        capsa.body_auth_tag.as_deref().unwrap(),
    );
    assert_eq!(body, "Test Body");
    assert_eq!(capsa.subject_iv.as_deref().unwrap().len(), 16);
    assert_eq!(capsa.subject_auth_tag.as_deref().unwrap().len(), 22);
    assert_eq!(capsa.body_iv.as_deref().unwrap().len(), 16);
    assert_eq!(capsa.body_auth_tag.as_deref().unwrap().len(), 22);
    // AES-GCM ciphertext is as long as the plaintext
    let subject_bytes = base64url_decode(capsa.encrypted_subject.as_deref().unwrap()).unwrap();
    assert_eq!(subject_bytes.len(), "Test Subject".len());
}

#[test]
fn build_should_encrypt_structured_data_when_set() {
    // capsa-builder.test.ts:547-558
    let built = one_file()
        .with_structured_field("custom", json!("data"))
        .build(&both_keys())
        .unwrap();
    let key = recipient_master_key(&built);
    let capsa = &built.capsa;
    let plain = open_text(
        &key,
        capsa.encrypted_structured.as_deref().unwrap(),
        capsa.structured_iv.as_deref().unwrap(),
        capsa.structured_auth_tag.as_deref().unwrap(),
    );
    assert_eq!(
        serde_json::from_str::<Value>(&plain).unwrap(),
        json!({ "custom": "data" })
    );
    assert_eq!(capsa.structured_iv.as_deref().unwrap().len(), 16);
    assert_eq!(capsa.structured_auth_tag.as_deref().unwrap().len(), 22);
}

#[test]
fn build_should_omit_an_empty_subject_and_an_empty_body() {
    // capsa-builder.test.ts:560-571: none of the three members of the field exists
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("")
        .with_body("Body only")
        .build(&both_keys())
        .unwrap();
    assert_eq!(built.capsa.encrypted_subject, None);
    assert_eq!(built.capsa.subject_iv, None);
    assert_eq!(built.capsa.subject_auth_tag, None);
    assert!(built.capsa.encrypted_body.is_some());
    let upload = serde_json::to_value(&built.capsa).unwrap();
    for member in ["encryptedSubject", "subjectIV", "subjectAuthTag"] {
        assert!(upload.get(member).is_none(), "{member}");
    }
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("Subject only")
        .with_body("")
        .build(&both_keys())
        .unwrap();
    let upload = serde_json::to_value(&built.capsa).unwrap();
    for member in ["encryptedBody", "bodyIV", "bodyAuthTag"] {
        assert!(upload.get(member).is_none(), "{member}");
    }
    assert!(built.capsa.encrypted_subject.is_some());
}

#[test]
fn build_should_include_metadata_when_set() {
    // capsa-builder.test.ts:440-451
    let mut metadata = CapsaMetadata::new();
    metadata.label = Some("Test Label".to_owned());
    metadata.tags = Some(vec!["tag1".to_owned()]);
    let built = one_file()
        .with_metadata(metadata)
        .build(&both_keys())
        .unwrap();
    let stored = built.capsa.metadata.unwrap();
    assert_eq!(stored.label.as_deref(), Some("Test Label"));
    assert_eq!(stored.tags, Some(vec!["tag1".to_owned()]));
}

#[test]
fn build_should_handle_file_from_path() {
    // capsa-builder.test.ts:453-465
    let path = scratch_file("doc.pdf", b"file from disk");
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_path(&path, Some("doc.pdf"), None))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    assert_eq!(built.files.len(), 1);
    let key = recipient_master_key(&built);
    assert_eq!(open_file(&built, 0, &key), b"file from disk");
}

#[test]
fn build_should_send_the_gzip_when_it_is_smaller_than_the_file() {
    // capsa-builder.test.ts:467-480
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_bytes(vec![b'a'; 2000], "test.txt", None))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    let meta = &built.files[0].metadata;
    assert_eq!(meta.compressed, Some(true));
    assert_eq!(meta.compression_algorithm.as_deref(), Some("gzip"));
    assert_eq!(meta.original_size, Some(2000));
    assert!(meta.size < 2000);
    let key = recipient_master_key(&built);
    assert_eq!(open_file(&built, 0, &key), vec![b'a'; 2000]);
}

#[test]
fn build_should_send_a_random_1_kib_file_plain_with_no_compression_metadata() {
    // capsa-builder.test.ts:482-505 (the shared parity vector)
    let case = parity_vectors()["gzip"]["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "random 1 KiB")
        .unwrap();
    let random = base64_decode(case["data"].as_str().unwrap());
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_bytes(random.clone(), "random.bin", None))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    let meta = &built.files[0].metadata;
    assert_eq!(meta.compressed, None);
    assert_eq!(meta.compression_algorithm, None);
    assert_eq!(meta.original_size, None);
    assert_eq!(built.files[0].data.len(), random.len());
    let key = recipient_master_key(&built);
    assert_eq!(open_file(&built, 0, &key), random);
}

#[test]
fn build_should_not_compress_when_disabled_on_file() {
    // capsa-builder.test.ts:507-519
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_bytes(vec![b'a'; 2000], "test.txt", None).without_compression())
        .unwrap()
        .build(&both_keys())
        .unwrap();
    assert_eq!(built.files[0].metadata.compressed, None);
    assert_eq!(built.files[0].data.len(), 2000);
}

#[test]
fn build_should_set_the_file_hash_to_the_sha256_of_the_encrypted_blob() {
    // capsa-builder.test.ts:653-667
    let built = one_file().build(&both_keys()).unwrap();
    let file = &built.files[0];
    assert_eq!(file.metadata.hash, sha256_hex(&file.data));
    assert_eq!(file.metadata.hash_algorithm, "SHA-256");
    assert_eq!(file.metadata.iv.len(), 16);
    assert_eq!(file.metadata.auth_tag.len(), 22);
    assert_eq!(file.metadata.filename_iv.len(), 16);
    assert_eq!(file.metadata.filename_auth_tag.len(), 22);
}

#[test]
fn build_should_use_provided_mimetype_over_lookup() {
    // capsa-builder.test.ts:521-535
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_bytes(
            bytes("content"),
            "test.txt",
            Some("application/custom"),
        ))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    assert_eq!(built.files[0].metadata.mimetype, "application/custom");
}

#[test]
fn build_should_look_up_mimetype_from_path_when_not_provided() {
    // capsa-builder.test.ts:537-553
    let path = scratch_file("document.pdf", b"pdf content");
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_path(&path, Some("document.pdf"), None))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    assert_eq!(built.files[0].metadata.mimetype, "application/pdf");
}

#[test]
fn build_should_include_delegates_in_keychain() {
    // capsa-builder.test.ts:555-575
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate_key("party_delegate", &["party_recipient"]),
    ];
    let built = one_file().build(&keys).unwrap();
    assert_eq!(built.capsa.keychain.keys.len(), 3);
    let entry = built
        .capsa
        .keychain
        .keys
        .iter()
        .find(|k| k.party == "party_delegate")
        .unwrap();
    assert_eq!(entry.permissions, ["delegate"]);
    assert_eq!(
        entry.acting_for,
        Some(vec![PartyId::from("party_recipient")])
    );
}

#[test]
fn build_should_skip_delegates_not_acting_for_this_capsa_recipients() {
    // capsa-builder.test.ts:577-594
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate_key("party_delegate", &["party_other"]),
    ];
    let built = one_file().build(&keys).unwrap();
    assert_eq!(built.capsa.keychain.keys.len(), 2);
    assert!(
        !built
            .capsa
            .keychain
            .keys
            .iter()
            .any(|k| k.party == "party_delegate")
    );
}

#[test]
fn build_should_set_access_control_expires_at() {
    // capsa-builder.test.ts:596-605
    let built = one_file().build(&both_keys()).unwrap();
    let expires = built.capsa.access_control.expires_at.unwrap();
    assert!(expires.ends_with(":00.000Z"), "{expires}");
}

#[test]
fn build_should_throw_if_total_size_exceeds_limit() {
    // capsa-builder.test.ts:607-623 (a real 200-byte incompressible file against a 100-byte limit)
    let limits = SystemLimits {
        max_total_size: 100,
        ..default_limits()
    };
    let mut random = vec![0u8; 200];
    crate::crypto::random::fill(&mut random).unwrap();
    let error = ready(limits)
        .add_file(FileInput::from_bytes(random, "test.txt", None))
        .unwrap()
        .build(&both_keys())
        .unwrap_err();
    assert!(error.message().contains("exceeds maximum"), "{error}");
}

#[test]
fn build_should_require_an_expiration() {
    // capsa-builder.test.ts:625-634
    let error = build_error(
        builder()
            .add_recipient("party_recipient")
            .unwrap()
            .add_file(file("test.txt", "content"))
            .unwrap()
            .build(&both_keys()),
    );
    assert!(
        error.message().contains("Expiration is required"),
        "{error}"
    );
}

#[test]
fn build_should_name_with_expiration_in_the_error_so_the_fix_is_obvious() {
    // capsa-builder.test.ts:636-643 (Rust keeps the TS method name in the message)
    let error = build_error(
        builder()
            .add_recipient("party_recipient")
            .unwrap()
            .add_file(file("test.txt", "content"))
            .unwrap()
            .build(&both_keys()),
    );
    assert!(error.message().contains("withExpiration()"), "{error}");
}

// ---- build refusals are BUILD_FAILED with a reason (capsa-builder.test.ts:645-809) ----

#[test]
fn refusal_reports_a_missing_expiration_as_expiration_required() {
    // capsa-builder.test.ts:650-656
    let error = build_error(
        builder()
            .add_recipient("party_recipient")
            .unwrap()
            .add_file(file("a.txt", "a"))
            .unwrap()
            .build(&both_keys()),
    );
    assert_build_failed(&error, BuildReason::ExpirationRequired);
}

#[test]
fn refusal_reports_a_missing_recipient_as_no_recipient() {
    // capsa-builder.test.ts:658-662
    let error = build_error(
        buildable()
            .add_file(file("a.txt", "a"))
            .unwrap()
            .build(&both_keys()),
    );
    assert_build_failed(&error, BuildReason::NoRecipient);
}

#[test]
fn refusal_reports_no_files_and_no_message_as_no_content() {
    // capsa-builder.test.ts:664-668; NO_CONTENT is a code of its own
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .build(&both_keys()),
    );
    assert_coded(&error, "NO_CONTENT", None);
}

#[test]
fn refusal_reports_an_empty_file_as_empty_file() {
    // capsa-builder.test.ts:670-674
    let error = build_error(
        buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .add_file(FileInput::from_bytes(Vec::new(), "e.txt", None))
            .unwrap()
            .build(&both_keys()),
    );
    assert_build_failed(&error, BuildReason::EmptyFile);
}

#[test]
fn refusal_reports_a_file_path_that_cannot_be_read_at_build_time_as_file_read_failed() {
    // capsa-builder.test.ts:676-684 (the file exists when added and is gone at build time)
    let path = scratch_file("x.pdf", b"ten bytes!");
    let pending = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_path(&path, Some("x.pdf"), None))
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_build_failed(
        &build_error(pending.build(&both_keys())),
        BuildReason::FileReadFailed,
    );
}

#[test]
fn refusal_reports_the_total_size_limit_as_total_size_exceeded() {
    // capsa-builder.test.ts:686-698
    let limits = SystemLimits {
        max_total_size: 100,
        ..default_limits()
    };
    let mut random = vec![0u8; 200];
    crate::crypto::random::fill(&mut random).unwrap();
    let error = build_error(
        ready(limits)
            .add_file(FileInput::from_bytes(random, "a.txt", None))
            .unwrap()
            .build(&both_keys()),
    );
    assert_build_failed(&error, BuildReason::TotalSizeExceeded);
}

#[test]
fn refusal_reports_metadata_over_the_limits_with_a_specific_reason() {
    // capsa-builder.test.ts:700-714
    type Apply = Box<dyn Fn(&mut CapsaMetadata)>;
    let cases: Vec<(BuildReason, Apply)> = vec![
        (
            BuildReason::MetadataLabelTooLong,
            Box::new(|m| m.label = Some("l".repeat(513))),
        ),
        (
            BuildReason::TooManyTags,
            Box::new(|m| m.tags = Some((0..101).map(|i| format!("t{i}")).collect())),
        ),
        (
            BuildReason::TagTooLong,
            Box::new(|m| m.tags = Some(vec!["t".repeat(101)])),
        ),
        (
            BuildReason::MetadataNotesTooLong,
            Box::new(|m| m.notes = Some("n".repeat(10_241))),
        ),
        (
            BuildReason::TooManyRelatedPackages,
            Box::new(|m| m.related_packages = Some((0..51).map(|i| format!("p{i}")).collect())),
        ),
        (
            BuildReason::RelatedPackageTooLong,
            Box::new(|m| {
                m.related_packages =
                    Some(vec![format!("capsa_{}", "R".repeat(22)), "p".repeat(101)]);
            }),
        ),
    ];
    for (reason, apply) in cases {
        let mut metadata = CapsaMetadata::new();
        apply(&mut metadata);
        let error = build_error(
            buildable()
                .add_recipient("party_recipient")
                .unwrap()
                .add_file(file("a.txt", "a"))
                .unwrap()
                .with_metadata(metadata)
                .build(&both_keys()),
        );
        assert_validation_reason(&error, reason);
    }
}

/// An ISO 8601 UTC time `days` after the pinned clock of the expiration tests.
fn days_after_fixed_now(days: f64) -> String {
    format_iso_ms(FIXED_NOW_MS + (days * DAY_MS) as i64)
}

fn with_capsa_expiry(limits: SystemLimits, capsa_expiry: &str) -> crate::builder::CapsaBuilder {
    builder_with(limits)
        .with_clock_ms(FIXED_NOW_MS)
        .with_expiration(capsa_expiry)
        .unwrap()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(file("a.txt", "a"))
        .unwrap()
}

fn with_file_expiry(
    limits: SystemLimits,
    capsa_expiry: &str,
    file_expiry: &str,
) -> crate::builder::CapsaBuilder {
    builder_with(limits)
        .with_clock_ms(FIXED_NOW_MS)
        .with_expiration(capsa_expiry)
        .unwrap()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(file("a.txt", "a").with_expiration(file_expiry))
        .unwrap()
}

// The TS block pins the clock with fake timers; the Rust builder takes a fixed clock the same
// way (`with_clock_ms`, the Java `setClock` / .NET `Clock` seam), so the minute boundaries are
// exact and the tests never straddle a rollover.

/// 2027-01-15T08:00:30.000Z: thirty seconds into a minute.
const FIXED_NOW_MS: i64 = 1_800_000_030_000;

fn with_capsa_expiry_at(limits: SystemLimits, capsa_expiry: &str) -> crate::builder::CapsaBuilder {
    builder_with(limits)
        .with_clock_ms(FIXED_NOW_MS)
        .with_expiration(capsa_expiry)
        .unwrap()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(file("a.txt", "a"))
        .unwrap()
}

#[test]
fn expiration_window_rejects_a_capsa_expiration_in_the_past_or_at_the_current_minute() {
    // capsa-builder.test.ts:738-743
    assert_eq!(format_iso_ms(FIXED_NOW_MS), "2027-01-15T08:00:30.000Z");
    let yesterday = format_iso_ms(FIXED_NOW_MS - DAY_MS as i64);
    let error = build_error(with_capsa_expiry_at(default_limits(), &yesterday).build(&both_keys()));
    assert_build_failed(&error, BuildReason::ExpirationInPast);
    // 08:00:45 rounds down to 08:00:00, which is not after 08:00:30
    let this_minute = format_iso_ms(floor_to_minute(FIXED_NOW_MS) + 45_000);
    let error =
        build_error(with_capsa_expiry_at(default_limits(), &this_minute).build(&both_keys()));
    assert_build_failed(&error, BuildReason::ExpirationInPast);
}

#[test]
fn expiration_window_accepts_a_capsa_expiring_in_the_next_minute() {
    // capsa-builder.test.ts:745-747
    let next_minute = format_iso_ms(floor_to_minute(FIXED_NOW_MS) + 60_000);
    let built = with_capsa_expiry_at(default_limits(), &next_minute)
        .build(&both_keys())
        .unwrap();
    assert_eq!(
        built.capsa.access_control.expires_at.as_deref(),
        Some("2027-01-15T08:01:00.000Z")
    );
}

#[test]
fn expiration_window_rejects_a_capsa_expiration_more_than_3650_days_ahead_when_limits_give_none() {
    // capsa-builder.test.ts:749-754
    let far = days_after_fixed_now(3651.0);
    let error = build_error(with_capsa_expiry(default_limits(), &far).build(&both_keys()));
    assert_build_failed(&error, BuildReason::ExpirationTooFar);
    assert!(
        error
            .message()
            .contains("more than 3650 days in the future"),
        "{error}"
    );
}

#[test]
fn expiration_window_accepts_a_capsa_expiration_exactly_at_the_limit() {
    // capsa-builder.test.ts:756-758
    let at_limit = days_after_fixed_now(3650.0);
    assert!(
        with_capsa_expiry(default_limits(), &at_limit)
            .build(&both_keys())
            .is_ok()
    );
}

#[test]
fn expiration_window_uses_max_expiration_days_from_limits() {
    // capsa-builder.test.ts:760-766
    let limits = SystemLimits {
        max_expiration_days: 30.0,
        ..default_limits()
    };
    let far = days_after_fixed_now(31.0);
    let error = build_error(with_capsa_expiry(limits, &far).build(&both_keys()));
    assert_build_failed(&error, BuildReason::ExpirationTooFar);
    let near = days_after_fixed_now(29.0);
    assert!(with_capsa_expiry(limits, &near).build(&both_keys()).is_ok());
}

#[test]
fn expiration_window_falls_back_to_3650_days_when_max_expiration_days_is_unusable() {
    // capsa-builder.test.ts:768-774 (it.each 0, -5, NaN)
    for value in [0.0, -5.0, f64::NAN] {
        let limits = SystemLimits {
            max_expiration_days: value,
            ..default_limits()
        };
        let within = days_after_fixed_now(3000.0);
        assert!(
            with_capsa_expiry(limits, &within)
                .build(&both_keys())
                .is_ok(),
            "{value}"
        );
        let beyond = days_after_fixed_now(3651.0);
        let error = build_error(with_capsa_expiry(limits, &beyond).build(&both_keys()));
        assert_build_failed(&error, BuildReason::ExpirationTooFar);
    }
}

#[test]
fn expiration_window_rejects_a_file_expiration_in_the_past() {
    // capsa-builder.test.ts:776-779; INVALID_FILE_EXPIRATION is the server's code for it too
    let error = build_error(
        with_file_expiry(
            default_limits(),
            &days_after_fixed_now(10.0),
            "2026-01-01T00:00:00Z",
        )
        .build(&both_keys()),
    );
    assert_coded(&error, "INVALID_FILE_EXPIRATION", None);
}

#[test]
fn expiration_window_rejects_a_file_expiration_beyond_the_limit_before_the_outlives_capsa_check() {
    // capsa-builder.test.ts:781-786
    let limits = SystemLimits {
        max_expiration_days: 30.0,
        ..default_limits()
    };
    let error = build_error(
        with_file_expiry(
            limits,
            &days_after_fixed_now(10.0),
            &days_after_fixed_now(40.0),
        )
        .build(&both_keys()),
    );
    assert_coded(
        &error,
        "INVALID_FILE_EXPIRATION",
        Some(BuildReason::FileExpirationTooFar),
    );
}

#[test]
fn expiration_window_rejects_an_invalid_file_expiration_date_at_add_file() {
    // capsa-builder.test.ts:788-791; a date format error is VALIDATION_ERROR, never a build reason
    let error = ready(default_limits())
        .add_file(file("a.txt", "a").with_expiration("not a date"))
        .unwrap_err();
    assert_validation(&error);
}

#[test]
fn expiration_window_accepts_a_valid_file_expiration_rounded_to_the_minute() {
    // capsa-builder.test.ts:793-801 (the caller's value cannot be mutated in Rust)
    let ms = FIXED_NOW_MS + (5.0 * DAY_MS) as i64 + 45_000;
    let at = UNIX_EPOCH + Duration::from_millis(u64::try_from(ms).unwrap());
    let built = builder()
        .with_clock_ms(FIXED_NOW_MS)
        .with_expiration(format_iso_ms(FIXED_NOW_MS + (10.0 * DAY_MS) as i64))
        .unwrap()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(file("a.txt", "a").with_expiration(ExpiresAt::At(at)))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    let expires = built.files[0].metadata.expires_at.clone().unwrap();
    assert!(expires.ends_with(":00.000Z"), "{expires}");
}

#[test]
fn refusal_keeps_recipient_key_not_found_as_its_own_code() {
    // capsa-builder.test.ts:804-808
    let error = build_error(one_file().build(&[creator_key()]));
    assert_eq!(error.code(), "RECIPIENT_KEY_NOT_FOUND");
    assert_eq!(
        error.details(),
        Some(&json!({ "partyId": "party_recipient" }))
    );
}

// ---- the order of the build checks ----

#[test]
fn order_no_recipient_comes_before_no_content_and_the_expiration() {
    // The order is NO_RECIPIENT, NO_CONTENT, expiration, RECIPIENT_KEY_NOT_FOUND
    let error = build_error(builder().build(&both_keys()));
    assert_build_failed(&error, BuildReason::NoRecipient);
}

#[test]
fn order_no_content_comes_before_the_expiration() {
    let error = build_error(
        builder()
            .add_recipient("party_recipient")
            .unwrap()
            .build(&both_keys()),
    );
    assert_coded(&error, "NO_CONTENT", None);
}

#[test]
fn order_the_expiration_comes_before_recipient_key_not_found() {
    let error = build_error(
        builder()
            .with_expiration(in_days(-1.0))
            .unwrap()
            .add_recipient("party_recipient")
            .unwrap()
            .add_file(file("a.txt", "a"))
            .unwrap()
            .build(&[creator_key()]),
    );
    assert_build_failed(&error, BuildReason::ExpirationInPast);
}

// ---- DUPLICATE_IV (capsa-builder.test.ts:844-872) ----

#[test]
fn a_repeated_iv_is_duplicate_iv_and_returns_no_capsa() {
    // capsa-builder.test.ts:844-852
    let error = build_error(
        buildable()
            .with_iv_allocator(|| [7u8; 12])
            .add_recipient("party_recipient")
            .unwrap()
            .with_subject("subject")
            .add_file(file("a.txt", "a"))
            .unwrap()
            .build(&both_keys()),
    );
    assert_build_failed(&error, BuildReason::DuplicateIv);
}

#[test]
fn an_allocator_that_never_repeats_an_iv_builds() {
    // capsa-builder.test.ts:854-872
    let counter = Arc::new(AtomicU32::new(0));
    let drawn = Arc::clone(&counter);
    let built = buildable()
        .with_iv_allocator(move || {
            let n = drawn.fetch_add(1, Ordering::SeqCst) + 1;
            let mut iv = [0u8; 12];
            iv[8..].copy_from_slice(&n.to_be_bytes());
            iv
        })
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("subject")
        .add_file(file("a.txt", "a"))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    // File content, file name, subject and two keychain entries
    assert_eq!(counter.load(Ordering::SeqCst), 5);
    let mut first = [0u8; 12];
    first[11] = 1;
    assert_eq!(built.capsa.files[0].iv, base64url_encode(&first));
}

// ---- a built capsa opens with the receiver (capsa-builder.test.ts:1148-1212) ----

fn full_capsa(keys: &[PartyKey]) -> BuiltCapsa {
    one_file()
        .with_subject("Test subject")
        .with_body("Test body")
        .with_structured_field("claimId", json!("CLM-1"))
        .add_file(FileInput::from_bytes(vec![b'a'; 600], "notes.txt", None))
        .unwrap()
        .add_file(FileInput::from_bytes(bytes("raw bytes"), "raw.bin", None).without_compression())
        .unwrap()
        .build(keys)
        .unwrap()
}

#[test]
fn a_built_capsa_is_opened_by_the_recipient() {
    // capsa-builder.test.ts:1154-1167
    let built = full_capsa(&both_keys());
    let opened = open_as(&built, recipient()).unwrap();
    assert_eq!(opened.id, built.capsa.package_id);
    assert_eq!(opened.subject.as_deref(), Some("Test subject"));
    assert_eq!(opened.body.as_deref(), Some("Test body"));
    assert_eq!(
        Value::Object(opened.structured.clone().unwrap()),
        json!({ "claimId": "CLM-1" })
    );
    assert_eq!(opened.creator_key_fingerprint, creator().bundle.fingerprint);
    let ids: Vec<&str> = opened.files.iter().map(|f| f.file_id.as_str()).collect();
    let built_ids: Vec<&str> = built
        .capsa
        .files
        .iter()
        .map(|f| f.file_id.as_str())
        .collect();
    assert_eq!(ids, built_ids);
    assert_eq!(opened.files.len(), 3);
}

#[test]
fn a_built_capsa_is_opened_by_the_creator() {
    // capsa-builder.test.ts:1169-1179
    let built = full_capsa(&both_keys());
    let opened = open_as(&built, creator()).unwrap();
    assert_eq!(opened.subject.as_deref(), Some("Test subject"));
    assert_eq!(opened.body.as_deref(), Some("Test body"));
    assert_eq!(opened.creator_key_fingerprint, creator().bundle.fingerprint);
}

#[test]
fn a_built_capsa_is_opened_by_a_delegate_of_the_recipient() {
    // capsa-builder.test.ts:1181-1193
    let delegate = TestParty::new("party_delegate");
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate
            .party_key()
            .acting_for(vec![PartyId::from("party_recipient")]),
    ];
    let built = full_capsa(&keys);
    let opened = open_as(&built, &delegate).unwrap();
    assert_eq!(opened.subject.as_deref(), Some("Test subject"));
    assert_eq!(opened.keychain.keys.len(), 1);
    let entry = &opened.keychain.keys[0];
    assert_eq!(entry.party, "party_delegate");
    assert_eq!(entry.permissions, ["delegate"]);
    assert_eq!(
        entry.acting_for,
        Some(vec![PartyId::from("party_recipient")])
    );
}

#[test]
fn a_built_capsa_gives_the_recipient_and_the_creator_the_same_master_key() {
    // capsa-builder.test.ts:1195-1203
    let built = full_capsa(&both_keys());
    let as_recipient = open_as(&built, recipient()).unwrap();
    let as_creator = open_as(&built, creator()).unwrap();
    assert_eq!(
        as_recipient.master_key().unwrap().as_bytes(),
        as_creator.master_key().unwrap().as_bytes()
    );
    assert_eq!(as_recipient.master_key().unwrap().as_bytes().len(), 32);
}

#[test]
fn a_self_send_is_opened_with_the_creator_bundle() {
    // capsa-builder.test.ts:1205-1211
    let built = buildable()
        .add_recipient("party_creator")
        .unwrap()
        .with_subject("Test subject")
        .build(&both_keys())
        .unwrap();
    let parties: Vec<&str> = built
        .capsa
        .keychain
        .keys
        .iter()
        .map(|k| k.party.as_str())
        .collect();
    assert_eq!(parties, ["party_creator"]);
    let opened = open_as(&built, creator()).unwrap();
    assert_eq!(opened.subject.as_deref(), Some("Test subject"));
}

#[test]
fn build_should_include_file_level_expiration_when_set() {
    // capsa-builder.test.ts:811-825 (a relative date keeps the case valid as time passes)
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(file("temp.txt", "content").with_expiration(in_days(100.0)))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    let expires = built.files[0].metadata.expires_at.clone().unwrap();
    assert!(expires.ends_with(":00.000Z"), "{expires}");
}

#[test]
fn build_should_sign_with_the_creator_key_bundle_both_signatures_verify_against_it() {
    // capsa-builder.test.ts:1230-1242
    let built = one_file().build(&both_keys()).unwrap();
    let opened = open_as(&built, recipient()).unwrap();
    assert_eq!(opened.creator_key_fingerprint, creator().bundle.fingerprint);
    // Another bundle's signing keys are not the ones that signed
    let response = response_capsa(
        &built,
        &creator().id,
        &recipient().bundle.public,
        Some(&recipient().id),
    );
    let error = decrypt_capsa(
        &response,
        built.capsa.package_id.as_str(),
        &ring_of(recipient()),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap_err();
    assert_eq!(error.code(), "SIGNATURE_VERIFICATION_FAILED");
}

#[test]
fn build_should_skip_unrelated_party_keys() {
    // capsa-builder.test.ts:844-860
    let keys = vec![creator_key(), recipient_key(), key_of("party_unrelated")];
    let built = one_file().build(&keys).unwrap();
    assert_eq!(built.capsa.keychain.keys.len(), 2);
    assert!(
        !built
            .capsa
            .keychain
            .keys
            .iter()
            .any(|k| k.party == "party_unrelated")
    );
}

#[test]
fn build_should_give_the_recipient_read_permission() {
    // capsa-builder.test.ts:862-873
    let built = one_file().build(&both_keys()).unwrap();
    let entry = built
        .capsa
        .keychain
        .keys
        .iter()
        .find(|k| k.party == "party_recipient")
        .unwrap();
    assert_eq!(entry.permissions, ["read"]);
}

// ---- one principal per capsa (capsa-builder.test.ts:875-1063) ----

#[test]
fn principal_should_reject_build_with_no_recipient_before_encrypting_anything() {
    // capsa-builder.test.ts:883-891
    let error = build_error(
        buildable()
            .add_file(file("test.txt", "content"))
            .unwrap()
            .build(&both_keys()),
    );
    assert_eq!(
        error.message(),
        "Capsa has no recipient. Call addRecipient() with the party this capsa is sent to."
    );
}

fn party_names(built: &crate::builder::BuiltCapsa) -> Vec<String> {
    let mut names: Vec<String> = built
        .capsa
        .keychain
        .keys
        .iter()
        .map(|k| k.party.to_string())
        .collect();
    names.sort();
    names
}

#[test]
fn principal_should_scope_a_delegate_to_the_principal_even_when_it_acts_for_other_parties() {
    // capsa-builder.test.ts:893-911
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate_key("party_shared_delegate", &["party_other", "party_recipient"]),
        delegate_key("party_other_delegate", &["party_other"]),
        delegate_key("party_creator_delegate", &["party_creator"]),
    ];
    let built = one_file().build(&keys).unwrap();
    assert_eq!(
        party_names(&built),
        ["party_creator", "party_recipient", "party_shared_delegate"]
    );
    let shared = built
        .capsa
        .keychain
        .keys
        .iter()
        .find(|k| k.party == "party_shared_delegate")
        .unwrap();
    assert_eq!(
        shared.acting_for,
        Some(vec![PartyId::from("party_recipient")])
    );
}

#[test]
fn principal_should_treat_the_principal_as_the_principal_even_if_it_is_a_delegate_of_another_party()
{
    // capsa-builder.test.ts:913-927
    let mut recipient = recipient_key();
    recipient.is_delegate = Some(crate::types::IsDelegate::ActingFor(vec![PartyId::from(
        "party_other",
    )]));
    let built = one_file().build(&[creator_key(), recipient]).unwrap();
    let entry = built
        .capsa
        .keychain
        .keys
        .iter()
        .find(|k| k.party == "party_recipient")
        .unwrap();
    assert_eq!(entry.permissions, ["read"]);
    assert_eq!(entry.acting_for, None);
    assert_ne!(entry.encrypted_key, "");
}

#[test]
fn principal_should_build_a_valid_keychain_for_a_principal_and_its_delegates() {
    // capsa-builder.test.ts:929-957
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate_key("party_ams", &["party_recipient"]),
        delegate_key("party_rater", &["party_recipient"]),
    ];
    let built = one_file().build(&keys).unwrap();
    let entries = &built.capsa.keychain.keys;
    assert_eq!(entries.len(), 4);
    let distinct: std::collections::HashSet<_> = entries.iter().map(|k| k.party.clone()).collect();
    assert_eq!(distinct.len(), entries.len());
    let principal = entries
        .iter()
        .find(|k| k.party == "party_recipient")
        .unwrap();
    assert_ne!(principal.encrypted_key, "");
    assert_eq!(principal.acting_for, None);
    let mut delegates: Vec<String> = entries
        .iter()
        .filter(|k| k.acting_for.is_some())
        .map(|k| k.party.to_string())
        .collect();
    delegates.sort();
    assert_eq!(delegates, ["party_ams", "party_rater"]);
    for entry in entries.iter().filter(|k| k.acting_for.is_some()) {
        assert_eq!(entry.permissions, ["delegate"]);
        assert_eq!(
            entry.acting_for,
            Some(vec![PartyId::from("party_recipient")])
        );
        assert_ne!(entry.encrypted_key, "");
    }
}

fn summarize(built: &crate::builder::BuiltCapsa) -> Vec<(String, Option<Vec<String>>)> {
    let mut rows: Vec<(String, Option<Vec<String>>)> = built
        .capsa
        .keychain
        .keys
        .iter()
        .map(|k| {
            (
                k.party.to_string(),
                k.acting_for
                    .as_ref()
                    .map(|list| list.iter().map(ToString::to_string).collect()),
            )
        })
        .collect();
    rows.sort();
    rows
}

#[test]
fn principal_should_keep_each_capsa_to_its_own_principal_when_builders_share_party_keys_in_a_batch()
{
    // capsa-builder.test.ts:959-996
    let shared = vec![
        creator_key(),
        recipient_key(),
        key_of("party_vendor"),
        delegate_key("party_ams", &["party_recipient"]),
        delegate_key("party_vendor_system", &["party_vendor"]),
        delegate_key("party_shared", &["party_recipient", "party_vendor"]),
    ];
    let to_agent = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(file("a.txt", "a"))
        .unwrap();
    let to_vendor = buildable()
        .add_recipient("party_vendor")
        .unwrap()
        .add_file(file("v.txt", "v"))
        .unwrap();
    let agent = to_agent.build(&shared).unwrap();
    let vendor = to_vendor.build(&shared).unwrap();

    let some = |names: &[&str]| Some(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>());
    assert_eq!(
        summarize(&agent),
        [
            ("party_ams".to_owned(), some(&["party_recipient"])),
            ("party_creator".to_owned(), None),
            ("party_recipient".to_owned(), None),
            ("party_shared".to_owned(), some(&["party_recipient"])),
        ]
    );
    assert_eq!(
        summarize(&vendor),
        [
            ("party_creator".to_owned(), None),
            ("party_shared".to_owned(), some(&["party_vendor"])),
            ("party_vendor".to_owned(), None),
            ("party_vendor_system".to_owned(), some(&["party_vendor"])),
        ]
    );
}

#[test]
fn principal_should_build_a_self_send_with_the_creator_as_principal_and_its_delegates() {
    // capsa-builder.test.ts:998-1021
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate_key("party_creator_ams", &["party_creator"]),
        delegate_key("party_recipient_ams", &["party_recipient"]),
    ];
    let built = buildable()
        .add_recipient("party_creator")
        .unwrap()
        .add_file(file("test.txt", "content"))
        .unwrap()
        .build(&keys)
        .unwrap();
    assert_eq!(party_names(&built), ["party_creator", "party_creator_ams"]);
    let creator = built
        .capsa
        .keychain
        .keys
        .iter()
        .find(|k| k.party == "party_creator")
        .unwrap();
    assert_ne!(creator.encrypted_key, "");
    assert_eq!(creator.acting_for, None);
    let ams = built
        .capsa
        .keychain
        .keys
        .iter()
        .find(|k| k.party == "party_creator_ams")
        .unwrap();
    assert_eq!(ams.permissions, ["delegate"]);
    assert_eq!(ams.acting_for, Some(vec![PartyId::from("party_creator")]));
    assert_ne!(ams.encrypted_key, "");
}

#[test]
fn principal_should_build_a_self_send_with_only_the_creator_when_it_has_no_delegates() {
    // capsa-builder.test.ts:1023-1035
    let built = buildable()
        .add_recipient("party_creator")
        .unwrap()
        .add_file(file("test.txt", "content"))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    let keys = &built.capsa.keychain.keys;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].party, "party_creator");
    assert_ne!(keys[0].encrypted_key, "");
    assert_eq!(keys[0].acting_for, None);
}

#[test]
fn principal_should_allow_the_creator_to_be_a_delegate_of_the_principal() {
    // capsa-builder.test.ts:1037-1050
    let mut creator = creator_key();
    creator.is_delegate = Some(crate::types::IsDelegate::ActingFor(vec![PartyId::from(
        "party_recipient",
    )]));
    let built = one_file().build(&[creator, recipient_key()]).unwrap();
    let entry = built
        .capsa
        .keychain
        .keys
        .iter()
        .find(|k| k.party == "party_creator")
        .unwrap();
    assert_eq!(entry.permissions, ["delegate"]);
    assert_eq!(
        entry.acting_for,
        Some(vec![PartyId::from("party_recipient")])
    );
}

#[test]
fn principal_should_reject_a_keychain_over_the_server_limit() {
    // capsa-builder.test.ts:1052-1062
    let mut keys = both_keys();
    for index in 0..99 {
        keys.push(delegate_key(
            &format!("party_d{index}"),
            &["party_recipient"],
        ));
    }
    let error = build_error(one_file().build(&keys));
    assert_build_failed(&error, BuildReason::TooManyKeychainEntries);
    let message = error.message();
    assert!(message.contains("Keychain has 101 entries"), "{message}");
    assert!(message.contains("limit of 100"), "{message}");
}

/// The keychain as (party, permissions, actingFor), in keychain order.
fn keychain_rows(built: &BuiltCapsa) -> Vec<(String, Vec<String>, Option<Vec<String>>)> {
    built
        .capsa
        .keychain
        .keys
        .iter()
        .map(|k| {
            (
                k.party.to_string(),
                k.permissions.clone(),
                k.acting_for
                    .as_ref()
                    .map(|list| list.iter().map(ToString::to_string).collect()),
            )
        })
        .collect()
}

fn row(
    party: &str,
    permissions: &[&str],
    acting_for: Option<&[&str]>,
) -> (String, Vec<String>, Option<Vec<String>>) {
    (
        party.to_owned(),
        permissions.iter().map(|p| (*p).to_owned()).collect(),
        acting_for.map(|list| list.iter().map(|p| (*p).to_owned()).collect()),
    )
}

fn to_recipients(recipients: &[&str]) -> CapsaBuilder {
    buildable()
        .add_recipients(recipients.iter().copied())
        .unwrap()
        .add_file(file("claim.txt", "claim"))
        .unwrap()
}

#[test]
fn recipients_should_give_one_capsa_several_recipients_with_one_entry_for_a_shared_delegate() {
    let keys = vec![
        creator_key(),
        recipient_key(),
        key_of("party_vendor"),
        delegate_key("party_ams", &["party_recipient"]),
        delegate_key("party_shared", &["party_vendor", "party_recipient"]),
        delegate_key("party_unrelated", &["party_other"]),
    ];
    let built = to_recipients(&["party_recipient", "party_vendor"])
        .build(&keys)
        .unwrap();
    assert_eq!(
        keychain_rows(&built),
        [
            row("party_creator", &[], None),
            row("party_recipient", &["read"], None),
            row("party_vendor", &["read"], None),
            row("party_ams", &["delegate"], Some(&["party_recipient"])),
            // In the order the recipients were added, not the order of the record
            row(
                "party_shared",
                &["delegate"],
                Some(&["party_recipient", "party_vendor"])
            ),
        ]
    );
}

#[test]
fn recipients_should_write_a_recipient_that_is_also_anothers_delegate_as_a_recipient() {
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate_key("party_ams", &["party_recipient"]),
    ];
    let built = to_recipients(&["party_recipient", "party_ams"])
        .build(&keys)
        .unwrap();
    let entry = built
        .capsa
        .keychain
        .keys
        .iter()
        .find(|k| k.party == "party_ams")
        .unwrap();
    assert_eq!(entry.permissions, ["read"]);
    assert_eq!(entry.acting_for, None);
    assert_ne!(entry.encrypted_key, "");
}

#[test]
fn recipients_should_give_the_creator_among_several_recipients_its_own_entry_without_its_delegates()
{
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate_key("party_creator_ams", &["party_creator"]),
    ];
    let built = to_recipients(&["party_creator", "party_recipient"])
        .build(&keys)
        .unwrap();
    assert_eq!(
        keychain_rows(&built),
        [
            row("party_creator", &[], None),
            row("party_recipient", &["read"], None)
        ]
    );
}

#[test]
fn recipients_should_make_the_creator_a_delegate_of_every_recipient_it_is_registered_for() {
    let mut creator = creator_key();
    creator.is_delegate = Some(crate::types::IsDelegate::ActingFor(vec![
        PartyId::from("party_recipient"),
        PartyId::from("party_vendor"),
    ]));
    let keys = vec![creator, recipient_key(), key_of("party_vendor")];
    let built = to_recipients(&["party_vendor", "party_recipient"])
        .build(&keys)
        .unwrap();
    assert_eq!(
        keychain_rows(&built),
        [
            row(
                "party_creator",
                &["delegate"],
                Some(&["party_vendor", "party_recipient"])
            ),
            row("party_recipient", &["read"], None),
            row("party_vendor", &["read"], None),
        ]
    );
}

#[test]
fn recipients_should_refuse_a_build_when_a_later_recipient_has_no_record() {
    let error =
        build_error(to_recipients(&["party_recipient", "party_missing"]).build(&both_keys()));
    assert_eq!(error.code(), "RECIPIENT_KEY_NOT_FOUND");
    assert_eq!(
        error.details(),
        Some(&json!({ "partyId": "party_missing" }))
    );
}

#[test]
fn recipients_should_name_the_first_recipient_without_a_record() {
    let error =
        build_error(to_recipients(&["party_b", "party_recipient", "party_a"]).build(&both_keys()));
    assert_eq!(error.details(), Some(&json!({ "partyId": "party_b" })));
}

#[test]
fn recipients_should_refuse_without_creator_access_when_the_creator_is_one_of_several() {
    let error = build_error(
        to_recipients(&["party_creator", "party_recipient"])
            .without_creator_access()
            .build(&both_keys()),
    );
    assert_validation_reason(&error, BuildReason::CreatorIsRecipient);
}

#[test]
fn recipients_should_count_the_keychain_limit_over_creator_recipients_and_delegates() {
    let mut keys = both_keys();
    keys.push(key_of("party_vendor"));
    for index in 0..98 {
        keys.push(delegate_key(
            &format!("party_d{index}"),
            &["party_recipient", "party_vendor"],
        ));
    }
    let error = build_error(to_recipients(&["party_recipient", "party_vendor"]).build(&keys));
    assert_build_failed(&error, BuildReason::TooManyKeychainEntries);
    assert!(
        error
            .message()
            .contains("(creator, recipients and delegates)"),
        "{error}"
    );
}

#[test]
fn build_should_handle_file_read_error_from_path_during_build() {
    // capsa-builder.test.ts:1065-1076
    let path = scratch_file("missing.txt", b"data");
    let pending = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_path(&path, Some("missing.txt"), None))
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    let error = build_error(pending.build(&both_keys()));
    assert_eq!(error.code(), "BUILD_FAILED");
    assert!(error.message().contains("Cannot read file"), "{error}");
}

// ---- Content checks the mocks hid ----

#[test]
fn build_encrypts_each_file_name_and_every_party_gets_the_same_master_key() {
    // capsa-builder.test.ts:400-411 and 929-957 proven with the real primitives
    let ams = TestParty::new("party_ams");
    let keys = vec![
        creator_key(),
        recipient_key(),
        ams.party_key()
            .acting_for(vec![PartyId::from("party_recipient")]),
    ];
    let built = one_file().build(&keys).unwrap();
    let for_creator = master_key_for(&built, creator(), creator());
    let for_recipient = master_key_for(&built, creator(), recipient());
    let for_delegate = master_key_for(&built, creator(), &ams);
    assert_eq!(for_creator.as_bytes(), for_recipient.as_bytes());
    assert_eq!(for_creator.as_bytes(), for_delegate.as_bytes());
    assert_eq!(open_name(&built, 0, &for_recipient), "test.txt");
    assert_eq!(open_file(&built, 0, &for_recipient), b"content");
}

// ---- parity vectors: wire ----

#[test]
fn wire_vector_pins_the_upload_expiration_text() {
    // parity-vectors.json `wire.expiration`: the instant `2035-01-01T00:00:00Z` is written as
    // `2035-01-01T00:00:00.000Z` in the upload JSON, the TS form
    let wire = &parity_vectors()["wire"]["expiration"];
    let built = builder()
        .with_expiration(wire["instant"].as_str().unwrap())
        .unwrap()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(file("a.txt", "content"))
        .unwrap()
        .build(&both_keys())
        .unwrap();
    let upload = serde_json::to_value(&built.capsa).unwrap();
    assert_eq!(
        upload["accessControl"]["expiresAt"].as_str().unwrap(),
        wire["uploadText"].as_str().unwrap()
    );
}

#[test]
fn wire_vector_pins_the_keys_allowed_on_a_keychain_entry() {
    // parity-vectors.json `wire.keychainEntryKeys`: no key outside the list, and every key of
    // the list appears across the creator, the principal and a delegate
    let allowed: Vec<&str> = parity_vectors()["wire"]["keychainEntryKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap())
        .collect();
    let keys = vec![
        creator_key(),
        recipient_key(),
        delegate_key("party_ams", &["party_recipient"]),
    ];
    let built = one_file().build(&keys).unwrap();
    let upload = serde_json::to_value(&built.capsa).unwrap();
    let entries = upload["keychain"]["keys"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        for key in entry.as_object().unwrap().keys() {
            assert!(
                allowed.contains(&key.as_str()),
                "unexpected keychain key {key}"
            );
            seen.insert(key.clone());
        }
    }
    for key in &allowed {
        assert!(seen.contains(*key), "{key} never written");
    }
    // the TS entry key order is preserved
    let order: Vec<&str> = entries[2]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(order, allowed);
}
