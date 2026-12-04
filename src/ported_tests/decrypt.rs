//! Ports of `typescript/tests/unit/internal/decryptor/capsa-decryptor.test.ts`.
//!
//! Every capsa here is a real one: built and signed by the SDK's builder, then put in the shape
//! the server returns (`response_capsa`). A refusal is reached by editing that response. Where a
//! test needs the edited capsa to still verify, it is signed again with the SDK's own signing
//! functions.

use std::sync::OnceLock;

use capsara_crypto::aead as primitive_aead;
use capsara_crypto::encoding::{base64url_decode, base64url_encode};
use serde_json::{Value, json};

use super::support::{
    TestParty, buildable, creator, creator_key, recipient, recipient_key, response_capsa, ring_of,
};
use crate::builder::{BuiltCapsa, FileInput};
use crate::crypto::keyring::PrivateKeyRing;
use crate::crypto::random::generate_iv;
use crate::crypto::suite::bundle::public_bundle_json;
use crate::crypto::suite::digest::{CanonicalContext, canonical_string};
use crate::crypto::suite::sign::sign_canonical_string;
use crate::crypto::suite::{SuiteCode, validation_message};
use crate::decrypt::{
    DEFAULT_MAX_DECOMPRESSED_SIZE, DecryptedCapsa, KeychainSource, VerifiedFile, decrypt_capsa,
    decrypt_capsa_stateless, decrypt_file_blob, decrypt_filename, parse_capsa_body,
};
use crate::error::Error;
use crate::ids::PartyId;
use crate::secrets::MasterKey;

const OTHER_CAPSA_ID: &str = "capsa_XXXXXXXXXXXXXXXXXXXXXX";
const RAW: &[u8] = b"raw file bytes, sent without compression";

type Edit = Box<dyn Fn(&mut Value)>;

/// Creator to recipient with one delegate, a subject, a body, structured data and two files.
struct Fixture {
    delegate: TestParty,
    /// A valid key bundle that no capsa here was built for.
    other: TestParty,
    built: BuiltCapsa,
    id: String,
}

fn fx() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let delegate = TestParty::new("party_delegate");
        let other = TestParty::new("party_other");
        let keys = vec![
            creator_key(),
            recipient_key(),
            delegate
                .party_key()
                .acting_for(vec![PartyId::from("party_recipient")]),
        ];
        let structured =
            json!({ "claimId": "CLM-1", "nested": { "amount": 12.5, "tags": ["a", "b"] } });
        let built = buildable()
            .add_recipient("party_recipient")
            .unwrap()
            .with_subject("Test subject")
            .with_body("Test body")
            .with_structured(structured.as_object().unwrap().clone())
            .add_file(FileInput::from_bytes(
                vec![b'a'; 600],
                "notes.txt",
                Some("text/plain"),
            ))
            .unwrap()
            .add_file(
                FileInput::from_bytes(RAW.to_vec(), "raw.bin", Some("application/octet-stream"))
                    .without_compression(),
            )
            .unwrap()
            .build(&keys)
            .unwrap();
        let id = built.capsa.package_id.as_str().to_owned();
        Fixture {
            delegate,
            other,
            built,
            id,
        }
    })
}

fn structured() -> Value {
    json!({ "claimId": "CLM-1", "nested": { "amount": 12.5, "tags": ["a", "b"] } })
}

/// The response the server gives `party`: its own entry, every digest.
fn response_for(party: &TestParty) -> Value {
    response_capsa(
        &fx().built,
        &creator().id,
        &creator().bundle.public,
        Some(&party.id),
    )
}

/// The response that holds the complete keychain.
fn complete_response() -> Value {
    response_capsa(&fx().built, &creator().id, &creator().bundle.public, None)
}

/// The recipient's response after `change`.
fn edited(change: impl FnOnce(&mut Value)) -> Value {
    let mut value = response_for(recipient());
    change(&mut value);
    value
}

fn edited_for(party: &TestParty, change: impl FnOnce(&mut Value)) -> Value {
    let mut value = response_for(party);
    change(&mut value);
    value
}

fn ring_with(current: &TestParty, previous: &[&TestParty]) -> PrivateKeyRing {
    let mut ring = PrivateKeyRing::new();
    ring.set_current(&current.bundle.private_text).unwrap();
    for party in previous {
        ring.add_previous(&party.bundle.private_text).unwrap();
    }
    ring
}

/// Decrypts as `party` with that party's own bundle.
fn run_as(value: &Value, party: &TestParty) -> crate::error::Result<DecryptedCapsa> {
    decrypt_capsa(
        value,
        &fx().id,
        &ring_of(party),
        Some(&party.id),
        KeychainSource::Fetched,
    )
}

fn open(value: &Value) -> DecryptedCapsa {
    run_as(value, recipient()).unwrap()
}

fn refusal(value: &Value) -> Error {
    run_as(value, recipient()).unwrap_err()
}

fn refusal_for(value: &Value, party: &TestParty) -> Error {
    run_as(value, party).unwrap_err()
}

/// One code, status 0, the capsa id in `details` (and, for `PRIVATE_KEY_NOT_AVAILABLE`, the
/// fingerprint), and the message of the code.
fn expect_refusal(error: &Error, code: SuiteCode) {
    expect_refusal_of(error, code, &fx().id);
}

fn expect_refusal_of(error: &Error, code: SuiteCode, id: &str) {
    assert_eq!(error.code(), code.as_str(), "{error}");
    assert_eq!(error.status_code(), 0);
    if code == SuiteCode::PrivateKeyNotAvailable {
        // The error also names the caller's entry fingerprint, so the application can tell
        // which key to supply: 64 lowercase hex characters, and nothing else besides the id.
        // (With several entries and no caller party there is no entry to name.)
        let details = error.details().and_then(Value::as_object).unwrap();
        assert_eq!(details["capsaId"], json!(id));
        match details.get("fingerprint") {
            None => assert_eq!(details.len(), 1, "{error}"),
            Some(fingerprint) => {
                assert_eq!(details.len(), 2, "{error}");
                let fingerprint = fingerprint.as_str().unwrap();
                assert_eq!(fingerprint.len(), 64);
                assert!(
                    fingerprint
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                );
            }
        }
    } else {
        assert_eq!(error.details(), Some(&json!({ "capsaId": id })));
    }
    assert_eq!(error.message(), code.message());
}

fn expect_validation(error: &Error, message: &str) {
    assert_eq!(error.code(), "VALIDATION_ERROR", "{error}");
    assert_eq!(error.status_code(), 0);
    assert_eq!(error.details(), Some(&json!({ "capsaId": fx().id })));
    assert_eq!(error.message(), message);
}

fn malformed(what: &str) -> String {
    format!("Invalid capsa: {what}.")
}

/// Another valid base64url value of the same length: the first byte is changed.
fn other_value(text: &str) -> String {
    let mut bytes = base64url_decode(text).unwrap();
    bytes[0] ^= 0x01;
    base64url_encode(&bytes)
}

fn bytes_of(length: usize, byte: u8) -> String {
    base64url_encode(&vec![byte; length])
}

fn text_of(value: &Value) -> String {
    value.as_str().unwrap().to_owned()
}

fn entry(value: &mut Value) -> &mut Value {
    &mut value["keychain"]["keys"][0]
}

fn file(value: &mut Value, index: usize) -> &mut Value {
    &mut value["files"][index]
}

fn digests(value: &mut Value) -> &mut Vec<Value> {
    value["keychain"]["digests"].as_array_mut().unwrap()
}

fn edit(change: impl Fn(&mut Value) + 'static) -> Edit {
    Box::new(change)
}

fn truncated_signing_keys(party: &TestParty) -> Value {
    let mut keys = crate::crypto::suite::bundle::creator_signing_keys_json(&party.bundle.public);
    let text = text_of(&keys["mlDsa87PublicKey"]);
    keys["mlDsa87PublicKey"] = Value::from(&text[..text.len() - 4]);
    keys
}

/// Signs the (edited) response again as its creator with the SDK's own functions, so that only
/// what the test changed can be the reason for a refusal.
fn resign(value: &mut Value) {
    let id = text_of(&value["id"]);
    let creator_id = text_of(&value["creator"]);
    let listed: Vec<String> = value["keychain"]["digests"]
        .as_array()
        .unwrap()
        .iter()
        .map(text_of)
        .collect();
    let canonical = canonical_string(
        value,
        CanonicalContext {
            capsa_id: &id,
            creator_party_id: &creator_id,
            creator_fingerprint: &creator().loaded.fingerprint,
            entry_digests: &listed,
        },
    )
    .unwrap();
    let signed = sign_canonical_string(&canonical, &creator().loaded.keys).unwrap();
    value["signatures"] = json!([
        { "algorithm": signed[0].0, "signature": signed[0].1 },
        { "algorithm": signed[1].0, "signature": signed[1].1 },
    ]);
}

/// The master key the recipient opens the fixture with.
fn master_key() -> MasterKey {
    open(&response_for(recipient()))
        .master_key()
        .unwrap()
        .clone()
}

/// Replaces the structured data, subject or body of a response by `plain`, sealed under the
/// capsa's master key, and signs the response again.
fn replace_text(value: &mut Value, field: &str, plain: &[u8]) {
    let key = master_key();
    let iv = generate_iv().unwrap();
    let sealed = primitive_aead::seal_owned(key.as_bytes(), &iv, &[], plain.to_vec()).unwrap();
    value[format!("encrypted{field}")] = Value::from(base64url_encode(&sealed.ciphertext));
    let (iv_member, tag_member) = match field {
        "Structured" => ("structuredIV", "structuredAuthTag"),
        "Subject" => ("subjectIV", "subjectAuthTag"),
        _ => ("bodyIV", "bodyAuthTag"),
    };
    value[iv_member] = Value::from(base64url_encode(&iv));
    value[tag_member] = Value::from(base64url_encode(&sealed.tag));
    resign(value);
}

// ---- a capsa that verifies is decrypted (capsa-decryptor.test.ts:130-229) ----

#[test]
fn a_capsa_opens_for_the_recipient_the_creator_and_a_delegate_with_their_own_bundles() {
    // capsa-decryptor.test.ts:131-146
    for party in [recipient(), creator(), &fx().delegate] {
        let result = run_as(&response_for(party), party).unwrap();
        assert_eq!(result.id.as_str(), fx().id);
        assert_eq!(result.creator, creator().id);
        assert_eq!(result.subject.as_deref(), Some("Test subject"));
        assert_eq!(result.body.as_deref(), Some("Test body"));
        assert_eq!(
            Value::Object(result.structured.clone().unwrap()),
            structured()
        );
        assert_eq!(result.creator_key_fingerprint, creator().bundle.fingerprint);
        assert_eq!(result.keychain.keys.len(), 1);
        assert_eq!(result.keychain.keys[0].party, party.id);
    }
}

#[test]
fn a_capsa_gives_every_party_the_same_32_byte_master_key() {
    // capsa-decryptor.test.ts:148-154
    let keys: Vec<DecryptedCapsa> = [recipient(), creator(), &fx().delegate]
        .into_iter()
        .map(|party| run_as(&response_for(party), party).unwrap())
        .collect();
    let first = keys[0].master_key().unwrap().as_bytes();
    assert_eq!(first.len(), 32);
    assert_eq!(keys[1].master_key().unwrap().as_bytes(), first);
    assert_eq!(keys[2].master_key().unwrap().as_bytes(), first);
}

#[test]
fn a_capsa_opens_for_a_party_through_the_entry_of_the_delegate_that_acts_for_it() {
    // capsa-decryptor.test.ts:156-165: the response holds the delegate's entry; the caller names
    // the party it acts for
    let delegate = &fx().delegate;
    let result = decrypt_capsa(
        &response_for(delegate),
        &fx().id,
        &ring_of(delegate),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap();
    assert_eq!(result.subject.as_deref(), Some("Test subject"));
    let entry = &result.keychain.keys[0];
    assert_eq!(entry.party, delegate.id);
    assert_eq!(entry.permissions, ["delegate"]);
    assert_eq!(entry.acting_for, Some(vec![recipient().id.clone()]));
}

#[test]
fn a_capsa_uses_the_only_entry_when_no_party_id_is_given() {
    // capsa-decryptor.test.ts:167-171
    let result = decrypt_capsa(
        &response_for(recipient()),
        &fx().id,
        &ring_of(recipient()),
        None,
        KeychainSource::Fetched,
    )
    .unwrap();
    assert_eq!(result.subject.as_deref(), Some("Test subject"));
}

#[test]
fn a_response_with_the_complete_keychain_opens_and_a_local_capsa_only_through_the_local_entry_point()
 {
    // capsa-decryptor.test.ts:181-201
    let complete = complete_response();
    let mut without_digests = complete_response();
    without_digests["keychain"]
        .as_object_mut()
        .unwrap()
        .remove("digests");
    assert_eq!(
        run_as(&complete, recipient()).unwrap().subject.as_deref(),
        Some("Test subject")
    );
    assert_eq!(
        run_as(&complete, creator()).unwrap().subject.as_deref(),
        Some("Test subject")
    );

    // Without keychain.digests the capsa is not a server response: it is refused unless the
    // caller states it is a local, complete capsa. Absence never selects the rule.
    expect_refusal(
        &refusal(&without_digests),
        SuiteCode::SignatureVerificationFailed,
    );
    let local = decrypt_capsa(
        &without_digests,
        &fx().id,
        &ring_of(recipient()),
        Some(&recipient().id),
        KeychainSource::Local,
    )
    .unwrap();
    assert_eq!(local.subject.as_deref(), Some("Test subject"));
    // And the local entry point refuses a capsa that states digests
    let error = decrypt_capsa(
        &complete,
        &fx().id,
        &ring_of(recipient()),
        Some(&recipient().id),
        KeychainSource::Local,
    )
    .unwrap_err();
    expect_refusal(&error, SuiteCode::SignatureVerificationFailed);
}

#[test]
fn a_capsa_without_subject_body_and_structured_data_leaves_them_unset() {
    // capsa-decryptor.test.ts:203-213
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_bytes(
            b"only a file".to_vec(),
            "only.txt",
            None,
        ))
        .unwrap()
        .build(&[creator_key(), recipient_key()])
        .unwrap();
    let response = response_capsa(
        &built,
        &creator().id,
        &creator().bundle.public,
        Some(&recipient().id),
    );
    let result = decrypt_capsa(
        &response,
        built.capsa.package_id.as_str(),
        &ring_of(recipient()),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap();
    assert_eq!(result.subject, None);
    assert_eq!(result.body, None);
    assert_eq!(result.structured, None);
    assert_eq!(result.files.len(), 1);
}

#[test]
fn an_empty_text_member_is_treated_like_a_missing_one() {
    // capsa-decryptor.test.ts:215-228: a missing member and the empty string are both absent
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("Test subject")
        .with_body("")
        .build(&[creator_key(), recipient_key()])
        .unwrap();
    let mut response = response_capsa(
        &built,
        &creator().id,
        &creator().bundle.public,
        Some(&recipient().id),
    );
    assert!(response.get("encryptedBody").is_none());
    response["encryptedBody"] = json!("");
    response["bodyIV"] = json!("");
    response["bodyAuthTag"] = json!("");
    let result = decrypt_capsa(
        &response,
        built.capsa.package_id.as_str(),
        &ring_of(recipient()),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap();
    assert_eq!(result.subject.as_deref(), Some("Test subject"));
    assert_eq!(result.body, None);
}

// ---- result object (capsa-decryptor.test.ts:231-329) ----

#[test]
fn result_should_include_all_expected_fields() {
    // capsa-decryptor.test.ts:232-253
    let response = response_for(recipient());
    let result = open(&response);
    let built = &fx().built.capsa;
    assert_eq!(result.id.as_str(), fx().id);
    assert_eq!(result.creator, creator().id);
    assert_eq!(result.created_at, response["createdAt"].as_str().unwrap());
    assert_eq!(result.updated_at, response["updatedAt"].as_str().unwrap());
    assert_eq!(result.status.as_deref(), Some("active"));
    assert_eq!(result.version, "3.0.0");
    assert_eq!(result.suite, "CAPSARA-PQ1");
    assert_eq!(result.files, built.files);
    assert_eq!(result.access_control, built.access_control);
    assert_eq!(result.signatures, built.signatures);
    let algorithms: Vec<&str> = result
        .signatures
        .iter()
        .map(|s| s.algorithm.as_str())
        .collect();
    assert_eq!(algorithms, ["ML-DSA-87", "ECDSA-P384-SHA384"]);
    assert_eq!(result.stats.file_count, 2);
    assert_eq!(result.encrypted.id, result.id);
    assert_eq!(
        serde_json::to_value(&result.keychain).unwrap(),
        response["keychain"]
    );
}

#[test]
fn result_reports_stats_total_size_as_the_sum_of_the_signed_file_sizes() {
    // capsa-decryptor.test.ts:255-260
    let sum: u64 = fx().built.capsa.files.iter().map(|f| f.size).sum();
    assert_eq!(open(&response_for(recipient())).stats.total_size, sum);
    let first = u64::try_from(fx().built.files[0].data.len()).unwrap();
    assert_eq!(sum, first + u64::try_from(RAW.len()).unwrap());
}

#[test]
fn result_never_reads_the_total_size_member() {
    // capsa-decryptor.test.ts:262-273: a changed or missing one changes nothing
    let sum: u64 = fx().built.capsa.files.iter().map(|f| f.size).sum();
    let changed = edited(|c| c["totalSize"] = json!(sum + 1_000_000));
    let missing = edited(|c| {
        c.as_object_mut().unwrap().remove("totalSize");
    });
    assert_eq!(open(&changed).stats.total_size, sum);
    assert_eq!(open(&missing).stats.total_size, sum);
}

#[test]
fn result_passes_metadata_through() {
    // capsa-decryptor.test.ts:275-285
    let related = format!("capsa_{}", "r".repeat(22));
    let mut metadata = crate::types::CapsaMetadata::new();
    metadata.related_packages = Some(vec![related.clone()]);
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("s")
        .with_metadata(metadata)
        .build(&[creator_key(), recipient_key()])
        .unwrap();
    let response = response_capsa(
        &built,
        &creator().id,
        &creator().bundle.public,
        Some(&recipient().id),
    );
    let result = decrypt_capsa(
        &response,
        built.capsa.package_id.as_str(),
        &ring_of(recipient()),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap();
    let stored = result.metadata.unwrap();
    assert_eq!(stored.related_packages, Some(vec![related]));
    assert_eq!(stored.label, None);
}

#[test]
fn result_should_keep_the_master_key_out_of_debug_output() {
    // capsa-decryptor.test.ts:287-298 (non-enumerable `_masterKey`, absent from JSON)
    let result = open(&response_for(recipient()));
    assert_eq!(result.master_key().unwrap().as_bytes().len(), 32);
    let printed = format!("{result:?}");
    assert!(printed.contains("<redacted>"), "{printed}");
    assert!(
        !printed.contains(&format!("{:?}", result.master_key().unwrap().as_bytes())),
        "{printed}"
    );
}

#[test]
fn result_should_have_clear_master_key_method_that_drops_the_key() {
    // capsa-decryptor.test.ts:300-319
    let mut result = open(&response_for(recipient()));
    assert!(result.master_key().is_some());
    result.clear_master_key();
    assert!(result.master_key().is_none());
}

#[test]
fn result_should_handle_clear_master_key_when_already_cleared() {
    // capsa-decryptor.test.ts:321-328
    let mut result = open(&response_for(recipient()));
    result.clear_master_key();
    result.clear_master_key();
    assert!(result.master_key().is_none());
}

// ---- status mapping (capsa-decryptor.test.ts:331-356) ----

#[test]
fn status_passes_known_and_unknown_statuses_through_unchanged() {
    // capsa-decryptor.test.ts:333-339
    for status in ["active", "expired", "soft_deleted", "archived"] {
        let capsa = edited(|c| c["status"] = json!(status));
        assert_eq!(open(&capsa).status.as_deref(), Some(status));
    }
}

#[test]
fn status_keeps_a_missing_or_null_status_unset_instead_of_defaulting_to_active() {
    // capsa-decryptor.test.ts:341-355
    let missing = edited(|c| {
        c.as_object_mut().unwrap().remove("status");
    });
    assert_eq!(open(&missing).status, None);
    let null = edited(|c| c["status"] = Value::Null);
    assert_eq!(open(&null).status, None);
}

// ---- The capsa is the one that was asked for (capsa-decryptor.test.ts:358-401) ----

#[test]
fn a_capsa_whose_id_is_not_the_requested_one_is_refused() {
    // capsa-decryptor.test.ts:359-365
    let error = decrypt_capsa(
        &response_for(recipient()),
        OTHER_CAPSA_ID,
        &ring_of(recipient()),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap_err();
    expect_refusal_of(
        &error,
        SuiteCode::SignatureVerificationFailed,
        OTHER_CAPSA_ID,
    );
}

#[test]
fn a_response_whose_id_member_was_changed_is_refused() {
    // capsa-decryptor.test.ts:367-373
    let capsa = edited(|c| c["id"] = json!(OTHER_CAPSA_ID));
    expect_refusal(&refusal(&capsa), SuiteCode::SignatureVerificationFailed);
}

#[test]
fn a_response_that_is_not_an_object_is_refused() {
    // capsa-decryptor.test.ts:383-389
    for received in [Value::Null, json!("capsa"), json!([])] {
        expect_refusal(&refusal(&received), SuiteCode::SignatureVerificationFailed);
    }
}

#[test]
fn the_capsa_id_is_checked_before_anything_else() {
    // capsa-decryptor.test.ts:391-400: the version, the creator keys and the signatures are
    // all broken and the ring is empty
    let capsa = edited(|c| {
        let object = c.as_object_mut().unwrap();
        object.remove("version");
        object.remove("creatorSigningKeys");
        object.insert("signatures".to_owned(), json!([]));
    });
    let error = decrypt_capsa(
        &capsa,
        OTHER_CAPSA_ID,
        &PrivateKeyRing::new(),
        None,
        KeychainSource::Fetched,
    )
    .unwrap_err();
    expect_refusal_of(
        &error,
        SuiteCode::SignatureVerificationFailed,
        OTHER_CAPSA_ID,
    );
}

// ---- Earlier formats and other suites (capsa-decryptor.test.ts:403-437) ----

#[test]
fn an_earlier_format_or_another_suite_is_refused_with_unsupported_suite() {
    // capsa-decryptor.test.ts:404-419
    let cases: Vec<(&str, Edit)> = vec![
        (
            "has a signature member (the earlier format)",
            edit(|c| {
                c["signature"] = json!({ "algorithm": "RS256", "protected": "p", "payload": "q", "signature": "s" });
            }),
        ),
        (
            "has no version",
            edit(|c| {
                c.as_object_mut().unwrap().remove("version");
            }),
        ),
        ("has version 2.0.1", edit(|c| c["version"] = json!("2.0.1"))),
        ("has version 1.0.0", edit(|c| c["version"] = json!("1.0.0"))),
        ("has version 3.1.0", edit(|c| c["version"] = json!("3.1.0"))),
        ("has version 4.0.0", edit(|c| c["version"] = json!("4.0.0"))),
        (
            "has a version that is not a version",
            edit(|c| c["version"] = json!("three")),
        ),
        (
            "has no suite",
            edit(|c| {
                c.as_object_mut().unwrap().remove("suite");
            }),
        ),
        ("has suite OTHER", edit(|c| c["suite"] = json!("OTHER"))),
        (
            "has the suite name in lowercase",
            edit(|c| c["suite"] = json!("capsara-pq1")),
        ),
    ];
    for (label, change) in cases {
        let error = refusal(&edited(|c| change(c)));
        assert_eq!(error.code(), "UNSUPPORTED_SUITE", "{label}: {error}");
        expect_refusal(&error, SuiteCode::UnsupportedSuite);
    }
}

#[test]
fn a_version_or_suite_that_is_not_a_string_is_refused_with_validation_error() {
    // capsa-decryptor.test.ts:421-427
    for change in [
        edit(|c| c["version"] = json!(3)),
        edit(|c| c["suite"] = json!(1)),
        edit(|c| c["version"] = Value::Null),
    ] {
        let error = refusal(&edited(|c| change(c)));
        expect_validation(&error, "Invalid capsa: version or suite is not a string.");
    }
}

#[test]
fn an_earlier_format_is_reported_before_missing_creator_signing_keys() {
    // capsa-decryptor.test.ts:429-436
    let capsa = edited(|c| {
        c["version"] = json!("2.0.1");
        c.as_object_mut().unwrap().remove("creatorSigningKeys");
    });
    expect_refusal(&refusal(&capsa), SuiteCode::UnsupportedSuite);
}

// ---- The creator signing keys (capsa-decryptor.test.ts:439-469) ----

#[test]
fn a_missing_creator_signing_keys_member_is_refused_with_signature_key_missing() {
    // capsa-decryptor.test.ts:440-445
    let missing = edited(|c| {
        c.as_object_mut().unwrap().remove("creatorSigningKeys");
    });
    expect_refusal(&refusal(&missing), SuiteCode::SignatureKeyMissing);
}

#[test]
fn a_creator_signing_keys_member_that_is_not_the_object_is_refused_with_invalid_public_key() {
    // The member exists, so it is not reported as missing, whatever its value is.
    let keys = crate::crypto::suite::bundle::creator_signing_keys_json(&creator().bundle.public);
    let keys_as_text = keys.to_string();
    let cases = [
        ("null", Value::Null),
        (
            "a string holding the object's JSON text",
            json!(keys_as_text),
        ),
        ("a number", json!(1)),
        ("a boolean", json!(true)),
        ("an array", json!([])),
    ];
    for (label, value) in cases {
        let capsa = edited(|c| c["creatorSigningKeys"] = value);
        let error = refusal(&capsa);
        assert_eq!(error.code(), "INVALID_PUBLIC_KEY", "{label}: {error}");
        expect_refusal(&error, SuiteCode::InvalidPublicKey);
    }
}

#[test]
fn a_capsa_with_a_creator_key_bundle_member_is_refused_with_invalid_public_key() {
    // The whole bundle of an earlier revision is refused whether or not
    // creatorSigningKeys is also present, and never read
    let bundle = public_bundle_json(&creator().bundle.public);
    let with_both = edited(|c| c["creatorKeyBundle"] = bundle.clone());
    expect_refusal(&refusal(&with_both), SuiteCode::InvalidPublicKey);
    let instead = edited(|c| {
        c.as_object_mut().unwrap().remove("creatorSigningKeys");
        c["creatorKeyBundle"] = bundle.clone();
    });
    expect_refusal(&refusal(&instead), SuiteCode::InvalidPublicKey);
    let null = edited(|c| c["creatorKeyBundle"] = Value::Null);
    expect_refusal(&refusal(&null), SuiteCode::InvalidPublicKey);
}

#[test]
fn malformed_creator_signing_keys_are_refused_with_invalid_public_key() {
    // capsa-decryptor.test.ts:447-459
    let keys = crate::crypto::suite::bundle::creator_signing_keys_json(&creator().bundle.public);
    let cases: Vec<(&str, Edit)> = vec![
        ("has a truncated key", {
            let truncated = truncated_signing_keys(creator());
            edit(move |c| c["creatorSigningKeys"] = truncated.clone())
        }),
        (
            "is a string",
            edit(|c| c["creatorSigningKeys"] = json!("not an object")),
        ),
        ("is empty", edit(|c| c["creatorSigningKeys"] = json!({}))),
        ("has an extra member", {
            let mut extra = keys.clone();
            extra["extra"] = json!("x");
            edit(move |c| c["creatorSigningKeys"] = extra.clone())
        }),
        // The four-member object of an earlier revision.
        ("carries a suite member", {
            let mut other = keys.clone();
            other["suite"] = json!("CAPSARA-PQ1");
            edit(move |c| c["creatorSigningKeys"] = other.clone())
        }),
        ("carries the encryption public keys", {
            let mut wide = keys.clone();
            let bundle = public_bundle_json(&creator().bundle.public);
            wide["mlKem1024PublicKey"] = bundle["mlKem1024PublicKey"].clone();
            wide["ecdhP384PublicKey"] = bundle["ecdhP384PublicKey"].clone();
            edit(move |c| c["creatorSigningKeys"] = wide.clone())
        }),
        ("has an uppercase encryptionKeysHash", {
            let mut bad = keys.clone();
            bad["encryptionKeysHash"] = json!("A".repeat(64));
            edit(move |c| c["creatorSigningKeys"] = bad.clone())
        }),
        ("has a short encryptionKeysHash", {
            let mut bad = keys.clone();
            bad["encryptionKeysHash"] = json!("a".repeat(63));
            edit(move |c| c["creatorSigningKeys"] = bad.clone())
        }),
        ("has an encryptionKeysHash that is not a string", {
            let mut bad = keys.clone();
            bad["encryptionKeysHash"] = json!(1);
            edit(move |c| c["creatorSigningKeys"] = bad.clone())
        }),
        ("has no encryptionKeysHash", {
            let mut bad = keys.clone();
            bad.as_object_mut().unwrap().remove("encryptionKeysHash");
            edit(move |c| c["creatorSigningKeys"] = bad.clone())
        }),
        ("uses the ECDSA key as an ML-DSA key", {
            let mut bad = keys;
            bad["mlDsa87PublicKey"] = bad["ecdsaP384PublicKey"].clone();
            edit(move |c| c["creatorSigningKeys"] = bad.clone())
        }),
    ];
    for (label, change) in cases {
        let error = refusal(&edited(|c| change(c)));
        assert_eq!(error.code(), "INVALID_PUBLIC_KEY", "{label}: {error}");
        expect_refusal(&error, SuiteCode::InvalidPublicKey);
    }
}

#[test]
fn missing_creator_signing_keys_are_reported_before_a_bad_signature_set() {
    // capsa-decryptor.test.ts:461-468
    let capsa = edited(|c| {
        let object = c.as_object_mut().unwrap();
        object.remove("creatorSigningKeys");
        object.insert("signatures".to_owned(), json!([]));
    });
    expect_refusal(&refusal(&capsa), SuiteCode::SignatureKeyMissing);
}

#[test]
fn a_changed_encryption_keys_hash_is_a_signature_failure_for_a_recipient_and_a_fingerprint_mismatch_for_the_creator()
 {
    // The hash is part of the creator fingerprint, which the
    // signatures bind. The recipient sees no creator entry; the creator sees its own.
    let other_hash = "0".repeat(64);
    let as_recipient =
        edited(|c| c["creatorSigningKeys"]["encryptionKeysHash"] = json!(other_hash));
    expect_refusal(
        &refusal(&as_recipient),
        SuiteCode::SignatureVerificationFailed,
    );
    let as_creator = edited_for(creator(), |c| {
        c["creatorSigningKeys"]["encryptionKeysHash"] = json!("0".repeat(64));
    });
    expect_refusal(
        &refusal_for(&as_creator, creator()),
        SuiteCode::FingerprintMismatch,
    );
}

// ---- The signature set and its encodings (capsa-decryptor.test.ts:471-514) ----

fn signature(value: &Value, index: usize) -> Value {
    value["signatures"][index].clone()
}

#[test]
fn a_signature_set_that_is_not_exactly_the_two_is_refused_with_invalid_signature_set() {
    // capsa-decryptor.test.ts:472-485
    let cases: Vec<(&str, Edit)> = vec![
        (
            "is missing",
            edit(|c| {
                c.as_object_mut().unwrap().remove("signatures");
            }),
        ),
        ("is empty", edit(|c| c["signatures"] = json!([]))),
        (
            "has one element",
            edit(|c| c["signatures"] = json!([signature(c, 0)])),
        ),
        (
            "has three elements",
            edit(|c| c["signatures"] = json!([signature(c, 0), signature(c, 1), signature(c, 1)])),
        ),
        (
            "is in the other order",
            edit(|c| c["signatures"] = json!([signature(c, 1), signature(c, 0)])),
        ),
        (
            "has the ML-DSA-87 signature twice",
            edit(|c| c["signatures"] = json!([signature(c, 0), signature(c, 0)])),
        ),
        (
            "has an element with an extra member",
            edit(|c| {
                let mut first = signature(c, 0);
                first["keyId"] = json!("k1");
                c["signatures"] = json!([first, signature(c, 1)]);
            }),
        ),
        (
            "has an element with no signature",
            edit(|c| {
                c["signatures"] = json!([{ "algorithm": "ML-DSA-87" }, signature(c, 1)]);
            }),
        ),
        (
            "names another algorithm",
            edit(|c| {
                let mut second = signature(c, 1);
                second["algorithm"] = json!("ECDSA-P256-SHA256");
                c["signatures"] = json!([signature(c, 0), second]);
            }),
        ),
        (
            "has a signature that is not a string",
            edit(|c| {
                let mut second = signature(c, 1);
                second["signature"] = json!(7);
                c["signatures"] = json!([signature(c, 0), second]);
            }),
        ),
    ];
    for (label, change) in cases {
        let error = refusal(&edited(|c| change(c)));
        assert_eq!(error.code(), "INVALID_SIGNATURE_SET", "{label}: {error}");
        expect_refusal(&error, SuiteCode::InvalidSignatureSet);
    }
}

#[test]
fn a_signature_that_is_not_in_its_encoding_is_refused_with_invalid_signature_encoding() {
    // capsa-decryptor.test.ts:487-505
    let cases: Vec<(&str, Edit)> = vec![
        (
            "an ML-DSA-87 signature one character short",
            edit(|c| {
                let mut first = signature(c, 0);
                let text = text_of(&first["signature"]);
                first["signature"] = json!(&text[..text.len() - 1]);
                c["signatures"] = json!([first, signature(c, 1)]);
            }),
        ),
        (
            "an ECDSA signature one character short",
            edit(|c| {
                let mut second = signature(c, 1);
                let text = text_of(&second["signature"]);
                second["signature"] = json!(&text[..text.len() - 1]);
                c["signatures"] = json!([signature(c, 0), second]);
            }),
        ),
        (
            "an ECDSA signature in DER instead of raw r || s",
            edit(|c| {
                let mut second = signature(c, 1);
                second["signature"] = json!(bytes_of(102, 0x30));
                c["signatures"] = json!([signature(c, 0), second]);
            }),
        ),
        (
            "a signature with base64 padding",
            edit(|c| {
                let mut second = signature(c, 1);
                let text = text_of(&second["signature"]);
                second["signature"] = json!(format!("{text}="));
                c["signatures"] = json!([signature(c, 0), second]);
            }),
        ),
        (
            "an empty signature",
            edit(|c| {
                let mut first = signature(c, 0);
                first["signature"] = json!("");
                c["signatures"] = json!([first, signature(c, 1)]);
            }),
        ),
    ];
    for (label, change) in cases {
        let error = refusal(&edited(|c| change(c)));
        assert_eq!(
            error.code(),
            "INVALID_SIGNATURE_ENCODING",
            "{label}: {error}"
        );
        expect_refusal(&error, SuiteCode::InvalidSignatureEncoding);
    }
}

#[test]
fn the_whole_signature_set_is_checked_before_either_encoding() {
    // capsa-decryptor.test.ts:507-513
    let capsa = edited(|c| {
        let mut first = signature(c, 1);
        first["signature"] = json!("short");
        let mut second = signature(c, 0);
        second["signature"] = json!("short");
        c["signatures"] = json!([first, second]);
    });
    expect_refusal(&refusal(&capsa), SuiteCode::InvalidSignatureSet);
}

// ---- The shape of the capsa and of each keychain entry (capsa-decryptor.test.ts:516-593) ----

#[test]
fn a_malformed_capsa_or_keychain_entry_is_refused_with_validation_error() {
    // capsa-decryptor.test.ts:520-545
    let cases: Vec<(&str, String, Edit)> = vec![
        (
            "a keyCommitment with a trailing newline",
            validation_message::KEY_COMMITMENT.to_owned(),
            edit(|c| c["keyCommitment"] = json!(format!("{}\n", text_of(&c["keyCommitment"])))),
        ),
        (
            "an uppercase keyCommitment",
            validation_message::KEY_COMMITMENT.to_owned(),
            edit(|c| c["keyCommitment"] = json!(text_of(&c["keyCommitment"]).to_uppercase())),
        ),
        (
            "no keyCommitment",
            validation_message::KEY_COMMITMENT.to_owned(),
            edit(|c| {
                c.as_object_mut().unwrap().remove("keyCommitment");
            }),
        ),
        (
            "an uppercase entry fingerprint",
            malformed("a keychain entry has a malformed fingerprint"),
            edit(|c| {
                let upper = text_of(&entry(c)["fingerprint"]).to_uppercase();
                entry(c)["fingerprint"] = json!(upper);
            }),
        ),
        (
            "an entry with no fingerprint",
            malformed("a keychain entry has a malformed fingerprint"),
            edit(|c| {
                entry(c).as_object_mut().unwrap().remove("fingerprint");
            }),
        ),
        (
            "an entry salt of the wrong length",
            validation_message::SALT.to_owned(),
            edit(|c| entry(c)["salt"] = json!(bytes_of(15, 0))),
        ),
        (
            "an entry salt that is not base64url",
            validation_message::SALT.to_owned(),
            edit(|c| {
                let text = text_of(&entry(c)["salt"]);
                entry(c)["salt"] = json!(format!("{}=", &text[..text.len() - 1]));
            }),
        ),
        (
            "an entry with no salt",
            validation_message::SALT.to_owned(),
            edit(|c| {
                entry(c).as_object_mut().unwrap().remove("salt");
            }),
        ),
        (
            "a permission listed twice",
            validation_message::DUPLICATE_VALUE.to_owned(),
            edit(|c| entry(c)["permissions"] = json!(["read", "read"])),
        ),
        (
            "an actingFor value listed twice",
            validation_message::DUPLICATE_VALUE.to_owned(),
            edit(|c| entry(c)["actingFor"] = json!(["party_a", "party_a"])),
        ),
        (
            "a permission that is not a permission",
            malformed("a keychain entry has malformed permissions"),
            edit(|c| entry(c)["permissions"] = json!(["READ"])),
        ),
        (
            "a party listed twice",
            validation_message::PARTY_TWICE.to_owned(),
            edit(|c| {
                let first = entry(c).clone();
                c["keychain"]["keys"] = json!([first.clone(), first]);
            }),
        ),
        (
            "a keychain that is not an object",
            malformed("keychain is not an object"),
            edit(|c| c["keychain"] = json!([])),
        ),
        (
            "a file size of zero",
            validation_message::SIZE.to_owned(),
            edit(|c| file(c, 0)["size"] = json!(0)),
        ),
        (
            "a file size that is not an integer",
            validation_message::SIZE.to_owned(),
            edit(|c| file(c, 0)["size"] = json!(1.5)),
        ),
        (
            "a media type with a parameter",
            malformed("a file has a malformed mimetype"),
            edit(|c| file(c, 0)["mimetype"] = json!("text/plain; charset=utf-8")),
        ),
        (
            "a file hash in uppercase",
            malformed("a file has a malformed hash"),
            edit(|c| {
                let upper = text_of(&file(c, 0)["hash"]).to_uppercase();
                file(c, 0)["hash"] = json!(upper);
            }),
        ),
        (
            "a subject IV of the wrong length",
            malformed("subjectIV is malformed"),
            edit(|c| c["subjectIV"] = json!(bytes_of(11, 0))),
        ),
        (
            "a body that is not a string",
            malformed("encryptedBody is not a string"),
            edit(|c| c["encryptedBody"] = json!(5)),
        ),
    ];
    for (label, message, change) in cases {
        let error = refusal(&edited(|c| change(c)));
        assert_eq!(error.code(), "VALIDATION_ERROR", "{label}: {error}");
        expect_validation(&error, &message);
    }
}

#[test]
fn a_bad_entry_iv_or_wrapped_key_is_refused_with_invalid_encrypted_key() {
    // capsa-decryptor.test.ts:547-556
    let cases: Vec<(&str, Edit)> = vec![
        (
            "an entry iv of 11 bytes",
            edit(|c| entry(c)["iv"] = json!(bytes_of(11, 1))),
        ),
        (
            "an entry iv of 16 bytes",
            edit(|c| entry(c)["iv"] = json!(bytes_of(16, 1))),
        ),
        ("an empty entry iv", edit(|c| entry(c)["iv"] = json!(""))),
        (
            "an encryptedKey of 47 bytes",
            edit(|c| entry(c)["encryptedKey"] = json!(bytes_of(47, 1))),
        ),
        (
            "an encryptedKey of 512 bytes",
            edit(|c| entry(c)["encryptedKey"] = json!(bytes_of(512, 1))),
        ),
        (
            "an encryptedKey one character short",
            edit(|c| {
                let text = text_of(&entry(c)["encryptedKey"]);
                entry(c)["encryptedKey"] = json!(&text[..text.len() - 1]);
            }),
        ),
    ];
    for (label, change) in cases {
        let error = refusal(&edited(|c| change(c)));
        assert_eq!(error.code(), "INVALID_ENCRYPTED_KEY", "{label}: {error}");
        expect_refusal(&error, SuiteCode::InvalidEncryptedKey);
    }
}

#[test]
fn a_bad_kem_ciphertext_is_refused_with_invalid_kem_ciphertext() {
    // capsa-decryptor.test.ts:558-564
    let cases: Vec<(&str, Edit)> = vec![
        (
            "a truncated kemCiphertext",
            edit(|c| {
                let text = text_of(&entry(c)["kemCiphertext"]);
                entry(c)["kemCiphertext"] = json!(&text[..text.len() - 4]);
            }),
        ),
        (
            "a kemCiphertext of 1568 bytes (the ML-KEM part alone)",
            edit(|c| entry(c)["kemCiphertext"] = json!(bytes_of(1568, 1))),
        ),
        (
            "a kemCiphertext with base64 padding",
            edit(|c| {
                let text = text_of(&entry(c)["kemCiphertext"]);
                entry(c)["kemCiphertext"] = json!(format!("{text}="));
            }),
        ),
    ];
    for (label, change) in cases {
        let error = refusal(&edited(|c| change(c)));
        assert_eq!(error.code(), "INVALID_KEM_CIPHERTEXT", "{label}: {error}");
        expect_refusal(&error, SuiteCode::InvalidKemCiphertext);
    }
}

#[test]
fn one_empty_half_of_a_key_is_refused_with_invalid_keychain() {
    // capsa-decryptor.test.ts:566-571
    for change in [
        edit(|c| entry(c)["encryptedKey"] = json!("")),
        edit(|c| entry(c)["kemCiphertext"] = json!("")),
    ] {
        let error = refusal(&edited(|c| change(c)));
        expect_refusal(&error, SuiteCode::InvalidKeychain);
    }
}

#[test]
fn the_encodings_of_an_entry_are_checked_before_the_caller_is_looked_up_or_a_bundle_is_loaded() {
    // capsa-decryptor.test.ts:573-580
    let capsa = edited(|c| entry(c)["encryptedKey"] = json!(bytes_of(47, 1)));
    let error = decrypt_capsa_stateless(
        &capsa,
        &fx().id,
        &["not a private key bundle"],
        Some("party_nobody"),
        KeychainSource::Fetched,
    )
    .unwrap_err();
    assert_eq!(error.code, SuiteCode::InvalidEncryptedKey);
}

#[test]
fn the_shape_of_every_entry_is_reported_before_the_encoding_of_any() {
    // capsa-decryptor.test.ts:582-592: the shape pass over the whole keychain, then the key
    // material pass: a bad salt in the second entry wins over a bad iv in the first
    let mut capsa = complete_response();
    capsa["keychain"]["keys"][0]["iv"] = json!(bytes_of(11, 1));
    capsa["keychain"]["keys"][1]["salt"] = json!("AAAA");
    expect_validation(&refusal(&capsa), validation_message::SALT);
}

// ---- The creator and the signatures (capsa-decryptor.test.ts:595-715) ----

#[test]
fn other_valid_signing_keys_are_refused_with_fingerprint_mismatch_when_the_creator_entry_is_in_the_response()
 {
    // capsa-decryptor.test.ts:596-603: the creator sees its own entry, which carries the
    // fingerprint of the bundle that signed
    let other = crate::crypto::suite::bundle::creator_signing_keys_json(&fx().other.bundle.public);
    let capsa = edited_for(creator(), |c| c["creatorSigningKeys"] = other.clone());
    expect_refusal(
        &refusal_for(&capsa, creator()),
        SuiteCode::FingerprintMismatch,
    );
}

#[test]
fn other_valid_signing_keys_are_refused_with_signature_verification_failed_when_the_caller_is_the_recipient()
 {
    // capsa-decryptor.test.ts:605-612: the recipient does not see the creator entry; the
    // signatures do not verify under another bundle
    let other = crate::crypto::suite::bundle::creator_signing_keys_json(&fx().other.bundle.public);
    let capsa = edited(|c| c["creatorSigningKeys"] = other.clone());
    expect_refusal(&refusal(&capsa), SuiteCode::SignatureVerificationFailed);
}

#[test]
fn a_creator_entry_whose_fingerprint_was_changed_is_refused_with_fingerprint_mismatch() {
    // capsa-decryptor.test.ts:614-620
    let other = fx().other.bundle.fingerprint.clone();
    let capsa = edited_for(creator(), |c| entry(c)["fingerprint"] = json!(other));
    expect_refusal(
        &refusal_for(&capsa, creator()),
        SuiteCode::FingerprintMismatch,
    );
}

#[test]
fn a_changed_signed_member_is_refused_with_signature_verification_failed() {
    // capsa-decryptor.test.ts:625-681
    let cases: Vec<(&str, Edit)> = vec![
        (
            "encryptedSubject is another value of the same length",
            edit(|c| c["encryptedSubject"] = json!(other_value(&text_of(&c["encryptedSubject"])))),
        ),
        (
            "subjectAuthTag is another value",
            edit(|c| c["subjectAuthTag"] = json!(other_value(&text_of(&c["subjectAuthTag"])))),
        ),
        (
            "bodyIV is another value",
            edit(|c| c["bodyIV"] = json!(other_value(&text_of(&c["bodyIV"])))),
        ),
        (
            "encryptedBody is another value",
            edit(|c| c["encryptedBody"] = json!(other_value(&text_of(&c["encryptedBody"])))),
        ),
        (
            "encryptedStructured is another value",
            edit(|c| {
                c["encryptedStructured"] = json!(other_value(&text_of(&c["encryptedStructured"])));
            }),
        ),
        (
            "the subject is removed",
            edit(|c| {
                let object = c.as_object_mut().unwrap();
                object.remove("encryptedSubject");
                object.remove("subjectIV");
                object.remove("subjectAuthTag");
            }),
        ),
        (
            "the subject and the body change places",
            edit(|c| {
                for (subject, body) in [
                    ("encryptedSubject", "encryptedBody"),
                    ("subjectIV", "bodyIV"),
                    ("subjectAuthTag", "bodyAuthTag"),
                ] {
                    let first = c[subject].clone();
                    c[subject] = c[body].clone();
                    c[body] = first;
                }
            }),
        ),
        (
            "a subject is left without its tag",
            edit(|c| {
                c.as_object_mut().unwrap().remove("subjectAuthTag");
            }),
        ),
        (
            "a file mimetype is changed",
            edit(|c| file(c, 0)["mimetype"] = json!("application/pdf")),
        ),
        (
            "a file size is changed",
            edit(|c| {
                let size = file(c, 0)["size"].as_u64().unwrap();
                file(c, 0)["size"] = json!(size + 1);
            }),
        ),
        (
            "a file hash is changed",
            edit(|c| file(c, 0)["hash"] = json!("0".repeat(64))),
        ),
        (
            "a file iv is changed",
            edit(|c| file(c, 0)["iv"] = json!(other_value(&text_of(&file(c, 0)["iv"])))),
        ),
        (
            "a file authTag is changed",
            edit(|c| file(c, 0)["authTag"] = json!(other_value(&text_of(&file(c, 0)["authTag"])))),
        ),
        (
            "an encrypted file name is changed",
            edit(|c| {
                let changed = other_value(&text_of(&file(c, 0)["encryptedFilename"]));
                file(c, 0)["encryptedFilename"] = json!(changed);
            }),
        ),
        (
            "a file id is changed",
            edit(|c| file(c, 0)["fileId"] = json!("file_AAAAAAAAAAAAAAAA.enc")),
        ),
        (
            "a compressed file loses its compression members",
            edit(|c| {
                let object = file(c, 0).as_object_mut().unwrap();
                object.remove("compressed");
                object.remove("compressionAlgorithm");
                object.remove("originalSize");
            }),
        ),
        (
            "a file originalSize is changed",
            edit(|c| {
                let size = file(c, 0)["originalSize"].as_u64().unwrap();
                file(c, 0)["originalSize"] = json!(size + 1);
            }),
        ),
        (
            "a file gains a transform",
            edit(|c| file(c, 1)["transform"] = json!("https://example.com/t")),
        ),
        (
            "the files change places",
            edit(|c| {
                let files = c["files"].as_array().unwrap().clone();
                c["files"] = json!([files[1].clone(), files[0].clone()]);
            }),
        ),
        (
            "a file is removed",
            edit(|c| {
                let files = c["files"].as_array().unwrap().clone();
                c["files"] = json!([files[0].clone()]);
            }),
        ),
        (
            "keyCommitment is another value",
            edit(|c| c["keyCommitment"] = json!("0".repeat(64))),
        ),
        (
            "the creator is another party",
            edit(|c| c["creator"] = json!("party_impostor")),
        ),
        (
            "the creator is missing",
            edit(|c| {
                c.as_object_mut().unwrap().remove("creator");
            }),
        ),
        (
            "a related package is added",
            edit(|c| c["metadata"] = json!({ "relatedPackages": [OTHER_CAPSA_ID] })),
        ),
        (
            "keychain.digests is reordered",
            edit(|c| digests(c).reverse()),
        ),
        (
            "a digest of another entry is removed",
            edit(|c| {
                digests(c).remove(0);
            }),
        ),
        (
            "a digest is replaced",
            edit(|c| digests(c)[0] = json!("0".repeat(64))),
        ),
        (
            "a digest is added",
            edit(|c| digests(c).push(json!("0".repeat(64)))),
        ),
        (
            "a digest is listed twice",
            edit(|c| {
                let first = digests(c)[0].clone();
                digests(c).push(first);
            }),
        ),
        (
            "keychain.digests is empty",
            edit(|c| c["keychain"]["digests"] = json!([])),
        ),
        (
            "keychain.digests is not an array",
            edit(|c| c["keychain"]["digests"] = json!("digests")),
        ),
        (
            "keychain.digests is removed from a filtered keychain",
            edit(|c| {
                c["keychain"].as_object_mut().unwrap().remove("digests");
            }),
        ),
        (
            "the entry permissions are another valid value",
            edit(|c| entry(c)["permissions"] = json!(["delegate"])),
        ),
        (
            "the entry gains a permission",
            edit(|c| entry(c)["permissions"] = json!(["read", "delegate"])),
        ),
        (
            "the entry gains an actingFor",
            edit(|c| entry(c)["actingFor"] = json!(["party_other"])),
        ),
        (
            "the entry salt is another value",
            edit(|c| entry(c)["salt"] = json!(bytes_of(16, 9))),
        ),
        (
            "the entry party is another party",
            edit(|c| entry(c)["party"] = json!("party_other")),
        ),
        ("the entry fingerprint is another fingerprint", {
            let other = fx().other.bundle.fingerprint.clone();
            edit(move |c| entry(c)["fingerprint"] = json!(other))
        }),
        (
            "the entry kemCiphertext is another value",
            edit(|c| {
                let changed = other_value(&text_of(&entry(c)["kemCiphertext"]));
                entry(c)["kemCiphertext"] = json!(changed);
            }),
        ),
        (
            "the ML-DSA-87 signature is another value",
            edit(|c| {
                let mut first = signature(c, 0);
                first["signature"] = json!(other_value(&text_of(&first["signature"])));
                c["signatures"] = json!([first, signature(c, 1)]);
            }),
        ),
        (
            "the ECDSA signature is another value",
            edit(|c| {
                let mut second = signature(c, 1);
                second["signature"] = json!(other_value(&text_of(&second["signature"])));
                c["signatures"] = json!([signature(c, 0), second]);
            }),
        ),
    ];
    for (label, change) in cases {
        let error = refusal(&edited(|c| change(c)));
        assert_eq!(
            error.code(),
            "SIGNATURE_VERIFICATION_FAILED",
            "{label}: {error}"
        );
        expect_refusal(&error, SuiteCode::SignatureVerificationFailed);
    }
}

#[test]
fn the_signatures_of_another_capsa_by_the_same_creator_are_refused() {
    // capsa-decryptor.test.ts:683-690
    let another = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("another")
        .build(&[creator_key(), recipient_key()])
        .unwrap();
    let signatures = serde_json::to_value(&another.capsa.signatures).unwrap();
    let capsa = edited(|c| c["signatures"] = signatures.clone());
    expect_refusal(&refusal(&capsa), SuiteCode::SignatureVerificationFailed);
}

#[test]
fn a_keychain_entry_moved_in_from_another_capsa_for_the_same_party_is_refused() {
    // capsa-decryptor.test.ts:692-700
    let another = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .with_subject("another")
        .build(&[creator_key(), recipient_key()])
        .unwrap();
    let moved = response_capsa(
        &another,
        &creator().id,
        &creator().bundle.public,
        Some(&recipient().id),
    )["keychain"]["keys"][0]
        .clone();
    let capsa = edited(|c| c["keychain"]["keys"] = json!([moved.clone()]));
    expect_refusal(&refusal(&capsa), SuiteCode::SignatureVerificationFailed);
}

#[test]
fn the_entry_iv_and_the_wrapped_key_are_not_signed_so_a_change_fails_when_the_key_is_unwrapped() {
    // capsa-decryptor.test.ts:702-714: the entry digest covers the party, fingerprint, salt, KEM
    // ciphertext, permissions and actingFor; the wrapped key is authenticated by its own tag
    let iv = edited(|c| {
        let changed = other_value(&text_of(&entry(c)["iv"]));
        entry(c)["iv"] = json!(changed);
    });
    let wrapped = edited(|c| {
        let changed = other_value(&text_of(&entry(c)["encryptedKey"]));
        entry(c)["encryptedKey"] = json!(changed);
    });
    expect_refusal(&refusal(&iv), SuiteCode::KeyDecryptionFailed);
    expect_refusal(&refusal(&wrapped), SuiteCode::KeyDecryptionFailed);
}

#[test]
fn a_tampered_key_commitment_is_a_signed_member_so_it_fails_the_signature_not_the_key() {
    // keyCommitment is signed: a changed one cannot get as far as the key commitment check
    let capsa = edited(|c| {
        let changed = other_value_hex(&text_of(&c["keyCommitment"]));
        c["keyCommitment"] = json!(changed);
    });
    expect_refusal(&refusal(&capsa), SuiteCode::SignatureVerificationFailed);
}

fn other_value_hex(text: &str) -> String {
    let first = if text.starts_with('0') { '1' } else { '0' };
    format!("{first}{}", &text[1..])
}

#[test]
fn a_commitment_resigned_by_the_creator_that_the_master_key_does_not_match_is_key_decryption_failed()
 {
    // The creator signs another commitment; the unwrapped key is not the committed one
    let capsa = edited(|c| {
        let changed = other_value_hex(&text_of(&c["keyCommitment"]));
        c["keyCommitment"] = json!(changed);
        resign(c);
    });
    expect_refusal(&refusal(&capsa), SuiteCode::KeyDecryptionFailed);
}

// ---- The private key bundles (capsa-decryptor.test.ts:717-753) ----

fn stateless(
    value: &Value,
    texts: &[&str],
    party: Option<&str>,
) -> Result<DecryptedCapsa, crate::crypto::suite::SuiteError> {
    decrypt_capsa_stateless(value, &fx().id, texts, party, KeychainSource::Fetched)
        .map(|(decrypted, _)| decrypted)
}

#[test]
fn a_private_key_bundle_that_is_not_valid_is_refused_with_invalid_private_key() {
    // capsa-decryptor.test.ts:718-731
    let text: &str = &recipient().bundle.private_text;
    let public_text = public_bundle_json(&recipient().bundle.public).to_string();
    let other_suite = text.replace("\"CAPSARA-PQ1\"", "\"OTHER\"");
    let wrong_fingerprint = text.replace(
        &recipient().bundle.fingerprint,
        &fx().other.bundle.fingerprint,
    );
    let cases = [
        "not a private key bundle",
        "",
        public_text.as_str(),
        other_suite.as_str(),
        wrong_fingerprint.as_str(),
    ];
    for bad in cases {
        let error =
            stateless(&response_for(recipient()), &[bad], Some("party_recipient")).unwrap_err();
        assert_eq!(error.code, SuiteCode::InvalidPrivateKey, "{bad}");
    }
}

#[test]
fn a_previous_bundle_that_is_not_a_bundle_is_refused_even_when_the_current_one_opens_the_capsa() {
    // capsa-decryptor.test.ts:733-737
    let text: &str = &recipient().bundle.private_text;
    let error = stateless(
        &response_for(recipient()),
        &[text, "not a private key bundle"],
        Some("party_recipient"),
    )
    .unwrap_err();
    assert_eq!(error.code, SuiteCode::InvalidPrivateKey);
}

#[test]
fn a_bad_signature_is_reported_before_an_invalid_private_key_bundle() {
    // capsa-decryptor.test.ts:739-746: a bad signature and a bad private key bundle give
    // SIGNATURE_VERIFICATION_FAILED
    let capsa =
        edited(|c| c["encryptedSubject"] = json!(other_value(&text_of(&c["encryptedSubject"]))));
    let error = stateless(
        &capsa,
        &["not a private key bundle"],
        Some("party_recipient"),
    )
    .unwrap_err();
    assert_eq!(error.code, SuiteCode::SignatureVerificationFailed);
}

#[test]
fn an_invalid_private_key_bundle_is_reported_before_the_caller_is_looked_up_in_the_keychain() {
    // capsa-decryptor.test.ts:748-752
    let error = stateless(
        &response_for(recipient()),
        &["not a private key bundle"],
        Some("party_nobody"),
    )
    .unwrap_err();
    assert_eq!(error.code, SuiteCode::InvalidPrivateKey);
}

#[test]
fn an_empty_ring_is_missing_private_key_once_the_signatures_verify() {
    // The client-side form of the bundle check: a ring holds only valid bundles, so the one
    // failure left is that it holds none; it is reported after the signature checks
    let error = decrypt_capsa(
        &response_for(recipient()),
        &fx().id,
        &PrivateKeyRing::new(),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap_err();
    assert_eq!(error.code(), "MISSING_PRIVATE_KEY");
    assert_eq!(error.status_code(), 0);
    let tampered =
        edited(|c| c["encryptedBody"] = json!(other_value(&text_of(&c["encryptedBody"]))));
    let error = decrypt_capsa(
        &tampered,
        &fx().id,
        &PrivateKeyRing::new(),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap_err();
    assert_eq!(error.code(), "SIGNATURE_VERIFICATION_FAILED");
}

// ---- The caller's keychain entry (capsa-decryptor.test.ts:755-821) ----

#[test]
fn a_party_that_is_not_in_the_keychain_is_refused_with_not_in_keychain() {
    // capsa-decryptor.test.ts:756-762
    let error = decrypt_capsa(
        &response_for(recipient()),
        &fx().id,
        &ring_of(recipient()),
        Some(&PartyId::from("party_nobody")),
        KeychainSource::Fetched,
    )
    .unwrap_err();
    expect_refusal(&error, SuiteCode::NotInKeychain);
}

#[test]
fn the_recipient_is_refused_when_the_response_holds_another_partys_entry() {
    // capsa-decryptor.test.ts:764-770
    let error = decrypt_capsa(
        &response_for(creator()),
        &fx().id,
        &ring_of(recipient()),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap_err();
    expect_refusal(&error, SuiteCode::NotInKeychain);
}

#[test]
fn an_empty_keychain_is_refused_with_not_in_keychain_with_or_without_a_party_id() {
    // capsa-decryptor.test.ts:772-779
    let mut capsa = response_for(recipient());
    capsa["keychain"]["keys"] = json!([]);
    expect_refusal(&refusal(&capsa), SuiteCode::NotInKeychain);
    let without_party = decrypt_capsa(
        &capsa,
        &fx().id,
        &ring_of(recipient()),
        None,
        KeychainSource::Fetched,
    )
    .unwrap_err();
    expect_refusal(&without_party, SuiteCode::NotInKeychain);
}

#[test]
fn no_guess_is_made_between_several_entries_when_no_party_id_is_given() {
    // capsa-decryptor.test.ts:781-789
    let error = decrypt_capsa(
        &complete_response(),
        &fx().id,
        &ring_of(recipient()),
        None,
        KeychainSource::Fetched,
    )
    .unwrap_err();
    expect_refusal(&error, SuiteCode::PrivateKeyNotAvailable);
    assert!(error.message().contains("addPreviousPrivateKey"), "{error}");
}

fn delegated_recipient_capsa() -> BuiltCapsa {
    let keys = vec![
        creator_key(),
        recipient_key(),
        fx().delegate
            .party_key()
            .acting_for(vec![recipient().id.clone()]),
    ];
    buildable()
        .with_recipient_config(recipient().id.clone(), Vec::new(), None)
        .with_subject("Delegated")
        .build(&keys)
        .unwrap()
}

#[test]
fn a_delegated_recipient_whose_entry_has_no_key_is_refused_with_no_encrypted_key() {
    // capsa-decryptor.test.ts:791-811
    let delegated = delegated_recipient_capsa();
    let id = delegated.capsa.package_id.as_str().to_owned();
    let entry = delegated
        .capsa
        .keychain
        .keys
        .iter()
        .find(|entry| entry.party == recipient().id)
        .unwrap();
    assert_eq!(entry.encrypted_key, "");
    assert_eq!(entry.kem_ciphertext, "");
    assert_eq!(entry.permissions, [] as [String; 0]);
    assert_eq!(entry.fingerprint, recipient().bundle.fingerprint);

    let response = response_capsa(
        &delegated,
        &creator().id,
        &creator().bundle.public,
        Some(&recipient().id),
    );
    let with_party = decrypt_capsa(
        &response,
        &id,
        &ring_of(recipient()),
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
    .unwrap_err();
    expect_refusal_of(&with_party, SuiteCode::NoEncryptedKey, &id);
    // Also for the single entry when no party ID is given
    let without_party = decrypt_capsa(
        &response,
        &id,
        &ring_of(recipient()),
        None,
        KeychainSource::Fetched,
    )
    .unwrap_err();
    expect_refusal_of(&without_party, SuiteCode::NoEncryptedKey, &id);
}

#[test]
fn a_delegated_recipients_capsa_opens_for_its_delegate() {
    // capsa-decryptor.test.ts:813-820
    let delegated = delegated_recipient_capsa();
    let delegate = &fx().delegate;
    let response = response_capsa(
        &delegated,
        &creator().id,
        &creator().bundle.public,
        Some(&delegate.id),
    );
    let result = decrypt_capsa(
        &response,
        delegated.capsa.package_id.as_str(),
        &ring_of(delegate),
        Some(&delegate.id),
        KeychainSource::Fetched,
    )
    .unwrap();
    assert_eq!(result.subject.as_deref(), Some("Delegated"));
}

// ---- Private key bundle selection (capsa-decryptor.test.ts:823-873) ----

fn open_with(ring: &PrivateKeyRing) -> crate::error::Result<DecryptedCapsa> {
    decrypt_capsa(
        &response_for(recipient()),
        &fx().id,
        ring,
        Some(&recipient().id),
        KeychainSource::Fetched,
    )
}

#[test]
fn a_private_key_bundle_that_is_not_the_entrys_is_refused_with_private_key_not_available() {
    // capsa-decryptor.test.ts:824-831
    let error = open_with(&ring_with(&fx().other, &[])).unwrap_err();
    expect_refusal(&error, SuiteCode::PrivateKeyNotAvailable);
    // The fingerprint is the recipient's own entry's, not the bundle's that was supplied
    assert_eq!(
        error.details().unwrap()["fingerprint"],
        json!(recipient().bundle.fingerprint),
    );
    assert!(error.message().contains("addPreviousPrivateKey"), "{error}");
}

#[test]
fn the_same_capsa_opens_when_the_right_bundle_is_among_the_previous_ones() {
    // capsa-decryptor.test.ts:833-842
    let ring = ring_with(&fx().other, &[creator(), recipient()]);
    let result = open_with(&ring).unwrap();
    assert_eq!(result.subject.as_deref(), Some("Test subject"));
    assert_eq!(result.master_key().unwrap().as_bytes().len(), 32);
}

#[test]
fn the_current_bundle_is_used_when_it_is_the_entrys_whatever_the_previous_ones_are() {
    // capsa-decryptor.test.ts:844-852
    let ring = ring_with(recipient(), &[&fx().other]);
    assert_eq!(
        open_with(&ring).unwrap().subject.as_deref(),
        Some("Test subject")
    );
}

#[test]
fn refusal_when_neither_the_current_nor_a_previous_bundle_is_the_entrys() {
    // capsa-decryptor.test.ts:854-864
    let ring = ring_with(&fx().other, &[creator(), &fx().delegate]);
    expect_refusal(
        &open_with(&ring).unwrap_err(),
        SuiteCode::PrivateKeyNotAvailable,
    );
}

#[test]
fn the_recipients_entry_does_not_open_with_the_creators_bundle() {
    // capsa-decryptor.test.ts:866-872
    let error = open_with(&ring_with(creator(), &[])).unwrap_err();
    expect_refusal(&error, SuiteCode::PrivateKeyNotAvailable);
}

#[test]
fn a_tampered_wrapped_key_is_refused_with_key_decryption_failed() {
    // The wrapped key is authenticated by its own AES-GCM tag, so a
    // changed value gives KEY_DECRYPTION_FAILED
    let capsa = edited(|c| {
        let changed = other_value(&text_of(&entry(c)["encryptedKey"]));
        entry(c)["encryptedKey"] = json!(changed);
    });
    let error = refusal(&capsa);
    assert_eq!(error.code(), "KEY_DECRYPTION_FAILED");
    expect_refusal(&error, SuiteCode::KeyDecryptionFailed);
}

// ---- Content (capsa-decryptor.test.ts:875-898) ----

#[test]
fn signed_structured_data_that_is_not_a_json_object_is_refused_with_content_decryption_failed() {
    // capsa-decryptor.test.ts:875-898 and parity-vectors.json `structured`
    let vectors = &super::support::parity_vectors()["structured"];
    for text in vectors["nonObjectJson"].as_array().unwrap() {
        let text = text.as_str().unwrap();
        let mut capsa = response_for(recipient());
        replace_text(&mut capsa, "Structured", text.as_bytes());
        let error = refusal(&capsa);
        assert_eq!(
            error.code(),
            vectors["receiverCode"].as_str().unwrap(),
            "{text}"
        );
        expect_refusal(&error, SuiteCode::ContentDecryptionFailed);
    }
}

#[test]
fn signed_structured_data_that_is_not_json_is_refused_with_content_decryption_failed() {
    let mut capsa = response_for(recipient());
    replace_text(&mut capsa, "Structured", b"{not json");
    expect_refusal(&refusal(&capsa), SuiteCode::ContentDecryptionFailed);
}

#[test]
fn signed_text_that_is_not_utf8_is_refused_with_content_decryption_failed() {
    // Decrypted text is UTF-8, never replaced with U+FFFD
    for field in ["Subject", "Body"] {
        let mut capsa = response_for(recipient());
        replace_text(&mut capsa, field, &[0x61, 0xff, 0xfe]);
        expect_refusal(&refusal(&capsa), SuiteCode::ContentDecryptionFailed);
    }
}

#[test]
fn a_signed_field_that_does_not_open_under_the_master_key_is_refused() {
    // A field the creator signed but sealed under another key: the signatures verify, the
    // content does not open
    let mut capsa = response_for(recipient());
    let iv = generate_iv().unwrap();
    let sealed =
        primitive_aead::seal_owned(&[0x42; 32], &iv, &[], b"Test subject".to_vec()).unwrap();
    capsa["encryptedSubject"] = json!(base64url_encode(&sealed.ciphertext));
    capsa["subjectIV"] = json!(base64url_encode(&iv));
    capsa["subjectAuthTag"] = json!(base64url_encode(&sealed.tag));
    resign(&mut capsa);
    expect_refusal(&refusal(&capsa), SuiteCode::ContentDecryptionFailed);
}

// ---- parse_capsa_body (capsa-decryptor.test.ts:969-1032) ----

fn body_text() -> String {
    response_for(recipient()).to_string()
}

#[test]
fn parse_capsa_body_parses_a_response_into_a_capsa_that_decrypts() {
    // capsa-decryptor.test.ts:972-983
    let parsed = parse_capsa_body(body_text().as_bytes(), &fx().id)
        .unwrap()
        .unwrap();
    assert_eq!(parsed, response_for(recipient()));
    assert_eq!(open(&parsed).subject.as_deref(), Some("Test subject"));
}

#[test]
fn parse_capsa_body_refuses_a_duplicate_id_member_with_validation_error() {
    // capsa-decryptor.test.ts:985-990
    let text = body_text();
    let duplicate = format!("{{\"id\":\"{OTHER_CAPSA_ID}\",{}", &text[1..]);
    let error = parse_capsa_body(duplicate.as_bytes(), &fx().id).unwrap_err();
    expect_validation(&error, validation_message::DUPLICATE_MEMBER);
}

#[test]
fn parse_capsa_body_refuses_a_duplicate_member_inside_a_keychain_entry_with_validation_error() {
    // capsa-decryptor.test.ts:992-998
    let text = body_text();
    let duplicate = text.replace("\"keys\":[{", "\"keys\":[{\"party\":\"party_other\",");
    assert_ne!(duplicate, text);
    let error = parse_capsa_body(duplicate.as_bytes(), &fx().id).unwrap_err();
    expect_validation(&error, validation_message::DUPLICATE_MEMBER);
}

#[test]
fn parse_capsa_body_refuses_a_duplicate_member_inside_creator_signing_keys_with_invalid_public_key()
{
    // capsa-decryptor.test.ts:1000-1006
    let text = body_text();
    let duplicate = text.replace(
        "\"creatorSigningKeys\":{",
        "\"creatorSigningKeys\":{\"encryptionKeysHash\":\"00\",",
    );
    assert_ne!(duplicate, text);
    let error = parse_capsa_body(duplicate.as_bytes(), &fx().id).unwrap_err();
    expect_refusal(&error, SuiteCode::InvalidPublicKey);
}

#[test]
fn parse_capsa_body_refuses_a_duplicate_member_inside_a_signature_with_invalid_signature_set() {
    // capsa-decryptor.test.ts:1008-1014
    let text = body_text();
    let duplicate = text.replace(
        "\"signatures\":[{",
        "\"signatures\":[{\"algorithm\":\"ML-DSA-87\",",
    );
    assert_ne!(duplicate, text);
    let error = parse_capsa_body(duplicate.as_bytes(), &fx().id).unwrap_err();
    expect_refusal(&error, SuiteCode::InvalidSignatureSet);
}

#[test]
fn parse_capsa_body_compares_member_names_after_unescaping() {
    // capsa-decryptor.test.ts:1016-1020
    let text = body_text();
    let duplicate = format!("{{\"\\u0069d\":\"{OTHER_CAPSA_ID}\",{}", &text[1..]);
    let error = parse_capsa_body(duplicate.as_bytes(), &fx().id).unwrap_err();
    expect_validation(&error, validation_message::DUPLICATE_MEMBER);
}

#[test]
fn parse_capsa_body_refuses_bytes_that_are_not_valid_utf8_with_validation_error() {
    // capsa-decryptor.test.ts:1022-1026
    let mut bytes = b"{\"id\":\"".to_vec();
    bytes.extend_from_slice(&[0xff, 0xfe]);
    bytes.extend_from_slice(b"\"}");
    let error = parse_capsa_body(&bytes, &fx().id).unwrap_err();
    expect_validation(&error, validation_message::NOT_WELL_FORMED);
}

#[test]
fn parse_capsa_body_gives_none_for_a_body_that_is_not_json() {
    // capsa-decryptor.test.ts:1028-1031: the caller reports it as an unexpected response
    assert_eq!(parse_capsa_body(b"{not json", &fx().id).unwrap(), None);
}

#[test]
fn parse_capsa_body_gives_none_for_a_body_nested_too_deeply() {
    // Text with more than 64 arrays and objects open at once is not JSON: the caller
    // reports it as an unexpected response. The body's own object is one of the open ones.
    let text = body_text();
    let with_extra_nesting = |arrays: usize| {
        format!(
            "{{\"extra\":{}1{},{}",
            "[".repeat(arrays),
            "]".repeat(arrays),
            &text[1..]
        )
    };
    assert_eq!(
        parse_capsa_body(with_extra_nesting(65).as_bytes(), &fx().id).unwrap(),
        None
    );
    assert!(
        parse_capsa_body(with_extra_nesting(63).as_bytes(), &fx().id)
            .unwrap()
            .is_some(),
        "64 open at the deepest is still a capsa body"
    );
}

// ---- decryptFilename (capsa-decryptor.test.ts:1034-1079) ----

const FILENAME_FAILURE: &str =
    "Failed to decrypt filename: authentication failed or corrupted ciphertext";

#[test]
fn filename_decrypts_the_file_names_of_a_capsa_with_its_master_key() {
    // capsa-decryptor.test.ts:1035-1041
    let result = open(&response_for(recipient()));
    let key = result.master_key().unwrap();
    let names: Vec<String> = result
        .files
        .iter()
        .map(|f| {
            decrypt_filename(
                &f.encrypted_filename,
                key,
                &f.filename_iv,
                &f.filename_auth_tag,
            )
            .unwrap()
        })
        .collect();
    assert_eq!(names, ["notes.txt", "raw.bin"]);
}

#[test]
fn filename_decrypts_a_file_name_that_is_not_ascii() {
    // capsa-decryptor.test.ts:1043-1049
    let built = buildable()
        .add_recipient("party_recipient")
        .unwrap()
        .add_file(FileInput::from_bytes(
            b"pdf".to_vec(),
            "Schadensmeldung f\u{fc}r Zo\u{eb}.pdf",
            None,
        ))
        .unwrap()
        .build(&[creator_key(), recipient_key()])
        .unwrap();
    let response = response_capsa(
        &built,
        &creator().id,
        &creator().bundle.public,
        Some(&recipient().id),
    );
    let result = decrypt_capsa(
        &response,
        built.capsa.package_id.as_str(),
        &ring_of(recipient()),
        None,
        KeychainSource::Fetched,
    )
    .unwrap();
    let f = &result.files[0];
    assert_eq!(
        decrypt_filename(
            &f.encrypted_filename,
            result.master_key().unwrap(),
            &f.filename_iv,
            &f.filename_auth_tag
        )
        .unwrap(),
        "Schadensmeldung f\u{fc}r Zo\u{eb}.pdf"
    );
}

#[test]
fn filename_fails_with_another_master_key() {
    // capsa-decryptor.test.ts:1053-1057
    let result = open(&response_for(recipient()));
    let f = &result.files[0];
    let other = MasterKey::from_slice(&[0x42; 32]).unwrap();
    let error = decrypt_filename(
        &f.encrypted_filename,
        &other,
        &f.filename_iv,
        &f.filename_auth_tag,
    )
    .unwrap_err();
    assert_eq!(error, FILENAME_FAILURE);
}

#[test]
fn filename_fails_when_the_name_the_iv_or_the_tag_was_changed() {
    // capsa-decryptor.test.ts:1059-1067
    let result = open(&response_for(recipient()));
    let key = result.master_key().unwrap();
    let f = &result.files[0];
    for (name, iv, tag) in [
        (
            other_value(&f.encrypted_filename),
            f.filename_iv.clone(),
            f.filename_auth_tag.clone(),
        ),
        (
            f.encrypted_filename.clone(),
            other_value(&f.filename_iv),
            f.filename_auth_tag.clone(),
        ),
        (
            f.encrypted_filename.clone(),
            f.filename_iv.clone(),
            other_value(&f.filename_auth_tag),
        ),
    ] {
        assert_eq!(
            decrypt_filename(&name, key, &iv, &tag).unwrap_err(),
            FILENAME_FAILURE
        );
    }
}

#[test]
fn filename_fails_when_the_tag_is_missing_or_the_encodings_are_not_strict_base64url() {
    // capsa-decryptor.test.ts:1069-1078
    let result = open(&response_for(recipient()));
    let key = result.master_key().unwrap();
    let f = &result.files[0];
    let padded = format!("{}=", f.encrypted_filename);
    for (name, tag) in [
        (f.encrypted_filename.as_str(), ""),
        (f.encrypted_filename.as_str(), "   "),
        ("", f.filename_auth_tag.as_str()),
        (padded.as_str(), f.filename_auth_tag.as_str()),
    ] {
        assert_eq!(
            decrypt_filename(name, key, &f.filename_iv, tag).unwrap_err(),
            FILENAME_FAILURE
        );
    }
}

// ---- decryptFileBlob (capsa-decryptor.test.ts:1081-1238) ----

/// The master key, the verified file `index` and its uploaded blob.
fn download(index: usize) -> (MasterKey, VerifiedFile, Vec<u8>, String) {
    let file = &fx().built.capsa.files[index];
    (
        master_key(),
        VerifiedFile::from(file),
        fx().built.files[index].data.clone(),
        file.file_id.as_str().to_owned(),
    )
}

fn expect_file_refusal(error: &Error, code: SuiteCode, file_id: &str) {
    assert_eq!(error.code(), code.as_str(), "{error}");
    assert_eq!(error.status_code(), 0);
    assert_eq!(
        error.details(),
        Some(&json!({ "capsaId": fx().id, "fileId": file_id }))
    );
    assert_eq!(error.message(), code.message());
}

fn blob_of(
    key: &MasterKey,
    file: &VerifiedFile,
    blob: Vec<u8>,
    file_id: &str,
    max: u64,
) -> crate::error::Result<Vec<u8>> {
    decrypt_file_blob(key, file, blob, &fx().id, file_id, max)
}

#[test]
fn blob_the_first_file_was_built_gzip_compressed_and_the_second_one_plain() {
    // capsa-decryptor.test.ts:1097-1105
    let files = &fx().built.capsa.files;
    assert_eq!(files[0].compressed, Some(true));
    assert_eq!(files[0].compression_algorithm.as_deref(), Some("gzip"));
    assert_eq!(files[0].original_size, Some(600));
    assert!(files[0].size < 600);
    assert_eq!(files[1].compressed, None);
    assert_eq!(files[1].original_size, None);
    assert_eq!(files[1].size, u64::try_from(RAW.len()).unwrap());
}

#[test]
fn blob_decrypts_and_decompresses_a_compressed_file_to_its_content() {
    // capsa-decryptor.test.ts:1107-1113
    let (key, file, blob, id) = download(0);
    let content = blob_of(&key, &file, blob, &id, DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap();
    assert_eq!(content, vec![b'a'; 600]);
}

#[test]
fn blob_decrypts_a_file_that_was_sent_without_compression_to_its_content() {
    // capsa-decryptor.test.ts:1115-1121
    let (key, file, blob, id) = download(1);
    let content = blob_of(&key, &file, blob, &id, DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap();
    assert_eq!(content, RAW);
}

#[test]
fn blob_with_one_flipped_byte_is_file_hash_mismatch() {
    // capsa-decryptor.test.ts:1123-1130
    for index in [0, 1] {
        let (key, file, mut blob, id) = download(index);
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        let error = blob_of(&key, &file, blob, &id, DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap_err();
        expect_file_refusal(&error, SuiteCode::FileHashMismatch, &id);
    }
}

#[test]
fn blob_that_is_truncated_longer_or_another_files_is_file_hash_mismatch() {
    // capsa-decryptor.test.ts:1132-1142
    let (key, file, blob, id) = download(0);
    let mut longer = blob.clone();
    longer.push(0);
    let others = [
        blob[..blob.len() - 1].to_vec(),
        longer,
        fx().built.files[1].data.clone(),
        Vec::new(),
    ];
    for other in others {
        let error = blob_of(&key, &file, other, &id, DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap_err();
        expect_file_refusal(&error, SuiteCode::FileHashMismatch, &id);
    }
}

#[test]
fn blob_whose_signed_original_size_is_above_the_maximum_is_download_failed() {
    // capsa-decryptor.test.ts:1144-1154
    let (key, file, blob, id) = download(0);
    let error = blob_of(&key, &file, blob, &id, 599).unwrap_err();
    expect_file_refusal(&error, SuiteCode::DownloadFailed, &id);
}

#[test]
fn blob_whose_original_size_is_exactly_the_maximum_is_accepted() {
    // capsa-decryptor.test.ts:1156-1166
    let (key, file, blob, id) = download(0);
    let content = blob_of(&key, &file, blob, &id, 600).unwrap();
    assert_eq!(content.len(), 600);
}

#[test]
fn blob_that_is_not_compressed_is_not_limited_by_the_maximum() {
    // capsa-decryptor.test.ts:1168-1174
    let (key, file, blob, id) = download(1);
    assert_eq!(blob_of(&key, &file, blob, &id, 1).unwrap(), RAW);
}

#[test]
fn the_default_decompression_limit_is_1_gib() {
    // capsa-decryptor.test.ts:1176-1178
    assert_eq!(DEFAULT_MAX_DECOMPRESSED_SIZE, 1024 * 1024 * 1024);
}

#[test]
fn blob_under_another_master_key_is_download_failed() {
    // capsa-decryptor.test.ts:1180-1186
    let (_, file, blob, id) = download(1);
    let other = MasterKey::from_slice(&[0x42; 32]).unwrap();
    let error = blob_of(&other, &file, blob, &id, DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap_err();
    expect_file_refusal(&error, SuiteCode::DownloadFailed, &id);
}

#[test]
fn blob_of_a_compressed_file_with_a_wrong_original_size_is_download_failed() {
    // capsa-decryptor.test.ts:1188-1226: not reachable through a verified capsa, whose
    // originalSize is signed; the file step still requires the output to be exactly that size
    for original_size in [Some(601), Some(599), Some(0), None] {
        let (key, mut file, blob, id) = download(0);
        file.original_size = original_size;
        let error = blob_of(&key, &file, blob, &id, DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap_err();
        expect_file_refusal(&error, SuiteCode::DownloadFailed, &id);
    }
}

#[test]
fn blob_of_a_plain_file_that_claims_to_be_compressed_is_download_failed() {
    // capsa-decryptor.test.ts:1228-1237
    let (key, mut file, blob, id) = download(1);
    file.compressed = true;
    file.original_size = Some(u64::try_from(RAW.len()).unwrap());
    let error = blob_of(&key, &file, blob, &id, DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap_err();
    expect_file_refusal(&error, SuiteCode::DownloadFailed, &id);
}

// ---- gzip members and trailing bytes ----

fn gzip_member(content: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(content).unwrap();
    encoder.finish().unwrap()
}

/// A compressed file whose gzip stream is `stream`, sealed under the fixture's master key and
/// signed (as far as this step reads) as `original_size` bytes of content.
fn gzip_download(stream: &[u8], original_size: u64) -> (MasterKey, VerifiedFile, Vec<u8>) {
    let key = master_key();
    let iv = generate_iv().unwrap();
    let sealed = primitive_aead::seal_owned(key.as_bytes(), &iv, &[], stream.to_vec()).unwrap();
    let blob = sealed.ciphertext;
    let file = VerifiedFile {
        size: u64::try_from(blob.len()).unwrap(),
        hash: crate::crypto::hash::sha256_hex(&blob),
        iv: base64url_encode(&iv),
        auth_tag: base64url_encode(&sealed.tag),
        compressed: true,
        original_size: Some(original_size),
        encrypted_filename: String::new(),
        filename_iv: String::new(),
        filename_auth_tag: String::new(),
    };
    (key, file, blob)
}

#[test]
fn blob_decodes_concatenated_gzip_members_as_one_content() {
    let mut stream = gzip_member(b"first-");
    stream.extend(gzip_member(b"second"));
    let (key, file, blob) = gzip_download(&stream, 12);
    let content = blob_of(&key, &file, blob, "file_x", DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap();
    assert_eq!(content, b"first-second");
}

#[test]
fn blob_with_bytes_after_the_last_gzip_member_is_download_failed() {
    for trailer in [&b"x"[..], &[0_u8; 8][..], &b"not a gzip member"[..]] {
        let mut stream = gzip_member(b"content");
        stream.extend_from_slice(trailer);
        let (key, file, blob) = gzip_download(&stream, 7);
        let error =
            blob_of(&key, &file, blob, "file_x", DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap_err();
        expect_file_refusal(&error, SuiteCode::DownloadFailed, "file_x");
    }
}

#[test]
fn blob_whose_members_hold_more_than_the_signed_size_is_download_failed() {
    let mut stream = gzip_member(b"first-");
    stream.extend(gzip_member(b"second"));
    let (key, file, blob) = gzip_download(&stream, 11);
    let error = blob_of(&key, &file, blob, "file_x", DEFAULT_MAX_DECOMPRESSED_SIZE).unwrap_err();
    expect_file_refusal(&error, SuiteCode::DownloadFailed, "file_x");
}

#[test]
fn result_opens_when_the_unsigned_total_size_member_is_not_an_unsigned_integer() {
    let sum: u64 = fx().built.capsa.files.iter().map(|f| f.size).sum();
    for bad in [json!(1000.5), json!(-1), json!(1e30)] {
        let changed = edited(|c| c["totalSize"] = bad);
        assert_eq!(open(&changed).stats.total_size, sum);
    }
}
