//! Every CAPSARA-PQ1 test vector (`tests/fixtures/pq1`), run against the
//! real SDK: the suite functions in `crypto::suite`, the receiver in `decrypt`, and the builder.
//!
//! The vector files are found at run time under `CARGO_MANIFEST_DIR/tests/fixtures/pq1`.
//! A missing or empty file, or a file of the wrong `kind`, fails its test. Nothing is skipped.
//!
//! Which file runs where:
//!
//! | File | Run here | Notes |
//! |---|---|---|
//! | `fingerprint.json` | yes | whole-bundle and `creatorSigningKeys` fingerprints, both JSON forms |
//! | `private-bundle.json` | yes | `parse_private_bundle` |
//! | `wrap.json` | yes | binding, wrap key, wrap, unwrap, wire forms |
//! | `key-commitment.json` | yes | final commitment only |
//! | `entry-digest.json`, `file-digest.json`, `text-digest.json` | yes | digest inputs and digests |
//! | `canonical-string.json` | yes | digests, parts, string, and both signatures |
//! | `signatures.json` | yes | `verify_dual` and `verify_canonical_string` |
//! | `capsa.json` | yes | the receiver, every response, every file blob |
//! | `negative.json`, `appliesTo` `["sdk"]` | yes | seven operations, see below; N189 is for SDKs with UTF-16 strings and is counted but not run |
//! | `kem-decaps.json`, `kem-draft-b3.json` | yes, SDK layer only | `wrap::decapsulate` on a bundle holding only the vector's seed and scalar; the primitive itself is also covered by the capsara-crypto crate's own vector tests |
//! | `encoding.json`, `combiner.json` | no | primitive-level only, run by the capsara-crypto crate's vector tests (the SDK adds nothing to them) |
//! | `negative.json`, `appliesTo` `["server"]` | no | `upload`, `register-key` and `request` are server operations and cannot be run against an SDK |
//! | `legacy/` | no | old-shape server fixtures, read only by server vectors |
//!
//! The `negative.json` SDK operations are `verify-bundle`, `load-private-bundle`,
//! `decrypt-capsa`, `decrypt-file`, `unwrap`, `build` and `call`. One test per operation runs
//! all of its vectors and reports every failing vector id together. A completeness test checks
//! that every vector in the file is accounted for: `appliesTo` is exactly `["sdk"]` or
//! `["server"]`, every SDK vector has one of the seven operations, and no vector is pending.
//!
//! A `build` vector runs at a fixed time (`BUILD_NOW_MS`), so its relative dates
//! (`expiresAtOffset`) and `maxExpirationDays` (the builder's own fallback) do not depend on the
//! clock. Its `fill` list (13.2.1) is made first; a file with `fromPath` is written to a
//! temporary directory and added by path.
//!
//! A text that is not well-formed is given to the SDK in one of three forms, and every form is
//! handed over as bytes, undecoded: the exact text (`capsaText`, `privateKeyBundle`,
//! `publicKeyBundleText`, `partiesBodyText`), the exact bytes in hex (`capsaTextHex`,
//! `privateKeyBundleHex`, `partiesBodyHex`), or parts (`capsaTextParts`,
//! `privateKeyBundleParts`: the text before, one lone UTF-16 code unit, the text after). The
//! parts form is joined as bytes with the lone unit written as the three bytes it would take in
//! UTF-8 if it were a scalar value, so an SDK that reads bytes meets it as invalid UTF-8. A
//! `build` vector with `partiesBodyText` or `partiesBodyHex` serves that body unchanged from the
//! mock key endpoint.
//!
//! Where the SDK exposes only the final value of a computation and not an intermediate value a
//! vector also lists, only the final value is compared, and a comment says so.

use std::fmt::Debug;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use capsara_crypto::SecretBytes;
use capsara_crypto::encoding::{base64url_decode_exact, base64url_encode, hex_decode, hex_encode};
use capsara_crypto::hash::sha256;
use serde_json::{Map, Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::builder::{CapsaBuilder, ExpiresAt, FileInput};
use crate::crypto::keyring::PrivateKeyRing;
use crate::crypto::suite::bundle::{
    LoadedPrivateBundle, RawPrivate, RawPublic, RawSigningPublic, check_creator_signing_keys,
    check_public_bundle, creator_signing_keys_json, parse_private_bundle,
    parse_private_bundle_bytes, public_bundle_json, validate_public_bundle_text,
};
use crate::crypto::suite::digest::{
    CanonicalContext, TextField, canonical_parts, canonical_string, entry_digest,
    entry_digest_input, file_digest, file_digest_input, filename_inner_hash, related_digest,
    related_digest_input,
};
use crate::crypto::suite::shape::{
    CheckedEntry, TEXT_FIELDS, check_capsa_shape, check_signature_set,
};
use crate::crypto::suite::sign::{SignaturePair, verify_canonical_string, verify_dual};
use crate::crypto::suite::wrap::{
    decapsulate, derive_wrap_key, key_commitment_matches, key_commitment_of, unwrap_master_key,
    wrap_binding, wrap_master_key,
};
use crate::crypto::suite::{SuiteCode, SuiteError};
use crate::decrypt::{
    DEFAULT_MAX_DECOMPRESSED_SIZE, KeychainSource, VerifiedFile, decrypt_capsa,
    decrypt_capsa_stateless, decrypt_file_blob, decrypt_filename, parse_capsa_body, unwrap_entry,
};
use crate::error::{Error, StateErrorCode};
use crate::http::{HttpClient, RetryConfig, RetryPolicy, TimeoutConfig};
use crate::ids::PartyId;
use crate::logging::Logger;
use crate::ported_tests::support::response_capsa;
use crate::secrets::{AccessToken, MasterKey};
use crate::services::auth::AuthService;
use crate::services::keys::KeyService;
use crate::types::SystemLimits;

// ---- loading ----

fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pq1")
}

/// How many vectors each file this module runs must hold. A file with another count fails its
/// test, so a regenerated vector set cannot gain or lose a vector unnoticed: the numbers are
/// changed here, by hand, when the vectors are.
const VECTORS_PER_FILE: [(&str, usize); 13] = [
    ("canonical-string.json", 13),
    ("capsa.json", 4),
    ("entry-digest.json", 15),
    ("file-digest.json", 14),
    ("fingerprint.json", 4),
    ("kem-decaps.json", 8),
    ("kem-draft-b3.json", 10),
    ("key-commitment.json", 4),
    ("negative.json", 501),
    ("private-bundle.json", 5),
    ("signatures.json", 15),
    ("text-digest.json", 11),
    ("wrap.json", 5),
];

/// How many vectors of `negative.json` an SDK runs for each operation: 298 in all. The other
/// 203 are the server's.
const SDK_VECTORS_PER_OPERATION: [(&str, usize); 7] = [
    ("verify-bundle", 27),
    ("load-private-bundle", 22),
    ("decrypt-capsa", 160),
    ("decrypt-file", 13),
    ("unwrap", 1),
    ("build", 69),
    ("call", 6),
];

/// The vectors an SDK whose strings cannot hold an unpaired surrogate does not run (N189): the
/// builder rule they test is "refuse a lone code unit", and a Rust `str` cannot hold one, so
/// there is nothing for the Rust builder to refuse.
const UTF16_ONLY_VECTORS: [&str; 4] = [
    "N189-first-sdk",
    "N189-fourth-sdk",
    "N189-second-sdk",
    "N189-third-sdk",
];

/// The names of the members that carry a text in a form that can hold text that is not
/// well-formed: a capsa, a private bundle, a public bundle, or a party keys response body.
const TEXT_MEMBERS: [&str; 8] = [
    "capsaText",
    "capsaTextHex",
    "capsaTextParts",
    "publicKeyBundleText",
    "privateKeyBundleHex",
    "privateKeyBundleParts",
    "partiesBodyHex",
    "partiesBodyText",
];

/// The negative vectors whose input is text the SDK parses itself: a capsa response body, a
/// bundle, or a party keys response body.
const JSON_TEXT_VECTORS: [&str; 34] = [
    "N104-sdk",
    "N106-number-sdk",
    "N106-string-sdk",
    "N107b-sdk",
    "N112-accessControl-sdk",
    "N112-metadata-sdk",
    "N126-over-sdk",
    "N126-rounded-sdk",
    "N148-bundle-sdk",
    "N148-response-sdk",
    "N149-bundle-sdk",
    "N149-response-sdk",
    "N150-response-sdk",
    "N151-private-sdk",
    "N153-sdk",
    "N154-64-sdk",
    "N154-65-sdk",
    "N155-sdk",
    "N160-private-sdk",
    "N160-response-sdk",
    "N161-encoding-sdk",
    "N161-truncated-sdk",
    "N170-first-sdk",
    "N170-second-sdk",
    "N171-eighth-sdk",
    "N171-first-sdk",
    "N171-second-sdk",
    "N171-third-sdk",
    "N185-fifth-sdk",
    "N185-first-sdk",
    "N185-second-sdk",
    "N83-sdk",
    "N84-sdk",
    "N85-sdk",
];

/// The count a table gives for a name; a name the table does not hold fails the test.
fn expected_count(table: &[(&str, usize)], name: &str) -> usize {
    table.iter().find(|(known, _)| *known == name).map_or_else(
        || panic!("{name} has no expected count"),
        |(_, count)| *count,
    )
}

/// The vectors of one file. A missing or empty file, one of another kind, or one that does not
/// hold the expected number of vectors fails the test.
fn vectors(file: &str, kind: &str) -> Vec<Value> {
    let path = vector_dir().join(file);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut document: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|error| panic!("{}: not JSON: {error}", path.display()));
    assert_eq!(
        document["schema"].as_str(),
        Some("capsara-pq1-vectors/1"),
        "{file}: schema"
    );
    assert_eq!(
        document["suite"].as_str(),
        Some("CAPSARA-PQ1"),
        "{file}: suite"
    );
    assert_eq!(document["kind"].as_str(), Some(kind), "{file}: kind");
    let Value::Array(list) = document["vectors"].take() else {
        panic!("{file}: vectors is not an array");
    };
    assert!(!list.is_empty(), "{file} has no vectors");
    assert_eq!(
        list.len(),
        expected_count(&VECTORS_PER_FILE, file),
        "{file}: number of vectors"
    );
    list
}

/// The bytes of a file named by a vector, relative to the vector directory.
fn read_blob(relative: &str) -> Vec<u8> {
    let path = vector_dir().join(relative);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn negative() -> &'static [Value] {
    static VECTORS: OnceLock<Vec<Value>> = OnceLock::new();
    VECTORS.get_or_init(|| vectors("negative.json", "negative"))
}

// ---- small helpers ----

fn id(vector: &Value) -> &str {
    vector["id"].as_str().expect("vector without an id")
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("member {name} is missing or not a string"))
}

fn bytes(value: &Value, name: &str) -> Vec<u8> {
    hex_decode(text(value, name)).unwrap_or_else(|_| panic!("member {name} is not lowercase hex"))
}

fn string_array(value: &Value, name: &str) -> Vec<String> {
    value
        .get(name)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("member {name} is not an array"))
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("member {name} holds a non-string"))
                .to_owned()
        })
        .collect()
}

/// The three bytes a lone UTF-16 code unit would take in UTF-8 if it were a scalar value.
fn lone_unit_bytes(unit: u16) -> [u8; 3] {
    let unit = u32::from(unit);
    let byte = |value: u32| u8::try_from(value).expect("a value below 256");
    [
        byte(0xE0 | (unit >> 12)),
        byte(0x80 | ((unit >> 6) & 0x3F)),
        byte(0x80 | (unit & 0x3F)),
    ]
}

/// The bytes of a text a vector gives under `base`: the exact text (`base`, or `base` followed
/// by `Text`), the exact bytes in hex (`base` followed by `Hex`), or parts (`base` followed by
/// `Parts`: `before`, `loneCodeUnitHex`, `after`). `None` when the input has none of the three.
fn text_bytes(input: &Value, base: &str) -> Option<Vec<u8>> {
    for name in [base.to_owned(), format!("{base}Text")] {
        if let Some(exact) = input.get(&name).and_then(Value::as_str) {
            return Some(exact.as_bytes().to_vec());
        }
    }
    if input.get(format!("{base}Hex")).is_some() {
        return Some(bytes(input, &format!("{base}Hex")));
    }
    let parts = input.get(format!("{base}Parts"))?;
    let unit_hex = text(parts, "loneCodeUnitHex");
    let unit = u16::from_str_radix(unit_hex, 16)
        .unwrap_or_else(|_| panic!("loneCodeUnitHex {unit_hex} is not a 16-bit hex value"));
    let mut joined = text(parts, "before").as_bytes().to_vec();
    joined.extend_from_slice(&lone_unit_bytes(unit));
    joined.extend_from_slice(text(parts, "after").as_bytes());
    Some(joined)
}

/// Unwraps a result with the vector id and a description in the failure message.
fn ok<T, E: Debug>(vid: &str, what: &str, result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| panic!("{vid}: {what}: {error:?}"))
}

fn some<T>(vid: &str, what: &str, option: Option<T>) -> T {
    option.unwrap_or_else(|| panic!("{vid}: {what}: none"))
}

// reason: the helper takes both values by value so call sites pass plain expressions, and only
// compares and prints them
#[allow(clippy::needless_pass_by_value)]
fn same<T: PartialEq + Debug>(vid: &str, what: &str, got: T, want: T) {
    assert!(got == want, "{vid}: {what}: got {got:?}, want {want:?}");
}

fn same_bytes(vid: &str, what: &str, got: &[u8], want: &[u8]) {
    assert!(
        got == want,
        "{vid}: {what}: got {}, want {}",
        hex_encode(got),
        hex_encode(want)
    );
}

// ---- fingerprint.json, private-bundle.json ----

#[test]
fn fingerprint_vectors() {
    for vector in vectors("fingerprint.json", "fingerprint") {
        let vid = id(&vector);
        let fingerprint = text(&vector, "fingerprint");
        let stated_bundle = &vector["publicKeyBundle"];
        // The whole bundle, with the stated fingerprint compared inside.
        let (keys, computed) = ok(
            vid,
            "check_public_bundle",
            check_public_bundle(stated_bundle, Some(fingerprint)),
        );
        same(
            vid,
            "fingerprint of the bundle",
            computed.as_str(),
            fingerprint,
        );
        same(
            vid,
            "public_bundle_json of the validated bundle",
            &public_bundle_json(&keys),
            stated_bundle,
        );
        // The second way: from creatorSigningKeys, as a receiver computes it.
        let creator = ok(
            vid,
            "check_creator_signing_keys",
            check_creator_signing_keys(&vector["creatorSigningKeys"]),
        );
        same(
            vid,
            "fingerprint from creatorSigningKeys",
            creator.fingerprint.as_str(),
            fingerprint,
        );
        same(vid, "creator signing keys", &creator.keys, &keys.signing());
        same(
            vid,
            "creator_signing_keys_json of the validated bundle",
            &creator_signing_keys_json(&keys),
            &vector["creatorSigningKeys"],
        );
        // encryptionKeysHash is compared through creator_signing_keys_json above. The SDK does
        // not expose signingKeysHash, the two input lengths or the 88-byte fingerprint input, so
        // those members are covered only through the final fingerprint.
    }
}

#[test]
fn private_bundle_vectors() {
    for vector in vectors("private-bundle.json", "private-bundle") {
        let vid = id(&vector);
        let loaded = ok(
            vid,
            "parse_private_bundle",
            parse_private_bundle(text(&vector, "privateKeyBundle")),
        );
        same(
            vid,
            "derived public bundle",
            &public_bundle_json(&loaded.public),
            &vector["publicKeyBundle"],
        );
        same(
            vid,
            "fingerprint",
            loaded.fingerprint.as_str(),
            text(&vector, "fingerprint"),
        );
        let (checked, _) = ok(
            vid,
            "check_public_bundle",
            check_public_bundle(
                &vector["publicKeyBundle"],
                Some(loaded.fingerprint.as_str()),
            ),
        );
        same(vid, "validated public keys", &checked, &loaded.public);
    }
}

// ---- wrap.json, key-commitment.json ----

#[test]
fn wrap_vectors() {
    for vector in vectors("wrap.json", "wrap") {
        let vid = id(&vector);
        let shared_secret = bytes(&vector, "sharedSecretHex");
        let binding = some(
            vid,
            "wrap_binding",
            wrap_binding(
                text(&vector, "capsaId"),
                text(&vector, "partyId"),
                text(&vector, "fingerprint"),
            ),
        );
        same_bytes(vid, "bindingHex", &binding, &bytes(&vector, "bindingHex"));
        // saltHex is the fixed HKDF salt, a private constant of the SDK: it is covered through
        // wrapKeyHex, which depends on it.
        let wrap_key = some(
            vid,
            "derive_wrap_key",
            derive_wrap_key(&shared_secret, &binding),
        );
        same_bytes(
            vid,
            "wrapKeyHex",
            wrap_key.as_bytes(),
            &bytes(&vector, "wrapKeyHex"),
        );
        let iv = bytes(&vector, "ivHex");
        let master_key = bytes(&vector, "masterKeyHex");
        let encrypted_key = bytes(&vector, "encryptedKeyHex");
        let wrapped = some(
            vid,
            "wrap_master_key",
            wrap_master_key(wrap_key.as_bytes(), &iv, &binding, &master_key),
        );
        same_bytes(vid, "encryptedKeyHex (wrap)", &wrapped, &encrypted_key);
        let opened = some(
            vid,
            "unwrap_master_key",
            unwrap_master_key(wrap_key.as_bytes(), &iv, &binding, &encrypted_key),
        );
        same_bytes(vid, "masterKeyHex (unwrap)", opened.as_bytes(), &master_key);
        same(
            vid,
            "iv (wire)",
            base64url_encode(&iv).as_str(),
            text(&vector, "iv"),
        );
        same(
            vid,
            "encryptedKey (wire)",
            base64url_encode(&encrypted_key).as_str(),
            text(&vector, "encryptedKey"),
        );
    }
}

#[test]
fn key_commitment_vectors() {
    for vector in vectors("key-commitment.json", "key-commitment") {
        let vid = id(&vector);
        let master_key = bytes(&vector, "masterKeyHex");
        let capsa_id = text(&vector, "capsaId");
        // The salt, info, key and data intermediates are not exposed by the SDK; the commitment
        // depends on all of them.
        let commitment = some(
            vid,
            "key_commitment_of",
            key_commitment_of(&master_key, capsa_id),
        );
        same(
            vid,
            "keyCommitment",
            commitment.as_str(),
            text(&vector, "keyCommitment"),
        );
        assert!(
            key_commitment_matches(&master_key, capsa_id, &commitment),
            "{vid}: key_commitment_matches refuses the commitment"
        );
    }
}

// ---- entry-digest.json, file-digest.json, text-digest.json ----

/// A wire keychain entry as `CheckedEntry`, for the digest alone: no capsa validation, as the
/// README of the vectors asks (some entries would be refused in a real capsa).
fn checked_entry(vid: &str, entry: &Value) -> CheckedEntry {
    let strings = |name: &str| -> Vec<String> {
        entry
            .get(name)
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .map(|item| item.as_str().expect("a list of strings").to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    let optional_key = |name: &str, length: usize| -> Option<Vec<u8>> {
        entry
            .get(name)
            .and_then(Value::as_str)
            .filter(|encoded| !encoded.is_empty())
            .map(|encoded| ok(vid, name, base64url_decode_exact(encoded, length)))
    };
    CheckedEntry {
        party: text(entry, "party").to_owned(),
        fingerprint: text(entry, "fingerprint").to_owned(),
        permissions: strings("permissions"),
        acting_for: strings("actingFor"),
        salt: ok(vid, "salt", base64url_decode_exact(text(entry, "salt"), 16)),
        iv: entry
            .get("iv")
            .and_then(Value::as_str)
            .and_then(|encoded| base64url_decode_exact(encoded, 12).ok())
            .unwrap_or_default(),
        encrypted_key: optional_key("encryptedKey", 48),
        kem_ciphertext: optional_key("kemCiphertext", 1665),
    }
}

#[test]
fn entry_digest_vectors() {
    for vector in vectors("entry-digest.json", "entry-digest") {
        let vid = id(&vector);
        let entry = checked_entry(vid, &vector["entry"]);
        let (capsa_id, creator) = (text(&vector, "capsaId"), text(&vector, "creatorPartyId"));
        same_bytes(
            vid,
            "kemCiphertextSha256Hex",
            &sha256(entry.kem_ciphertext.as_deref().unwrap_or_default()),
            &bytes(&vector, "kemCiphertextSha256Hex"),
        );
        let input = ok(
            vid,
            "entry_digest_input",
            entry_digest_input(capsa_id, creator, &entry),
        );
        same_bytes(
            vid,
            "digestInputHex",
            &input,
            &bytes(&vector, "digestInputHex"),
        );
        let digest = ok(vid, "entry_digest", entry_digest(capsa_id, creator, &entry));
        same(
            vid,
            "entryDigest",
            digest.as_str(),
            text(&vector, "entryDigest"),
        );
    }
}

#[test]
fn file_digest_vectors() {
    for vector in vectors("file-digest.json", "file-digest") {
        let vid = id(&vector);
        let file = &vector["file"];
        let inner = ok(
            vid,
            "filename_inner_hash",
            filename_inner_hash(file.as_object().expect("file is an object")),
        );
        same_bytes(
            vid,
            "filenameSha256Hex",
            &inner,
            &bytes(&vector, "filenameSha256Hex"),
        );
        let input = ok(vid, "file_digest_input", file_digest_input(file));
        same_bytes(
            vid,
            "digestInputHex",
            &input,
            &bytes(&vector, "digestInputHex"),
        );
        let digest = ok(vid, "file_digest", file_digest(file));
        same(
            vid,
            "fileDigest",
            digest.as_str(),
            text(&vector, "fileDigest"),
        );
        // The vectors that carry the stored bytes: `hash` is their SHA-256 and `size` their
        // length.
        if let Some(relative) = vector.get("blob").and_then(Value::as_str) {
            let blob = read_blob(relative);
            let blob_hash = hex_encode(&sha256(&blob));
            same(
                vid,
                "blobSha256Hex",
                blob_hash.as_str(),
                text(&vector, "blobSha256Hex"),
            );
            same(
                vid,
                "file.hash vs the blob",
                text(file, "hash"),
                blob_hash.as_str(),
            );
            same(
                vid,
                "file.size vs the blob length",
                file["size"].as_u64(),
                u64::try_from(blob.len()).ok(),
            );
        }
    }
}

#[test]
fn text_digest_vectors() {
    for vector in vectors("text-digest.json", "text-digest") {
        let vid = id(&vector);
        let field = text(&vector, "field");
        if field == "related" {
            let owned = string_array(&vector, "relatedPackages");
            let items: Vec<&str> = owned.iter().map(String::as_str).collect();
            let input = ok(vid, "related_digest_input", related_digest_input(&items));
            same_bytes(
                vid,
                "relatedInputHex",
                &input,
                &bytes(&vector, "relatedInputHex"),
            );
            let digest = ok(vid, "related_digest", related_digest(&items));
            same(
                vid,
                "relatedDigest",
                digest.as_str(),
                text(&vector, "relatedDigest"),
            );
            same(
                vid,
                "part",
                format!("related:{digest}").as_str(),
                text(&vector, "part"),
            );
            continue;
        }
        let names = some(
            vid,
            "a known text field",
            TEXT_FIELDS.iter().find(|names| names[0] == field).copied(),
        );
        // The vector carries the field's own wire members, so it is read like a capsa.
        let read = some(
            vid,
            "the text field is present",
            ok(
                vid,
                "TextField::read",
                TextField::read(vector.as_object().expect("vector is an object"), names),
            ),
        );
        same_bytes(
            vid,
            "innerSha256Hex",
            &read.inner_hash(),
            &bytes(&vector, "innerSha256Hex"),
        );
        let input = ok(vid, "digest_input", read.digest_input(field));
        same_bytes(
            vid,
            "digestInputHex",
            &input,
            &bytes(&vector, "digestInputHex"),
        );
        let digest = ok(vid, "digest", read.digest(field));
        same(
            vid,
            "textDigest",
            digest.as_str(),
            text(&vector, "textDigest"),
        );
        same(
            vid,
            "part",
            format!("{field}:{digest}").as_str(),
            text(&vector, "part"),
        );
    }
}

// ---- canonical-string.json, signatures.json ----

#[test]
fn canonical_string_vectors() {
    for vector in vectors("canonical-string.json", "canonical-string") {
        let vid = id(&vector);
        let capsa = &vector["capsa"];
        let capsa_object = capsa.as_object().expect("capsa is an object");
        let capsa_id = text(capsa, "packageId");
        let creator = text(&vector, "creatorPartyId");
        let (creator_keys, creator_fingerprint) = ok(
            vid,
            "check_public_bundle (creatorKeyBundle)",
            check_public_bundle(
                &vector["creatorKeyBundle"],
                Some(text(&vector, "creatorFingerprint")),
            ),
        );

        // Entry digests, in keychain order.
        let entries = ok(
            vid,
            "check_capsa_shape",
            check_capsa_shape(capsa, false, "packageId"),
        );
        let entry_digests: Vec<String> = entries
            .iter()
            .map(|entry| ok(vid, "entry_digest", entry_digest(capsa_id, creator, entry)))
            .collect();
        same(
            vid,
            "entryDigests",
            entry_digests.clone(),
            string_array(&vector, "entryDigests"),
        );

        // File digests, in file order.
        let files: Vec<Value> = capsa
            .get("files")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let file_digests: Vec<String> = files
            .iter()
            .map(|file| ok(vid, "file_digest", file_digest(file)))
            .collect();
        same(
            vid,
            "fileDigests",
            file_digests,
            string_array(&vector, "fileDigests"),
        );

        // Text digests, present fields only.
        let want_text = vector["textDigests"]
            .as_object()
            .expect("textDigests is an object");
        let mut present = 0;
        for names in TEXT_FIELDS {
            let got = ok(vid, "TextField::read", TextField::read(capsa_object, names))
                .map(|read| ok(vid, "text digest", read.digest(names[0])));
            present += usize::from(got.is_some());
            same(
                vid,
                &format!("textDigests.{}", names[0]),
                got.as_deref(),
                want_text.get(names[0]).and_then(Value::as_str),
            );
        }
        same(vid, "number of textDigests", want_text.len(), present);

        // The related digest: an absent or empty array gives none.
        let related: Vec<String> = capsa
            .pointer("/metadata/relatedPackages")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .map(|item| item.as_str().expect("related package").to_owned())
                    .collect()
            })
            .unwrap_or_default();
        let related_refs: Vec<&str> = related.iter().map(String::as_str).collect();
        let got_related = if related_refs.is_empty() {
            None
        } else {
            Some(ok(vid, "related_digest", related_digest(&related_refs)))
        };
        same(
            vid,
            "relatedDigest",
            got_related.as_deref(),
            vector["relatedDigest"].as_str(),
        );

        // The parts and the string.
        let context = CanonicalContext {
            capsa_id,
            creator_party_id: creator,
            creator_fingerprint: &creator_fingerprint,
            entry_digests: &entry_digests,
        };
        let parts = ok(vid, "canonical_parts", canonical_parts(capsa, context));
        same(vid, "parts", parts, string_array(&vector, "parts"));
        let canonical = ok(vid, "canonical_string", canonical_string(capsa, context));
        same(
            vid,
            "canonicalString",
            canonical.as_str(),
            text(&vector, "canonicalString"),
        );
        same(
            vid,
            "canonicalStringSha256Hex",
            hex_encode(&sha256(canonical.as_bytes())).as_str(),
            text(&vector, "canonicalStringSha256Hex"),
        );

        // Both signatures over the string verify against the creator's bundle.
        let pair = ok(
            vid,
            "check_signature_set",
            check_signature_set(capsa.get("signatures")),
        );
        let verdict = verify_dual(&creator_keys.signing(), canonical.as_bytes(), &pair);
        assert!(
            verdict.ml_dsa && verdict.ecdsa,
            "{vid}: signatures over the canonical string: ML-DSA-87 {}, ECDSA {}",
            verdict.ml_dsa,
            verdict.ecdsa
        );
        assert!(
            verify_canonical_string(&canonical, &creator_keys.signing(), &pair),
            "{vid}: verify_canonical_string"
        );
    }
}

#[test]
fn signature_vectors() {
    for vector in vectors("signatures.json", "signature") {
        let vid = id(&vector);
        let message = bytes(&vector, "messageHex");
        same_bytes(
            vid,
            "messageHex vs UTF8(messageUtf8)",
            text(&vector, "messageUtf8").as_bytes(),
            &message,
        );
        let keys = RawSigningPublic {
            ml_dsa: bytes(&vector, "mlDsa87PublicKeyHex"),
            ecdsa: bytes(&vector, "ecdsaP384PublicKeyHex"),
        };
        let pair = SignaturePair {
            ml_dsa: bytes(&vector, "mlDsa87SignatureHex"),
            ecdsa: bytes(&vector, "ecdsaP384SignatureHex"),
        };
        let expected = &vector["expected"];
        let want = |name: &str| {
            expected[name]
                .as_bool()
                .unwrap_or_else(|| panic!("{vid}: expected.{name} is not a boolean"))
        };
        let verdict = verify_dual(&keys, &message, &pair);
        same(vid, "ML-DSA-87 verdict", verdict.ml_dsa, want("mlDsa87"));
        same(vid, "ECDSA verdict", verdict.ecdsa, want("ecdsaP384"));
        same(vid, "both", verdict.valid(), want("valid"));
        same(
            vid,
            "verify_canonical_string",
            verify_canonical_string(text(&vector, "messageUtf8"), &keys, &pair),
            want("valid"),
        );
    }
}

// ---- kem-decaps.json, kem-draft-b3.json (SDK layer) ----

/// A private bundle holding only what `wrap::decapsulate` reads, the ML-KEM seed and the ECDH
/// scalar. The other members are empty: decapsulation never reads them.
fn kem_only_bundle(seed: Vec<u8>, scalar: Vec<u8>) -> LoadedPrivateBundle {
    LoadedPrivateBundle {
        keys: RawPrivate {
            ml_kem_seed: SecretBytes::new(seed),
            ecdh_scalar: SecretBytes::new(scalar),
            ml_dsa_seed: SecretBytes::new(Vec::new()),
            ecdsa_scalar: SecretBytes::new(Vec::new()),
        },
        public: RawPublic {
            ml_kem: Vec::new(),
            ecdh: Vec::new(),
            ml_dsa: Vec::new(),
            ecdsa: Vec::new(),
        },
        fingerprint: String::new(),
    }
}

#[test]
fn kem_decaps_vectors_through_the_sdk_decapsulation() {
    // The SDK exposes only the combined shared secret, not ssPq or ssT; those and the derived
    // public keys are covered by the capsara-crypto crate's own vector tests.
    for vector in vectors("kem-decaps.json", "kem-decaps") {
        let vid = id(&vector);
        let bundle = kem_only_bundle(
            bytes(&vector, "mlKem1024SeedHex"),
            bytes(&vector, "ecdhP384PrivateKeyHex"),
        );
        let shared = ok(
            vid,
            "decapsulate",
            decapsulate(&bundle, &bytes(&vector, "kemCiphertextHex")),
        );
        same_bytes(
            vid,
            "sharedSecretHex",
            shared.as_bytes(),
            &bytes(&vector, "sharedSecretHex"),
        );
    }
}

#[test]
fn kem_draft_b3_vectors_through_the_sdk_decapsulation() {
    // Run as decapsulation vectors, from the expanded seed and scalar onward.
    for vector in vectors("kem-draft-b3.json", "kem-draft-b3") {
        let vid = id(&vector);
        let bundle = kem_only_bundle(
            bytes(&vector, "mlKem1024SeedHex"),
            bytes(&vector, "ecdhP384PrivateKeyHex"),
        );
        let shared = ok(
            vid,
            "decapsulate",
            decapsulate(&bundle, &bytes(&vector, "kemCiphertextHex")),
        );
        same_bytes(
            vid,
            "sharedSecretHex",
            shared.as_bytes(),
            &bytes(&vector, "sharedSecretHex"),
        );
    }
}

// ---- capsa.json ----

#[test]
fn capsa_vectors() {
    for vector in vectors("capsa.json", "capsa") {
        let vid = id(&vector);
        let parties = vector["parties"].as_array().expect("parties");
        let requested_id = text(&vector, "requestedId");
        let inputs = &vector["inputs"];
        let expected = &vector["expected"];
        let upload = &vector["upload"];
        same(
            vid,
            "requestedId vs upload.packageId",
            requested_id,
            text(upload, "packageId"),
        );

        let creator = some(
            vid,
            "a creator party",
            parties.iter().find(|p| text(p, "role") == "creator"),
        );
        let (creator_id, creator_fingerprint) =
            (text(creator, "partyId"), text(creator, "fingerprint"));
        let master_key = bytes(inputs, "masterKeyHex");

        // The key commitment and the canonical string, from the upload body.
        let commitment = some(
            vid,
            "key_commitment_of",
            key_commitment_of(&master_key, requested_id),
        );
        same(
            vid,
            "expected.keyCommitment",
            commitment.as_str(),
            text(expected, "keyCommitment"),
        );
        same(
            vid,
            "upload.keyCommitment",
            commitment.as_str(),
            text(upload, "keyCommitment"),
        );
        let upload_entries = ok(
            vid,
            "check_capsa_shape (upload)",
            check_capsa_shape(upload, false, "packageId"),
        );
        let upload_digests: Vec<String> = upload_entries
            .iter()
            .map(|entry| {
                ok(
                    vid,
                    "entry_digest",
                    entry_digest(requested_id, creator_id, entry),
                )
            })
            .collect();
        let canonical = ok(
            vid,
            "canonical_string (upload)",
            canonical_string(
                upload,
                CanonicalContext {
                    capsa_id: requested_id,
                    creator_party_id: creator_id,
                    creator_fingerprint,
                    entry_digests: &upload_digests,
                },
            ),
        );
        same(
            vid,
            "expected.canonicalString",
            canonical.as_str(),
            text(expected, "canonicalString"),
        );

        let responses = vector["responses"].as_array().expect("responses");
        let per_party = expected["perParty"].as_array().expect("perParty");
        same(
            vid,
            "responses vs perParty",
            responses.len(),
            per_party.len(),
        );
        for response in responses {
            let party_id = text(response, "partyId");
            let pvid = format!("{vid}/{party_id}");
            let capsa = &response["capsa"];
            let private_text = text(
                some(
                    vid,
                    "the party of a response",
                    parties
                        .iter()
                        .find(|p| p["partyId"].as_str() == Some(party_id)),
                ),
                "privateKeyBundle",
            );
            let want = some(
                &pvid,
                "an expected.perParty entry",
                per_party
                    .iter()
                    .find(|p| p["partyId"].as_str() == Some(party_id)),
            );

            // The real receiver.
            let (decrypted, key_bytes) = ok(
                &pvid,
                "decrypt_capsa_stateless",
                decrypt_capsa_stateless(
                    capsa,
                    requested_id,
                    &[private_text],
                    Some(party_id),
                    KeychainSource::Fetched,
                ),
            );
            same(
                &pvid,
                "creatorKeyFingerprint",
                decrypted.creator_key_fingerprint.as_str(),
                text(expected, "creatorKeyFingerprint"),
            );
            same(
                &pvid,
                "creatorKeyFingerprint vs the creator party",
                decrypted.creator_key_fingerprint.as_str(),
                creator_fingerprint,
            );
            same_bytes(
                &pvid,
                "masterKeyHex",
                &key_bytes,
                &bytes(want, "masterKeyHex"),
            );
            same_bytes(&pvid, "inputs.masterKeyHex", &key_bytes, &master_key);

            // The shared secret and the wrap key, through the SDK's own steps for the party's
            // entry.
            let entries = ok(
                &pvid,
                "check_capsa_shape (response)",
                check_capsa_shape(capsa, false, "id"),
            );
            let entry = some(
                &pvid,
                "the party's own entry",
                entries.iter().find(|entry| entry.party == party_id),
            );
            let loaded = ok(
                &pvid,
                "parse_private_bundle",
                parse_private_bundle(private_text),
            );
            let shared = ok(
                &pvid,
                "decapsulate",
                decapsulate(
                    &loaded,
                    some(&pvid, "a kemCiphertext", entry.kem_ciphertext.as_deref()),
                ),
            );
            same_bytes(
                &pvid,
                "sharedSecretHex",
                shared.as_bytes(),
                &bytes(want, "sharedSecretHex"),
            );
            let binding = some(
                &pvid,
                "wrap_binding",
                wrap_binding(requested_id, &entry.party, &entry.fingerprint),
            );
            let wrap_key = some(
                &pvid,
                "derive_wrap_key",
                derive_wrap_key(shared.as_bytes(), &binding),
            );
            same_bytes(
                &pvid,
                "wrapKeyHex",
                wrap_key.as_bytes(),
                &bytes(want, "wrapKeyHex"),
            );

            // The content.
            same(
                &pvid,
                "subject",
                decrypted.subject.as_deref(),
                expected["subject"].as_str(),
            );
            same(
                &pvid,
                "body",
                decrypted.body.as_deref(),
                expected["body"].as_str(),
            );
            let want_structured = Some(&expected["structured"]).filter(|value| !value.is_null());
            let got_structured = decrypted.structured.map(Value::Object);
            same(
                &pvid,
                "structured",
                got_structured.as_ref(),
                want_structured,
            );

            // Every file: the name, then the blob from the vector's directory.
            let want_files = expected["files"].as_array().expect("expected.files");
            same(
                &pvid,
                "number of files",
                decrypted.files.len(),
                want_files.len(),
            );
            let key = some(
                &pvid,
                "a 32-byte master key",
                MasterKey::from_slice(&key_bytes),
            );
            for (file, want_file) in decrypted.files.iter().zip(want_files) {
                let name = ok(
                    &pvid,
                    "decrypt_filename",
                    decrypt_filename(
                        &file.encrypted_filename,
                        &key,
                        &file.filename_iv,
                        &file.filename_auth_tag,
                    ),
                );
                same(
                    &pvid,
                    "filename",
                    name.as_str(),
                    text(want_file, "filename"),
                );
                let blob = read_blob(&format!("{vid}/{}", file.file_id.as_str()));
                let content = ok(
                    &pvid,
                    "decrypt_file_blob",
                    decrypt_file_blob(
                        &key,
                        &VerifiedFile::from(file),
                        blob,
                        requested_id,
                        file.file_id.as_str(),
                        DEFAULT_MAX_DECOMPRESSED_SIZE,
                    ),
                );
                same_bytes(
                    &pvid,
                    &format!("content of {}", file.file_id.as_str()),
                    &content,
                    &bytes(want_file, "contentHex"),
                );
            }
        }
    }
}

// ---- negative.json: the SDK vectors ----

/// How an operation ended when it did not succeed.
enum Failure {
    /// The SDK refused with this code (and, for a build, this `details.reason`).
    Refused(Refusal),
    /// The operation succeeded or failed, but a check of the vector's own `expected` failed.
    Check(String),
}

struct Refusal {
    code: String,
    reason: Option<String>,
    /// The error's `details`, where it has any.
    details: Option<Value>,
}

impl From<SuiteError> for Failure {
    fn from(error: SuiteError) -> Self {
        Self::Refused(Refusal {
            code: error.code.as_str().to_owned(),
            reason: None,
            details: None,
        })
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Refused(Refusal {
            code: error.code().to_owned(),
            reason: error
                .details()
                .and_then(|details| details.get("reason"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            details: error.details().cloned(),
        })
    }
}

fn refused(code: &str) -> Failure {
    Failure::Refused(Refusal {
        code: code.to_owned(),
        reason: None,
        details: None,
    })
}

type Done = Result<(), Failure>;

/// Compares how a vector ended with `expectedCode` (and `expectedReason`).
fn judge(vector: &Value, done: Done) -> Result<(), String> {
    let vid = id(vector);
    match (&vector["expectedCode"], done) {
        (_, Err(Failure::Check(message))) => Err(format!("{vid}: {message}")),
        (Value::Null, Ok(())) => Ok(()),
        (Value::Null, Err(Failure::Refused(refusal))) => Err(format!(
            "{vid}: a positive control was refused with {}",
            refusal.code
        )),
        (Value::String(want), Ok(())) => Err(format!("{vid}: accepted, expected {want}")),
        (Value::String(want), Err(Failure::Refused(refusal))) => {
            if refusal.code != *want {
                return Err(format!("{vid}: got {}, expected {want}", refusal.code));
            }
            let want_reason = vector.get("expectedReason").and_then(Value::as_str);
            if want_reason.is_some() && refusal.reason.as_deref() != want_reason {
                return Err(format!(
                    "{vid}: reason {:?}, expectedReason {want_reason:?}",
                    refusal.reason
                ));
            }
            // `expectedDetails`: the `details` members the error must carry (N170, N199).
            if let Some(details) = vector.get("expectedDetails").and_then(Value::as_object) {
                for (name, want) in details {
                    let got = refusal.details.as_ref().and_then(|d| d.get(name));
                    if got != Some(want) {
                        return Err(format!("{vid}: details.{name} is {got:?}, expected {want}"));
                    }
                }
            }
            Ok(())
        }
        (other, _) => Err(format!("{vid}: expectedCode is {other}")),
    }
}

/// `appliesTo` when it has exactly one element, else an empty string.
fn applies_to(vector: &Value) -> &str {
    match vector["appliesTo"].as_array().map(Vec::as_slice) {
        Some([only]) => only.as_str().unwrap_or(""),
        _ => "",
    }
}

/// The vectors an SDK runs for one operation.
fn sdk_vectors(operation: &str) -> Vec<&'static Value> {
    negative()
        .iter()
        .filter(|vector| {
            applies_to(vector) == "sdk" && vector["operation"].as_str() == Some(operation)
        })
        .collect()
}

fn report(operation: &str, total: usize, failures: &[String]) {
    assert_eq!(
        total,
        expected_count(&SDK_VECTORS_PER_OPERATION, operation),
        "number of sdk vectors with the operation {operation}"
    );
    assert!(
        failures.is_empty(),
        "{} of {total} {operation} vectors failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn run_sync(operation: &str, run: fn(&Value) -> Done) {
    let vectors = sdk_vectors(operation);
    let failures: Vec<String> = vectors
        .iter()
        .filter_map(|vector| judge(vector, run(vector)).err())
        .collect();
    report(operation, vectors.len(), &failures);
}

// verify-bundle

fn verify_bundle_op(vector: &Value) -> Done {
    let input = &vector["input"];
    let fingerprint = input.get("fingerprint").and_then(Value::as_str);
    if let Some(bundle_text) = input.get("publicKeyBundleText") {
        let bundle_text = bundle_text
            .as_str()
            .expect("publicKeyBundleText is a string");
        let keys = validate_public_bundle_text(bundle_text)?;
        if fingerprint.is_some() {
            check_public_bundle(&public_bundle_json(&keys), fingerprint)?;
        }
        return Ok(());
    }
    check_public_bundle(&input["publicKeyBundle"], fingerprint)?;
    Ok(())
}

#[test]
fn negative_verify_bundle_vectors() {
    run_sync("verify-bundle", verify_bundle_op);
}

// load-private-bundle

fn load_private_bundle_op(vector: &Value) -> Done {
    let bundle_bytes = some(
        id(vector),
        "a private bundle text in one of the three forms",
        text_bytes(&vector["input"], "privateKeyBundle"),
    );
    parse_private_bundle_bytes(&bundle_bytes)?;
    Ok(())
}

#[test]
fn negative_load_private_bundle_vectors() {
    run_sync("load-private-bundle", load_private_bundle_op);
}

// decrypt-capsa and decrypt-file

/// Verifies and decrypts the capsa of a `decrypt-capsa` or `decrypt-file` input, as the client
/// does: a capsa text, in any of its three forms, is parsed from its bytes with the client's own
/// response parser first.
fn decrypt_input(input: &Value) -> Result<(crate::DecryptedCapsa, Vec<u8>), Failure> {
    let requested_id = text(input, "requestedId");
    let party = input.get("partyId").and_then(Value::as_str);
    let private_text = text(input, "privateKeyBundle");
    let source = if input.get("localKeychain").and_then(Value::as_bool) == Some(true) {
        KeychainSource::Local
    } else {
        KeychainSource::Fetched
    };
    let capsa = match text_bytes(input, "capsaText") {
        Some(capsa_bytes) => match parse_capsa_body(&capsa_bytes, requested_id)? {
            Some(value) => value,
            None => return Err(refused(StateErrorCode::InvalidResponse.as_str())),
        },
        None => input["capsa"].clone(),
    };
    match decrypt_capsa_stateless(&capsa, requested_id, &[private_text], party, source) {
        Ok(opened) => Ok(opened),
        // The stateless form carries no `details`. A `PRIVATE_KEY_NOT_AVAILABLE` is run
        // again through the SDK's own path, which names the entry's fingerprint.
        Err(error) if error.code == SuiteCode::PrivateKeyNotAvailable => {
            let mut ring = PrivateKeyRing::new();
            ring.set_current(private_text)
                .expect("the bundle loaded in the first run");
            let caller = party.map(PartyId::from);
            match decrypt_capsa(&capsa, requested_id, &ring, caller.as_ref(), source) {
                Err(refusal) => Err(Failure::from(refusal)),
                Ok(_) => Err(Failure::Check(
                    "the stateless run refused with PRIVATE_KEY_NOT_AVAILABLE, the SDK path did not"
                        .to_owned(),
                )),
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn decrypt_capsa_op(vector: &Value) -> Done {
    let (decrypted, _) = decrypt_input(&vector["input"])?;
    if let Some(want) = vector.pointer("/expected/subject").and_then(Value::as_str) {
        if decrypted.subject.as_deref() != Some(want) {
            return Err(Failure::Check(format!(
                "subject is {:?}, expected {want:?}",
                decrypted.subject
            )));
        }
    }
    Ok(())
}

#[test]
fn negative_decrypt_capsa_vectors() {
    run_sync("decrypt-capsa", decrypt_capsa_op);
}

fn decrypt_file_op(vector: &Value) -> Done {
    let input = &vector["input"];
    let (decrypted, key_bytes) = decrypt_input(input)?;
    let file_id = text(input, "fileId");
    // A file that is not in the capsa is the client's FILE_NOT_FOUND (a state error), as
    // `CapsaraClient::download_file` reports it.
    let Some(file) = decrypted
        .files
        .iter()
        .find(|file| file.file_id.as_str() == file_id)
    else {
        return Err(refused(StateErrorCode::FileNotFound.as_str()));
    };
    let blob = read_blob(text(input, "blob"));
    let max = input
        .get("maxDecompressedSize")
        .map_or(DEFAULT_MAX_DECOMPRESSED_SIZE, |value| {
            value.as_u64().expect("maxDecompressedSize is an integer")
        });
    let key = MasterKey::from_slice(&key_bytes).expect("a 32-byte master key");
    decrypt_file_blob(
        &key,
        &VerifiedFile::from(file),
        blob,
        text(input, "requestedId"),
        file_id,
        max,
    )?;
    Ok(())
}

#[test]
fn negative_decrypt_file_vectors() {
    run_sync("decrypt-file", decrypt_file_op);
}

// unwrap

/// One keychain entry opened with a private bundle: the receiver's `unwrap_entry`,
/// with no capsa and no signature around them. The fields decode as the receiver's key material
/// pass does.
fn unwrap_op(vector: &Value) -> Done {
    let input = &vector["input"];
    let bundle = parse_private_bundle(text(input, "privateKeyBundle"))?;
    let iv = base64url_decode_exact(text(input, "iv"), 12)
        .map_err(|_| refused("INVALID_ENCRYPTED_KEY"))?;
    let encrypted_key = base64url_decode_exact(text(input, "encryptedKey"), 48)
        .map_err(|_| refused("INVALID_ENCRYPTED_KEY"))?;
    let kem_ciphertext = base64url_decode_exact(text(input, "kemCiphertext"), 1665)
        .map_err(|_| refused("INVALID_KEM_CIPHERTEXT"))?;
    let entry = CheckedEntry {
        party: text(input, "partyId").to_owned(),
        fingerprint: text(input, "fingerprint").to_owned(),
        permissions: Vec::new(),
        acting_for: Vec::new(),
        salt: vec![0; 16],
        iv,
        encrypted_key: Some(encrypted_key),
        kem_ciphertext: Some(kem_ciphertext),
    };
    unwrap_entry(text(input, "capsaId"), &entry, &bundle)?;
    Ok(())
}

#[test]
fn negative_unwrap_vectors() {
    run_sync("unwrap", unwrap_op);
}

// build

/// The party keys response body a server sends for `parties`: the vector's `partyId` is the
/// answer's `id`, and `isDelegate`, where a record has it, is passed on as it is.
fn parties_wire_body(parties: &[Value]) -> Vec<u8> {
    let records: Vec<Value> = parties
        .iter()
        .map(|party| {
            let mut record = Map::new();
            record.insert("id".to_owned(), party["partyId"].clone());
            record.insert(
                "publicKeyBundle".to_owned(),
                party["publicKeyBundle"].clone(),
            );
            if let Some(fingerprint) = party.get("fingerprint") {
                record.insert("fingerprint".to_owned(), fingerprint.clone());
            }
            if let Some(delegate) = party.get("isDelegate") {
                record.insert("isDelegate".to_owned(), delegate.clone());
            }
            Value::Object(record)
        })
        .collect();
    serde_json::to_vec(&json!({ "parties": records })).expect("the body serializes")
}

/// Serves `body` unchanged from a mock key route and reads it with the SDK's party keys reader,
/// `KeyService::fetch_party_keys`, asking for `ids`.
async fn read_party_keys(body: Vec<u8>, ids: &[PartyId]) -> Result<Vec<crate::PartyKey>, Error> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/party/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&server)
        .await;
    let mut retry = RetryConfig::new();
    retry.max_retries = 0;
    let http = Arc::new(
        HttpClient::new(
            &server.uri(),
            "UA/1.0".to_owned(),
            TimeoutConfig::new(),
            RetryPolicy::from_config(&retry, &Logger::silent()),
        )
        .expect("an HTTP client"),
    );
    let auth = Arc::new(AuthService::new(http, None, None, Logger::silent()));
    auth.set_token(AccessToken::new("test-token"));
    KeyService::new(auth).fetch_party_keys(ids).await
}

/// The time the build vectors run at: a fixed minute, so that no result depends on the clock.
const BUILD_NOW_MS: i64 = 1_800_000_000_000;
const DAY_MS: i64 = 86_400_000;

/// `{ "path", "char", "length" }` fills of a build input (13.2.1): the string at the dotted
/// `path` becomes `length` copies of `char`. The build vectors use no other form.
fn apply_build_fill(input: &Value) -> Value {
    let mut filled = input.clone();
    let fills = filled
        .as_object_mut()
        .and_then(|object| object.remove("fill"))
        .map(|fill| fill.as_array().expect("fill is an array").clone())
        .unwrap_or_default();
    for fill in fills {
        let path = text(&fill, "path");
        let character = text(&fill, "char");
        let length = usize::try_from(fill["length"].as_u64().expect("length is a number"))
            .expect("length fits");
        // The fill replaces the member it names, which may be absent from the stored input.
        let mut slot = &mut filled;
        for segment in path.split('.') {
            slot = slot
                .as_object_mut()
                .unwrap_or_else(|| panic!("fill path {path}: {segment} is not in an object"))
                .entry(segment)
                .or_insert(Value::Null);
        }
        *slot = Value::String(character.repeat(length));
    }
    filled
}

/// A relative date of a build vector (13.2.1) in milliseconds: `-1d`, `+1d`, `maxExpirationDays`
/// or `maxExpirationDays+1d`, from [`BUILD_NOW_MS`], with the days the builder's limits give.
// reason: the limit is a whole number of days held as the f64 the other SDKs use
#[allow(clippy::cast_possible_truncation)]
fn build_offset_ms(offset: &str) -> i64 {
    // 3650 days: the builder's own fallback for `maxExpirationDays`.
    let max_days = SystemLimits::fallback().max_expiration_days as i64;
    let (base, rest) = offset
        .strip_prefix("maxExpirationDays")
        .map_or((0, offset), |rest| (max_days, rest));
    let delta: i64 = if rest.is_empty() {
        0
    } else {
        rest.strip_suffix('d')
            .and_then(|days| days.parse().ok())
            .unwrap_or_else(|| panic!("{offset} is not a relative date"))
    };
    BUILD_NOW_MS + (base + delta) * DAY_MS
}

fn expires_at_ms(ms: i64) -> ExpiresAt {
    ExpiresAt::At(
        std::time::SystemTime::UNIX_EPOCH
            + Duration::from_millis(u64::try_from(ms).expect("a date after 1970")),
    )
}

async fn build_op(vector: &Value) -> Done {
    let vid = id(vector);
    let filled = apply_build_fill(&vector["input"]);
    let input = &filled;
    let creator_id = text(input, "creatorPartyId");
    let creator_text = text(input, "creatorPrivateKeyBundle");
    let creator_bundle = parse_private_bundle(creator_text)?;
    // `recipients` lists party IDs added with the public calls; `recipient` states one
    // recipient with its permissions and `actingFor`.
    let listed: Option<Vec<&str>> = input
        .get("recipients")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .map(|party| party.as_str().expect("a recipient is a party id"))
                .collect()
        });
    let recipient = &input["recipient"];
    // The body the key service answers with: the vector's records in wire form, or the raw body
    // exactly as received. Either way it is asked for the creator and the recipients.
    let body = text_bytes(input, "partiesBody")
        .unwrap_or_else(|| parties_wire_body(input["parties"].as_array().expect("parties")));
    let asked: Vec<PartyId> = std::iter::once(PartyId::from(creator_id))
        .chain(listed.as_ref().map_or_else(
            || vec![PartyId::from(text(recipient, "partyId"))],
            |list| list.iter().copied().map(PartyId::from).collect(),
        ))
        .collect();
    // A bundle or body the reader refuses is refused here, before the builder is used. With
    // `partiesDirect` the records go to the builder as they are, without the reader (N170).
    let party_keys = if input.get("partiesDirect").and_then(Value::as_bool) == Some(true) {
        let wire: Value = serde_json::from_slice(&body).expect("the wire body is JSON");
        wire["parties"]
            .as_array()
            .expect("parties")
            .iter()
            .map(|record| {
                serde_json::from_value::<crate::PartyKey>(record.clone())
                    .expect("a party key record")
            })
            .collect()
    } else {
        read_party_keys(body, &asked).await?
    };

    let builder = CapsaBuilder::new(
        PartyId::from(creator_id),
        creator_bundle.clone(),
        SystemLimits::fallback(),
    )?;
    let mut builder = if let Some(list) = &listed {
        builder.add_recipients(list.iter().copied())?
    } else {
        let permissions = string_array(recipient, "permissions");
        let acting_for = recipient.get("actingFor").map(|_| {
            string_array(recipient, "actingFor")
                .into_iter()
                .map(PartyId::from)
                .collect::<Vec<_>>()
        });
        builder.with_recipient_config(
            PartyId::from(text(recipient, "partyId")),
            permissions,
            acting_for,
        )
    }
    .with_clock_ms(BUILD_NOW_MS)
    .with_expiration(expires_at_ms(
        input
            .get("expiresAtOffset")
            .and_then(Value::as_str)
            .map_or(BUILD_NOW_MS + 400 * DAY_MS, build_offset_ms),
    ))?;
    if let Some(subject) = input.get("subject").and_then(Value::as_str) {
        builder = builder.with_subject(subject);
    }
    if let Some(body) = input.get("body").and_then(Value::as_str) {
        builder = builder.with_body(body);
    }
    if let Some(structured) = input.get("structured").and_then(Value::as_object) {
        builder = builder.with_structured(structured.clone());
    }
    let without_creator_access =
        input.get("withoutCreatorAccess").and_then(Value::as_bool) == Some(true);
    if without_creator_access {
        builder = builder.without_creator_access();
    }
    if let Some(metadata) = input.get("metadata") {
        let mut set = crate::CapsaMetadata::new();
        set.label = metadata
            .get("label")
            .and_then(Value::as_str)
            .map(str::to_owned);
        set.notes = metadata
            .get("notes")
            .and_then(Value::as_str)
            .map(str::to_owned);
        set.tags = metadata.get("tags").map(|_| string_list(metadata, "tags"));
        set.related_packages = metadata
            .get("relatedPackages")
            .map(|_| string_list(metadata, "relatedPackages"));
        builder = builder.with_metadata(set);
    }
    // A refusal at add_file is the vector's code. A file given by path (`fromPath`) is written
    // to a temporary directory under its own name and added by path; an absent or empty
    // `mimetype` is passed on as it is, for the builder to read as unspecified (3.5).
    let scratch = std::env::temp_dir().join(format!("pq1-build-{vid}"));
    for file in input
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let content = hex_decode(text(file, "contentHex")).expect("contentHex is hex");
        let filename = text(file, "filename");
        let mimetype = file.get("mimetype").and_then(Value::as_str);
        let mut added = if file.get("fromPath").and_then(Value::as_bool) == Some(true) {
            std::fs::create_dir_all(&scratch).expect("a scratch directory");
            let path = scratch.join(filename);
            std::fs::write(&path, &content).expect("a scratch file");
            FileInput::from_path(path, Some(filename), mimetype)
        } else {
            FileInput::from_bytes(content, filename, mimetype)
        };
        if let Some(transform) = file.get("transform").and_then(Value::as_str) {
            added = added.with_transform(transform);
        }
        if let Some(offset) = file.get("expiresAtOffset").and_then(Value::as_str) {
            added = added.with_expiration(expires_at_ms(build_offset_ms(offset)));
        }
        builder = builder.add_file(added)?;
    }
    if let Some(ivs) = input.get("ivs").and_then(Value::as_array) {
        let list: Vec<[u8; 12]> = ivs
            .iter()
            .map(|iv| {
                let raw = hex_decode(iv.as_str().expect("an iv is a string")).expect("iv is hex");
                <[u8; 12]>::try_from(raw.as_slice()).expect("an iv is 12 bytes")
            })
            .collect();
        assert!(!list.is_empty(), "{vid}: ivs is empty");
        // The builder's draw order is not specified: the values cycle if it asks for more.
        let next = AtomicUsize::new(0);
        builder = builder.with_iv_allocator(move || {
            let index = next.fetch_add(1, Ordering::Relaxed) % list.len();
            list.get(index).copied().unwrap_or([0; 12])
        });
    }
    let built = builder.build(&party_keys);
    // The files given by path have been read: the scratch directory goes either way.
    let _ = std::fs::remove_dir_all(&scratch);
    let built = built?;

    // The vector built successfully: its own expectations.
    let check = |message: String| Err(Failure::Check(message));
    let capsa_json = serde_json::to_value(&built.capsa).expect("the capsa serializes");
    if let Some(expected) = vector.get("expected") {
        for name in string_list(expected, "present") {
            if capsa_json.get(&name).is_none() {
                return check(format!("the built capsa has no {name}"));
            }
        }
        for name in string_list(expected, "absent") {
            if capsa_json.get(&name).is_some() {
                return check(format!("the built capsa has {name}"));
            }
        }
        if let Some(want_files) = expected.get("files").and_then(Value::as_array) {
            let got: Vec<&str> = built
                .capsa
                .files
                .iter()
                .map(|file| file.mimetype.as_str())
                .collect();
            let want: Vec<&str> = want_files
                .iter()
                .map(|file| text(file, "mimetype"))
                .collect();
            if got != want {
                return check(format!("media types are {got:?}, expected {want:?}"));
            }
        }
        if let Some(want) = expected
            .get("creatorEntryFingerprint")
            .and_then(Value::as_str)
        {
            let in_list = built
                .recipient_key_fingerprints
                .iter()
                .find(|entry| entry.party.as_str() == creator_id)
                .map(|entry| entry.fingerprint.as_str());
            if in_list != Some(want) {
                return check(format!(
                    "recipient_key_fingerprints gives {in_list:?} for the creator, expected {want}"
                ));
            }
            let in_keychain = built
                .capsa
                .keychain
                .keys
                .iter()
                .find(|entry| entry.party.as_str() == creator_id)
                .map(|entry| entry.fingerprint.as_str());
            if in_keychain != Some(want) {
                return check(format!(
                    "the creator's keychain entry has {in_keychain:?}, expected {want}"
                ));
            }
        }
    }

    if let Some(want_keychain) = vector
        .pointer("/expected/keychain")
        .and_then(Value::as_array)
    {
        let got = &built.capsa.keychain.keys;
        if got.len() != want_keychain.len() {
            return check(format!(
                "the keychain has {} entries, expected {}",
                got.len(),
                want_keychain.len()
            ));
        }
        for (position, (entry, want)) in got.iter().zip(want_keychain).enumerate() {
            let party = text(want, "party");
            if entry.party.as_str() != party {
                return check(format!(
                    "entry {position} is for {}, expected {party}",
                    entry.party.as_str()
                ));
            }
            let fingerprint = text(want, "fingerprint");
            if entry.fingerprint != fingerprint {
                return check(format!(
                    "entry {position} has fingerprint {}, expected {fingerprint}",
                    entry.fingerprint
                ));
            }
            // A key is an encrypted key and a KEM ciphertext, both set or both empty.
            let key_present = !entry.encrypted_key.is_empty() && !entry.kem_ciphertext.is_empty();
            let key_absent = entry.encrypted_key.is_empty() && entry.kem_ciphertext.is_empty();
            let want_key = want["hasKey"].as_bool().expect("hasKey is a boolean");
            if !(key_present || key_absent) || key_present != want_key {
                return check(format!(
                    "entry {position} for {party}: key present {key_present}, key absent \
                     {key_absent}, expected hasKey {want_key}"
                ));
            }
            let permissions = string_list(want, "permissions");
            if entry.permissions != permissions {
                return check(format!(
                    "entry {position} for {party} has permissions {:?}, expected {permissions:?}",
                    entry.permissions
                ));
            }
            // A null actingFor in the vector is an entry that has none.
            let acting_for: Vec<&str> = entry
                .acting_for
                .iter()
                .flatten()
                .map(PartyId::as_str)
                .collect();
            let want_acting_for = string_list(want, "actingFor");
            if acting_for != want_acting_for {
                return check(format!(
                    "entry {position} for {party} acts for {acting_for:?}, expected {want_acting_for:?}"
                ));
            }
        }
    }

    // Without creator access the creator has no entry and cannot open the capsa, and the vector
    // holds no private bundle for the recipient: the recipient's opening is the unit test
    // `a_capsa_built_without_creator_access_opens_for_the_recipient_and_not_for_the_sender`.
    if without_creator_access {
        return Ok(());
    }

    // The creator can decrypt what was built: the built capsa is put in response shape with the
    // creator's own entry and opened with the creator's private bundle.
    let creator_party = PartyId::from(creator_id);
    let response = response_capsa(
        &built,
        &creator_party,
        &creator_bundle.public,
        Some(&creator_party),
    );
    let (decrypted, _) = decrypt_capsa_stateless(
        &response,
        built.capsa.package_id.as_str(),
        &[creator_text],
        Some(creator_id),
        KeychainSource::Fetched,
    )
    .map_err(|error| {
        Failure::Check(format!(
            "the creator cannot decrypt the built capsa: {}",
            error.code.as_str()
        ))
    })?;
    let non_empty = |name: &str| {
        input
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    if decrypted.subject.as_deref() != non_empty("subject")
        || decrypted.body.as_deref() != non_empty("body")
    {
        return check("the creator decrypts another subject or body than was built".to_owned());
    }
    Ok(())
}

fn string_list(value: &Value, name: &str) -> Vec<String> {
    value
        .get(name)
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .map(|item| item.as_str().expect("a list of strings").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn negative_build_vectors() {
    let vectors = sdk_vectors("build");
    let mut failures = Vec::new();
    for vector in &vectors {
        // N189 is for SDKs whose strings can hold a lone surrogate; Rust's cannot.
        if UTF16_ONLY_VECTORS.contains(&id(vector)) {
            continue;
        }
        if let Err(failure) = judge(vector, build_op(vector).await) {
            failures.push(failure);
        }
    }
    report("build", vectors.len(), &failures);
}

// call

/// `getCapsa`, `deleteCapsa`, `getAudit` or `downloadFile` with the vector's ids, on a client
/// that has a token and talks to a mock server. The SDK must refuse a malformed id before it
/// sends anything, so the mock server must see no request.
async fn call_op(vector: &Value) -> Done {
    let input = &vector["input"];
    let server = MockServer::start().await;
    let mut options = crate::ClientOptions::new();
    options.retry.max_retries = 0;
    options.access_token = Some(AccessToken::new("test-token"));
    let client = crate::CapsaraClient::with_options(server.uri(), options)?;
    let capsa_id = crate::CapsaId::from(text(input, "capsaId"));
    let result = match text(input, "call") {
        "getCapsa" => client.get_capsa(&capsa_id).await.map(drop),
        "deleteCapsa" => client.delete_capsa(&capsa_id).await,
        "getAudit" => client
            .get_audit_entries(&capsa_id, &crate::AuditFilters::default())
            .await
            .map(drop),
        "downloadFile" => client
            .download_file(&capsa_id, &crate::FileId::from(text(input, "fileId")))
            .await
            .map(drop),
        other => panic!("{}: unknown call {other}", id(vector)),
    };
    let sent = server.received_requests().await.unwrap_or_default().len();
    if sent != 0 {
        return Err(Failure::Check(format!("{sent} request(s) were sent")));
    }
    Ok(result?)
}

#[tokio::test]
async fn negative_call_vectors() {
    let vectors = sdk_vectors("call");
    let mut failures = Vec::new();
    for vector in &vectors {
        if let Err(failure) = judge(vector, call_op(vector).await) {
            failures.push(failure);
        }
    }
    report("call", vectors.len(), &failures);
}

// completeness

#[test]
fn the_vectors_only_a_utf16_sdk_runs_are_the_ones_that_give_text_in_parts() {
    let mut with_parts: Vec<&str> = sdk_vectors("build")
        .into_iter()
        .filter(|vector| {
            let input = &vector["input"];
            ["subjectParts", "bodyParts", "structuredParts"]
                .iter()
                .any(|name| input.get(*name).is_some())
                || input["files"]
                    .as_array()
                    .is_some_and(|files| files.iter().any(|f| f.get("filenameParts").is_some()))
        })
        .map(id)
        .collect();
    with_parts.sort_unstable();
    assert_eq!(with_parts, UTF16_ONLY_VECTORS);
}

#[test]
fn every_negative_vector_is_accounted_for() {
    const SDK_OPERATIONS: [&str; 7] = [
        "verify-bundle",
        "load-private-bundle",
        "decrypt-capsa",
        "decrypt-file",
        "unwrap",
        "build",
        "call",
    ];
    // Server operations cannot be run against an SDK.
    const SERVER_OPERATIONS: [&str; 3] = ["upload", "register-key", "request"];
    let mut sdk_total = 0;
    for vector in negative() {
        let vid = id(vector);
        let side = applies_to(vector);
        assert!(
            side == "sdk" || side == "server",
            "{vid}: appliesTo is not exactly [\"sdk\"] or [\"server\"]"
        );
        assert_ne!(
            vector.get("pending").and_then(Value::as_bool),
            Some(true),
            "{vid}: the vector is pending"
        );
        assert!(
            vector["expectedCode"].is_null() || vector["expectedCode"].is_string(),
            "{vid}: expectedCode is neither a string nor null"
        );
        let operation = vector["operation"].as_str().unwrap_or("");
        if side == "sdk" {
            assert!(
                SDK_OPERATIONS.contains(&operation),
                "{vid}: the sdk operation {operation:?} is not one of the seven an SDK runs"
            );
            sdk_total += 1;
        } else {
            assert!(
                SERVER_OPERATIONS.contains(&operation),
                "{vid}: the server operation {operation:?} is unknown"
            );
        }
    }
    // Every sdk vector is picked up by exactly one operation test above.
    let picked_up: usize = SDK_OPERATIONS
        .iter()
        .map(|operation| sdk_vectors(operation).len())
        .sum();
    assert_eq!(picked_up, sdk_total, "sdk vectors picked up vs in the file");
    assert_eq!(sdk_total, 298, "sdk vectors in negative.json");
    assert_eq!(
        negative().len().saturating_sub(sdk_total),
        203,
        "server vectors in negative.json"
    );
    assert_eq!(
        SDK_VECTORS_PER_OPERATION
            .iter()
            .map(|(_, count)| count)
            .sum::<usize>(),
        sdk_total,
        "the per-operation counts add up to the sdk vectors"
    );
    // The vectors whose input is JSON text are exactly the listed ones, and each is among the
    // sdk vectors run by its operation's test.
    let mut json_text: Vec<&str> = negative()
        .iter()
        .filter(|vector| applies_to(vector) == "sdk")
        .filter(|vector| {
            TEXT_MEMBERS
                .iter()
                .any(|member| vector["input"].get(member).is_some())
        })
        .map(id)
        .collect();
    json_text.sort_unstable();
    assert_eq!(json_text, JSON_TEXT_VECTORS, "the JSON text vectors");
}
