//! Wire-shape, id and secret tests for the model layer. The TypeScript suite has no unit file for
//! these types.

use serde_json::{Value, json};

use crate::crypto::suite::SuiteCode;
use crate::crypto::suite::bundle::public_bundle_json;
use crate::ids::{BatchId, CapsaId, FileId, PartyId};
use crate::secrets::{AccessToken, Password, PrivateKeyBundle, RefreshToken};
use crate::types::{
    AuditEntriesResponse, AuthResponse, Capsa, CapsaListResponse, CapsaMetadata,
    GeneratedKeyBundle, IsDelegate, KeyHistoryEntry, PartyKey, PublicKeyBundle, SendResult,
};

use super::support::TestParty;

fn capsa_json() -> Value {
    json!({
        "id": "capsa_abc",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "updatedAt": "2026-01-02T00:00:00.000Z",
        "status": "legal_hold",
        "creator": "party_c",
        "creatorSigningKeys": {
            "mlDsa87PublicKey": "k1",
            "ecdsaP384PublicKey": "k2",
            "encryptionKeysHash": "a".repeat(64)
        },
        "version": "3.0.0",
        "suite": "CAPSARA-PQ1",
        "keyCommitment": "b".repeat(64),
        "signatures": [
            { "algorithm": "ML-DSA-87", "signature": "s1" },
            { "algorithm": "ECDSA-P384-SHA384", "signature": "s2" }
        ],
        "keychain": {
            "keys": [{
                "party": "party_c", "encryptedKey": "ek", "kemCiphertext": "kem", "iv": "iv",
                "salt": "salt", "fingerprint": "fp", "permissions": [], "actingFor": ["party_r"]
            }],
            "digests": ["d".repeat(64)]
        },
        "files": [{
            "fileId": "file_x.enc", "encryptedFilename": "ef", "filenameIV": "fiv",
            "filenameAuthTag": "ft", "iv": "iv", "authTag": "tag", "mimetype": "text/plain",
            "size": 10, "hash": "h", "hashAlgorithm": "SHA-256", "compressed": true,
            "compressionAlgorithm": "gzip", "originalSize": 40
        }],
        "encryptedSubject": "es", "subjectIV": "siv", "subjectAuthTag": "st",
        "accessControl": { "expiresAt": "2027-01-01T00:00:00.000Z" },
        "metadata": { "label": "L", "tags": ["a"] },
        "totalSize": 10,
        "someFutureField": { "ignored": true }
    })
}

// ---- Capsa wire shape ----

#[test]
fn capsa_reads_the_server_shape_and_ignores_unknown_fields() {
    let capsa: Capsa = serde_json::from_value(capsa_json()).unwrap();
    assert_eq!(capsa.id, "capsa_abc");
    assert_eq!(capsa.creator, "party_c");
    assert_eq!(capsa.status.as_deref(), Some("legal_hold"));
    assert_eq!(capsa.version, "3.0.0");
    assert_eq!(capsa.suite, "CAPSARA-PQ1");
    assert_eq!(capsa.key_commitment, "b".repeat(64));
    assert_eq!(capsa.signatures[0].algorithm, "ML-DSA-87");
    assert_eq!(capsa.signatures[1].signature, "s2");
    let signing = capsa.creator_signing_keys.as_ref().unwrap();
    assert_eq!(signing.ml_dsa_87_public_key, "k1");
    assert_eq!(signing.ecdsa_p384_public_key, "k2");
    assert_eq!(signing.encryption_keys_hash, "a".repeat(64));
    assert_eq!(capsa.files[0].filename_iv, "fiv");
    assert_eq!(capsa.files[0].original_size, Some(40));
    assert_eq!(capsa.subject_iv.as_deref(), Some("siv"));
    let entry = &capsa.keychain.keys[0];
    assert_eq!(entry.acting_for.as_ref().unwrap()[0], "party_r");
    assert_eq!(entry.kem_ciphertext, "kem");
    assert_eq!(entry.salt, "salt");
    assert_eq!(
        capsa.keychain.digests.as_deref(),
        Some(["d".repeat(64)].as_slice())
    );
    assert_eq!(capsa.total_size, 10);
}

#[test]
fn capsa_round_trips_and_omits_absent_optionals() {
    let capsa: Capsa = serde_json::from_value(capsa_json()).unwrap();
    let back = serde_json::to_value(&capsa).unwrap();
    assert!(back.get("someFutureField").is_none());
    assert!(back.get("encryptedBody").is_none());
    assert!(back.get("creatorPublicKey").is_none());
    assert!(back.get("creatorKeyBundle").is_none());
    assert!(back.get("signature").is_none());
    assert_eq!(back["files"][0]["filenameIV"], "fiv");
    assert_eq!(back["subjectIV"], "siv");
    assert_eq!(back["creatorSigningKeys"]["mlDsa87PublicKey"], "k1");
    assert_eq!(back["keychain"]["digests"][0], "d".repeat(64));
    let again: Capsa = serde_json::from_value(back).unwrap();
    assert_eq!(again, capsa);
}

#[test]
fn capsa_defaults_total_size_and_access_control_when_absent() {
    let mut body = capsa_json();
    body.as_object_mut().unwrap().remove("totalSize");
    body.as_object_mut().unwrap().remove("accessControl");
    let capsa: Capsa = serde_json::from_value(body).unwrap();
    assert_eq!(capsa.total_size, 0);
    assert!(capsa.access_control.expires_at.is_none());
}

#[test]
fn capsa_metadata_is_empty_when_every_field_is_unset_or_empty() {
    assert!(CapsaMetadata::new().is_empty());
    let mut metadata = CapsaMetadata::new();
    metadata.tags = Some(Vec::new());
    metadata.label = Some(String::new());
    assert!(metadata.is_empty());
    metadata.notes = Some("n".to_owned());
    assert!(!metadata.is_empty());
}

// ---- PartyKey / IsDelegate ----

#[test]
fn party_key_reads_is_delegate_as_a_flag_or_a_list() {
    let bundle = json!({ "suite": "CAPSARA-PQ1" });
    let flag: PartyKey = serde_json::from_value(json!({
        "id": "p", "publicKeyBundle": bundle, "fingerprint": "f", "isDelegate": true
    }))
    .unwrap();
    assert_eq!(flag.is_delegate, Some(IsDelegate::Flag(true)));
    let list: PartyKey = serde_json::from_value(json!({
        "id": "p", "publicKeyBundle": bundle, "fingerprint": "f", "isDelegate": ["a", "b"]
    }))
    .unwrap();
    assert_eq!(
        list.is_delegate,
        Some(IsDelegate::ActingFor(vec![
            PartyId::new("a"),
            PartyId::new("b")
        ]))
    );
    let none: PartyKey =
        serde_json::from_value(json!({ "id": "p", "publicKeyBundle": bundle, "fingerprint": "f" }))
            .unwrap();
    assert!(none.is_delegate.is_none());
}

#[test]
fn party_key_carries_its_bundle_as_json_unchanged() {
    // The bundle is whatever the server sent; it is validated where it is used
    let party = TestParty::new("party_k");
    let wire = json!({
        "id": "party_k",
        "publicKeyBundle": public_bundle_json(&party.bundle.public),
        "fingerprint": party.bundle.fingerprint,
    });
    let key: PartyKey = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(key, party.party_key());
    assert_eq!(serde_json::to_value(&key).unwrap(), wire);
}

// ---- Pagination, lists, audit ----

#[test]
fn cursor_pagination_reads_has_more_and_cursors() {
    let list: CapsaListResponse = serde_json::from_value(json!({
        "capsas": [{ "id": "capsa_1", "createdAt": "t", "creator": "p" }],
        "pagination": { "limit": 10, "hasMore": true, "nextCursor": "n" }
    }))
    .unwrap();
    assert!(list.pagination.has_more);
    assert_eq!(list.pagination.next_cursor.as_deref(), Some("n"));
    assert!(list.pagination.prev_cursor.is_none());
    assert_eq!(list.capsas[0].id, "capsa_1");
}

#[test]
fn offset_pagination_fields_are_all_optional() {
    let page: AuditEntriesResponse = serde_json::from_value(json!({
        "auditEntries": [{ "timestamp": "t", "party": "p", "action": "created" }],
        "pagination": { "page": 1, "total": 5 }
    }))
    .unwrap();
    assert_eq!(page.pagination.page, Some(1));
    assert_eq!(page.pagination.total, Some(5));
    assert!(page.pagination.limit.is_none());
    assert_eq!(page.audit_entries[0].action, "created");
}

#[test]
fn key_history_entry_accepts_a_null_envelopes_affected() {
    let entry: KeyHistoryEntry = serde_json::from_value(json!({
        "keyFingerprint": "f", "rotatedAt": "t", "rotatedBy": "p", "envelopesAffected": null
    }))
    .unwrap();
    assert!(entry.envelopes_affected.is_none());
    assert!(entry.reason.is_none());
}

#[test]
fn send_result_serializes_without_errors_when_none_failed() {
    let result: SendResult = serde_json::from_value(json!({
        "batchId": "batch_1", "successful": 1, "failed": 0,
        "created": [{ "index": 0, "packageId": "capsa_1", "createdAt": "t" }]
    }))
    .unwrap();
    assert_eq!(result.batch_id, "batch_1");
    let back = serde_json::to_value(&result).unwrap();
    assert!(back.get("errors").is_none());
    assert!(
        back.get("partialSuccess").is_none(),
        "partialSuccess is dropped in every sender, Rust included"
    );
}

#[test]
fn auth_response_reads_tokens_and_is_never_printed() {
    let response: AuthResponse = serde_json::from_value(json!({
        "party": { "id": "p", "email": "e", "name": "n", "type": "api" },
        "accessToken": "ACCESS-SECRET", "refreshToken": "REFRESH-SECRET", "expiresIn": 900
    }))
    .unwrap();
    assert_eq!(response.access_token.as_str(), "ACCESS-SECRET");
    assert_eq!(response.expires_in, Some(900.0));
    let printed = format!("{response:?}");
    assert!(!printed.contains("ACCESS-SECRET"), "{printed}");
    assert!(!printed.contains("REFRESH-SECRET"), "{printed}");
}

#[test]
fn auth_response_carries_no_key_and_ignores_one_if_a_server_still_sends_it() {
    // The login answer names the party, not its key: the key comes from the account key call
    let response: AuthResponse = serde_json::from_value(json!({
        "party": {
            "id": "p", "email": "e", "name": "n", "type": "api",
            "publicKeyBundle": { "suite": "CAPSARA-PQ1" }, "publicKeyFingerprint": "f"
        },
        "accessToken": "a", "refreshToken": "r", "expiresIn": 900
    }))
    .unwrap();
    assert_eq!(response.party.id.as_str(), "p");
    assert_eq!(response.party.email, "e");
}

// ---- GeneratedKeyBundle (key-generator.test.ts) ----

#[test]
fn generated_key_bundle_carries_the_suite_and_the_two_bundles() {
    let generated = GeneratedKeyBundle::generate().unwrap();
    assert_eq!(generated.suite, "CAPSARA-PQ1");
    let public = generated.public_key_bundle.as_json();
    let mut members: Vec<&str> = public
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "ecdhP384PublicKey",
            "ecdsaP384PublicKey",
            "mlDsa87PublicKey",
            "mlKem1024PublicKey",
            "suite"
        ]
    );
    assert_eq!(generated.public_key_bundle.suite(), Some("CAPSARA-PQ1"));
    assert!(
        generated
            .public_key_bundle
            .ml_kem_1024_public_key()
            .is_some()
    );
    assert!(generated.public_key_bundle.ecdh_p384_public_key().is_some());
    assert!(generated.public_key_bundle.ml_dsa_87_public_key().is_some());
    assert!(
        generated
            .public_key_bundle
            .ecdsa_p384_public_key()
            .is_some()
    );
    assert_eq!(
        generated.public_key_bundle.fingerprint().unwrap(),
        generated.public_key_fingerprint
    );
    let private: Value = serde_json::from_str(generated.private_key_bundle.as_str()).unwrap();
    assert_eq!(private["type"], "capsara-private-key-bundle");
    assert_eq!(private["suite"], "CAPSARA-PQ1");
    assert_eq!(
        private["fingerprint"],
        generated.public_key_fingerprint.as_str()
    );
}

#[test]
fn two_generated_key_bundles_differ() {
    let first = GeneratedKeyBundle::generate().unwrap();
    let second = GeneratedKeyBundle::generate().unwrap();
    assert_ne!(first.public_key_fingerprint, second.public_key_fingerprint);
    assert_ne!(first.public_key_bundle, second.public_key_bundle);
}

#[test]
fn generated_key_bundle_debug_shows_no_private_key_material() {
    let generated = GeneratedKeyBundle::generate().unwrap();
    let printed = format!("{generated:?}");
    assert!(
        printed.contains("PrivateKeyBundle(<redacted>)"),
        "{printed}"
    );
    for line in generated
        .private_key_bundle
        .as_str()
        .lines()
        .filter(|line| line.contains("Seed") || line.contains("PrivateKey"))
    {
        let value = line.split('"').nth(3).unwrap();
        assert!(!printed.contains(value), "{printed}");
    }
}

// ---- ids ----

#[test]
fn ids_are_typed_apart_and_serialize_as_plain_strings() {
    assert_eq!(
        serde_json::to_value(CapsaId::new("capsa_1")).unwrap(),
        json!("capsa_1")
    );
    assert_eq!(
        serde_json::to_value(FileId::new("file_1.enc")).unwrap(),
        json!("file_1.enc")
    );
    assert_eq!(
        serde_json::to_value(BatchId::new("batch_1")).unwrap(),
        json!("batch_1")
    );
    let party: PartyId = serde_json::from_value(json!("party_1")).unwrap();
    assert_eq!(party.to_string(), "party_1");
    assert_eq!("x".parse::<PartyId>().unwrap(), PartyId::from("x"));
}

// ---- secrets ----

#[test]
fn every_secret_type_prints_no_key_material() {
    let secret = "SUPER-SECRET-VALUE";
    let outputs = [
        format!(
            "{:?} {}",
            PrivateKeyBundle::new(secret),
            PrivateKeyBundle::new(secret)
        ),
        format!("{:?} {}", Password::new(secret), Password::new(secret)),
        format!(
            "{:?} {}",
            AccessToken::new(secret),
            AccessToken::new(secret)
        ),
        format!(
            "{:?} {}",
            RefreshToken::new(secret),
            RefreshToken::new(secret)
        ),
    ];
    for printed in outputs {
        assert!(!printed.contains(secret), "{printed}");
        assert!(printed.contains("<redacted>"), "{printed}");
    }
}

#[test]
fn public_key_bundle_validates_where_it_is_used_not_where_it_is_held() {
    // A held bundle is any JSON; `fingerprint` validates it
    let invalid = PublicKeyBundle::from_json(json!("not a bundle"));
    assert_eq!(invalid.suite(), None);
    assert_eq!(invalid.as_json(), &json!("not a bundle"));
    let error = invalid.fingerprint().unwrap_err();
    assert_eq!(error.code(), SuiteCode::InvalidPublicKey.as_str());
    assert_eq!(error.status_code(), 0);
    let party = TestParty::new("party_b");
    let valid = PublicKeyBundle::from_json(public_bundle_json(&party.bundle.public));
    assert_eq!(valid.fingerprint().unwrap(), party.bundle.fingerprint);
    assert_eq!(valid.fingerprint().unwrap().len(), 64);
    assert_eq!(valid.clone().into_json(), *valid.as_json());
}

#[test]
fn private_key_bundle_round_trips_its_text_through_as_str() {
    let generated = GeneratedKeyBundle::generate().unwrap();
    let text = generated.private_key_bundle.as_str().to_owned();
    assert_eq!(PrivateKeyBundle::new(text.as_str()).as_str(), text);
}

#[test]
fn capsa_reads_an_unusable_total_size_as_zero_instead_of_failing() {
    for bad in [
        json!(1000.5),
        json!(-1),
        json!(1e30),
        json!("12"),
        json!(null),
    ] {
        let mut body = capsa_json();
        body["totalSize"] = bad;
        let capsa: Capsa = serde_json::from_value(body).unwrap();
        assert_eq!(capsa.total_size, 0);
    }
}
