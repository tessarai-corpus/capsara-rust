//! The CAPSARA-PQ1 vectors that are pure cryptography, read from
//! `tests/fixtures/pq1` in the SDK repository.
//!
//! This crate knows nothing of capsas, so where a vector wraps its values in a Capsara
//! structure (a key bundle, a keychain entry) the test picks the raw values out of the JSON
//! and checks only what this crate computes.

use std::path::PathBuf;

use serde_json::Value;

use crate::encoding::{base64url_decode_exact, base64url_encode, hex_decode, hex_encode};
use crate::error::Error;
use crate::{aead, hash, kem, p384, sig};

fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/pq1")
}

/// The vectors of one file. A missing or empty file fails the test: nothing is skipped.
fn vectors(file: &str) -> Vec<Value> {
    let path = vector_dir().join(file);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let document: Value = serde_json::from_str(&text).unwrap();
    let vectors = document["vectors"].as_array().unwrap().clone();
    assert!(!vectors.is_empty(), "{file} has no vectors");
    vectors
}

fn id(vector: &Value) -> &str {
    vector["id"].as_str().unwrap()
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("member {name} is missing or not a string"))
}

fn bytes(value: &Value, name: &str) -> Vec<u8> {
    hex_decode(text(value, name)).unwrap_or_else(|_| panic!("member {name} is not lowercase hex"))
}

/// The four raw public keys of a public bundle, each decoded strictly to its exact length:
/// ML-KEM, ECDH, ML-DSA, ECDSA.
fn bundle_keys(bundle: &Value) -> Result<[Vec<u8>; 4], Error> {
    let member =
        |name: &str, len: usize| base64url_decode_exact(bundle[name].as_str().unwrap_or(""), len);
    Ok([
        member("mlKem1024PublicKey", kem::ML_KEM_PUBLIC_KEY_LEN)?,
        member("ecdhP384PublicKey", p384::PUBLIC_KEY_LEN)?,
        member("mlDsa87PublicKey", sig::ML_DSA_PUBLIC_KEY_LEN)?,
        member("ecdsaP384PublicKey", p384::PUBLIC_KEY_LEN)?,
    ])
}

/// The key checks this crate owns, on the keys of a public bundle.
fn validate_bundle_keys(bundle: &Value) -> Result<[Vec<u8>; 4], Error> {
    let keys = bundle_keys(bundle)?;
    kem::validate_ml_kem_public_key(&keys[0])?;
    p384::validate_public_key(&keys[1])?;
    p384::validate_public_key(&keys[3])?;
    Ok(keys)
}

/// The four private values of a private bundle text: ML-KEM seed, ECDH scalar, ML-DSA seed,
/// ECDSA scalar.
fn private_values(private_bundle_text: &str) -> [Vec<u8>; 4] {
    let bundle: Value = serde_json::from_str(private_bundle_text).unwrap();
    let member = |name: &str, len: usize| base64url_decode_exact(text(&bundle, name), len).unwrap();
    [
        member("mlKem1024Seed", kem::ML_KEM_SEED_LEN),
        member("ecdhP384PrivateKey", p384::SCALAR_LEN),
        member("mlDsa87Seed", sig::ML_DSA_SEED_LEN),
        member("ecdsaP384PrivateKey", p384::SCALAR_LEN),
    ]
}

#[test]
fn encoding_vectors() {
    for vector in vectors("encoding.json") {
        let required = usize::try_from(vector["requiredLength"].as_u64().unwrap()).unwrap();
        let decoded = base64url_decode_exact(text(&vector, "input"), required);
        assert_eq!(
            decoded.is_ok(),
            vector["valid"].as_bool().unwrap(),
            "{}",
            id(&vector)
        );
        if let Ok(decoded) = decoded {
            assert_eq!(
                hex_encode(&decoded),
                text(&vector, "bytesHex"),
                "{}",
                id(&vector)
            );
            assert_eq!(
                base64url_encode(&decoded),
                text(&vector, "input"),
                "{}",
                id(&vector)
            );
        }
    }
}

#[test]
fn fingerprint_vectors_hash_and_key_checks() {
    // The layout is Capsara's (a label and two operands, each with a two-byte
    // length, hashed at each of three levels); the test builds it, and this crate supplies the
    // hash.
    fn labelled(label: &[u8], first: &[u8], second: &[u8]) -> Vec<u8> {
        let mut input = Vec::new();
        for field in [label, first, second] {
            input.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
            input.extend_from_slice(field);
        }
        input
    }
    for vector in vectors("fingerprint.json") {
        let [ml_kem, ecdh, ml_dsa, ecdsa] =
            validate_bundle_keys(&vector["publicKeyBundle"]).unwrap();
        let encryption_input = labelled(b"CAPSARA-PQ1-BUNDLE-ENC", &ml_kem, &ecdh);
        let signing_input = labelled(b"CAPSARA-PQ1-BUNDLE-SIG", &ml_dsa, &ecdsa);
        for (input, length_name, hash_name) in [
            (
                &encryption_input,
                "encryptionKeysInputLength",
                "encryptionKeysHash",
            ),
            (&signing_input, "signingKeysInputLength", "signingKeysHash"),
        ] {
            assert_eq!(
                input.len() as u64,
                vector[length_name].as_u64().unwrap(),
                "{}",
                id(&vector)
            );
            assert_eq!(
                hex_encode(&hash::sha256(input)),
                text(&vector, hash_name),
                "{}",
                id(&vector)
            );
        }
        let outer = labelled(
            b"CAPSARA-PQ1-BUNDLE",
            &hash::sha256(&encryption_input),
            &hash::sha256(&signing_input),
        );
        assert_eq!(
            hex_encode(&outer),
            text(&vector, "fingerprintInputHex"),
            "{}",
            id(&vector)
        );
        assert_eq!(
            hex_encode(&hash::sha256(&outer)),
            text(&vector, "fingerprint"),
            "{}",
            id(&vector)
        );
    }
}

#[test]
fn private_bundle_vectors_derive_the_four_public_keys() {
    for vector in vectors("private-bundle.json") {
        let [ml_kem_seed, ecdh_scalar, ml_dsa_seed, ecdsa_scalar] =
            private_values(text(&vector, "privateKeyBundle"));
        let expected = validate_bundle_keys(&vector["publicKeyBundle"]).unwrap();
        assert_eq!(
            kem::ml_kem_public_key_from_seed(&ml_kem_seed).unwrap(),
            expected[0],
            "{}",
            id(&vector)
        );
        assert_eq!(
            p384::public_key_from_scalar(&ecdh_scalar).unwrap(),
            expected[1],
            "{}",
            id(&vector)
        );
        assert_eq!(
            sig::ml_dsa_public_key_from_seed(&ml_dsa_seed).unwrap(),
            expected[2],
            "{}",
            id(&vector)
        );
        assert_eq!(
            p384::public_key_from_scalar(&ecdsa_scalar).unwrap(),
            expected[3],
            "{}",
            id(&vector)
        );
    }
}

#[test]
fn kem_decapsulation_vectors() {
    let all = vectors("kem-decaps.json");
    for vector in &all {
        let (seed, scalar) = (
            bytes(vector, "mlKem1024SeedHex"),
            bytes(vector, "ecdhP384PrivateKeyHex"),
        );
        assert_eq!(
            hex_encode(&kem::ml_kem_public_key_from_seed(&seed).unwrap()),
            text(vector, "mlKem1024PublicKeyHex")
        );
        assert_eq!(
            hex_encode(&p384::public_key_from_scalar(&scalar).unwrap()),
            text(vector, "ecdhP384PublicKeyHex")
        );
        let ciphertext = bytes(vector, "kemCiphertextHex");
        let (ml_kem_secret, ecdh_secret, shared_secret) =
            kem::decapsulate_parts(&seed, &scalar, &ciphertext).unwrap();
        assert_eq!(
            hex_encode(ml_kem_secret.as_bytes()),
            text(vector, "ssPqHex"),
            "{}",
            id(vector)
        );
        assert_eq!(
            hex_encode(ecdh_secret.as_bytes()),
            text(vector, "ssTHex"),
            "{}",
            id(vector)
        );
        assert_eq!(
            hex_encode(shared_secret.as_bytes()),
            text(vector, "sharedSecretHex"),
            "{}",
            id(vector)
        );
        let public = kem::decapsulate(&seed, &scalar, &ciphertext).unwrap();
        assert_eq!(
            hex_encode(public.as_bytes()),
            text(vector, "sharedSecretHex"),
            "{}",
            id(vector)
        );
    }
    // The coverage the specification asks of this file: a left-padded x-coordinate, and one
    // whose first byte has its top bit set.
    let starts_with = |prefix: fn(u8) -> bool| {
        all.iter()
            .filter(|vector| bytes(vector, "ssTHex").first().copied().is_some_and(prefix))
            .count()
    };
    assert!(starts_with(|byte| byte == 0) >= 2);
    assert!(starts_with(|byte| byte >= 0x80) >= 1);
}

#[test]
fn kem_draft_b3_vectors_as_decapsulation() {
    // The SHAKE256 expansion of the draft seed is not re-derived: this crate has no SHAKE256
    // and needs none. Everything after the expansion is checked against the draft's values.
    for vector in vectors("kem-draft-b3.json") {
        let (seed, scalar) = (
            bytes(&vector, "mlKem1024SeedHex"),
            bytes(&vector, "ecdhP384PrivateKeyHex"),
        );
        let mut encapsulation_key = kem::ml_kem_public_key_from_seed(&seed).unwrap();
        encapsulation_key.extend_from_slice(&p384::public_key_from_scalar(&scalar).unwrap());
        assert_eq!(
            hex_encode(&encapsulation_key),
            text(&vector, "encapsulationKeyHex"),
            "{}",
            id(&vector)
        );
        let shared_secret =
            kem::decapsulate(&seed, &scalar, &bytes(&vector, "kemCiphertextHex")).unwrap();
        assert_eq!(
            hex_encode(shared_secret.as_bytes()),
            text(&vector, "sharedSecretHex"),
            "{}",
            id(&vector)
        );
    }
}

#[test]
fn combiner_vectors() {
    for vector in vectors("combiner.json") {
        let shared_secret = kem::combine(
            &bytes(&vector, "ssPqHex"),
            &bytes(&vector, "ssTHex"),
            &bytes(&vector, "ctTHex"),
            &bytes(&vector, "ekTHex"),
        );
        assert_eq!(
            hex_encode(shared_secret.as_bytes()),
            text(&vector, "sharedSecretHex"),
            "{}",
            id(&vector)
        );
        // The same through the public hash, over the input the vector spells out.
        assert_eq!(
            bytes(&vector, "combinerInputHex").len(),
            288,
            "{}",
            id(&vector)
        );
        assert_eq!(
            hex_encode(&hash::sha3_256(&bytes(&vector, "combinerInputHex"))),
            text(&vector, "sharedSecretHex"),
            "{}",
            id(&vector)
        );
    }
}

#[test]
fn wrap_vectors_in_both_directions() {
    for vector in vectors("wrap.json") {
        // The salt and the binding are Capsara's; the vector gives both as bytes.
        let (salt, binding) = (bytes(&vector, "saltHex"), bytes(&vector, "bindingHex"));
        let wrap_key = hash::hkdf_sha256(
            &bytes(&vector, "sharedSecretHex"),
            &salt,
            &binding,
            aead::KEY_LEN,
        )
        .unwrap();
        assert_eq!(
            hex_encode(wrap_key.as_bytes()),
            text(&vector, "wrapKeyHex"),
            "{}",
            id(&vector)
        );
        let (iv, master_key) = (bytes(&vector, "ivHex"), bytes(&vector, "masterKeyHex"));
        let sealed = aead::seal(wrap_key.as_bytes(), &iv, &binding, &master_key).unwrap();
        let wrapped = [sealed.ciphertext.as_slice(), sealed.tag.as_slice()].concat();
        assert_eq!(
            hex_encode(&wrapped),
            text(&vector, "encryptedKeyHex"),
            "{}",
            id(&vector)
        );
        let opened = aead::open(
            wrap_key.as_bytes(),
            &iv,
            &binding,
            &sealed.ciphertext,
            &sealed.tag,
        )
        .unwrap();
        assert_eq!(opened, master_key, "{}", id(&vector));
        assert_eq!(
            base64url_encode(&iv),
            text(&vector, "iv"),
            "{}",
            id(&vector)
        );
        assert_eq!(
            base64url_encode(&wrapped),
            text(&vector, "encryptedKey"),
            "{}",
            id(&vector)
        );
        // Another binding does not open it.
        let other = [binding.as_slice(), b"x"].concat();
        assert_eq!(
            aead::open(
                wrap_key.as_bytes(),
                &iv,
                &other,
                &sealed.ciphertext,
                &sealed.tag
            ),
            Err(Error::AuthenticationFailed)
        );
    }
}

#[test]
fn key_commitment_vectors() {
    for vector in vectors("key-commitment.json") {
        let master_key = bytes(&vector, "masterKeyHex");
        let (salt, info, data) = (
            bytes(&vector, "commitSaltHex"),
            bytes(&vector, "commitInfoHex"),
            bytes(&vector, "commitDataHex"),
        );
        let commit_key = hash::hkdf_sha256(&master_key, &salt, &info, hash::DIGEST_LEN).unwrap();
        assert_eq!(
            hex_encode(commit_key.as_bytes()),
            text(&vector, "commitKeyHex"),
            "{}",
            id(&vector)
        );
        let commitment = hash::key_commitment(&master_key, &salt, &info, &data).unwrap();
        assert_eq!(
            hex_encode(&commitment),
            text(&vector, "keyCommitment"),
            "{}",
            id(&vector)
        );
    }
}

#[test]
fn signature_vectors_verify_only() {
    for vector in vectors("signatures.json") {
        let message = bytes(&vector, "messageHex");
        assert_eq!(
            message,
            text(&vector, "messageUtf8").as_bytes(),
            "{}",
            id(&vector)
        );
        let ml_dsa = sig::ml_dsa_verify(
            &bytes(&vector, "mlDsa87PublicKeyHex"),
            &message,
            &bytes(&vector, "mlDsa87SignatureHex"),
        );
        let ecdsa = sig::ecdsa_p384_verify(
            &bytes(&vector, "ecdsaP384PublicKeyHex"),
            &message,
            &bytes(&vector, "ecdsaP384SignatureHex"),
        );
        let expected = &vector["expected"];
        assert_eq!(
            ml_dsa,
            expected["mlDsa87"].as_bool().unwrap(),
            "{} ML-DSA-87",
            id(&vector)
        );
        assert_eq!(
            ecdsa,
            expected["ecdsaP384"].as_bool().unwrap(),
            "{} ECDSA",
            id(&vector)
        );
        assert_eq!(
            ml_dsa && ecdsa,
            expected["valid"].as_bool().unwrap(),
            "{} both",
            id(&vector)
        );
    }
}

/// The negative vectors of one operation and side.
fn negative(operation: &str, side: &str) -> Vec<Value> {
    vectors("negative.json")
        .into_iter()
        .filter(|vector| vector["operation"] == operation && vector["appliesTo"][0] == side)
        .collect()
}

#[test]
fn malformed_public_keys_in_the_negative_vectors_are_refused() {
    // The rows whose fault is in a raw key: a wrong length (N25), a point off the curve (N26),
    // the point at infinity (N27), a compressed or hybrid point (N28, N50), a non-canonical
    // encoding (N37c), an ML-KEM key that fails its check (N48), and a coordinate not less
    // than the field prime (N78, N79). Rows about the bundle as a structure are Capsara's.
    let rows = [
        "N25", "N26", "N27", "N28", "N37c", "N48", "N50", "N78", "N79",
    ];
    let mut seen = Vec::new();
    for vector in negative("verify-bundle", "sdk") {
        let row = text(&vector, "row");
        if rows.contains(&row) {
            assert!(
                validate_bundle_keys(&vector["input"]["publicKeyBundle"]).is_err(),
                "{} was accepted",
                id(&vector)
            );
            seen.push(row.to_owned());
        }
    }
    for row in rows {
        assert!(
            seen.iter().any(|seen_row| seen_row == row),
            "no vector for row {row}"
        );
    }
}

#[test]
fn invalid_private_scalars_in_the_negative_vectors_are_refused() {
    // N49a (zero), N49b (equal to n), N49c (above n): the range check on a raw scalar.
    let mut checked = 0;
    for vector in negative("load-private-bundle", "sdk") {
        if ["N49a", "N49b", "N49c"].contains(&text(&vector, "row")) {
            let bundle: Value =
                serde_json::from_str(text(&vector["input"], "privateKeyBundle")).unwrap();
            let scalar =
                |name: &str| base64url_decode_exact(text(&bundle, name), p384::SCALAR_LEN).unwrap();
            let both_valid = p384::validate_scalar(&scalar("ecdhP384PrivateKey")).is_ok()
                && p384::validate_scalar(&scalar("ecdsaP384PrivateKey")).is_ok();
            assert!(!both_valid, "{} was accepted", id(&vector));
            checked += 1;
        }
    }
    assert_eq!(checked, 3);
}

#[test]
fn invalid_ephemeral_points_in_the_negative_vectors_are_refused() {
    // N30 (off the curve), N31 (97 zero bytes), N80 and N81 (a coordinate not less than the
    // field prime): the ephemeral point of the caller's ciphertext. The capsa around it is
    // Capsara's; the test takes the caller's ciphertext and private values out of it.
    let mut checked = 0;
    for vector in negative("decrypt-capsa", "sdk") {
        if !["N30", "N31", "N80", "N81"].contains(&text(&vector, "row")) {
            continue;
        }
        let input = &vector["input"];
        let [ml_kem_seed, ecdh_scalar, _, _] = private_values(text(input, "privateKeyBundle"));
        let entry = input["capsa"]["keychain"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["party"] == input["partyId"])
            .unwrap();
        let ciphertext =
            base64url_decode_exact(text(entry, "kemCiphertext"), kem::CIPHERTEXT_LEN).unwrap();
        assert_eq!(
            kem::decapsulate(&ml_kem_seed, &ecdh_scalar, &ciphertext).map(|_| ()),
            Err(Error::InvalidCiphertext),
            "{}",
            id(&vector)
        );
        checked += 1;
    }
    assert_eq!(checked, 4);
}
