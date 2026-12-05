//! Ports of `primitives.test.ts`: the one-call wrappers of the TS `primitives.ts` are the
//! SDK's `crypto::random` and `crypto::hash` functions and the `capsara-crypto` primitives
//! (AES-256-GCM, SHA-256, SHA3-256, HKDF, HMAC, ML-KEM-1024 with P-384 ECDH, ML-DSA-87 and
//! ECDSA P-384). The TS ML-KEM and ECDH are one hybrid KEM here: the cases
//! that exercise the ML-KEM or the ECDH half alone are ported against the hybrid KEM.

use std::collections::HashSet;

use capsara_crypto::Error;
use capsara_crypto::aead::{self, IV_LEN, KEY_LEN, TAG_LEN};
use capsara_crypto::encoding::{base64url_decode, base64url_encode, hex_encode};
use capsara_crypto::hash::{constant_time_eq, hkdf_sha256, hmac_sha256, sha3_256, sha256};
use capsara_crypto::{kem, p384, sig};

use super::support::{all_bytes, flip_bit, master_key, random_bytes};
use crate::crypto::hash::sha256_hex;
use crate::crypto::random::{fill, generate_iv, generate_master_key};

fn is_base64url(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn hex(text: &str) -> Vec<u8> {
    capsara_crypto::encoding::hex_decode(text).unwrap()
}

// ---- generateMasterKey ----

#[test]
fn generate_master_key_should_return_exactly_32_bytes() {
    // primitives.test.ts: generateMasterKey, "exactly 32 bytes (256 bits)"
    assert_eq!(generate_master_key().unwrap().as_bytes().len(), 32);
}

#[test]
fn generate_master_key_should_generate_different_keys_on_each_call() {
    // primitives.test.ts: generateMasterKey, "different keys on each call"
    let a = generate_master_key().unwrap();
    let b = generate_master_key().unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
}

#[test]
fn generate_master_key_should_generate_unique_keys_across_many_calls() {
    // primitives.test.ts: generateMasterKey, "unique keys across many calls"
    let keys: HashSet<[u8; 32]> = (0..100)
        .map(|_| *generate_master_key().unwrap().as_bytes())
        .collect();
    assert_eq!(keys.len(), 100);
}

#[test]
fn generate_master_key_should_have_good_byte_distribution() {
    // primitives.test.ts: generateMasterKey, "good byte distribution"
    let mut seen = HashSet::new();
    for _ in 0..100 {
        seen.extend(generate_master_key().unwrap().as_bytes().iter().copied());
    }
    assert!(seen.len() > 200, "only {} distinct byte values", seen.len());
}

// ---- randomBytes ----

#[test]
fn random_bytes_should_return_bytes_of_the_requested_length() {
    // primitives.test.ts: randomBytes, "requested length"
    assert_eq!(capsara_crypto::random::bytes(64).unwrap().len(), 64);
    assert_eq!(capsara_crypto::random::bytes(0).unwrap().len(), 0);
    let mut filled = [0u8; 32];
    fill(&mut filled).unwrap();
    assert_ne!(filled, [0u8; 32]);
}

#[test]
fn random_bytes_should_return_different_bytes_on_each_call() {
    // primitives.test.ts: randomBytes, "different bytes on each call"
    assert_ne!(
        capsara_crypto::random::bytes(32).unwrap(),
        capsara_crypto::random::bytes(32).unwrap()
    );
}

// ---- generateIV ----

#[test]
fn generate_iv_should_return_a_base64url_value_decoding_to_12_bytes_in_16_chars() {
    // primitives.test.ts: generateIV, "Output Format" (base64url, 12 bytes, 16 characters)
    let encoded = base64url_encode(&generate_iv().unwrap());
    assert!(is_base64url(&encoded));
    assert_eq!(encoded.len(), 16);
    assert_eq!(base64url_decode(&encoded).unwrap().len(), 12);
}

#[test]
fn generate_iv_should_generate_different_ivs_on_each_call() {
    // primitives.test.ts: generateIV, "different IVs on each call"
    assert_ne!(generate_iv().unwrap(), generate_iv().unwrap());
}

#[test]
fn generate_iv_should_generate_unique_ivs_across_many_calls() {
    // primitives.test.ts: generateIV, "unique IVs across many calls"
    let ivs: HashSet<[u8; 12]> = (0..1000).map(|_| generate_iv().unwrap()).collect();
    assert_eq!(ivs.len(), 1000);
}

#[test]
fn generate_iv_bytes_should_return_12_bytes_that_differ_on_each_call() {
    // primitives.test.ts: generateIvBytes
    let iv = generate_iv().unwrap();
    assert_eq!(iv.len(), IV_LEN);
    assert_ne!(iv, generate_iv().unwrap());
}

// ---- encryptAES / encryptAESRaw ----

#[test]
fn seal_should_return_ciphertext_of_the_plaintext_length_and_a_16_byte_tag() {
    // primitives.test.ts: encryptAES "Successful Encryption", encryptAESRaw "raw Buffers"
    let key = master_key();
    let iv = generate_iv().unwrap();
    let sealed = aead::seal(key.as_bytes(), &iv, b"", b"test data").unwrap();
    assert_eq!(sealed.ciphertext.len(), 9);
    assert_eq!(sealed.tag.len(), TAG_LEN);
    assert_ne!(sealed.ciphertext, b"test data");
}

#[test]
fn seal_should_give_base64url_text_that_decodes_to_the_ciphertext_and_the_tag() {
    // primitives.test.ts: encryptAES, "base64url-encoded encryptedData, iv, authTag"
    let key = master_key();
    let iv = generate_iv().unwrap();
    let sealed = aead::seal(key.as_bytes(), &iv, b"", b"test data").unwrap();
    for bytes in [&sealed.ciphertext, &sealed.tag, &iv.to_vec()] {
        let text = base64url_encode(bytes);
        assert!(is_base64url(&text));
        assert_eq!(&base64url_decode(&text).unwrap(), bytes);
    }
}

#[test]
fn seal_should_produce_different_ciphertext_for_the_same_plaintext_under_a_random_iv() {
    // primitives.test.ts: encryptAES, "different ciphertext for same plaintext (random IV)"
    let key = master_key();
    let first = aead::seal(
        key.as_bytes(),
        &generate_iv().unwrap(),
        b"",
        b"identical data",
    )
    .unwrap();
    let second = aead::seal(
        key.as_bytes(),
        &generate_iv().unwrap(),
        b"",
        b"identical data",
    )
    .unwrap();
    assert_ne!(first.ciphertext, second.ciphertext);
}

#[test]
fn seal_should_encrypt_an_empty_buffer() {
    // primitives.test.ts: encryptAES, "encrypt empty buffer"
    let key = master_key();
    let sealed = aead::seal(key.as_bytes(), &generate_iv().unwrap(), b"", b"").unwrap();
    assert_eq!(sealed.ciphertext, [] as [u8; 0]);
    assert_eq!(sealed.tag.len(), TAG_LEN);
}

#[test]
fn seal_should_encrypt_large_data_and_binary_data_with_all_byte_values() {
    // primitives.test.ts: encryptAES, "encrypt large data", "binary data with all byte values"
    let key = master_key();
    let large = random_bytes(1024 * 1024);
    let sealed = aead::seal(key.as_bytes(), &generate_iv().unwrap(), b"", &large).unwrap();
    assert_eq!(sealed.ciphertext.len(), large.len());
    let sealed = aead::seal(key.as_bytes(), &generate_iv().unwrap(), b"", &all_bytes()).unwrap();
    assert_eq!(sealed.ciphertext.len(), 256);
}

#[test]
fn seal_with_a_caller_supplied_iv_should_use_it_and_be_deterministic() {
    // primitives.test.ts: encryptAES, "Caller-Supplied IV" (use the IV given; deterministic)
    let key = master_key();
    let iv = generate_iv().unwrap();
    let first = aead::seal(key.as_bytes(), &iv, b"", b"data").unwrap();
    let second = aead::seal(key.as_bytes(), &iv, b"", b"data").unwrap();
    assert_eq!(first, second);
    let other_iv = generate_iv().unwrap();
    assert_ne!(
        aead::seal(key.as_bytes(), &other_iv, b"", b"data")
            .unwrap()
            .ciphertext,
        first.ciphertext
    );
    assert_eq!(
        aead::open(key.as_bytes(), &iv, b"", &first.ciphertext, &first.tag).unwrap(),
        b"data"
    );
}

#[test]
fn seal_should_refuse_an_iv_that_is_not_12_bytes() {
    // primitives.test.ts: encryptAES, "throw for an IV that is not 12 bytes"
    let key = master_key();
    for length in [0usize, 11, 13, 16] {
        let iv = vec![0u8; length];
        assert_eq!(
            aead::seal(key.as_bytes(), &iv, b"", b"data").unwrap_err(),
            Error::InvalidLength,
            "iv of {length} bytes"
        );
    }
}

#[test]
fn seal_should_refuse_a_key_that_is_not_32_bytes() {
    // primitives.test.ts: encryptAES, "Key Validation" (16, 64, 0, 31 and 33 bytes)
    let iv = generate_iv().unwrap();
    for length in [0usize, 16, 31, 33, 64] {
        let key = vec![7u8; length];
        assert_eq!(
            aead::seal(&key, &iv, b"", b"data").unwrap_err(),
            Error::InvalidLength,
            "key of {length} bytes"
        );
    }
    assert_eq!(KEY_LEN, 32);
}

// ---- decryptAESRaw ----

fn sealed_under(key: &[u8], plaintext: &[u8]) -> ([u8; 12], aead::Sealed) {
    let iv = generate_iv().unwrap();
    let sealed = aead::seal(key, &iv, b"", plaintext).unwrap();
    (iv, sealed)
}

#[test]
fn open_should_decrypt_to_the_original_plaintext() {
    // primitives.test.ts: decryptAESRaw, "decrypt to original plaintext"
    let key = master_key();
    let (iv, sealed) = sealed_under(key.as_bytes(), b"test data for decryption");
    assert_eq!(
        aead::open(key.as_bytes(), &iv, b"", &sealed.ciphertext, &sealed.tag).unwrap(),
        b"test data for decryption"
    );
}

#[test]
fn open_should_decrypt_empty_large_binary_and_utf8_data() {
    // primitives.test.ts: decryptAESRaw, "decrypt empty data", "large data", "all byte values",
    // "UTF-8 text with special characters"
    let key = master_key();
    let utf8 = "Unicode: \u{1F600} \u{4E2D}\u{6587} \u{E9}\u{E8}\u{EA}"
        .as_bytes()
        .to_vec();
    for plaintext in [Vec::new(), random_bytes(1024 * 1024), all_bytes(), utf8] {
        let (iv, sealed) = sealed_under(key.as_bytes(), &plaintext);
        assert_eq!(
            aead::open(key.as_bytes(), &iv, b"", &sealed.ciphertext, &sealed.tag).unwrap(),
            plaintext
        );
    }
}

#[test]
fn open_should_decrypt_what_base64url_text_decodes_to() {
    // primitives.test.ts: decryptAESRaw, "decrypt the base64url output of encryptAES once decoded"
    let key = master_key();
    let (iv, sealed) = sealed_under(key.as_bytes(), b"through text");
    let ciphertext = base64url_decode(&base64url_encode(&sealed.ciphertext)).unwrap();
    let tag = base64url_decode(&base64url_encode(&sealed.tag)).unwrap();
    let iv = base64url_decode(&base64url_encode(&iv)).unwrap();
    assert_eq!(
        aead::open(key.as_bytes(), &iv, b"", &ciphertext, &tag).unwrap(),
        b"through text"
    );
}

#[test]
fn open_should_refuse_a_key_that_is_not_32_bytes() {
    // primitives.test.ts: decryptAESRaw, "Key Validation" (shorter, longer, empty)
    let key = master_key();
    let (iv, sealed) = sealed_under(key.as_bytes(), b"data");
    for length in [0usize, 16, 31, 33, 64] {
        assert_eq!(
            aead::open(
                &vec![1u8; length],
                &iv,
                b"",
                &sealed.ciphertext,
                &sealed.tag
            )
            .unwrap_err(),
            Error::InvalidLength,
            "key of {length} bytes"
        );
    }
}

#[test]
fn open_should_refuse_an_iv_that_is_too_short_too_long_or_empty() {
    // primitives.test.ts: decryptAESRaw, "IV Validation"
    let key = master_key();
    let (_, sealed) = sealed_under(key.as_bytes(), b"data");
    for length in [0usize, 8, 11, 13, 16] {
        assert_eq!(
            aead::open(
                key.as_bytes(),
                &vec![0u8; length],
                b"",
                &sealed.ciphertext,
                &sealed.tag
            )
            .unwrap_err(),
            Error::InvalidLength,
            "iv of {length} bytes"
        );
    }
}

#[test]
fn open_should_refuse_an_auth_tag_that_is_too_short_too_long_truncated_or_empty() {
    // primitives.test.ts: decryptAESRaw, "Auth Tag Validation" (including a 12-byte tag)
    let key = master_key();
    let (iv, sealed) = sealed_under(key.as_bytes(), b"data");
    for length in [0usize, 8, 12, 15, 17, 32] {
        let tag = vec![0u8; length];
        assert_eq!(
            aead::open(key.as_bytes(), &iv, b"", &sealed.ciphertext, &tag).unwrap_err(),
            Error::InvalidLength,
            "tag of {length} bytes"
        );
    }
}

#[test]
fn open_should_fail_authentication_for_a_tampered_ciphertext_or_tag() {
    // primitives.test.ts: decryptAESRaw, "Authentication Failure Detection" (ciphertext
    // tampered, auth tag tampered)
    let key = master_key();
    let (iv, sealed) = sealed_under(key.as_bytes(), b"test data to authenticate");
    assert_eq!(
        aead::open(
            key.as_bytes(),
            &iv,
            b"",
            &flip_bit(&sealed.ciphertext, 0),
            &sealed.tag
        )
        .unwrap_err(),
        Error::AuthenticationFailed
    );
    assert_eq!(
        aead::open(
            key.as_bytes(),
            &iv,
            b"",
            &sealed.ciphertext,
            &flip_bit(&sealed.tag, 0)
        )
        .unwrap_err(),
        Error::AuthenticationFailed
    );
}

#[test]
fn open_should_fail_authentication_for_a_truncated_ciphertext() {
    // primitives.test.ts: decryptAESRaw, "ciphertext is truncated"
    let key = master_key();
    let (iv, sealed) = sealed_under(key.as_bytes(), b"test data to authenticate");
    assert_eq!(
        aead::open(
            key.as_bytes(),
            &iv,
            b"",
            &sealed.ciphertext[..5],
            &sealed.tag
        )
        .unwrap_err(),
        Error::AuthenticationFailed
    );
}

#[test]
fn open_should_fail_authentication_for_a_wrong_key_or_an_iv_from_another_encryption() {
    // primitives.test.ts: decryptAESRaw, "wrong key is used", "IV is from different encryption"
    let key = master_key();
    let (iv, sealed) = sealed_under(key.as_bytes(), b"test data to authenticate");
    assert_eq!(
        aead::open(
            master_key().as_bytes(),
            &iv,
            b"",
            &sealed.ciphertext,
            &sealed.tag
        )
        .unwrap_err(),
        Error::AuthenticationFailed
    );
    assert_eq!(
        aead::open(
            key.as_bytes(),
            &generate_iv().unwrap(),
            b"",
            &sealed.ciphertext,
            &sealed.tag
        )
        .unwrap_err(),
        Error::AuthenticationFailed
    );
}

#[test]
fn open_should_round_trip_many_times() {
    // primitives.test.ts: decryptAESRaw, "Round-Trip Encryption" (multiple times)
    let key = master_key();
    for index in 0..10 {
        let plaintext = format!("round trip number {index}");
        let (iv, sealed) = sealed_under(key.as_bytes(), plaintext.as_bytes());
        assert_eq!(
            aead::open(key.as_bytes(), &iv, b"", &sealed.ciphertext, &sealed.tag).unwrap(),
            plaintext.as_bytes()
        );
    }
}

// ---- aesGcmEncrypt / aesGcmDecrypt (associated data) ----

const AAD: &[u8] = b"associated data that is authenticated, not encrypted";
const WRAPPED: &[u8] = b"thirty-two bytes of master key!!";

#[test]
fn aes_gcm_should_round_trip_with_and_without_associated_data() {
    // primitives.test.ts: aesGcmEncrypt / aesGcmDecrypt, "round-trip with associated data",
    // "without associated data"
    let key = master_key();
    let iv = generate_iv().unwrap();
    let sealed = aead::seal(key.as_bytes(), &iv, AAD, WRAPPED).unwrap();
    assert_eq!(sealed.ciphertext.len(), WRAPPED.len());
    assert_eq!(sealed.tag.len(), 16);
    assert_ne!(sealed.ciphertext, WRAPPED);
    assert_eq!(
        aead::open(key.as_bytes(), &iv, AAD, &sealed.ciphertext, &sealed.tag).unwrap(),
        WRAPPED
    );
    let plain = aead::seal(key.as_bytes(), &iv, b"", WRAPPED).unwrap();
    assert_eq!(
        aead::open(key.as_bytes(), &iv, b"", &plain.ciphertext, &plain.tag).unwrap(),
        WRAPPED
    );
}

#[test]
fn aes_gcm_should_bind_the_associated_data() {
    // primitives.test.ts: aesGcmEncrypt / aesGcmDecrypt, "bind the associated data"
    let key = master_key();
    let iv = generate_iv().unwrap();
    let with_aad = aead::seal(key.as_bytes(), &iv, AAD, WRAPPED).unwrap();
    let without_aad = aead::seal(key.as_bytes(), &iv, b"", WRAPPED).unwrap();
    // The associated data changes the tag, never the ciphertext
    assert_eq!(with_aad.ciphertext, without_aad.ciphertext);
    assert_ne!(with_aad.tag, without_aad.tag);
    for (aad, sealed) in [
        (b"other associated data".as_slice(), &with_aad),
        (b"".as_slice(), &with_aad),
        (AAD, &without_aad),
    ] {
        assert_eq!(
            aead::open(key.as_bytes(), &iv, aad, &sealed.ciphertext, &sealed.tag).unwrap_err(),
            Error::AuthenticationFailed
        );
    }
}

#[test]
fn aes_gcm_should_fail_on_a_bad_tag_a_tampered_ciphertext_a_wrong_key_or_a_wrong_iv() {
    // primitives.test.ts: "null, not throw, on a bad tag", "tampered ciphertext, a wrong key or
    // a wrong IV"
    let key = master_key();
    let iv = generate_iv().unwrap();
    let sealed = aead::seal(key.as_bytes(), &iv, AAD, WRAPPED).unwrap();
    let open = |key: &[u8], iv: &[u8], ciphertext: &[u8], tag: &[u8]| {
        aead::open(key, iv, AAD, ciphertext, tag)
    };
    assert_eq!(
        open(
            key.as_bytes(),
            &iv,
            &sealed.ciphertext,
            &flip_bit(&sealed.tag, 0)
        ),
        Err(Error::AuthenticationFailed)
    );
    assert_eq!(
        open(key.as_bytes(), &iv, &sealed.ciphertext, &[0u8; 16]),
        Err(Error::AuthenticationFailed)
    );
    assert_eq!(
        open(
            key.as_bytes(),
            &iv,
            &flip_bit(&sealed.ciphertext, 5),
            &sealed.tag
        ),
        Err(Error::AuthenticationFailed)
    );
    assert_eq!(
        open(
            master_key().as_bytes(),
            &iv,
            &sealed.ciphertext,
            &sealed.tag
        ),
        Err(Error::AuthenticationFailed)
    );
    assert_eq!(
        open(
            key.as_bytes(),
            &flip_bit(&iv, 0),
            &sealed.ciphertext,
            &sealed.tag
        ),
        Err(Error::AuthenticationFailed)
    );
}

#[test]
fn aes_gcm_should_be_deterministic_for_the_same_key_iv_associated_data_and_plaintext() {
    // primitives.test.ts: aesGcmEncrypt / aesGcmDecrypt, "deterministic"
    let key = master_key();
    let iv = generate_iv().unwrap();
    let first = aead::seal(key.as_bytes(), &iv, AAD, WRAPPED).unwrap();
    let second = aead::seal(key.as_bytes(), &iv, AAD, WRAPPED).unwrap();
    assert_eq!(first, second);
}

// ---- computeHash ----

#[test]
fn compute_hash_should_return_64_character_lowercase_hex() {
    // primitives.test.ts: computeHash, "Output Format"
    let hash = sha256_hex(b"test");
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
}

#[test]
fn compute_hash_should_produce_known_sha256_hash_for_hello() {
    // primitives.test.ts: computeHash, "known SHA-256 hash for hello"
    assert_eq!(
        sha256_hex(b"hello"),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

#[test]
fn compute_hash_should_produce_known_sha256_hash_for_empty_string() {
    // primitives.test.ts: computeHash, "known SHA-256 hash for empty string"
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn compute_hash_should_produce_same_hash_for_same_input_and_different_for_different_input() {
    // primitives.test.ts: computeHash, "Correctness"
    assert_eq!(
        sha256_hex(b"consistent data"),
        sha256_hex(b"consistent data")
    );
    assert_ne!(sha256_hex(b"data1"), sha256_hex(b"data2"));
}

#[test]
fn compute_hash_should_hash_empty_single_byte_large_and_all_byte_values() {
    // primitives.test.ts: computeHash, "Edge Cases"
    assert_eq!(sha256_hex(b"").len(), 64);
    assert_eq!(sha256_hex(&[0x00]).len(), 64);
    assert_eq!(sha256_hex(&random_bytes(1024 * 1024)).len(), 64);
    assert_eq!(sha256_hex(&all_bytes()).len(), 64);
}

#[test]
fn compute_hash_should_always_return_lowercase_hash() {
    // primitives.test.ts: computeHash, "Case Sensitivity"
    for _ in 0..100 {
        let hash = sha256_hex(&random_bytes(32));
        assert_eq!(hash, hash.to_lowercase());
    }
}

// ---- sha256, sha3_256, hkdfSha256, hmacSha256, constantTimeEqual ----

#[test]
fn sha256_should_return_the_32_raw_bytes_of_the_known_sha256_of_abc() {
    // primitives.test.ts: sha256, "known SHA-256 of abc"
    let digest = sha256(b"abc");
    assert_eq!(digest.len(), 32);
    assert_eq!(
        hex_encode(&digest),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sha256_should_be_the_raw_form_of_compute_hash() {
    // primitives.test.ts: sha256, "raw form of computeHash"
    let data = random_bytes(100);
    assert_eq!(hex_encode(&sha256(&data)), sha256_hex(&data));
}

#[test]
fn sha3_256_should_produce_the_known_digests_of_the_empty_string_and_of_abc() {
    // primitives.test.ts: sha3_256, "known SHA3-256 of the empty string", "of abc"
    assert_eq!(
        hex_encode(&sha3_256(b"")),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        hex_encode(&sha3_256(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
}

#[test]
fn sha3_256_should_return_32_bytes_that_are_not_the_sha256_of_the_same_input() {
    // primitives.test.ts: sha3_256, "32 bytes that are not the SHA-256"
    assert_eq!(sha3_256(b"abc").len(), 32);
    assert_ne!(sha3_256(b"abc"), sha256(b"abc"));
}

#[test]
fn hkdf_sha256_should_produce_the_rfc_5869_test_case_1_output() {
    // primitives.test.ts: hkdfSha256, "RFC 5869 test case 1"
    let okm = hkdf_sha256(
        &[0x0b; 22],
        &hex("000102030405060708090a0b0c"),
        &hex("f0f1f2f3f4f5f6f7f8f9"),
        42,
    )
    .unwrap();
    assert_eq!(
        hex_encode(okm.as_bytes()),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

#[test]
fn hkdf_sha256_should_return_exactly_the_requested_number_of_bytes() {
    // primitives.test.ts: hkdfSha256, "exactly the requested number of bytes"
    let ikm = random_bytes(32);
    assert_eq!(hkdf_sha256(&ikm, b"salt", b"info", 32).unwrap().len(), 32);
    assert_eq!(hkdf_sha256(&ikm, b"salt", b"info", 16).unwrap().len(), 16);
}

#[test]
fn hkdf_sha256_should_be_deterministic_and_depend_on_the_key_material_the_salt_and_the_info() {
    // primitives.test.ts: hkdfSha256, "deterministic and depend on ..."
    let ikm = random_bytes(32);
    let base = hkdf_sha256(&ikm, b"salt", b"info", 32).unwrap();
    let same = hkdf_sha256(&ikm, b"salt", b"info", 32).unwrap();
    assert!(constant_time_eq(base.as_bytes(), same.as_bytes()));
    for other in [
        hkdf_sha256(&random_bytes(32), b"salt", b"info", 32).unwrap(),
        hkdf_sha256(&ikm, b"other salt", b"info", 32).unwrap(),
        hkdf_sha256(&ikm, b"salt", b"other info", 32).unwrap(),
    ] {
        assert!(!constant_time_eq(base.as_bytes(), other.as_bytes()));
    }
}

#[test]
fn hmac_sha256_should_produce_the_rfc_4231_test_case_1_output() {
    // primitives.test.ts: hmacSha256, "RFC 4231 test case 1"
    assert_eq!(
        hex_encode(&hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn hmac_sha256_should_depend_on_the_key_and_on_the_data() {
    // primitives.test.ts: hmacSha256, "depend on the key and on the data"
    let key = random_bytes(32);
    let base = hmac_sha256(&key, b"message");
    assert_eq!(base.len(), 32);
    assert_eq!(hmac_sha256(&key, b"message"), base);
    assert_ne!(hmac_sha256(&random_bytes(32), b"message"), base);
    assert_ne!(hmac_sha256(&key, b"other message"), base);
}

#[test]
fn constant_time_eq_should_return_true_only_for_equal_byte_strings() {
    // primitives.test.ts: constantTimeEqual (equal; same length but different; different lengths)
    let bytes = random_bytes(32);
    assert!(constant_time_eq(&bytes, &bytes.clone()));
    assert!(constant_time_eq(&[1, 2, 3], &[1, 2, 3]));
    assert!(constant_time_eq(&[], &[]));
    assert!(!constant_time_eq(&bytes, &flip_bit(&bytes, 0)));
    assert!(!constant_time_eq(&bytes, &flip_bit(&bytes, 31)));
    assert!(!constant_time_eq(&bytes, &bytes[..31]));
    assert!(!constant_time_eq(&[], &[0]));
}

// ---- ML-KEM-1024 with P-384 ECDH (the hybrid KEM) ----

struct Recipient {
    seed: Vec<u8>,
    scalar: Vec<u8>,
    ml_kem_public: Vec<u8>,
    ecdh_public: Vec<u8>,
}

fn recipient() -> Recipient {
    let seed = kem::generate_ml_kem_seed().unwrap().as_bytes().to_vec();
    let scalar = p384::generate_scalar().unwrap().as_bytes().to_vec();
    Recipient {
        ml_kem_public: kem::ml_kem_public_key_from_seed(&seed).unwrap(),
        ecdh_public: p384::public_key_from_scalar(&scalar).unwrap(),
        seed,
        scalar,
    }
}

#[test]
fn ml_kem_should_derive_a_1568_byte_public_key_from_a_64_byte_seed() {
    // primitives.test.ts: ML-KEM-1024, "1568-byte public key from a 64-byte seed"
    let r = recipient();
    assert_eq!(r.seed.len(), 64);
    assert_eq!(r.ml_kem_public.len(), 1568);
}

#[test]
fn ml_kem_should_derive_the_same_public_key_from_the_same_seed_and_another_from_another_seed() {
    // primitives.test.ts: ML-KEM-1024, "same public key from the same seed and another ..."
    let r = recipient();
    assert_eq!(
        kem::ml_kem_public_key_from_seed(&r.seed).unwrap(),
        r.ml_kem_public
    );
    assert_ne!(recipient().ml_kem_public, r.ml_kem_public);
}

#[test]
fn ml_kem_should_round_trip_encapsulate_and_decapsulate() {
    // primitives.test.ts: ML-KEM-1024, "round-trip encapsulate and decapsulate" and P-384 ECDH,
    // "both sides the same shared secret" (the hybrid ciphertext is 1665 bytes)
    let r = recipient();
    let encapsulated = kem::encapsulate(&r.ml_kem_public, &r.ecdh_public).unwrap();
    assert_eq!(encapsulated.ciphertext.len(), 1665);
    assert_eq!(encapsulated.shared_secret.len(), 32);
    let secret = kem::decapsulate(&r.seed, &r.scalar, &encapsulated.ciphertext).unwrap();
    assert!(constant_time_eq(
        secret.as_bytes(),
        encapsulated.shared_secret.as_bytes()
    ));
}

#[test]
fn ml_kem_should_give_a_fresh_ciphertext_and_shared_secret_on_each_encapsulation() {
    // primitives.test.ts: ML-KEM-1024, "fresh ciphertext and shared secret on each encapsulation"
    let r = recipient();
    let first = kem::encapsulate(&r.ml_kem_public, &r.ecdh_public).unwrap();
    let second = kem::encapsulate(&r.ml_kem_public, &r.ecdh_public).unwrap();
    assert_ne!(first.ciphertext, second.ciphertext);
    assert!(!constant_time_eq(
        first.shared_secret.as_bytes(),
        second.shared_secret.as_bytes()
    ));
}

#[test]
fn ml_kem_should_give_another_shared_secret_to_a_private_key_the_ciphertext_was_not_made_for() {
    // primitives.test.ts: ML-KEM-1024, "another shared secret to a private key ..." and P-384
    // ECDH, "another secret with another peer"
    let r = recipient();
    let other = recipient();
    let encapsulated = kem::encapsulate(&r.ml_kem_public, &r.ecdh_public).unwrap();
    let secret = kem::decapsulate(&other.seed, &other.scalar, &encapsulated.ciphertext).unwrap();
    assert_eq!(secret.len(), 32);
    assert!(!constant_time_eq(
        secret.as_bytes(),
        encapsulated.shared_secret.as_bytes()
    ));
    // The right ML-KEM seed with the wrong ECDH scalar is no better
    let mixed = kem::decapsulate(&r.seed, &other.scalar, &encapsulated.ciphertext).unwrap();
    assert!(!constant_time_eq(
        mixed.as_bytes(),
        encapsulated.shared_secret.as_bytes()
    ));
}

#[test]
fn ml_kem_should_refuse_a_seed_that_is_not_64_bytes() {
    // primitives.test.ts: ML-KEM-1024, "throw for a seed that is not 64 bytes"
    for length in [0usize, 32, 63, 65] {
        assert_eq!(
            kem::ml_kem_public_key_from_seed(&vec![1u8; length]).unwrap_err(),
            Error::InvalidPrivateKey,
            "seed of {length} bytes"
        );
    }
}

#[test]
fn ml_kem_should_refuse_a_public_key_of_the_wrong_length() {
    // primitives.test.ts: ML-KEM-1024, "refuse to import a public key of the wrong length"
    let r = recipient();
    kem::validate_ml_kem_public_key(&r.ml_kem_public).unwrap();
    assert_eq!(
        kem::validate_ml_kem_public_key(&r.ml_kem_public[..1567]).unwrap_err(),
        Error::InvalidPublicKey
    );
    assert_eq!(
        kem::encapsulate(&[], &r.ecdh_public).unwrap_err(),
        Error::InvalidPublicKey
    );
}

#[test]
fn ml_kem_should_refuse_a_peer_key_that_is_not_a_point_and_a_ciphertext_of_the_wrong_length() {
    // primitives.test.ts: P-384 ECDH, "throw for a peer key that is not a point"; the hybrid
    // ciphertext length is checked before anything else
    let r = recipient();
    assert_eq!(
        kem::encapsulate(&r.ml_kem_public, &[0xff; 97]).unwrap_err(),
        Error::InvalidPublicKey
    );
    let encapsulated = kem::encapsulate(&r.ml_kem_public, &r.ecdh_public).unwrap();
    assert_eq!(
        kem::decapsulate(&r.seed, &r.scalar, &encapsulated.ciphertext[..1664]).unwrap_err(),
        Error::InvalidCiphertext
    );
}

// ---- ML-DSA-87 ----

fn ml_dsa_pair() -> (Vec<u8>, Vec<u8>) {
    let seed = sig::generate_ml_dsa_seed().unwrap().as_bytes().to_vec();
    let public = sig::ml_dsa_public_key_from_seed(&seed).unwrap();
    (seed, public)
}

#[test]
fn ml_dsa_should_derive_a_2592_byte_public_key_from_a_32_byte_seed() {
    // primitives.test.ts: ML-DSA-87, "2592-byte public key from a 32-byte seed"
    let (seed, public) = ml_dsa_pair();
    assert_eq!(seed.len(), 32);
    assert_eq!(public.len(), 2592);
}

#[test]
fn ml_dsa_should_derive_the_same_public_key_from_the_same_seed_and_another_from_another_seed() {
    // primitives.test.ts: ML-DSA-87, "same public key from the same seed and another ..."
    let (seed, public) = ml_dsa_pair();
    assert_eq!(sig::ml_dsa_public_key_from_seed(&seed).unwrap(), public);
    assert_ne!(ml_dsa_pair().1, public);
}

#[test]
fn ml_dsa_should_sign_with_a_4627_byte_signature_that_verifies() {
    // primitives.test.ts: ML-DSA-87, "4627-byte signature that verifies"
    let (seed, public) = ml_dsa_pair();
    let signature = sig::ml_dsa_sign(&seed, b"a message to sign").unwrap();
    assert_eq!(signature.len(), 4627);
    assert!(sig::ml_dsa_verify(
        &public,
        b"a message to sign",
        &signature
    ));
}

#[test]
fn ml_dsa_should_sign_hedged_so_two_signatures_of_one_message_differ_and_both_verify() {
    // primitives.test.ts: ML-DSA-87, "sign hedged"
    let (seed, public) = ml_dsa_pair();
    let first = sig::ml_dsa_sign(&seed, b"a message to sign").unwrap();
    let second = sig::ml_dsa_sign(&seed, b"a message to sign").unwrap();
    assert_ne!(first, second);
    assert!(sig::ml_dsa_verify(&public, b"a message to sign", &first));
    assert!(sig::ml_dsa_verify(&public, b"a message to sign", &second));
}

#[test]
fn ml_dsa_should_sign_and_verify_an_empty_message() {
    // primitives.test.ts: ML-DSA-87, "empty message"
    let (seed, public) = ml_dsa_pair();
    let signature = sig::ml_dsa_sign(&seed, b"").unwrap();
    assert!(sig::ml_dsa_verify(&public, b"", &signature));
}

#[test]
fn ml_dsa_should_not_verify_another_message_a_changed_signature_or_another_public_key() {
    // primitives.test.ts: ML-DSA-87, "not verify another message, a changed signature or ..."
    let (seed, public) = ml_dsa_pair();
    let signature = sig::ml_dsa_sign(&seed, b"a message to sign").unwrap();
    assert!(!sig::ml_dsa_verify(&public, b"another message", &signature));
    assert!(!sig::ml_dsa_verify(
        &public,
        b"a message to sign",
        &flip_bit(&signature, 100)
    ));
    assert!(!sig::ml_dsa_verify(
        &ml_dsa_pair().1,
        b"a message to sign",
        &signature
    ));
}

#[test]
fn ml_dsa_should_return_false_not_an_error_for_a_signature_or_public_key_of_the_wrong_length() {
    // primitives.test.ts: ML-DSA-87, "false, not throw, for a signature or public key of the
    // wrong length"
    let (seed, public) = ml_dsa_pair();
    let signature = sig::ml_dsa_sign(&seed, b"a message to sign").unwrap();
    assert!(!sig::ml_dsa_verify(
        &public,
        b"a message to sign",
        &signature[..4626]
    ));
    assert!(!sig::ml_dsa_verify(&public, b"a message to sign", &[]));
    assert!(!sig::ml_dsa_verify(
        &public[..2591],
        b"a message to sign",
        &signature
    ));
    assert!(!sig::ml_dsa_verify(&[], b"a message to sign", &signature));
}

#[test]
fn ml_dsa_should_refuse_a_seed_that_is_not_32_bytes() {
    // primitives.test.ts: ML-DSA-87, "throw for a seed that is not 32 bytes"
    for length in [0usize, 31, 33, 64] {
        assert_eq!(
            sig::ml_dsa_public_key_from_seed(&vec![1u8; length]).unwrap_err(),
            Error::InvalidPrivateKey
        );
        assert_eq!(
            sig::ml_dsa_sign(&vec![1u8; length], b"m").unwrap_err(),
            Error::InvalidPrivateKey
        );
    }
}

// ---- P-384 ----

#[test]
fn p384_generate_should_return_a_48_byte_scalar_and_a_97_byte_uncompressed_public_point() {
    // primitives.test.ts: P-384, p384Generate, "48-byte scalar and a 97-byte uncompressed point"
    let scalar = p384::generate_scalar().unwrap();
    let public = p384::public_key_from_scalar(scalar.as_bytes()).unwrap();
    assert_eq!(scalar.len(), 48);
    assert_eq!(public.len(), 97);
    assert_eq!(public[0], 0x04);
    p384::validate_scalar(scalar.as_bytes()).unwrap();
    p384::validate_public_key(&public).unwrap();
}

#[test]
fn p384_generate_should_generate_a_different_key_on_each_call() {
    // primitives.test.ts: P-384, p384Generate, "different key on each call"
    let first = p384::generate_scalar().unwrap();
    let second = p384::generate_scalar().unwrap();
    assert!(!constant_time_eq(first.as_bytes(), second.as_bytes()));
    assert_ne!(
        p384::public_key_from_scalar(first.as_bytes()).unwrap(),
        p384::public_key_from_scalar(second.as_bytes()).unwrap()
    );
}

#[test]
fn p384_generate_should_return_a_scalar_that_derives_one_public_point() {
    // primitives.test.ts: P-384, p384Generate, "scalar that derives the returned public point"
    let scalar = p384::generate_scalar().unwrap();
    assert_eq!(
        p384::public_key_from_scalar(scalar.as_bytes()).unwrap(),
        p384::public_key_from_scalar(scalar.as_bytes()).unwrap()
    );
}

#[test]
fn p384_should_refuse_a_scalar_that_is_not_48_bytes() {
    // primitives.test.ts: P-384, "p384Private / p384PublicImport", "scalar that is not 48 bytes"
    for length in [0usize, 32, 47, 49] {
        assert_eq!(
            p384::public_key_from_scalar(&vec![1u8; length]).unwrap_err(),
            Error::InvalidPrivateKey
        );
    }
}

#[test]
fn p384_should_import_a_generated_public_point_and_refuse_bytes_that_are_not_a_point() {
    // primitives.test.ts: P-384, "import a generated public point and refuse bytes that are not
    // a point"
    let scalar = p384::generate_scalar().unwrap();
    let public = p384::public_key_from_scalar(scalar.as_bytes()).unwrap();
    p384::validate_public_key(&public).unwrap();
    assert_eq!(
        p384::validate_public_key(&[0xff; 97]).unwrap_err(),
        Error::InvalidPublicKey
    );
    assert_eq!(
        p384::validate_public_key(&[]).unwrap_err(),
        Error::InvalidPublicKey
    );
}

fn ecdsa_pair() -> (Vec<u8>, Vec<u8>) {
    let scalar = p384::generate_scalar().unwrap().as_bytes().to_vec();
    let public = p384::public_key_from_scalar(&scalar).unwrap();
    (scalar, public)
}

#[test]
fn ecdsa_should_sign_with_a_96_byte_raw_signature_that_verifies() {
    // primitives.test.ts: P-384, "ECDSA with SHA-384", "96-byte raw signature that verifies"
    // (the signing key is always built from its scalar here)
    let (scalar, public) = ecdsa_pair();
    let signature = sig::ecdsa_p384_sign(&scalar, b"a message to sign").unwrap();
    assert_eq!(signature.len(), 96);
    assert!(sig::ecdsa_p384_verify(
        &public,
        b"a message to sign",
        &signature
    ));
}

#[test]
fn ecdsa_should_not_verify_another_message_a_changed_signature_or_another_public_key() {
    // primitives.test.ts: P-384, "ECDSA with SHA-384", "not verify another message, ..."
    let (scalar, public) = ecdsa_pair();
    let signature = sig::ecdsa_p384_sign(&scalar, b"a message to sign").unwrap();
    assert!(!sig::ecdsa_p384_verify(
        &public,
        b"another message",
        &signature
    ));
    assert!(!sig::ecdsa_p384_verify(
        &public,
        b"a message to sign",
        &flip_bit(&signature, 10)
    ));
    assert!(!sig::ecdsa_p384_verify(
        &public,
        b"a message to sign",
        &flip_bit(&signature, 90)
    ));
    assert!(!sig::ecdsa_p384_verify(
        &ecdsa_pair().1,
        b"a message to sign",
        &signature
    ));
}

#[test]
fn ecdsa_should_return_false_not_an_error_for_a_signature_of_the_wrong_length() {
    // primitives.test.ts: P-384, "ECDSA with SHA-384", "signature of the wrong length"
    let (scalar, public) = ecdsa_pair();
    let signature = sig::ecdsa_p384_sign(&scalar, b"a message to sign").unwrap();
    let mut longer = signature.clone();
    longer.push(0);
    assert!(!sig::ecdsa_p384_verify(
        &public,
        b"a message to sign",
        &signature[..95]
    ));
    assert!(!sig::ecdsa_p384_verify(
        &public,
        b"a message to sign",
        &longer
    ));
    assert!(!sig::ecdsa_p384_verify(&public, b"a message to sign", &[]));
}

#[test]
fn ecdsa_should_return_false_not_an_error_for_a_public_key_that_is_not_a_point() {
    // primitives.test.ts: P-384, "ECDSA with SHA-384", "public key that is not a point"
    let (scalar, _) = ecdsa_pair();
    let signature = sig::ecdsa_p384_sign(&scalar, b"a message to sign").unwrap();
    assert!(!sig::ecdsa_p384_verify(
        &[0xff; 97],
        b"a message to sign",
        &signature
    ));
    assert!(!sig::ecdsa_p384_verify(
        &[],
        b"a message to sign",
        &signature
    ));
}

// ---- Cross-function integration ----

#[test]
fn integration_should_carry_a_master_key_to_a_recipient_under_a_kem_derived_wrapping_key() {
    // primitives.test.ts: Cross-Function Integration, "carry a master key to a recipient under a
    // KEM-derived wrapping key"
    // 1. Generate a master key and encrypt content with it
    let master = master_key();
    let content = b"Sensitive file content for the capsa";
    let file_iv = generate_iv().unwrap();
    let encrypted_file = aead::seal(master.as_bytes(), &file_iv, b"", content).unwrap();

    // 2. Encapsulate to the recipient and wrap the master key under a derived key
    let r = recipient();
    let encapsulated = kem::encapsulate(&r.ml_kem_public, &r.ecdh_public).unwrap();
    let binding = b"context the wrap is bound to";
    let wrap_iv = generate_iv().unwrap();
    let wrap_key =
        hkdf_sha256(encapsulated.shared_secret.as_bytes(), b"salt", binding, 32).unwrap();
    let wrapped = aead::seal(wrap_key.as_bytes(), &wrap_iv, binding, master.as_bytes()).unwrap();

    // 3. The recipient decapsulates, derives the same key and unwraps the master key
    let recipient_secret = kem::decapsulate(&r.seed, &r.scalar, &encapsulated.ciphertext).unwrap();
    let recipient_key = hkdf_sha256(recipient_secret.as_bytes(), b"salt", binding, 32).unwrap();
    let unwrapped = aead::open(
        recipient_key.as_bytes(),
        &wrap_iv,
        binding,
        &wrapped.ciphertext,
        &wrapped.tag,
    )
    .unwrap();
    assert_eq!(unwrapped, master.as_bytes());

    // 4. The recipient decrypts the content
    let decrypted = aead::open(
        &unwrapped,
        &file_iv,
        b"",
        &encrypted_file.ciphertext,
        &encrypted_file.tag,
    )
    .unwrap();
    assert_eq!(decrypted, content);
}
