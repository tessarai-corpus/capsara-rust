//! Ports of `signatures.test.ts` (CAPSARA-PQ1 capsa signatures): one ML-DSA-87 and one
//! ECDSA-P384-SHA384 signature over the UTF-8 bytes of the canonical string, both of which must
//! verify. The canonical string itself is covered by the vector tests and by the digest module.
//!
//! `signCanonicalString`, `verifyDual` and `verifyCanonicalString` are `sign_canonical_string`,
//! `verify_dual` and `verify_canonical_string`.

use capsara_crypto::encoding::{base64url_decode, base64url_encode};

use super::support::{bundle, flip_bit};
use crate::crypto::suite::bundle::RawSigningPublic;
use crate::crypto::suite::sign::{
    SignaturePair, sign_canonical_string, verify_canonical_string, verify_dual,
};

const CANONICAL: &str = "capsa_AAAAAAAAAAAAAAAAAAAAAA|3.0.0|100|CAPSARA-PQ1|party_creator|abababababababababababababababababababababababababababababababab";

fn message() -> &'static [u8] {
    CANONICAL.as_bytes()
}

/// Signs `canonical` with the first bundle and returns the signatures as written and decoded.
fn sign_with(index: usize, canonical: &str) -> ([(&'static str, String); 2], SignaturePair) {
    let signatures = sign_canonical_string(canonical, &bundle(index).loaded.keys).unwrap();
    let decoded = SignaturePair {
        ml_dsa: base64url_decode(&signatures[0].1).unwrap(),
        ecdsa: base64url_decode(&signatures[1].1).unwrap(),
    };
    (signatures, decoded)
}

fn signer() -> &'static RawSigningPublic {
    static SIGNING: std::sync::OnceLock<RawSigningPublic> = std::sync::OnceLock::new();
    SIGNING.get_or_init(|| bundle(0).loaded.public.signing())
}

fn other() -> RawSigningPublic {
    bundle(1).loaded.public.signing()
}

// ---- signCanonicalString (signatures.test.ts) ----

#[test]
fn sign_canonical_string_should_return_exactly_ml_dsa_87_then_ecdsa_p384_sha384_in_that_order() {
    // signatures.test.ts: signCanonicalString, "exactly [ML-DSA-87, ECDSA-P384-SHA384]"
    let (signatures, _) = sign_with(0, CANONICAL);
    assert_eq!(signatures.len(), 2);
    assert_eq!(
        signatures.iter().map(|entry| entry.0).collect::<Vec<_>>(),
        ["ML-DSA-87", "ECDSA-P384-SHA384"]
    );
}

#[test]
fn sign_canonical_string_should_encode_the_signatures_as_unpadded_base64url_of_4627_and_96_bytes() {
    // signatures.test.ts: signCanonicalString, "unpadded base64url of 4627 and 96 bytes"
    let (signatures, decoded) = sign_with(0, CANONICAL);
    for (_, text) in &signatures {
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }
    assert_eq!(decoded.ml_dsa.len(), 4627);
    assert_eq!(decoded.ecdsa.len(), 96);
    // Strict encoding: the text is exactly what re-encoding the bytes gives
    assert_eq!(base64url_encode(&decoded.ml_dsa), signatures[0].1);
    assert_eq!(base64url_encode(&decoded.ecdsa), signatures[1].1);
}

#[test]
fn sign_canonical_string_should_produce_signatures_that_both_verify() {
    // signatures.test.ts: signCanonicalString, "signatures that both verify"
    let (_, decoded) = sign_with(0, CANONICAL);
    let verdict = verify_dual(signer(), message(), &decoded);
    assert!(verdict.ml_dsa);
    assert!(verdict.ecdsa);
    assert!(verdict.valid());
}

#[test]
fn sign_canonical_string_should_sign_the_utf8_bytes_of_the_canonical_string() {
    // signatures.test.ts: signCanonicalString, "UTF-8 bytes of the canonical string". The
    // second message is the same text read as Latin-1 (one byte per character).
    let canonical = "capsa_AAAAAAAAAAAAAAAAAAAAAA|3.0.0|1|CAPSARA-PQ1|p\u{e4}rty|\u{4e2d}\u{6587}";
    let (_, decoded) = sign_with(0, canonical);
    assert!(verify_dual(signer(), canonical.as_bytes(), &decoded).valid());
    let latin1: Vec<u8> = canonical
        .chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect();
    assert!(!verify_dual(signer(), &latin1, &decoded).valid());
}

#[test]
fn sign_canonical_string_should_produce_fresh_signatures_on_each_call_each_of_which_verifies() {
    // signatures.test.ts: signCanonicalString, "fresh signatures on each call". ML-DSA is hedged
    // and ECDSA draws a fresh nonce, so neither half repeats.
    let (first, _) = sign_with(0, CANONICAL);
    let (again, decoded) = sign_with(0, CANONICAL);
    assert_ne!(again[1].1, first[1].1);
    assert_ne!(again[0].1, first[0].1);
    assert!(verify_canonical_string(CANONICAL, signer(), &decoded));
}

// ---- verifyDual ----

#[test]
fn verify_dual_should_be_invalid_when_a_bit_of_the_ml_dsa_87_signature_is_flipped() {
    // signatures.test.ts: verifyDual, "a bit of the ML-DSA-87 signature is flipped"
    let (_, decoded) = sign_with(0, CANONICAL);
    let verdict = verify_dual(
        signer(),
        message(),
        &SignaturePair {
            ml_dsa: flip_bit(&decoded.ml_dsa, 2000),
            ecdsa: decoded.ecdsa.clone(),
        },
    );
    assert!(!verdict.ml_dsa);
    assert!(verdict.ecdsa);
    assert!(!verdict.valid());
}

#[test]
fn verify_dual_should_be_invalid_when_a_bit_of_the_ecdsa_signature_is_flipped() {
    // signatures.test.ts: verifyDual, "a bit of the ECDSA signature is flipped"
    let (_, decoded) = sign_with(0, CANONICAL);
    let verdict = verify_dual(
        signer(),
        message(),
        &SignaturePair {
            ml_dsa: decoded.ml_dsa.clone(),
            ecdsa: flip_bit(&decoded.ecdsa, 50),
        },
    );
    assert!(verdict.ml_dsa);
    assert!(!verdict.ecdsa);
    assert!(!verdict.valid());
}

#[test]
fn verify_dual_should_fail_both_halves_for_a_different_message() {
    // signatures.test.ts: verifyDual, "fail both halves for a different message"
    let (_, decoded) = sign_with(0, CANONICAL);
    let verdict = verify_dual(
        signer(),
        format!("{CANONICAL}|tampered").as_bytes(),
        &decoded,
    );
    assert!(!verdict.ml_dsa);
    assert!(!verdict.ecdsa);
}

#[test]
fn verify_dual_should_fail_for_a_message_that_differs_in_one_bit() {
    // signatures.test.ts: verifyDual, "differs in one bit"
    let (_, decoded) = sign_with(0, CANONICAL);
    assert!(!verify_dual(signer(), &flip_bit(message(), 0), &decoded).valid());
}

#[test]
fn verify_dual_should_give_false_not_an_error_for_an_ml_dsa_87_signature_of_the_wrong_length() {
    // signatures.test.ts: verifyDual, "ML-DSA-87 signature of the wrong length"
    let (_, decoded) = sign_with(0, CANONICAL);
    let mut longer = decoded.ml_dsa.clone();
    longer.push(0);
    for ml_dsa in [decoded.ml_dsa[..4626].to_vec(), longer, Vec::new()] {
        let verdict = verify_dual(
            signer(),
            message(),
            &SignaturePair {
                ml_dsa,
                ecdsa: decoded.ecdsa.clone(),
            },
        );
        assert!(!verdict.ml_dsa);
        assert!(verdict.ecdsa);
        assert!(!verdict.valid());
    }
}

#[test]
fn verify_dual_should_give_false_not_an_error_for_an_ecdsa_signature_of_the_wrong_length() {
    // signatures.test.ts: verifyDual, "ECDSA signature of the wrong length"
    let (_, decoded) = sign_with(0, CANONICAL);
    let mut longer = decoded.ecdsa.clone();
    longer.push(0);
    for ecdsa in [decoded.ecdsa[..95].to_vec(), longer, Vec::new()] {
        let verdict = verify_dual(
            signer(),
            message(),
            &SignaturePair {
                ml_dsa: decoded.ml_dsa.clone(),
                ecdsa,
            },
        );
        assert!(verdict.ml_dsa);
        assert!(!verdict.ecdsa);
        assert!(!verdict.valid());
    }
}

#[test]
fn verify_dual_should_fail_when_the_two_signatures_are_given_in_each_others_place() {
    // signatures.test.ts: verifyDual, "each other's place"
    let (_, decoded) = sign_with(0, CANONICAL);
    let verdict = verify_dual(
        signer(),
        message(),
        &SignaturePair {
            ml_dsa: decoded.ecdsa.clone(),
            ecdsa: decoded.ml_dsa,
        },
    );
    assert!(!verdict.ml_dsa);
    assert!(!verdict.ecdsa);
}

#[test]
fn verify_dual_should_fail_both_halves_for_signatures_made_with_another_key_bundle() {
    // signatures.test.ts: verifyDual, "another key bundle"
    let (_, from_other) = sign_with(1, CANONICAL);
    assert!(verify_dual(&other(), message(), &from_other).valid());
    let verdict = verify_dual(signer(), message(), &from_other);
    assert!(!verdict.ml_dsa);
    assert!(!verdict.ecdsa);
}

#[test]
fn verify_dual_should_be_invalid_when_only_one_of_the_two_signatures_is_from_the_right_bundle() {
    // signatures.test.ts: verifyDual, "only one of the two signatures is from the right bundle"
    let (_, decoded) = sign_with(0, CANONICAL);
    let (_, from_other) = sign_with(1, CANONICAL);
    let verdict = verify_dual(
        signer(),
        message(),
        &SignaturePair {
            ml_dsa: decoded.ml_dsa.clone(),
            ecdsa: from_other.ecdsa.clone(),
        },
    );
    assert!(verdict.ml_dsa);
    assert!(!verdict.ecdsa);
    assert!(!verdict.valid());
    let verdict = verify_dual(
        signer(),
        message(),
        &SignaturePair {
            ml_dsa: from_other.ml_dsa,
            ecdsa: decoded.ecdsa,
        },
    );
    assert!(!verdict.ml_dsa);
    assert!(verdict.ecdsa);
    assert!(!verdict.valid());
}

// ---- verifyCanonicalString ----

#[test]
fn verify_canonical_string_should_return_true_for_the_signed_string_and_the_signers_public_keys() {
    // signatures.test.ts: verifyCanonicalString, "true for the signed canonical string"
    let (_, decoded) = sign_with(0, CANONICAL);
    assert!(verify_canonical_string(CANONICAL, signer(), &decoded));
}

#[test]
fn verify_canonical_string_should_return_false_for_a_different_canonical_string() {
    // signatures.test.ts: verifyCanonicalString, "different canonical string"
    let (_, decoded) = sign_with(0, CANONICAL);
    assert!(!verify_canonical_string(
        &format!("{CANONICAL}|tampered"),
        signer(),
        &decoded
    ));
    assert!(!verify_canonical_string("", signer(), &decoded));
}

#[test]
fn verify_canonical_string_should_return_false_for_another_bundles_public_keys() {
    // signatures.test.ts: verifyCanonicalString, "another bundle's public keys"
    let (_, decoded) = sign_with(0, CANONICAL);
    assert!(!verify_canonical_string(CANONICAL, &other(), &decoded));
}

#[test]
fn verify_canonical_string_should_return_false_when_either_signature_is_changed() {
    // signatures.test.ts: verifyCanonicalString, "either signature is changed"
    let (_, decoded) = sign_with(0, CANONICAL);
    let ml_dsa_changed = SignaturePair {
        ml_dsa: flip_bit(&decoded.ml_dsa, 0),
        ecdsa: decoded.ecdsa.clone(),
    };
    let ecdsa_changed = SignaturePair {
        ml_dsa: decoded.ml_dsa.clone(),
        ecdsa: flip_bit(&decoded.ecdsa, 0),
    };
    assert!(!verify_canonical_string(
        CANONICAL,
        signer(),
        &ml_dsa_changed
    ));
    assert!(!verify_canonical_string(
        CANONICAL,
        signer(),
        &ecdsa_changed
    ));
}

#[test]
fn verify_canonical_string_should_return_false_not_an_error_for_signatures_of_the_wrong_length() {
    // signatures.test.ts: verifyCanonicalString, "signatures of the wrong length"
    let empty = SignaturePair {
        ml_dsa: Vec::new(),
        ecdsa: Vec::new(),
    };
    assert!(!verify_canonical_string(CANONICAL, signer(), &empty));
}
