//! CAPSARA-PQ1 capsa signatures: ML-DSA-87 and ECDSA P-384 with SHA-384 over
//! the UTF-8 bytes of the canonical string. A capsa carries both, and both must verify.
//!
//! The two algorithms sit behind this one module, so the rest of the SDK signs and verifies a
//! capsa in one call and never handles one signature without the other.

use capsara_crypto::encoding::base64url_encode;
use capsara_crypto::sig;

use super::bundle::{RawPrivate, RawSigningPublic};
use super::{ALG_ECDSA, ALG_ML_DSA, len};

/// The two decoded signatures of a capsa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignaturePair {
    pub(crate) ml_dsa: Vec<u8>,
    pub(crate) ecdsa: Vec<u8>,
}

/// The verdict on each signature and on the pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DualVerdict {
    pub(crate) ml_dsa: bool,
    pub(crate) ecdsa: bool,
}

impl DualVerdict {
    /// The explicit AND of the two.
    pub(crate) const fn valid(self) -> bool {
        self.ml_dsa && self.ecdsa
    }
}

/// Signs the canonical string with both algorithms. Returns the `signatures` array of a
/// capsa as `(algorithm, base64url signature)`: exactly ML-DSA-87, then ECDSA-P384-SHA384.
/// `None` if a library refuses to sign or returns a signature of an unexpected length.
pub(crate) fn sign_canonical_string(
    canonical_string: &str,
    private_keys: &RawPrivate,
) -> Option<[(&'static str, String); 2]> {
    let message = canonical_string.as_bytes();
    // Pure ML-DSA-87, hedged, empty context.
    let ml_dsa = sig::ml_dsa_sign(private_keys.ml_dsa_seed.as_bytes(), message).ok()?;
    // ECDSA P-384 with SHA-384, raw r ‖ s of 96 bytes. Never the ECDH key.
    let ecdsa = sig::ecdsa_p384_sign(private_keys.ecdsa_scalar.as_bytes(), message).ok()?;
    if ml_dsa.len() != len::ML_DSA_SIGNATURE || ecdsa.len() != len::ECDSA_SIGNATURE {
        return None;
    }
    Some([
        (ALG_ML_DSA, base64url_encode(&ml_dsa)),
        (ALG_ECDSA, base64url_encode(&ecdsa)),
    ])
}

/// Verifies both signatures over a message. Both verifications are always
/// performed, whatever the first one gives; a library error counts as `false`. A 96-byte
/// ECDSA value is read as raw `r ‖ s`, never as DER, and a high-S value is accepted.
pub(crate) fn verify_dual(
    public_keys: &RawSigningPublic,
    message: &[u8],
    signatures: &SignaturePair,
) -> DualVerdict {
    let ml_dsa = signatures.ml_dsa.len() == len::ML_DSA_SIGNATURE
        && sig::ml_dsa_verify(&public_keys.ml_dsa, message, &signatures.ml_dsa);
    let ecdsa = signatures.ecdsa.len() == len::ECDSA_SIGNATURE
        && sig::ecdsa_p384_verify(&public_keys.ecdsa, message, &signatures.ecdsa);
    DualVerdict { ml_dsa, ecdsa }
}

/// Verifies both signatures over the UTF-8 bytes of a canonical string.
pub(crate) fn verify_canonical_string(
    canonical_string: &str,
    public_keys: &RawSigningPublic,
    signatures: &SignaturePair,
) -> bool {
    verify_dual(public_keys, canonical_string.as_bytes(), signatures).valid()
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use capsara_crypto::encoding::base64url_decode;

    use super::{SignaturePair, sign_canonical_string, verify_canonical_string, verify_dual};
    use crate::crypto::suite::bundle::{generate_bundle, parse_private_bundle};
    use crate::crypto::suite::{ALG_ECDSA, ALG_ML_DSA};

    #[test]
    fn both_signatures_are_made_and_both_must_verify() {
        let bundle = parse_private_bundle(&generate_bundle().unwrap().private_text).unwrap();
        let signed = sign_canonical_string("canonical|string", &bundle.keys).unwrap();
        assert_eq!(signed[0].0, ALG_ML_DSA);
        assert_eq!(signed[1].0, ALG_ECDSA);
        let pair = SignaturePair {
            ml_dsa: base64url_decode(&signed[0].1).unwrap(),
            ecdsa: base64url_decode(&signed[1].1).unwrap(),
        };
        assert!(verify_canonical_string(
            "canonical|string",
            &bundle.public.signing(),
            &pair
        ));
        assert!(!verify_canonical_string(
            "canonical|strinG",
            &bundle.public.signing(),
            &pair
        ));

        // One valid signature is never enough, whichever half fails.
        let mut bad_ecdsa = pair.clone();
        bad_ecdsa.ecdsa[0] ^= 1;
        let verdict = verify_dual(&bundle.public.signing(), b"canonical|string", &bad_ecdsa);
        assert!(verdict.ml_dsa && !verdict.ecdsa && !verdict.valid());
        let mut bad_ml_dsa = pair;
        bad_ml_dsa.ml_dsa[0] ^= 1;
        let verdict = verify_dual(&bundle.public.signing(), b"canonical|string", &bad_ml_dsa);
        assert!(!verdict.ml_dsa && verdict.ecdsa && !verdict.valid());
    }

    #[test]
    fn the_ecdsa_signature_is_not_made_with_the_ecdh_key() {
        let bundle = parse_private_bundle(&generate_bundle().unwrap().private_text).unwrap();
        let signed = sign_canonical_string("m", &bundle.keys).unwrap();
        let pair = SignaturePair {
            ml_dsa: base64url_decode(&signed[0].1).unwrap(),
            ecdsa: base64url_decode(&signed[1].1).unwrap(),
        };
        let mut swapped = bundle.public.signing();
        swapped.ecdsa = bundle.public.ecdh.clone();
        assert!(!verify_dual(&swapped, b"m", &pair).ecdsa);
    }
}
