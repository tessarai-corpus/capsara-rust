//! The two signature schemes: ML-DSA-87 and ECDSA over P-384 with SHA-384.
//!
//! ML-DSA-87 is the pure, hedged variant of FIPS 204 with an empty context; the private key
//! is the 32-byte seed. ECDSA signatures are the raw `r ‖ s`, 96 bytes, never DER; the private
//! key is the 48-byte scalar. A verifier accepts any valid `(r, s)`, low-S or high-S, and
//! treats a library error as a failed verification.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
    ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

use crate::error::Error;
use crate::p384;
use crate::random;
use crate::secret::SecretBytes;

/// Length of the ML-DSA-87 private seed in bytes.
pub const ML_DSA_SEED_LEN: usize = 32;

/// Length of an ML-DSA-87 public key in bytes.
pub const ML_DSA_PUBLIC_KEY_LEN: usize = 2592;

/// Length of an ML-DSA-87 signature in bytes.
pub const ML_DSA_SIGNATURE_LEN: usize = 4627;

/// Length of a raw ECDSA P-384 signature `r ‖ s` in bytes.
pub const ECDSA_SIGNATURE_LEN: usize = 96;

fn ml_dsa_key_pair(seed: &[u8]) -> Result<PqdsaKeyPair, Error> {
    if seed.len() != ML_DSA_SEED_LEN {
        return Err(Error::InvalidPrivateKey);
    }
    PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).map_err(|_| Error::InvalidPrivateKey)
}

/// Generates an ML-DSA-87 private seed: 32 bytes from the system CSPRNG.
///
/// # Errors
///
/// [`Error::Random`] when the CSPRNG fails.
pub fn generate_ml_dsa_seed() -> Result<SecretBytes, Error> {
    random::secret(ML_DSA_SEED_LEN)
}

/// The ML-DSA-87 public key of a 32-byte seed (`ML-DSA.KeyGen_internal`, FIPS 204): 2592 bytes.
///
/// # Errors
///
/// [`Error::InvalidPrivateKey`] when the seed is not 32 bytes.
pub fn ml_dsa_public_key_from_seed(seed: &[u8]) -> Result<Vec<u8>, Error> {
    let public_key = ml_dsa_key_pair(seed)?.public_key().as_ref().to_vec();
    if public_key.len() == ML_DSA_PUBLIC_KEY_LEN {
        Ok(public_key)
    } else {
        Err(Error::Internal)
    }
}

/// Signs `message` with ML-DSA-87: pure, hedged (fresh randomness on every call), empty
/// context. The signature is 4627 bytes and is different on every call.
///
/// # Errors
///
/// [`Error::InvalidPrivateKey`] when the seed is not 32 bytes; [`Error::Internal`] when the
/// library refuses to sign.
pub fn ml_dsa_sign(seed: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let key_pair = ml_dsa_key_pair(seed)?;
    let mut signature = vec![0u8; ML_DSA_SIGNATURE_LEN];
    let written = key_pair
        .sign(message, &mut signature)
        .map_err(|_| Error::Internal)?;
    if written == ML_DSA_SIGNATURE_LEN {
        Ok(signature)
    } else {
        Err(Error::Internal)
    }
}

/// Verifies an ML-DSA-87 signature over `message` with an empty context. A public key or a
/// signature of the wrong length is a failed verification.
#[must_use]
pub fn ml_dsa_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    public_key.len() == ML_DSA_PUBLIC_KEY_LEN
        && signature.len() == ML_DSA_SIGNATURE_LEN
        && UnparsedPublicKey::new(&ML_DSA_87, public_key)
            .verify(message, signature)
            .is_ok()
}

/// Signs `message` with ECDSA over P-384 with SHA-384. The signature is the raw `r ‖ s`, each
/// 48 bytes big-endian: 96 bytes.
///
/// # Errors
///
/// [`Error::InvalidPrivateKey`] when the scalar is not valid (see [`p384::validate_scalar`]);
/// [`Error::Internal`] when the library refuses to sign.
pub fn ecdsa_p384_sign(scalar: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    // The library has no scalar-only constructor for ECDSA: it takes the public point too.
    let public_key = p384::public_key_from_scalar(scalar)?;
    let key_pair = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        scalar,
        &public_key,
    )
    .map_err(|_| Error::InvalidPrivateKey)?;
    let signature = key_pair
        .sign(&SystemRandom::new(), message)
        .map_err(|_| Error::Internal)?;
    if signature.as_ref().len() == ECDSA_SIGNATURE_LEN {
        Ok(signature.as_ref().to_vec())
    } else {
        Err(Error::Internal)
    }
}

/// Verifies a raw `r ‖ s` ECDSA P-384 signature over `message`, hashed with SHA-384.
///
/// The public key must be a valid uncompressed point (see [`p384::validate_public_key`]) and
/// the signature exactly 96 bytes; anything else is a failed verification. The bytes are
/// never read as DER.
#[must_use]
pub fn ecdsa_p384_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    signature.len() == ECDSA_SIGNATURE_LEN
        && p384::validate_public_key(public_key).is_ok()
        && UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key)
            .verify(message, signature)
            .is_ok()
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{
        ECDSA_SIGNATURE_LEN, ML_DSA_PUBLIC_KEY_LEN, ML_DSA_SIGNATURE_LEN, ecdsa_p384_sign,
        ecdsa_p384_verify, generate_ml_dsa_seed, ml_dsa_public_key_from_seed, ml_dsa_sign,
        ml_dsa_verify,
    };
    use crate::error::Error;
    use crate::p384;

    const MESSAGE: &[u8] = b"a message to sign";

    #[test]
    fn ml_dsa_signs_hedged_and_verifies() {
        let seed = generate_ml_dsa_seed().unwrap();
        let public_key = ml_dsa_public_key_from_seed(seed.as_bytes()).unwrap();
        assert_eq!(public_key.len(), ML_DSA_PUBLIC_KEY_LEN);
        let first = ml_dsa_sign(seed.as_bytes(), MESSAGE).unwrap();
        let second = ml_dsa_sign(seed.as_bytes(), MESSAGE).unwrap();
        assert_eq!(first.len(), ML_DSA_SIGNATURE_LEN);
        assert_ne!(
            first, second,
            "hedged signing gives a different signature every time"
        );
        assert!(ml_dsa_verify(&public_key, MESSAGE, &first));
        assert!(ml_dsa_verify(&public_key, MESSAGE, &second));
    }

    #[test]
    fn ml_dsa_refuses_a_changed_message_signature_or_key() {
        let seed = generate_ml_dsa_seed().unwrap();
        let public_key = ml_dsa_public_key_from_seed(seed.as_bytes()).unwrap();
        let signature = ml_dsa_sign(seed.as_bytes(), MESSAGE).unwrap();
        assert!(!ml_dsa_verify(&public_key, b"another message", &signature));
        let mut changed = signature.clone();
        changed[0] ^= 1;
        assert!(!ml_dsa_verify(&public_key, MESSAGE, &changed));
        assert!(!ml_dsa_verify(&public_key, MESSAGE, &signature[..4626]));
        assert!(!ml_dsa_verify(&public_key[..2591], MESSAGE, &signature));
        let other =
            ml_dsa_public_key_from_seed(generate_ml_dsa_seed().unwrap().as_bytes()).unwrap();
        assert!(!ml_dsa_verify(&other, MESSAGE, &signature));
        assert_eq!(
            ml_dsa_sign(&[0u8; 31], MESSAGE),
            Err(Error::InvalidPrivateKey)
        );
        assert_eq!(
            ml_dsa_public_key_from_seed(&[0u8; 33]),
            Err(Error::InvalidPrivateKey)
        );
    }

    #[test]
    fn ecdsa_signs_raw_and_verifies() {
        let scalar = p384::generate_scalar().unwrap();
        let public_key = p384::public_key_from_scalar(scalar.as_bytes()).unwrap();
        let signature = ecdsa_p384_sign(scalar.as_bytes(), MESSAGE).unwrap();
        assert_eq!(signature.len(), ECDSA_SIGNATURE_LEN);
        assert!(ecdsa_p384_verify(&public_key, MESSAGE, &signature));
    }

    #[test]
    fn ecdsa_refuses_a_changed_message_signature_or_key() {
        let scalar = p384::generate_scalar().unwrap();
        let public_key = p384::public_key_from_scalar(scalar.as_bytes()).unwrap();
        let signature = ecdsa_p384_sign(scalar.as_bytes(), MESSAGE).unwrap();
        assert!(!ecdsa_p384_verify(
            &public_key,
            b"another message",
            &signature
        ));
        let mut changed = signature.clone();
        changed[0] ^= 1;
        assert!(!ecdsa_p384_verify(&public_key, MESSAGE, &changed));
        assert!(!ecdsa_p384_verify(&public_key, MESSAGE, &signature[..95]));
        // A compressed public key is refused before the library sees it.
        let mut compressed = vec![if public_key[96] & 1 == 0 { 0x02 } else { 0x03 }];
        compressed.extend_from_slice(&public_key[1..49]);
        assert!(!ecdsa_p384_verify(&compressed, MESSAGE, &signature));
        let other =
            p384::public_key_from_scalar(p384::generate_scalar().unwrap().as_bytes()).unwrap();
        assert!(!ecdsa_p384_verify(&other, MESSAGE, &signature));
        assert_eq!(
            ecdsa_p384_sign(&[0u8; 48], MESSAGE),
            Err(Error::InvalidPrivateKey)
        );
    }
}
