//! Raw NIST P-384 keys: the checks on a public point and on a private scalar, key generation,
//! and ECDH.
//!
//! A public key is the 97-byte uncompressed SEC 1 point (`0x04 ‖ x ‖ y`). A private key is
//! the 48-byte big-endian scalar. No other encoding is accepted or produced.

use aws_lc_rs::agreement::{self, ECDH_P384};
use aws_lc_rs::encoding::{AsBigEndian as _, EcPrivateKeyBin};

use crate::error::Error;
use crate::secret::SecretBytes;

/// Length of an uncompressed P-384 public point in bytes.
pub const PUBLIC_KEY_LEN: usize = 97;

/// Length of a P-384 private scalar in bytes.
pub const SCALAR_LEN: usize = 48;

/// Length of an ECDH shared secret, the x-coordinate of the shared point, in bytes.
pub const SHARED_SECRET_LEN: usize = 48;

/// The first byte of an uncompressed point.
const UNCOMPRESSED: u8 = 0x04;

/// The group order `n`, big-endian.
const ORDER: [u8; SCALAR_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// Whether `bytes` is a valid public key: exactly 97 bytes, uncompressed, on the curve.
///
/// The length and the `0x04` prefix are checked here, before the bytes reach the library,
/// because the library's point decoder also accepts compressed, hybrid and X.509 forms. The
/// library then checks that both coordinates are less than the field prime and satisfy the
/// curve equation. P-384 has cofactor 1, so a point that passes is in the prime-order group.
///
/// # Errors
///
/// [`Error::InvalidPublicKey`] for anything else.
pub fn validate_public_key(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() != PUBLIC_KEY_LEN || bytes.first() != Some(&UNCOMPRESSED) {
        return Err(Error::InvalidPublicKey);
    }
    let unparsed = agreement::UnparsedPublicKey::new(&ECDH_P384, bytes);
    agreement::ParsedPublicKey::try_from(&unparsed)
        .map(|_| ())
        .map_err(|_| Error::InvalidPublicKey)
}

/// Whether `scalar` is a valid private key: exactly 48 bytes, not zero, and less than the
/// group order `n` as an unsigned big-endian integer.
///
/// The check is made here, in time that does not depend on the scalar's value, before the
/// scalar reaches the library.
///
/// # Errors
///
/// [`Error::InvalidPrivateKey`] for anything else.
pub fn validate_scalar(scalar: &[u8]) -> Result<(), Error> {
    if scalar.len() != SCALAR_LEN {
        return Err(Error::InvalidPrivateKey);
    }
    // Any byte set means the scalar is not zero.
    let any_bit = scalar.iter().fold(0u8, |bits, byte| bits | byte);
    // scalar - n, from the least significant byte: a borrow out of the top means scalar < n.
    let borrow = scalar
        .iter()
        .zip(ORDER.iter())
        .rev()
        .fold(0u16, |borrow, (byte, order_byte)| {
            let difference = u16::from(*byte)
                .wrapping_sub(u16::from(*order_byte))
                .wrapping_sub(borrow);
            (difference >> 8) & 1
        });
    if any_bit != 0 && borrow == 1 {
        Ok(())
    } else {
        Err(Error::InvalidPrivateKey)
    }
}

fn private_key(scalar: &[u8]) -> Result<agreement::PrivateKey, Error> {
    validate_scalar(scalar)?;
    agreement::PrivateKey::from_private_key(&ECDH_P384, scalar)
        .map_err(|_| Error::InvalidPrivateKey)
}

fn public_key_of(private: &agreement::PrivateKey) -> Result<Vec<u8>, Error> {
    let public = private.compute_public_key().map_err(|_| Error::Internal)?;
    if public.as_ref().len() == PUBLIC_KEY_LEN {
        Ok(public.as_ref().to_vec())
    } else {
        Err(Error::Internal)
    }
}

/// The public key of a private scalar: the 97-byte uncompressed point.
///
/// # Errors
///
/// [`Error::InvalidPrivateKey`] when the scalar is not valid (see [`validate_scalar`]).
pub fn public_key_from_scalar(scalar: &[u8]) -> Result<Vec<u8>, Error> {
    public_key_of(&private_key(scalar)?)
}

/// Generates a private scalar with the library's P-384 key generation and returns it as 48
/// big-endian bytes.
///
/// # Errors
///
/// [`Error::Random`] when key generation fails; [`Error::Internal`] if the library returns a
/// scalar that is not a valid one.
pub fn generate_scalar() -> Result<SecretBytes, Error> {
    let private = agreement::PrivateKey::generate(&ECDH_P384).map_err(|_| Error::Random)?;
    let exported: EcPrivateKeyBin<'static> = private.as_be_bytes().map_err(|_| Error::Internal)?;
    let scalar = SecretBytes::from_slice(exported.as_ref());
    validate_scalar(scalar.as_bytes()).map_err(|_| Error::Internal)?;
    Ok(scalar)
}

fn agree(private: &agreement::PrivateKey, peer_public_key: &[u8]) -> Result<SecretBytes, Error> {
    let peer = agreement::UnparsedPublicKey::new(&ECDH_P384, peer_public_key);
    let shared = agreement::agree(private, peer, Error::InvalidPublicKey, |x| {
        Ok(SecretBytes::from_slice(x))
    })?;
    // The x-coordinate is always 48 bytes, left-padded with zeros.
    if shared.len() == SHARED_SECRET_LEN {
        Ok(shared)
    } else {
        Err(Error::Internal)
    }
}

/// ECDH with a static scalar: the x-coordinate of `scalar · peer`, 48 bytes, left-padded.
///
/// # Errors
///
/// [`Error::InvalidPrivateKey`] or [`Error::InvalidPublicKey`] when an input is not valid.
pub(crate) fn ecdh(scalar: &[u8], peer_public_key: &[u8]) -> Result<SecretBytes, Error> {
    validate_public_key(peer_public_key)?;
    agree(&private_key(scalar)?, peer_public_key)
}

/// ECDH with a fresh ephemeral key pair, used for exactly this one agreement. Returns the
/// ephemeral public key (97 bytes) and the shared x-coordinate (48 bytes).
///
/// # Errors
///
/// [`Error::InvalidPublicKey`] when the peer's key is not valid; [`Error::Random`] when key
/// generation fails.
pub(crate) fn ecdh_ephemeral(peer_public_key: &[u8]) -> Result<(Vec<u8>, SecretBytes), Error> {
    validate_public_key(peer_public_key)?;
    let ephemeral = agreement::PrivateKey::generate(&ECDH_P384).map_err(|_| Error::Random)?;
    let ephemeral_public = public_key_of(&ephemeral)?;
    let shared = agree(&ephemeral, peer_public_key)?;
    Ok((ephemeral_public, shared))
}

#[cfg(test)]
// reason: test code opts back into unwrap, indexing and plain arithmetic
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::{
        ORDER, PUBLIC_KEY_LEN, SCALAR_LEN, ecdh, ecdh_ephemeral, generate_scalar,
        public_key_from_scalar, validate_public_key, validate_scalar,
    };
    use crate::error::Error;

    #[test]
    fn scalar_range_is_one_to_n_minus_one() {
        let mut one = [0u8; SCALAR_LEN];
        one[SCALAR_LEN - 1] = 1;
        let mut n_minus_one = ORDER;
        n_minus_one[SCALAR_LEN - 1] -= 1;
        assert_eq!(validate_scalar(&one), Ok(()));
        assert_eq!(validate_scalar(&n_minus_one), Ok(()));
        let refused = Err(Error::InvalidPrivateKey);
        assert_eq!(validate_scalar(&[0u8; SCALAR_LEN]), refused);
        assert_eq!(validate_scalar(&ORDER), refused);
        assert_eq!(validate_scalar(&[0xff; SCALAR_LEN]), refused);
        assert_eq!(validate_scalar(&one[1..]), refused);
        assert_eq!(validate_scalar(&[1u8; SCALAR_LEN + 1]), refused);
    }

    #[test]
    fn generated_scalars_are_valid_and_differ() {
        let a = generate_scalar().unwrap();
        let b = generate_scalar().unwrap();
        assert_eq!(validate_scalar(a.as_bytes()), Ok(()));
        assert_ne!(a.as_bytes(), b.as_bytes());
        let public = public_key_from_scalar(a.as_bytes()).unwrap();
        assert_eq!(public.len(), PUBLIC_KEY_LEN);
        assert_eq!(public[0], 0x04);
        assert_eq!(validate_public_key(&public), Ok(()));
    }

    #[test]
    fn public_keys_that_are_not_uncompressed_points_on_the_curve_are_refused() {
        let public = public_key_from_scalar(&[1u8; SCALAR_LEN]).unwrap();
        let refused = Err(Error::InvalidPublicKey);
        // Compressed: 49 bytes with a 0x02 or 0x03 prefix. The library alone would accept it.
        let mut compressed = vec![if public[96] & 1 == 0 { 0x02 } else { 0x03 }];
        compressed.extend_from_slice(&public[1..49]);
        assert_eq!(validate_public_key(&compressed), refused);
        // Hybrid: the same point with a 0x06 or 0x07 prefix.
        let mut hybrid = public.clone();
        hybrid[0] = if public[96] & 1 == 0 { 0x06 } else { 0x07 };
        assert_eq!(validate_public_key(&hybrid), refused);
        // Off the curve, the point at infinity in both spellings, and a short value.
        let mut off_curve = public.clone();
        off_curve[96] ^= 1;
        assert_eq!(validate_public_key(&off_curve), refused);
        assert_eq!(validate_public_key(&[0u8]), refused);
        assert_eq!(validate_public_key(&[0u8; PUBLIC_KEY_LEN]), refused);
        assert_eq!(validate_public_key(&public[..96]), refused);
    }

    #[test]
    fn ecdh_is_symmetric_and_48_bytes() {
        let a = generate_scalar().unwrap();
        let b = generate_scalar().unwrap();
        let a_public = public_key_from_scalar(a.as_bytes()).unwrap();
        let b_public = public_key_from_scalar(b.as_bytes()).unwrap();
        let ab = ecdh(a.as_bytes(), &b_public).unwrap();
        let ba = ecdh(b.as_bytes(), &a_public).unwrap();
        assert_eq!(ab.as_bytes(), ba.as_bytes());
        assert_eq!(ab.len(), 48);
        let (ephemeral_public, shared) = ecdh_ephemeral(&a_public).unwrap();
        assert_eq!(
            ecdh(a.as_bytes(), &ephemeral_public).unwrap().as_bytes(),
            shared.as_bytes()
        );
    }
}
