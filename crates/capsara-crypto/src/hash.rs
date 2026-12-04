//! SHA-256, SHA3-256, HMAC-SHA-256, HKDF-SHA-256, a key commitment and constant-time equality.

use aws_lc_rs::{constant_time, digest, hkdf, hmac};
use zeroize::Zeroize as _;

use crate::error::Error;
use crate::secret::SecretBytes;

/// The length of a SHA-256, SHA3-256 or HMAC-SHA-256 output in bytes.
pub const DIGEST_LEN: usize = 32;

/// The longest output HKDF-SHA-256 can give: 255 blocks of 32 bytes (RFC 5869).
pub const HKDF_MAX_LEN: usize = 8160;

/// SHA-256 of `data`: 32 bytes.
#[must_use]
pub fn sha256(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref().to_vec()
}

/// SHA3-256 of `data`: 32 bytes.
#[must_use]
pub fn sha3_256(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA3_256, data).as_ref().to_vec()
}

/// HMAC-SHA-256 of `data` under `key`: 32 bytes. The key may be of any length.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}

/// The output length HKDF is asked for.
struct OutputLen(usize);

impl hkdf::KeyType for OutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA-256 (RFC 5869), extract then expand, to `len` bytes.
///
/// # Errors
///
/// [`Error::InvalidLength`] when `len` is zero or more than [`HKDF_MAX_LEN`].
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<SecretBytes, Error> {
    if len == 0 || len > HKDF_MAX_LEN {
        return Err(Error::InvalidLength);
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(ikm);
    let info_parts = [info];
    let okm = prk
        .expand(&info_parts, OutputLen(len))
        .map_err(|_| Error::InvalidLength)?;
    let mut out = vec![0u8; len];
    if okm.fill(&mut out).is_err() {
        out.zeroize();
        return Err(Error::Internal);
    }
    Ok(SecretBytes::new(out))
}

/// A commitment to `key`: `HMAC-SHA-256(HKDF-SHA-256(key, salt, info, 32), data)`, 32 bytes.
///
/// The key is never used as the HMAC key itself. A separate key is derived from it with HKDF
/// and used for this one HMAC, so the commitment says nothing useful about `key`, and `key`
/// keeps a single purpose. The salt, info and data are the caller's domain separation.
///
/// # Errors
///
/// [`Error::Internal`] if HKDF fails, which a 32-byte output cannot make it do.
pub fn key_commitment(key: &[u8], salt: &[u8], info: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let commit_key = hkdf_sha256(key, salt, info, DIGEST_LEN).map_err(|_| Error::Internal)?;
    Ok(hmac_sha256(commit_key.as_bytes(), data))
}

/// Whether `a` and `b` are the same bytes, in time that depends only on their lengths.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{constant_time_eq, hkdf_sha256, hmac_sha256, key_commitment, sha3_256, sha256};
    use crate::encoding::hex_encode;
    use crate::error::Error;

    #[test]
    fn known_digests_of_the_empty_input() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[test]
    fn hmac_matches_rfc_4231_test_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hkdf_matches_rfc_5869_test_case_1() {
        let ikm = [0x0b_u8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm = hkdf_sha256(&ikm, &salt, &info, 42).unwrap();
        assert_eq!(
            hex_encode(okm.as_bytes()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hkdf_refuses_an_impossible_length() {
        assert_eq!(
            hkdf_sha256(b"k", b"s", b"i", 0).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(
            hkdf_sha256(b"k", b"s", b"i", 8161).unwrap_err(),
            Error::InvalidLength
        );
        assert_eq!(hkdf_sha256(b"k", b"s", b"i", 8160).unwrap().len(), 8160);
    }

    #[test]
    fn key_commitment_is_hkdf_then_hmac() {
        let commit_key = hkdf_sha256(b"master", b"salt", b"info", 32).unwrap();
        let expected = hmac_sha256(commit_key.as_bytes(), b"data");
        assert_eq!(
            key_commitment(b"master", b"salt", b"info", b"data").unwrap(),
            expected
        );
        assert_ne!(
            key_commitment(b"other", b"salt", b"info", b"data").unwrap(),
            expected
        );
    }

    #[test]
    fn constant_time_eq_compares_content_and_length() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }
}
