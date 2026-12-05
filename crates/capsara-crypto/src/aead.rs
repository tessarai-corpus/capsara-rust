//! AES-256-GCM with a 32-byte key, a 12-byte IV and a 16-byte tag kept apart from the
//! ciphertext.
//!
//! The caller supplies the IV and answers for its uniqueness under the key. Associated data
//! may be empty.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroize as _;

use crate::error::Error;

/// Length of an AES-256 key in bytes.
pub const KEY_LEN: usize = 32;

/// Length of an AES-GCM IV in bytes.
pub const IV_LEN: usize = 12;

/// Length of an AES-GCM authentication tag in bytes.
pub const TAG_LEN: usize = 16;

/// A ciphertext and its authentication tag, as two values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The ciphertext, the same length as the plaintext.
    pub ciphertext: Vec<u8>,
    /// The 16-byte authentication tag.
    pub tag: Vec<u8>,
}

fn cipher(key: &[u8]) -> Result<LessSafeKey, Error> {
    if key.len() != KEY_LEN {
        return Err(Error::InvalidLength);
    }
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| Error::InvalidLength)
}

fn nonce(iv: &[u8]) -> Result<Nonce, Error> {
    Nonce::try_assume_unique_for_key(iv).map_err(|_| Error::InvalidLength)
}

/// Encrypts `plaintext`, which is copied.
///
/// # Errors
///
/// [`Error::InvalidLength`] when the key is not 32 bytes or the IV is not 12;
/// [`Error::Internal`] when the cipher refuses the operation.
pub fn seal(key: &[u8], iv: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Sealed, Error> {
    seal_owned(key, iv, aad, plaintext.to_vec())
}

/// Encrypts `plaintext` where it stands and hands the buffer back as the ciphertext, so a
/// large plaintext is not copied.
///
/// # Errors
///
/// As [`seal`]. On failure the buffer is zeroized before it is dropped.
pub fn seal_owned(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    mut plaintext: Vec<u8>,
) -> Result<Sealed, Error> {
    let sealed = cipher(key).and_then(|cipher| {
        cipher
            .seal_in_place_separate_tag(nonce(iv)?, Aad::from(aad), &mut plaintext)
            .map_err(|_| Error::Internal)
    });
    match sealed {
        Ok(tag) => Ok(Sealed {
            ciphertext: plaintext,
            tag: tag.as_ref().to_vec(),
        }),
        Err(error) => {
            plaintext.zeroize();
            Err(error)
        }
    }
}

/// Decrypts `ciphertext`, which is copied.
///
/// # Errors
///
/// [`Error::InvalidLength`] when the key is not 32 bytes, the IV is not 12 or the tag is not
/// 16; [`Error::AuthenticationFailed`] when the tag does not verify.
pub fn open(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, Error> {
    open_owned(key, iv, aad, ciphertext.to_vec(), tag)
}

/// Decrypts `ciphertext` where it stands and hands the buffer back as the plaintext, so a
/// large ciphertext is not copied.
///
/// # Errors
///
/// As [`open`]. On failure the buffer is zeroized before it is dropped: no unauthenticated
/// plaintext leaves this function.
pub fn open_owned(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    mut ciphertext: Vec<u8>,
    tag: &[u8],
) -> Result<Vec<u8>, Error> {
    let opened = if tag.len() == TAG_LEN {
        ciphertext.extend_from_slice(tag);
        cipher(key).and_then(|cipher| {
            cipher
                .open_in_place(nonce(iv)?, Aad::from(aad), &mut ciphertext)
                .map(|plaintext| plaintext.len())
                .map_err(|_| Error::AuthenticationFailed)
        })
    } else {
        Err(Error::InvalidLength)
    };
    match opened {
        Ok(plaintext_len) => {
            ciphertext.truncate(plaintext_len);
            Ok(ciphertext)
        }
        Err(error) => {
            ciphertext.zeroize();
            Err(error)
        }
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{TAG_LEN, open, open_owned, seal, seal_owned};
    use crate::error::Error;

    const KEY: [u8; 32] = [7; 32];
    const IV: [u8; 12] = [9; 12];

    #[test]
    fn seal_then_open_round_trips_with_and_without_associated_data() {
        let plaintext: Vec<u8> = (0..=255u8).collect();
        for aad in [&b""[..], &b"bound to this"[..]] {
            let sealed = seal(&KEY, &IV, aad, &plaintext).unwrap();
            assert_eq!(sealed.ciphertext.len(), plaintext.len());
            assert_eq!(sealed.tag.len(), TAG_LEN);
            assert_ne!(sealed.ciphertext, plaintext);
            assert_eq!(
                open(&KEY, &IV, aad, &sealed.ciphertext, &sealed.tag).unwrap(),
                plaintext
            );
        }
    }

    #[test]
    fn the_owned_forms_give_the_same_bytes() {
        let sealed = seal(&KEY, &IV, b"aad", b"attack at dawn").unwrap();
        assert_eq!(
            seal_owned(&KEY, &IV, b"aad", b"attack at dawn".to_vec()).unwrap(),
            sealed
        );
        assert_eq!(
            open_owned(&KEY, &IV, b"aad", sealed.ciphertext, &sealed.tag).unwrap(),
            b"attack at dawn"
        );
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let sealed = seal(&KEY, &IV, b"", b"").unwrap();
        assert_eq!(sealed.ciphertext, Vec::<u8>::new());
        assert_eq!(
            open(&KEY, &IV, b"", &sealed.ciphertext, &sealed.tag).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn any_change_fails_authentication() {
        let sealed = seal(&KEY, &IV, b"aad", b"attack at dawn").unwrap();
        let mut bad_ciphertext = sealed.ciphertext.clone();
        bad_ciphertext[0] ^= 1;
        let mut bad_tag = sealed.tag.clone();
        bad_tag[0] ^= 1;
        let failed = Err(Error::AuthenticationFailed);
        assert_eq!(
            open(&KEY, &IV, b"aad", &bad_ciphertext, &sealed.tag),
            failed
        );
        assert_eq!(
            open(&KEY, &IV, b"aad", &sealed.ciphertext, &bad_tag),
            failed
        );
        assert_eq!(
            open(&KEY, &IV, b"other", &sealed.ciphertext, &sealed.tag),
            failed
        );
        assert_eq!(
            open(&[8; 32], &IV, b"aad", &sealed.ciphertext, &sealed.tag),
            failed
        );
        assert_eq!(
            open(&KEY, &[1; 12], b"aad", &sealed.ciphertext, &sealed.tag),
            failed
        );
    }

    #[test]
    fn wrong_lengths_are_refused_before_any_decryption() {
        let sealed = seal(&KEY, &IV, b"", b"x").unwrap();
        let invalid = Err(Error::InvalidLength);
        assert_eq!(seal(&KEY[..31], &IV, b"", b"x"), Err(Error::InvalidLength));
        assert_eq!(seal(&KEY, &IV[..11], b"", b"x"), Err(Error::InvalidLength));
        assert_eq!(
            open(&KEY[..31], &IV, b"", &sealed.ciphertext, &sealed.tag),
            invalid
        );
        assert_eq!(
            open(&KEY, &[0; 13], b"", &sealed.ciphertext, &sealed.tag),
            invalid
        );
        assert_eq!(
            open(&KEY, &IV, b"", &sealed.ciphertext, &sealed.tag[..15]),
            invalid
        );
    }
}
