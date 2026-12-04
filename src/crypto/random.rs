//! CSPRNG-backed values: master keys, IVs, multipart boundaries and unbiased URL-safe IDs.

use super::PrimitiveError;
use super::aead::IV_LEN;
use crate::secrets::MasterKey;

/// The 64-character URL-safe alphabet of capsa and file IDs.
pub(crate) const ID_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";

/// Fills `dest` from the system CSPRNG.
///
/// # Errors
///
/// [`PrimitiveError::Random`] when the CSPRNG fails.
pub(crate) fn fill(dest: &mut [u8]) -> Result<(), PrimitiveError> {
    capsara_crypto::random::fill(dest).map_err(|_| PrimitiveError::Random)
}

/// Generates a fresh 256-bit master key.
///
/// # Errors
///
/// [`PrimitiveError::Random`] when the CSPRNG fails.
pub(crate) fn generate_master_key() -> Result<MasterKey, PrimitiveError> {
    let mut key = MasterKey::zeroed();
    fill(key.as_mut_bytes())?;
    Ok(key)
}

/// Generates a fresh 96-bit AES-GCM IV.
///
/// # Errors
///
/// [`PrimitiveError::Random`] when the CSPRNG fails.
pub(crate) fn generate_iv() -> Result<[u8; IV_LEN], PrimitiveError> {
    let mut iv = [0u8; IV_LEN];
    fill(&mut iv)?;
    Ok(iv)
}

/// Generates a random ID of `size` characters from [`ID_ALPHABET`].
///
/// Each byte is masked with `0x3f`, so every one of the 256 byte values maps to exactly four
/// alphabet characters and the distribution is uniform.
///
/// # Errors
///
/// [`PrimitiveError::Random`] when the CSPRNG fails.
pub(crate) fn nanoid(size: usize) -> Result<String, PrimitiveError> {
    let mut bytes = vec![0u8; size];
    fill(&mut bytes)?;
    Ok(bytes
        .iter()
        .map(|&byte| {
            char::from(
                ID_ALPHABET
                    .get(usize::from(byte & 0x3f))
                    .copied()
                    .unwrap_or(b'A'),
            )
        })
        .collect())
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashSet;

    use super::{ID_ALPHABET, generate_iv, generate_master_key, nanoid};

    #[test]
    fn alphabet_has_64_distinct_url_safe_characters() {
        let set: HashSet<u8> = ID_ALPHABET.iter().copied().collect();
        assert_eq!(set.len(), 64);
        assert!(
            ID_ALPHABET
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        );
    }

    #[test]
    fn nanoid_has_the_requested_length_and_alphabet() {
        for size in [0usize, 1, 16, 21, 22] {
            let id = nanoid(size).unwrap();
            assert_eq!(id.len(), size);
            assert!(id.bytes().all(|b| ID_ALPHABET.contains(&b)), "{id}");
        }
    }

    #[test]
    fn master_keys_and_ivs_differ_between_calls() {
        let a = generate_master_key().unwrap();
        let b = generate_master_key().unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert_ne!(generate_iv().unwrap(), generate_iv().unwrap());
    }
}
