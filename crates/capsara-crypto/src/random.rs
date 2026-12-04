//! The system CSPRNG, through `aws-lc-rs`.

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};

use crate::error::Error;
use crate::secret::SecretBytes;

/// Fills `dest` from the system CSPRNG.
///
/// # Errors
///
/// [`Error::Random`] when the CSPRNG fails.
pub fn fill(dest: &mut [u8]) -> Result<(), Error> {
    SystemRandom::new().fill(dest).map_err(|_| Error::Random)
}

/// `len` random bytes that are not secret: an IV, a salt.
///
/// # Errors
///
/// [`Error::Random`] when the CSPRNG fails.
pub fn bytes(len: usize) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; len];
    fill(&mut out)?;
    Ok(out)
}

/// `len` random bytes that are secret: a key, a seed.
///
/// # Errors
///
/// [`Error::Random`] when the CSPRNG fails.
pub fn secret(len: usize) -> Result<SecretBytes, Error> {
    bytes(len).map(SecretBytes::new)
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{bytes, fill, secret};

    #[test]
    fn values_have_the_requested_length_and_differ_between_calls() {
        assert_eq!(bytes(0).unwrap().len(), 0);
        assert_eq!(bytes(12).unwrap().len(), 12);
        assert_ne!(bytes(32).unwrap(), bytes(32).unwrap());
        assert_eq!(secret(64).unwrap().len(), 64);
        let mut buffer = [0u8; 32];
        fill(&mut buffer).unwrap();
        assert_ne!(buffer, [0u8; 32]);
    }
}
