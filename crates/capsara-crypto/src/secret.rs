//! Owned secret bytes that are zeroized when dropped.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret bytes: a shared secret, a derived key, a seed, a private scalar.
///
/// The bytes are zeroized when the value is dropped, and `Debug` prints `<redacted>`. The one
/// way to read them is [`SecretBytes::as_bytes`]. There is no `PartialEq`: compare secrets
/// with [`crate::hash::constant_time_eq`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Takes ownership of `bytes`, which are zeroized when the value is dropped.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Copies `bytes`. The caller's copy is the caller's to zeroize.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// The secret bytes.
    ///
    /// # Security
    ///
    /// Pass the result straight to the operation that needs it. Do not log or store it.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The number of bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::SecretBytes;

    #[test]
    fn debug_never_prints_the_bytes() {
        let secret = SecretBytes::from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(format!("{secret:?}"), "SecretBytes(<redacted>)");
        assert_eq!(secret.as_bytes(), [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(secret.len(), 4);
        assert!(!secret.is_empty());
        assert!(SecretBytes::new(Vec::new()).is_empty());
    }
}
