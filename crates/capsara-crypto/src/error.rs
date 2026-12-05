//! The one error type of this crate.

use core::fmt;

/// Why an operation failed.
///
/// The variants say what kind of input was wrong, never what a secret contained. They are not
/// Capsara error codes: the SDK maps them to its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A value that is not a key or a ciphertext has the wrong length: an AES key, an IV, a
    /// tag, an output length.
    InvalidLength,
    /// Text is not canonical base64url or lowercase hex, or does not decode to the length
    /// that was asked for.
    InvalidEncoding,
    /// A public key has the wrong length, is not an uncompressed P-384 point on the curve, or
    /// fails the ML-KEM encapsulation key check.
    InvalidPublicKey,
    /// A private value has the wrong length, or a P-384 scalar is zero or not less than the
    /// group order.
    InvalidPrivateKey,
    /// A KEM ciphertext has the wrong length, or its ephemeral point is not a valid
    /// uncompressed P-384 point.
    InvalidCiphertext,
    /// AES-GCM authentication failed: a wrong key, IV, tag or associated data, or a changed
    /// ciphertext. The cause is not distinguished.
    AuthenticationFailed,
    /// The system CSPRNG failed.
    Random,
    /// A library refused an operation that valid input cannot make it refuse.
    Internal,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "a value has the wrong length",
            Self::InvalidEncoding => {
                "text is not canonical base64url or lowercase hex of the expected length"
            }
            Self::InvalidPublicKey => "invalid public key",
            Self::InvalidPrivateKey => "invalid private key",
            Self::InvalidCiphertext => "invalid KEM ciphertext",
            Self::AuthenticationFailed => "authenticated decryption failed",
            Self::Random => "random number generation failed",
            Self::Internal => "cryptographic operation failed",
        })
    }
}

impl std::error::Error for Error {}
