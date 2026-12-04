//! Client-side cryptography: the primitives every capsa is built from and opened with.
//!
//! The CAPSARA-PQ1 composition is in [`suite`]; the primitives it calls are in `capsara-crypto`.
//! What is here is the AES-GCM layout of subject, body and file names, the CSPRNG, compression
//! and the private-key ring. Nothing here touches the network, and nothing here panics: each
//! failure is a [`PrimitiveError`] carrying the message the TypeScript SDK raises at the same
//! point, so the layers above map it to the same error code.

use core::fmt;

pub(crate) mod aead;
pub(crate) mod compression;
pub(crate) mod hash;
pub(crate) mod keyring;
pub(crate) mod random;
pub(crate) mod suite;

#[cfg(test)]
// reason: the ported TypeScript tests unwrap, index and use plain arithmetic like the rest of the test code
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_precision_loss
)]
mod ported;

/// A failure inside a cryptographic primitive.
///
/// The `Display` text is the TypeScript SDK's message for the same failure, so a ported test
/// can match on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PrimitiveError {
    /// The CSPRNG refused to produce bytes.
    Random,
    /// AES-GCM sealing failed.
    EncryptionFailed,
    /// gzip compression failed.
    Compression(String),
}

impl fmt::Display for PrimitiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random => f.write_str("Random number generation failed"),
            Self::EncryptionFailed => f.write_str("AES-GCM encryption failed"),
            Self::Compression(reason) => write!(f, "Failed to compress data: {reason}"),
        }
    }
}

impl std::error::Error for PrimitiveError {}
