//! Cryptographic primitives and their composition for the Capsara SDK.
//!
//! This crate holds what needs no knowledge of Capsara: a hybrid key encapsulation mechanism
//! ([`kem`]), two signature schemes ([`sig`]), AES-256-GCM ([`aead`]), hashing, HKDF, HMAC and
//! a key commitment ([`hash`]), the system CSPRNG ([`random`]), the checks on raw P-384 keys
//! ([`p384`]) and strict encodings ([`encoding`]).
//!
//! It implements no primitive. Every cryptographic operation is a call into `aws-lc-rs`, or
//! into the `RustCrypto` crate `ml-kem` for ML-KEM-1024 only. What is written here is composition: the
//! order of the calls, the concatenations, the length and range checks.
//!
//! Every function takes byte slices and returns owned bytes; the public surface has no
//! generics and no lifetimes. Secrets are returned as [`SecretBytes`], which is zeroized on
//! drop. Failures are an [`Error`]; nothing here panics on bad input.

pub mod aead;
pub mod encoding;
pub mod error;
pub mod hash;
pub mod kem;
pub mod p384;
pub mod random;
pub mod secret;
pub mod sig;

pub use error::Error;
pub use secret::SecretBytes;

#[cfg(test)]
// reason: test code opts back into unwrap, indexing, plain arithmetic and panics
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
mod vector_tests;
