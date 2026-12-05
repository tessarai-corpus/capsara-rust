//! Capsara SDK: client-side encryption, signing and transport for the Capsara zero-knowledge
//! file-sharing platform.
//!
//! Every cryptographic operation happens in the client, under the CAPSARA-PQ1 suite. Files are
//! compressed and sealed with a per-capsa AES-256-GCM master key, that key is wrapped for each
//! party in the keychain with a hybrid of ML-KEM-1024 and ECDH P-384, and the capsa is signed
//! with the creator's keys as two signatures, ML-DSA-87 and ECDSA P-384, that must both verify.
//! Private key bundles never leave the client; the server only ever stores ciphertext.
//!
//! A party holds a key bundle of four keys: ML-KEM-1024 and ECDH P-384 for encryption, ML-DSA-87
//! and ECDSA P-384 for signing. Capsas written by this version have format version 3.0.0; RSA
//! capsas and RSA keys are neither readable nor usable.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod builder;
pub mod client;
pub mod error;
pub mod ids;
pub mod secrets;
pub mod types;

#[cfg(feature = "harness-hooks")]
#[doc(hidden)]
pub mod harness_hooks;

pub(crate) mod cache;
pub(crate) mod crypto;
pub(crate) mod decrypt;
pub(crate) mod http;
pub(crate) mod logging;
pub(crate) mod services;
pub(crate) mod util;

pub use builder::{
    BuiltCapsa, BuiltFile, CapsaBuilder, CapsaUploadData, ExpiresAt, FileInput, FileSource,
    ServerLimits,
};
pub use client::{CapsaraClient, ClientOptions};
pub use decrypt::{CapsaStats, DecryptedCapsa};
pub use error::{
    ApiDomain, ApiError, BuildError, BuildErrorCode, BuildReason, CryptoError, CryptoErrorCode,
    Error, ErrorCode, NetworkError, NetworkErrorCode, Result, StateError, StateErrorCode,
    StoredResponse, ValidationError,
};
pub use http::{RetryConfig, TimeoutConfig};
pub use ids::{BatchId, CapsaId, FileId, PartyId};
pub use logging::LogCallback;
pub use secrets::{AccessToken, Password, PrivateKeyBundle, RefreshToken};
pub use services::account::{BoxFuture, KeyBundleCallback, RotateKeyOptions};
pub use types::{
    AccessControl, AuditEntriesResponse, AuditEntry, AuditFilters, AuditWriteAction,
    AuthCredentials, AuthParty, AuthResponse, Capsa, CapsaListFilters, CapsaListResponse,
    CapsaMetadata, CapsaSignature, CapsaSummary, CreateAuditEntry, CreateAuditEntryResponse,
    CreatorSigningKeys, CursorPagination, DecryptedFile, DecryptedFileInfo, EncryptedFile,
    GeneratedKeyBundle, IsDelegate, KeyHistoryEntry, KeyRotation, Keychain, KeychainEntry,
    OffsetPagination, PartyKey, PublicKeyBundle, PublicKeyInfo, RecipientKeyFingerprint,
    SendCreated, SendFailure, SendResult, SystemLimits,
};
pub use util::on_behalf_of::OnBehalfOf;
pub use util::safe_filename::sanitize_filename;

#[cfg(test)]
// reason: the ported TypeScript tests unwrap and index like the rest of the test code
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::float_cmp,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::too_many_lines
)]
mod ported_tests;

#[cfg(test)]
// reason: the vector tests unwrap and index like the rest of the test code
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::too_many_lines
)]
mod pq1_vector_tests;
