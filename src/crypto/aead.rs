//! AES-256-GCM in the Capsara layout: 32-byte key, 12-byte IV, 16-byte tag kept apart from the
//! ciphertext. The cipher itself is in `capsara-crypto` and is called from the builder and the
//! receiver; this module holds the one length the SDK's own code needs.

/// Length of an AES-GCM IV in bytes.
pub(crate) const IV_LEN: usize = capsara_crypto::aead::IV_LEN;
