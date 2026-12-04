//! CAPSARA-PQ1 composition, written from the specification. The primitives are in
//! `capsara-crypto`; this module only concatenates, length-prefixes, validates encodings and
//! calls primitives in the order the specification gives. Every failure is a [`SuiteError`]
//! carrying the one code and the one caller-facing message the specification fixes, the same
//! in every SDK.

use core::fmt;

pub(crate) mod bundle;
pub(crate) mod digest;
pub(crate) mod json_text;
pub(crate) mod shape;
pub(crate) mod sign;
pub(crate) mod wrap;

/// The suite identifier.
pub(crate) const SUITE: &str = "CAPSARA-PQ1";
/// The capsa format version.
pub(crate) const CAPSA_VERSION: &str = "3.0.0";
/// Algorithm identifier of the first signature.
pub(crate) const ALG_ML_DSA: &str = "ML-DSA-87";
/// Algorithm identifier of the second signature.
pub(crate) const ALG_ECDSA: &str = "ECDSA-P384-SHA384";

/// Lengths in bytes.
pub(crate) mod len {
    pub(crate) const ML_KEM_PUBLIC: usize = 1568;
    pub(crate) const ML_KEM_SEED: usize = 64;
    pub(crate) const ML_DSA_PUBLIC: usize = 2592;
    pub(crate) const ML_DSA_SIGNATURE: usize = 4627;
    pub(crate) const ML_DSA_SEED: usize = 32;
    pub(crate) const P384_PUBLIC: usize = 97;
    pub(crate) const P384_SCALAR: usize = 48;
    pub(crate) const ECDSA_SIGNATURE: usize = 96;
    pub(crate) const KEM_CIPHERTEXT: usize = 1665;
    pub(crate) const MASTER_KEY: usize = 32;
    pub(crate) const ENCRYPTED_KEY: usize = 48;
    pub(crate) const IV: usize = 12;
    pub(crate) const TAG: usize = 16;
    pub(crate) const SALT: usize = 16;
    pub(crate) const FINGERPRINT: usize = 32;
}

/// The error codes that a CAPSARA-PQ1 rule can give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SuiteCode {
    UnsupportedSuite,
    InvalidPublicKey,
    FingerprintMismatch,
    InvalidPrivateKey,
    InvalidSignatureSet,
    InvalidSignatureEncoding,
    SignatureVerificationFailed,
    SignatureKeyMissing,
    InvalidKemCiphertext,
    InvalidEncryptedKey,
    InvalidKeychain,
    KeyDecryptionFailed,
    ValidationError,
    NoEncryptedKey,
    NotInKeychain,
    PrivateKeyNotAvailable,
    ContentDecryptionFailed,
    FileHashMismatch,
    FileNotFound,
    DownloadFailed,
}

impl SuiteCode {
    /// The wire name of the code.
    #[cfg(test)]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSuite => "UNSUPPORTED_SUITE",
            Self::InvalidPublicKey => "INVALID_PUBLIC_KEY",
            Self::FingerprintMismatch => "FINGERPRINT_MISMATCH",
            Self::InvalidPrivateKey => "INVALID_PRIVATE_KEY",
            Self::InvalidSignatureSet => "INVALID_SIGNATURE_SET",
            Self::InvalidSignatureEncoding => "INVALID_SIGNATURE_ENCODING",
            Self::SignatureVerificationFailed => "SIGNATURE_VERIFICATION_FAILED",
            Self::SignatureKeyMissing => "SIGNATURE_KEY_MISSING",
            Self::InvalidKemCiphertext => "INVALID_KEM_CIPHERTEXT",
            Self::InvalidEncryptedKey => "INVALID_ENCRYPTED_KEY",
            Self::InvalidKeychain => "INVALID_KEYCHAIN",
            Self::KeyDecryptionFailed => "KEY_DECRYPTION_FAILED",
            Self::ValidationError => "VALIDATION_ERROR",
            Self::NoEncryptedKey => "NO_ENCRYPTED_KEY",
            Self::NotInKeychain => "NOT_IN_KEYCHAIN",
            Self::PrivateKeyNotAvailable => "PRIVATE_KEY_NOT_AVAILABLE",
            Self::ContentDecryptionFailed => "CONTENT_DECRYPTION_FAILED",
            Self::FileHashMismatch => "FILE_HASH_MISMATCH",
            Self::FileNotFound => "FILE_NOT_FOUND",
            Self::DownloadFailed => "DOWNLOAD_FAILED",
        }
    }

    /// The one message a caller sees for the code, the same in every SDK.
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::UnsupportedSuite => {
                "This capsa uses a version or cryptographic suite that is not supported here. If you are using a Capsara SDK, upgrade to the latest version."
            }
            Self::InvalidPublicKey => {
                "Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle."
            }
            Self::FingerprintMismatch => "Public key fingerprint does not match the public key.",
            Self::InvalidPrivateKey => {
                "Invalid private key bundle: not a valid CAPSARA-PQ1 private key bundle."
            }
            Self::InvalidSignatureSet => {
                "Signatures are invalid: exactly one ML-DSA-87 and one ECDSA-P384-SHA384 signature are required."
            }
            Self::InvalidSignatureEncoding => "Signature encoding is invalid.",
            Self::SignatureVerificationFailed => "Signature verification failed.",
            Self::SignatureKeyMissing => {
                "Capsa has no creator signing keys; its signatures cannot be verified."
            }
            Self::InvalidKemCiphertext => {
                "Invalid KEM ciphertext: not a valid CAPSARA-PQ1 ciphertext."
            }
            Self::InvalidEncryptedKey => {
                "Invalid encrypted key: not a valid CAPSARA-PQ1 wrapped key."
            }
            Self::InvalidKeychain => {
                "Invalid keychain entry: encryptedKey and kemCiphertext must both be present or both be empty."
            }
            Self::KeyDecryptionFailed => "Master key decryption failed.",
            Self::ValidationError => "Invalid capsa.",
            Self::NoEncryptedKey => {
                "This party has no encrypted key in the keychain. It may be a delegated recipient without direct access."
            }
            Self::NotInKeychain => "This party is not in the capsa keychain. Cannot decrypt.",
            Self::PrivateKeyNotAvailable => {
                "None of the configured private key bundles matches the key this capsa was encrypted to. If this account rotated its key, add the earlier private key bundle with addPreviousPrivateKey()."
            }
            Self::ContentDecryptionFailed => "Failed to decrypt the content of this capsa.",
            Self::FileHashMismatch => "File content does not match its signed hash.",
            Self::FileNotFound => "The requested file is not in this capsa.",
            Self::DownloadFailed => "The file could not be downloaded, decrypted or decompressed.",
        }
    }
}

/// Fixed messages of `VALIDATION_ERROR` for the causes the specification names.
pub(crate) mod validation_message {
    pub(crate) const SALT: &str = "Invalid keychain entry: salt must be 16 bytes.";
    pub(crate) const DUPLICATE_VALUE: &str =
        "Invalid keychain entry: permissions and actingFor must not contain duplicate values.";
    pub(crate) const KEY_COMMITMENT: &str =
        "Invalid capsa: keyCommitment must be 64 lowercase hex characters.";
    pub(crate) const PARTY_TWICE: &str = "Invalid keychain: a party appears more than once.";
    pub(crate) const DUPLICATE_MEMBER: &str = "Invalid JSON: duplicate member name.";
    /// For bytes that are not valid UTF-8 and for an unpaired surrogate written as an escape.
    pub(crate) const NOT_WELL_FORMED: &str = "Invalid JSON: text is not well-formed Unicode.";
    pub(crate) const SIZE: &str = "Invalid capsa: file sizes must be integers from 1 to 9007199254740991 and their total must not exceed 9007199254740991.";
}

/// A failure of a CAPSARA-PQ1 rule.
///
/// `message` is the caller-facing text. `detail` says what was wrong, for
/// logs and tests; it never holds key material and is never shown to a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SuiteError {
    pub(crate) code: SuiteCode,
    pub(crate) detail: String,
    pub(crate) message: String,
}

impl SuiteError {
    /// A failure with the code's own message.
    pub(crate) fn new(code: SuiteCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            message: code.message().to_owned(),
        }
    }

    /// A failure with a message fixed for its cause.
    pub(crate) fn with_message(
        code: SuiteCode,
        detail: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            detail: detail.into(),
            message: message.into(),
        }
    }

    /// A `VALIDATION_ERROR` for a capsa whose shape is wrong: `Invalid capsa: <detail>.`
    pub(crate) fn shape(detail: &str) -> Self {
        Self::with_message(
            SuiteCode::ValidationError,
            detail,
            format!("Invalid capsa: {detail}."),
        )
    }
}

impl fmt::Display for SuiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SuiteError {}

/// Result of a suite rule.
pub(crate) type SuiteResult<T> = Result<T, SuiteError>;

/// Patterns for IDs, hashes and other values. Every one matches the whole value: a value with
/// anything before or after what the pattern describes, a trailing line feed included, does not
/// match.
pub(crate) mod pattern {
    const fn is_id_char(c: u8) -> bool {
        c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
    }

    /// `^capsa_[A-Za-z0-9_-]{22}$`
    pub(crate) fn is_capsa_id(s: &str) -> bool {
        s.strip_prefix("capsa_")
            .is_some_and(|rest| rest.len() == 22 && rest.bytes().all(is_id_char))
    }

    /// `^[A-Za-z0-9_-]{1,100}$`
    pub(crate) fn is_party_id(s: &str) -> bool {
        (1..=100).contains(&s.len()) && s.bytes().all(is_id_char)
    }

    /// `^[a-f0-9]{64}$`
    pub(crate) fn is_hex64(s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    }

    /// `^[a-z_]{1,32}$`
    pub(crate) fn is_permission(s: &str) -> bool {
        (1..=32).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
    }

    /// `^file_[A-Za-z0-9_-]+\.enc$`, at most 100 characters.
    pub(crate) fn is_file_id(s: &str) -> bool {
        s.len() <= 100
            && s.strip_prefix("file_")
                .and_then(|rest| rest.strip_suffix(".enc"))
                .is_some_and(|middle| !middle.is_empty() && middle.bytes().all(is_id_char))
    }

    /// One half of a media type: `[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}`.
    fn is_media_token(token: &str) -> bool {
        let bytes = token.as_bytes();
        (1..=127).contains(&bytes.len())
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(c))
    }

    /// An RFC 6838 media type, type and subtype only, no parameters.
    pub(crate) fn is_mimetype(s: &str) -> bool {
        s.split_once('/')
            .is_some_and(|(kind, subtype)| is_media_token(kind) && is_media_token(subtype))
    }

    /// `^[\x21-\x7e]{1,2048}$`
    pub(crate) fn is_transform(s: &str) -> bool {
        (1..=2048).contains(&s.len()) && s.bytes().all(|c| (0x21..=0x7e).contains(&c))
    }

    /// `^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})(?:[-+][0-9A-Za-z.+-]{1,64})?$`
    /// is the pattern of a version; this returns the major number of one that parses.
    pub(crate) fn version_major(version: &str) -> Option<u32> {
        fn number(text: &str) -> Option<(u32, &str)> {
            let digits = text.bytes().take_while(u8::is_ascii_digit).count();
            // At most five digits, and no leading zero unless the number is `0`.
            if !(1..=5).contains(&digits) || (digits > 1 && text.starts_with('0')) {
                return None;
            }
            let (number, rest) = text.split_at_checked(digits)?;
            Some((number.parse().ok()?, rest))
        }
        let (major, rest) = number(version)?;
        let (_, rest) = number(rest.strip_prefix('.')?)?;
        let (_, rest) = number(rest.strip_prefix('.')?)?;
        let suffix_ok = rest
            .strip_prefix(['-', '+'])
            .map_or(rest.is_empty(), |suffix| {
                (1..=64).contains(&suffix.len())
                    && suffix
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'-'))
            });
        suffix_ok.then_some(major)
    }
}

/// Whether a list holds the same value twice.
pub(crate) fn has_duplicate<T: PartialEq>(values: &[T]) -> bool {
    let mut seen: Vec<&T> = Vec::with_capacity(values.len());
    for value in values {
        if seen.contains(&value) {
            return true;
        }
        seen.push(value);
    }
    false
}

/// Appends `U16(n)`, big-endian. `None` if `n` is above 65535.
pub(crate) fn push_u16(out: &mut Vec<u8>, n: usize) -> Option<()> {
    out.extend_from_slice(&u16::try_from(n).ok()?.to_be_bytes());
    Some(())
}

/// Appends `LP16(x) = U16(len(x)) ‖ x`. `None` if `x` is longer than 65535 bytes.
pub(crate) fn push_lp16(out: &mut Vec<u8>, x: &[u8]) -> Option<()> {
    push_u16(out, x.len())?;
    out.extend_from_slice(x);
    Some(())
}
