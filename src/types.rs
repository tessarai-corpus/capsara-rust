//! Wire models: the JSON the API sends and receives, with the field names the other SDKs use.
//!
//! Every struct is `#[non_exhaustive]`; the server may add fields without a breaking release.
//! Caller-built inputs ([`CapsaMetadata`], [`CapsaListFilters`], [`AuditFilters`]) implement
//! `Default` and are filled by assigning to their fields; inputs with required parts have a
//! constructor. Optional fields are omitted from JSON when `None`, never written as `null`,
//! except where the server itself writes `null` and the value is passed through as sent.
#![deny(clippy::exhaustive_enums, clippy::exhaustive_structs)]

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::error::{CryptoErrorCode, Error};
use crate::ids::{BatchId, CapsaId, FileId, PartyId};
use crate::secrets::{AccessToken, Password, PrivateKeyBundle, RefreshToken};
use crate::util::on_behalf_of::OnBehalfOf;

/// What a capsa carries of its creator.
///
/// The two signing public keys and the hash of the two encryption keys, from which a receiver
/// computes the creator fingerprint. It has no `suite` member; the suite of a capsa is its own
/// `suite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreatorSigningKeys {
    /// The creator's ML-DSA-87 public key, base64url.
    #[serde(rename = "mlDsa87PublicKey")]
    pub ml_dsa_87_public_key: String,
    /// The creator's ECDSA P-384 public key, base64url.
    #[serde(rename = "ecdsaP384PublicKey")]
    pub ecdsa_p384_public_key: String,
    /// Hash of the creator's two encryption public keys, 64 lowercase hex characters.
    pub encryption_keys_hash: String,
}

/// A party's public key bundle: the five-member JSON object.
///
/// The value holds whatever JSON the server sent, valid or not; it is validated where it is
/// used (the builder, the signature check, [`PublicKeyBundle::fingerprint`]) and an invalid one
/// fails there with `INVALID_PUBLIC_KEY`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PublicKeyBundle(Value);

impl PublicKeyBundle {
    /// Wraps the JSON of a bundle.
    #[must_use]
    pub const fn from_json(value: Value) -> Self {
        Self(value)
    }

    /// The JSON of the bundle, as held.
    #[must_use]
    pub const fn as_json(&self) -> &Value {
        &self.0
    }

    /// The JSON of the bundle, consumed.
    #[must_use]
    pub fn into_json(self) -> Value {
        self.0
    }

    fn member(&self, name: &str) -> Option<&str> {
        self.0.get(name)?.as_str()
    }

    /// The `suite` member, when it is a string.
    #[must_use]
    pub fn suite(&self) -> Option<&str> {
        self.member("suite")
    }

    /// The `mlKem1024PublicKey` member, when it is a string.
    #[must_use]
    pub fn ml_kem_1024_public_key(&self) -> Option<&str> {
        self.member("mlKem1024PublicKey")
    }

    /// The `ecdhP384PublicKey` member, when it is a string.
    #[must_use]
    pub fn ecdh_p384_public_key(&self) -> Option<&str> {
        self.member("ecdhP384PublicKey")
    }

    /// The `mlDsa87PublicKey` member, when it is a string.
    #[must_use]
    pub fn ml_dsa_87_public_key(&self) -> Option<&str> {
        self.member("mlDsa87PublicKey")
    }

    /// The `ecdsaP384PublicKey` member, when it is a string.
    #[must_use]
    pub fn ecdsa_p384_public_key(&self) -> Option<&str> {
        self.member("ecdsaP384PublicKey")
    }

    /// Validates the bundle and returns its fingerprint: 64 lowercase hex
    /// characters computed from the bundle.
    ///
    /// # Errors
    ///
    /// `INVALID_PUBLIC_KEY` when the value is not a valid CAPSARA-PQ1 public key bundle.
    pub fn fingerprint(&self) -> crate::Result<String> {
        crate::crypto::suite::bundle::check_public_bundle(self.as_json(), None)
            .map(|(_, fingerprint)| fingerprint)
            .map_err(|error| Error::from_suite(&error, Value::Null))
    }
}

/// A party's registered public key as `POST /api/party/keys` returns it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PartyKey {
    /// The party.
    pub id: PartyId,
    /// The party's public key bundle.
    pub public_key_bundle: PublicKeyBundle,
    /// Fingerprint of `public_key_bundle`: 64 lowercase hex characters computed from the bundle.
    pub fingerprint: String,
    /// Whether this party acts as a delegate, and for whom.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_delegate: Option<IsDelegate>,
}

impl PartyKey {
    /// A party's key for [`crate::builder::CapsaBuilder::build`]: `fingerprint` is the one
    /// [`PublicKeyBundle::fingerprint`] computes.
    pub fn new(
        id: impl Into<PartyId>,
        public_key_bundle: PublicKeyBundle,
        fingerprint: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            public_key_bundle,
            fingerprint: fingerprint.into(),
            is_delegate: None,
        }
    }

    /// Marks this party as a delegate acting for `principals`.
    #[must_use]
    pub fn acting_for(mut self, principals: Vec<PartyId>) -> Self {
        self.is_delegate = Some(IsDelegate::ActingFor(principals));
        self
    }
}

/// The server's `isDelegate`: a flag in older responses, a list of principals in current ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum IsDelegate {
    /// Legacy boolean.
    Flag(bool),
    /// The parties this delegate acts for.
    ActingFor(Vec<PartyId>),
}

/// A capsa signature as the wire carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CapsaSignature {
    /// `ML-DSA-87` or `ECDSA-P384-SHA384`.
    pub algorithm: String,
    /// base64url signature.
    pub signature: String,
}

impl CapsaSignature {
    /// Assembles a signature from its two wire fields.
    #[must_use]
    pub const fn new(algorithm: String, signature: String) -> Self {
        Self {
            algorithm,
            signature,
        }
    }
}

/// A string field the server may send as `null` or leave out: either reads as empty, the way the
/// TypeScript SDK's falsy checks treat it.
fn string_or_empty<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    Option::<String>::deserialize(deserializer).map(Option::unwrap_or_default)
}

/// Reads a file size: any JSON number whose value is a whole number from 1 to 2^53 - 1, so
/// `1000`, `1000.0` and `1e3` all read as 1000.
fn size_from_value<E: serde::de::Error>(value: &Value) -> Result<u64, E> {
    crate::crypto::suite::shape::size_of(value)
        .ok_or_else(|| E::custom("size must be an integer from 1 to 9007199254740991"))
}

/// Reads the unsigned `totalSize` display member without ever refusing: a whole number that
/// fits reads as itself, and anything else (fractional, negative, huge, or not a number)
/// reads as 0.
fn lenient_total_size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let value = Value::deserialize(deserializer)?;
    Ok(value.as_u64().unwrap_or(0))
}

fn size_number<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let value = Value::deserialize(deserializer)?;
    size_from_value(&value)
}

fn size_number_optional<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u64>, D::Error> {
    match Option::<Value>::deserialize(deserializer)? {
        None | Some(Value::Null) => Ok(None),
        Some(value) => size_from_value(&value).map(Some),
    }
}

/// One party's copy of the master key.
///
/// The server allows `encryptedKey: null` and omits `iv` and `fingerprint` for an entry without
/// a key (a delegated recipient created through the REST API); such an entry reads with empty
/// strings and decrypts to `NO_ENCRYPTED_KEY`, as in TypeScript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct KeychainEntry {
    /// The party this entry belongs to.
    pub party: PartyId,
    /// base64url wrapped master key; empty for a delegated recipient (`null` or absent on the
    /// wire reads as empty).
    #[serde(default, deserialize_with = "string_or_empty")]
    pub encrypted_key: String,
    /// The hybrid KEM ciphertext, 1665 bytes base64url, or empty for a delegated recipient.
    #[serde(default, deserialize_with = "string_or_empty")]
    pub kem_ciphertext: String,
    /// A fresh IV carried for every entry with a key. Empty when the server sent none.
    #[serde(default, deserialize_with = "string_or_empty")]
    pub iv: String,
    /// 16 random bytes, base64url; an input of the signed entry digest.
    #[serde(default, deserialize_with = "string_or_empty")]
    pub salt: String,
    /// Fingerprint of the key bundle the entry was wrapped to. Empty when the server sent none.
    #[serde(default, deserialize_with = "string_or_empty")]
    pub fingerprint: String,
    /// `[]` for the creator, `["read"]` for the principal, `["delegate"]` for a delegate.
    pub permissions: Vec<String>,
    /// The principals a delegate acts for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<Vec<PartyId>>,
}

/// The keychain: one entry per party with access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Keychain {
    /// The entries.
    pub keys: Vec<KeychainEntry>,
    /// The entry digest of every keychain entry, in keychain order; responses only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digests: Option<Vec<String>>,
}

/// An encrypted file's metadata as the API stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EncryptedFile {
    /// `file_` + 16 characters + `.enc`.
    pub file_id: FileId,
    /// base64url AES-GCM ciphertext of the UTF-8 file name.
    pub encrypted_filename: String,
    /// base64url IV of the encrypted file name.
    #[serde(rename = "filenameIV")]
    pub filename_iv: String,
    /// base64url tag of the encrypted file name.
    pub filename_auth_tag: String,
    /// base64url IV of the file body.
    pub iv: String,
    /// base64url tag of the file body.
    pub auth_tag: String,
    /// MIME type.
    pub mimetype: String,
    /// Size of the encrypted body in bytes.
    #[serde(deserialize_with = "size_number")]
    pub size: u64,
    /// Lowercase hex SHA-256 of the encrypted body.
    pub hash: String,
    /// Always `SHA-256`.
    pub hash_algorithm: String,
    /// Present and `true` when the body was gzipped before encryption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed: Option<bool>,
    /// `gzip` when compressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_algorithm: Option<String>,
    /// Size before compression, when compressed.
    #[serde(
        default,
        deserialize_with = "size_number_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub original_size: Option<u64>,
    /// File-level expiration, ISO 8601 UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// One-way transform reference (URL or `@partyId/id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<String>,
}

/// Unencrypted metadata visible to the server: routing, display and search only.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CapsaMetadata {
    /// Display label, at most 512 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Related capsa ids, at most 50.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_packages: Option<Vec<String>>,
    /// Tags, at most 100 of at most 100 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Notes, at most 10 240 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl CapsaMetadata {
    /// Empty metadata, to be filled by assigning fields.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether every field is unset or empty, in which case the builder omits `metadata`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.label.as_deref().is_none_or(str::is_empty)
            && self
                .related_packages
                .as_deref()
                .is_none_or(<[String]>::is_empty)
            && self.tags.as_deref().is_none_or(<[String]>::is_empty)
            && self.notes.as_deref().is_none_or(str::is_empty)
    }
}

/// Access control block: the capsa's expiration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AccessControl {
    /// ISO 8601 UTC expiration, seconds and milliseconds zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// A capsa as `GET /api/capsas/{id}` returns it, still encrypted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Capsa {
    /// The capsa id.
    pub id: CapsaId,
    /// ISO 8601 creation time, set by the server.
    pub created_at: String,
    /// ISO 8601 last update time.
    pub updated_at: String,
    /// `active`, `expired`, `soft_deleted` or any future value; passed through as sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// The creator party.
    pub creator: PartyId,
    /// The creator's two signing public keys and the hash of its two encryption keys: what
    /// both signatures are verified against. The creator's encryption keys are not in a capsa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_signing_keys: Option<CreatorSigningKeys>,
    /// Capsa format version: `3.0.0`.
    pub version: String,
    /// Cryptographic suite: `CAPSARA-PQ1`.
    pub suite: String,
    /// Commitment to the master key, 64 lowercase hex characters.
    pub key_commitment: String,
    /// Exactly two: ML-DSA-87, then ECDSA-P384-SHA384. Both must verify.
    pub signatures: Vec<CapsaSignature>,
    /// Who can open the capsa.
    pub keychain: Keychain,
    /// The encrypted files.
    pub files: Vec<EncryptedFile>,
    /// base64url AES-GCM ciphertext of the structured data JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_structured: Option<String>,
    /// IV of `encrypted_structured`.
    #[serde(
        default,
        rename = "structuredIV",
        skip_serializing_if = "Option::is_none"
    )]
    pub structured_iv: Option<String>,
    /// Tag of `encrypted_structured`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_auth_tag: Option<String>,
    /// base64url AES-GCM ciphertext of the subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_subject: Option<String>,
    /// IV of `encrypted_subject`.
    #[serde(default, rename = "subjectIV", skip_serializing_if = "Option::is_none")]
    pub subject_iv: Option<String>,
    /// Tag of `encrypted_subject`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_auth_tag: Option<String>,
    /// base64url AES-GCM ciphertext of the body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_body: Option<String>,
    /// IV of `encrypted_body`.
    #[serde(default, rename = "bodyIV", skip_serializing_if = "Option::is_none")]
    pub body_iv: Option<String>,
    /// Tag of `encrypted_body`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_auth_tag: Option<String>,
    /// Expiration.
    #[serde(default)]
    pub access_control: AccessControl,
    /// Unencrypted metadata, when any was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<CapsaMetadata>,
    /// Sum of the encrypted file sizes: display data that is not signed and never read for
    /// verification.
    #[serde(default, deserialize_with = "lenient_total_size")]
    pub total_size: u64,
}

/// Login input.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthCredentials {
    /// The party logging in.
    pub party_id: PartyId,
    /// Its password.
    pub password: Password,
}

impl AuthCredentials {
    /// Credentials for `party_id`.
    pub fn new(party_id: impl Into<PartyId>, password: impl Into<Password>) -> Self {
        Self {
            party_id: party_id.into(),
            password: password.into(),
        }
    }
}

/// The party block of a login response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuthParty {
    /// The party id.
    pub id: PartyId,
    /// Contact email.
    #[serde(default)]
    pub email: String,
    /// Display name.
    #[serde(default)]
    pub name: String,
    /// Party kind as the server names it.
    #[serde(default)]
    pub kind: String,
}

/// `POST /api/auth/login` response. Never serialized: it carries tokens.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuthResponse {
    /// The logged-in party.
    pub party: AuthParty,
    /// Bearer token for API calls.
    pub access_token: AccessToken,
    /// Token for `POST /api/auth/refresh`.
    pub refresh_token: RefreshToken,
    /// Access-token lifetime in seconds; the JWT `exp` claim is used when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<f64>,
}

/// Server limits, with every field resolved: a missing or unusable field takes its own fallback.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SystemLimits {
    /// Maximum bytes in one file (fallback 50 MiB).
    pub max_file_size: u64,
    /// Maximum files in one capsa (fallback 500).
    pub max_files_per_capsa: u64,
    /// Maximum bytes in one capsa (fallback 1 GiB).
    pub max_total_size: u64,
    /// Maximum bytes in one upload request, which may batch several capsas (fallback 2 GiB).
    pub max_request_size: u64,
    /// Maximum total bytes of the JSON fields in one upload request (fallback 64 MiB).
    pub max_request_field_bytes: u64,
    /// Maximum files in one upload request across all of its capsas (fallback 500).
    pub max_files_per_request: u64,
    /// Maximum days into the future a capsa or file may expire, kept as sent (fallback 3650).
    pub max_expiration_days: f64,
}

impl SystemLimits {
    /// The limits used when the server's cannot be fetched.
    #[must_use]
    pub const fn fallback() -> Self {
        Self {
            max_file_size: 52_428_800,
            max_files_per_capsa: 500,
            max_total_size: 1_073_741_824,
            max_request_size: 2_147_483_648,
            max_request_field_bytes: 67_108_864,
            max_files_per_request: 500,
            max_expiration_days: 3650.0,
        }
    }
}

/// A freshly generated CAPSARA-PQ1 key bundle.
///
/// Never serialized: it carries the private key bundle. Persist `private_key_bundle` yourself
/// and register `public_key_bundle` with [`crate::client::CapsaraClient::add_public_key`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct GeneratedKeyBundle {
    /// The public key bundle.
    pub public_key_bundle: PublicKeyBundle,
    /// The private key bundle text: plaintext JSON with `"type": "capsara-private-key-bundle"`.
    pub private_key_bundle: PrivateKeyBundle,
    /// Fingerprint of `public_key_bundle`.
    pub public_key_fingerprint: String,
    /// Always `CAPSARA-PQ1`.
    pub suite: String,
}

impl GeneratedKeyBundle {
    /// Generates a fresh key bundle.
    pub(crate) fn generate() -> crate::Result<Self> {
        let generated = crate::crypto::suite::bundle::generate_bundle().map_err(|_| {
            Error::crypto(
                CryptoErrorCode::InvalidPrivateKey,
                "Key bundle generation failed",
            )
        })?;
        Ok(Self {
            public_key_bundle: PublicKeyBundle::from_json(
                crate::crypto::suite::bundle::public_bundle_json(&generated.public),
            ),
            private_key_bundle: PrivateKeyBundle::new(generated.private_text.as_str()),
            public_key_fingerprint: generated.fingerprint,
            suite: crate::crypto::suite::SUITE.to_owned(),
        })
    }
}

/// A registered public key as the account endpoints describe it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PublicKeyInfo {
    /// The public key bundle.
    pub public_key_bundle: PublicKeyBundle,
    /// Fingerprint of the bundle.
    pub key_fingerprint: String,
    /// ISO 8601 registration time.
    pub created_at: String,
    /// Whether this is the party's current key.
    pub is_active: bool,
}

/// One key rotation in `GET /api/account/key/history`, as sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct KeyHistoryEntry {
    /// Fingerprint of the key that was installed.
    pub key_fingerprint: String,
    /// ISO 8601 rotation time.
    pub rotated_at: String,
    /// Who rotated it.
    pub rotated_by: String,
    /// The reason given, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// How many envelopes were affected; `null` on the wire when the server did not count.
    #[serde(default)]
    pub envelopes_affected: Option<u64>,
}

/// The result of [`crate::client::CapsaraClient::rotate_key`]: the new bundle and the server's record of it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct KeyRotation {
    /// The generated bundle; persist its private key bundle.
    pub key_bundle: GeneratedKeyBundle,
    /// The server's record of the new public key.
    pub server_info: PublicKeyInfo,
}

impl KeyRotation {
    /// Pairs a generated key bundle with the server's record of it.
    #[must_use]
    pub const fn new(key_bundle: GeneratedKeyBundle, server_info: PublicKeyInfo) -> Self {
        Self {
            key_bundle,
            server_info,
        }
    }
}

/// One capsa the server created in a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SendCreated {
    /// Position in the caller's builder list.
    pub index: usize,
    /// The capsa id.
    pub package_id: CapsaId,
    /// ISO 8601 creation time.
    pub created_at: String,
    /// The fingerprint each keychain entry was built for.
    #[serde(default)]
    pub recipient_key_fingerprints: Vec<RecipientKeyFingerprint>,
}

/// One keychain entry of a built capsa: the party and the fingerprint computed from the key
/// bundle that entry was built for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RecipientKeyFingerprint {
    /// The party the entry belongs to.
    pub party: PartyId,
    /// The fingerprint of the bundle the entry was built for.
    pub fingerprint: String,
}

/// One capsa that failed in a batch, locally or on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SendFailure {
    /// Position in the caller's builder list.
    pub index: usize,
    /// The capsa id, when the capsa was built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_id: Option<CapsaId>,
    /// Error code (`BUILD_FAILED`, `RECIPIENT_KEY_NOT_FOUND`, `INVALID_RESPONSE`, a server code, …).
    pub code: String,
    /// Error message.
    pub error: String,
}

/// The outcome of [`crate::client::CapsaraClient::send_capsas`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SendResult {
    /// The server's batch id, or `batch_<unix ms>` when it sent none.
    pub batch_id: BatchId,
    /// Count of `created`.
    pub successful: usize,
    /// Count of `errors`.
    pub failed: usize,
    /// Created capsas, sorted by index.
    pub created: Vec<SendCreated>,
    /// Failed capsas, sorted by index; absent when none failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<SendFailure>>,
}

/// Filters for [`crate::client::CapsaraClient::list_capsas`]; fill by assigning fields.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CapsaListFilters {
    /// `active`, `expired` or `soft_deleted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Only capsas created by this party.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<PartyId>,
    /// Created on or after, ISO 8601.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_date: Option<String>,
    /// Created on or before, ISO 8601.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_date: Option<String>,
    /// Expiring before, ISO 8601.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiring_before: Option<String>,
    /// Page size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Cursor: results after this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Cursor: results before this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
}

impl CapsaListFilters {
    /// No filters, to be filled by assigning fields.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// A capsa in a list response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CapsaSummary {
    /// The capsa id.
    pub id: CapsaId,
    /// ISO 8601 creation time.
    pub created_at: String,
    /// The creator party.
    pub creator: PartyId,
    /// Status as sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// ISO 8601 expiration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Cursor pagination of a list response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CursorPagination {
    /// Page size used.
    pub limit: u32,
    /// Whether another page follows.
    pub has_more: bool,
    /// Cursor for the next page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Cursor for the previous page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_cursor: Option<String>,
}

impl CursorPagination {
    /// A single page with no cursors, the shape an empty list body resolves to.
    #[must_use]
    pub const fn single_page(limit: u32) -> Self {
        Self {
            limit,
            has_more: false,
            next_cursor: None,
            prev_cursor: None,
        }
    }
}

/// A list response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CapsaListResponse {
    /// The page.
    pub capsas: Vec<CapsaSummary>,
    /// Where the page sits.
    pub pagination: CursorPagination,
}

/// Page-based pagination of the audit endpoint; fields the server omitted are `null` as sent.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct OffsetPagination {
    /// Current page.
    #[serde(default)]
    pub page: Option<u32>,
    /// Page size.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Total entries.
    #[serde(default)]
    pub total: Option<u64>,
    /// Total pages.
    #[serde(default)]
    pub total_pages: Option<u32>,
}

/// One audit trail entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuditEntry {
    /// ISO 8601 time.
    pub timestamp: String,
    /// The acting party.
    pub party: PartyId,
    /// `created`, `accessed`, `file_downloaded`, `processed`, `expired`, `soft_deleted`,
    /// `hard_deleted`, `webhook.delivered`, `webhook.failed`, `log`, or any future value.
    pub action: String,
    /// Client address when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    /// Client user agent when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Free-form details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Map<String, Value>>,
    /// On an entry a delegate wrote: the recipients the action was recorded for. A recipient
    /// sees only itself here; the creator and the delegate see the whole list. Empty when a
    /// delegate shared by several recipients did not say whom it acted for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<Vec<PartyId>>,
    /// True when the delegate declared all its recipients. Shown to the creator and the
    /// delegate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of_all: Option<bool>,
}

/// Filters for [`crate::client::CapsaraClient::get_audit_entries`]; fill by assigning fields.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuditFilters {
    /// Only this action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Only this party.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party: Option<PartyId>,
    /// Page number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<u32>,
    /// Page size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl AuditFilters {
    /// No filters, to be filled by assigning fields.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// `GET /api/capsas/{id}/audit` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AuditEntriesResponse {
    /// The entries.
    pub audit_entries: Vec<AuditEntry>,
    /// Where the page sits.
    pub pagination: OffsetPagination,
}

/// The actions a client may write to the audit trail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum AuditWriteAction {
    /// A free-form log entry; `details` is required.
    Log,
    /// The capsa was processed.
    Processed,
}

impl AuditWriteAction {
    /// The action as the wire names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Processed => "processed",
        }
    }
}

/// Input of [`crate::client::CapsaraClient::create_audit_entry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateAuditEntry {
    /// The action.
    pub action: AuditWriteAction,
    /// Details; required and non-empty for [`AuditWriteAction::Log`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Map<String, Value>>,
    /// For a delegate: whom this entry is for. Sent as `onBehalfOf` (a list) or
    /// `onBehalfOfAll`; left out, the server records the entry for the delegate's only
    /// recipient.
    #[serde(skip)]
    pub on_behalf_of: Option<OnBehalfOf>,
}

impl CreateAuditEntry {
    /// An entry for `action` with no details.
    #[must_use]
    pub const fn new(action: AuditWriteAction) -> Self {
        Self {
            action,
            details: None,
            on_behalf_of: None,
        }
    }

    /// An entry for `action` with `details`.
    #[must_use]
    pub const fn with_details(action: AuditWriteAction, details: Map<String, Value>) -> Self {
        Self {
            action,
            details: Some(details),
            on_behalf_of: None,
        }
    }

    /// The same entry, recorded for the recipients `on_behalf_of` names.
    #[must_use]
    pub fn on_behalf_of(mut self, on_behalf_of: OnBehalfOf) -> Self {
        self.on_behalf_of = Some(on_behalf_of);
        self
    }
}

/// `POST /api/capsas/{id}/audit` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreateAuditEntryResponse {
    /// Whether the entry was written.
    pub success: bool,
}

/// A downloaded, decrypted and decompressed file.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecryptedFile {
    /// The file contents.
    pub data: Vec<u8>,
    /// The file name exactly as the sender supplied it. Untrusted: it can hold path separators
    /// or other unsafe characters; do not use it as a path.
    pub filename: String,
    /// The file name made safe to write to disk: one path segment with no separators, control
    /// characters, Windows-invalid characters or reserved device names, at most 255 UTF-8 bytes.
    /// Join it to a directory you chose.
    pub safe_filename: String,
}

impl DecryptedFile {
    /// Assembles a decrypted file.
    #[must_use]
    pub const fn new(data: Vec<u8>, filename: String, safe_filename: String) -> Self {
        Self {
            data,
            filename,
            safe_filename,
        }
    }
}

impl core::fmt::Debug for DecryptedFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecryptedFile")
            .field("data", &format_args!("<{} bytes>", self.data.len()))
            .field("filename", &self.filename)
            .field("safe_filename", &self.safe_filename)
            .finish()
    }
}

/// What a streamed download produced, once the bytes have gone to the caller's sink.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecryptedFileInfo {
    /// The file name exactly as the sender supplied it; untrusted, see [`DecryptedFile::filename`].
    pub filename: String,
    /// The file name made safe to write to disk; see [`DecryptedFile::safe_filename`].
    pub safe_filename: String,
    /// Bytes written to the sink.
    pub size: u64,
}

impl DecryptedFileInfo {
    /// Assembles the record of a streamed download.
    #[must_use]
    pub const fn new(filename: String, safe_filename: String, size: u64) -> Self {
        Self {
            filename,
            safe_filename,
            size,
        }
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        AuditEntriesResponse, AuditWriteAction, Capsa, CapsaMetadata, CreateAuditEntry,
        EncryptedFile, GeneratedKeyBundle, IsDelegate, KeyHistoryEntry, KeyRotation,
        OffsetPagination, PartyKey, PublicKeyInfo, RecipientKeyFingerprint, SendResult,
        SystemLimits,
    };
    use crate::builder::{CapsaBuilder, FileInput};
    use crate::ported_tests::support::{TestParty, response_capsa};
    use crate::util::time::{format_iso_ms, now_ms};

    /// Four hundred days in milliseconds.
    const FOUR_HUNDRED_DAYS_MS: i64 = 34_560_000_000;

    #[test]
    fn keychain_entries_read_null_and_absent_key_fields_as_empty() {
        // The server allows encryptedKey: null and omits iv, salt, kemCiphertext and fingerprint
        // for an entry without a key (a delegated recipient made through the REST API)
        let entry: super::KeychainEntry = serde_json::from_value(json!({
            "party": "party_delegated",
            "encryptedKey": null,
            "permissions": ["read"]
        }))
        .unwrap();
        assert_eq!(entry.party, "party_delegated");
        assert_eq!(entry.encrypted_key, "");
        assert_eq!(entry.kem_ciphertext, "");
        assert_eq!(entry.iv, "");
        assert_eq!(entry.salt, "");
        assert_eq!(entry.fingerprint, "");
        assert_eq!(entry.permissions, ["read"]);

        let mut capsa_json = fixture_capsa_json();
        capsa_json["keychain"]["keys"][1] = json!({
            "party": "party_fixture_recipient",
            "encryptedKey": null,
            "kemCiphertext": null,
            "permissions": []
        });
        let capsa: Capsa = serde_json::from_value(capsa_json).unwrap();
        assert_eq!(capsa.keychain.keys[1].encrypted_key, "");
        assert_eq!(capsa.keychain.keys[1].kem_ciphertext, "");
        assert!(
            !capsa.keychain.keys[0].encrypted_key.is_empty(),
            "entries with a key read as before"
        );
        assert_ne!(capsa.keychain.keys[0].kem_ciphertext, "");
        assert_ne!(capsa.keychain.keys[0].salt, "");
    }

    #[test]
    fn party_keys_can_be_built_outside_the_crate() {
        let generated = GeneratedKeyBundle::generate().unwrap();
        let key = PartyKey::new(
            "party_a",
            generated.public_key_bundle.clone(),
            generated.public_key_fingerprint.clone(),
        );
        assert_eq!(key.id, "party_a");
        assert_eq!(key.fingerprint, generated.public_key_fingerprint);
        assert_eq!(
            key.public_key_bundle.fingerprint().unwrap(),
            key.fingerprint
        );
        assert!(key.is_delegate.is_none());
        let delegate = key.acting_for(vec!["party_p".into()]);
        assert_eq!(
            delegate.is_delegate,
            Some(IsDelegate::ActingFor(vec!["party_p".into()]))
        );
    }

    /// A real built capsa as a GET response returns it (complete keychain), plus a field the
    /// SDK does not know.
    fn fixture_capsa_json() -> Value {
        let creator = TestParty::new("party_fixture_creator");
        let recipient = TestParty::new("party_fixture_recipient");
        let mut noise = vec![0u8; 1024];
        crate::crypto::random::fill(&mut noise).unwrap();
        let built = CapsaBuilder::new(
            creator.id.clone(),
            creator.loaded.clone(),
            SystemLimits::fallback(),
        )
        .unwrap()
        .with_expiration(format_iso_ms(now_ms().saturating_add(FOUR_HUNDRED_DAYS_MS)))
        .unwrap()
        .add_recipient("party_fixture_recipient")
        .unwrap()
        .with_subject("Fixture capsa")
        .with_body("Built for the model tests")
        .with_structured_field("claimNumber", json!("CLM-0001"))
        .add_file(FileInput::from_bytes(
            vec![b'a'; 2760],
            "report.txt",
            Some("text/plain"),
        ))
        .unwrap()
        .add_file(FileInput::from_bytes(
            b"tiny file under the gzip threshold".to_vec(),
            "tiny.txt",
            None,
        ))
        .unwrap()
        .add_file(FileInput::from_bytes(noise, "noise.bin", None))
        .unwrap()
        .build(&[creator.party_key(), recipient.party_key()])
        .unwrap();
        let mut capsa = response_capsa(&built, &creator.id, &creator.bundle.public, None);
        capsa["unknownFutureField"] = json!({"x": 1});
        capsa
    }

    #[test]
    fn capsa_round_trips_the_fixture_with_wire_field_names() {
        let source = fixture_capsa_json();
        let capsa: Capsa = serde_json::from_value(source.clone()).unwrap();
        assert_eq!(capsa.id.as_str(), source["id"].as_str().unwrap());
        assert!(capsa.id.as_str().starts_with("capsa_"));
        assert_eq!(capsa.status.as_deref(), Some("active"));
        assert_eq!(capsa.version, "3.0.0");
        assert_eq!(capsa.suite, "CAPSARA-PQ1");
        assert_eq!(
            capsa.key_commitment,
            source["keyCommitment"].as_str().unwrap()
        );
        assert_eq!(capsa.signatures.len(), 2);
        assert_eq!(capsa.signatures[0].algorithm, "ML-DSA-87");
        assert_eq!(capsa.signatures[1].algorithm, "ECDSA-P384-SHA384");
        assert_eq!(capsa.keychain.keys.len(), 2);
        assert_eq!(capsa.keychain.digests.as_ref().unwrap().len(), 2);
        assert_eq!(capsa.keychain.keys[0].kem_ciphertext.len(), 2220);
        assert_eq!(capsa.keychain.keys[0].salt.len(), 22);
        assert_eq!(capsa.files.len(), 3);
        assert_eq!(capsa.files[0].filename_iv, source["files"][0]["filenameIV"]);
        assert_eq!(capsa.subject_iv.as_deref(), source["subjectIV"].as_str());
        assert_eq!(capsa.body_iv.as_deref(), source["bodyIV"].as_str());
        assert_eq!(
            capsa.structured_iv.as_deref(),
            source["structuredIV"].as_str()
        );
        assert_eq!(capsa.files[0].compressed, Some(true));
        assert_eq!(capsa.files[0].original_size, Some(2760));
        assert_eq!(capsa.files[1].compressed, None);
        assert_eq!(capsa.total_size, source["totalSize"].as_u64().unwrap());
        let signing = capsa.creator_signing_keys.as_ref().unwrap();
        assert_eq!(signing.encryption_keys_hash.len(), 64);
        assert_eq!(
            serde_json::to_value(signing).unwrap(),
            source["creatorSigningKeys"]
        );

        let back = serde_json::to_value(&capsa).unwrap();
        for key in ["subjectIV", "bodyIV", "structuredIV", "accessControl"] {
            assert!(back.get(key).is_some(), "{key} presence");
        }
        for key in [
            "signature",
            "deliveryPriority",
            "creatorKeyBundle",
            "creatorPublicKey",
            "unknownFutureField",
        ] {
            assert!(back.get(key).is_none(), "{key} absence");
        }
        assert_eq!(
            back["files"][0]["filenameIV"],
            source["files"][0]["filenameIV"]
        );
        assert!(
            back["files"][1].get("compressed").is_none(),
            "absent optionals stay absent"
        );
        let again: Capsa = serde_json::from_value(back).unwrap();
        assert_eq!(again, capsa);
    }

    #[test]
    fn capsa_without_creator_signing_keys_reads_none_and_writes_none() {
        let mut source = fixture_capsa_json();
        source.as_object_mut().unwrap().remove("creatorSigningKeys");
        let capsa: Capsa = serde_json::from_value(source).unwrap();
        assert!(capsa.creator_signing_keys.is_none());
        assert!(
            serde_json::to_value(&capsa)
                .unwrap()
                .get("creatorSigningKeys")
                .is_none()
        );
    }

    #[test]
    fn capsa_tolerates_null_status_and_missing_optionals() {
        let mut source = fixture_capsa_json();
        source["status"] = Value::Null;
        source.as_object_mut().unwrap().remove("accessControl");
        source.as_object_mut().unwrap().remove("totalSize");
        let capsa: Capsa = serde_json::from_value(source).unwrap();
        assert_eq!(capsa.status, None);
        assert_eq!(capsa.access_control.expires_at, None);
        assert_eq!(capsa.total_size, 0);
    }

    #[test]
    fn encrypted_file_omits_absent_compression_fields_and_never_writes_null() {
        let file: EncryptedFile = serde_json::from_value(json!({
            "fileId": "file_abcdefghijklmnop.enc",
            "encryptedFilename": "e", "filenameIV": "f", "filenameAuthTag": "t",
            "iv": "i", "authTag": "a", "mimetype": "text/plain", "size": 5,
            "hash": "h", "hashAlgorithm": "SHA-256"
        }))
        .unwrap();
        let text = serde_json::to_string(&file).unwrap();
        assert!(!text.contains("null"), "{text}");
        assert!(!text.contains("compressed"), "{text}");
        assert!(!text.contains("originalSize"), "{text}");
        assert!(text.contains("\"filenameIV\":\"f\""), "{text}");
    }

    #[test]
    fn encrypted_file_sizes_are_whole_numbers_from_one_to_two_to_the_53_minus_1() {
        // 1000, 1000.0 and 1e3 all read as 1000; anything else is refused
        let file = |size: Value| {
            serde_json::from_value::<EncryptedFile>(json!({
                "fileId": "file_abcdefghijklmnop.enc",
                "encryptedFilename": "e", "filenameIV": "f", "filenameAuthTag": "t",
                "iv": "i", "authTag": "a", "mimetype": "text/plain", "size": size,
                "hash": "h", "hashAlgorithm": "SHA-256"
            }))
        };
        for text in ["1000", "1000.0", "1e3"] {
            let size: Value = serde_json::from_str(text).unwrap();
            assert_eq!(file(size).unwrap().size, 1000, "{text}");
        }
        for text in ["0", "-1", "1.5", "9007199254740992", "\"7\"", "null"] {
            let size: Value = serde_json::from_str(text).unwrap();
            assert!(file(size).is_err(), "{text}");
        }
    }

    #[test]
    fn party_key_is_delegate_accepts_a_flag_or_a_list() {
        let bundle = json!({ "suite": "CAPSARA-PQ1" });
        let flag: PartyKey = serde_json::from_value(json!({
            "id": "p", "publicKeyBundle": bundle, "fingerprint": "f", "isDelegate": true
        }))
        .unwrap();
        assert_eq!(flag.is_delegate, Some(IsDelegate::Flag(true)));
        assert_eq!(flag.public_key_bundle.suite(), Some("CAPSARA-PQ1"));
        let list: PartyKey = serde_json::from_value(json!({
            "id": "p", "publicKeyBundle": bundle, "fingerprint": "f", "isDelegate": ["a", "b"]
        }))
        .unwrap();
        assert_eq!(
            list.is_delegate,
            Some(IsDelegate::ActingFor(vec!["a".into(), "b".into()]))
        );
        let none: PartyKey = serde_json::from_value(
            json!({ "id": "p", "publicKeyBundle": bundle, "fingerprint": "f" }),
        )
        .unwrap();
        assert_eq!(none.is_delegate, None);
        assert_eq!(
            serde_json::to_value(&list).unwrap()["isDelegate"],
            json!(["a", "b"])
        );
        assert_eq!(
            serde_json::to_value(&list).unwrap()["publicKeyBundle"],
            bundle
        );
    }

    #[test]
    fn send_result_has_no_partial_success_and_omits_errors_when_none() {
        let result: SendResult = serde_json::from_value(json!({
            "batchId": "batch_1", "successful": 1, "failed": 0,
            "created": [{ "index": 0, "packageId": "capsa_x", "createdAt": "2026-01-01T00:00:00Z" }]
        }))
        .unwrap();
        assert_eq!(result.errors, None);
        assert_eq!(
            result.created[0].recipient_key_fingerprints,
            [] as [RecipientKeyFingerprint; 0]
        );
        let text = serde_json::to_string(&result).unwrap();
        assert!(
            !text.contains("partialSuccess"),
            "partialSuccess is dropped in every sender; successful/failed say the same: {text}"
        );
        assert!(!text.contains("errors"), "{text}");
        let failed: SendResult = serde_json::from_value(json!({
            "batchId": "b", "successful": 0, "failed": 1, "created": [],
            "errors": [{ "index": 0, "code": "BUILD_FAILED", "error": "no recipient" }]
        }))
        .unwrap();
        assert_eq!(failed.errors.as_ref().unwrap()[0].package_id, None);
        assert_eq!(failed.errors.as_ref().unwrap()[0].code, "BUILD_FAILED");
    }

    #[test]
    fn send_created_carries_the_fingerprint_each_entry_was_built_for() {
        let result: SendResult = serde_json::from_value(json!({
            "batchId": "batch_1", "successful": 1, "failed": 0,
            "created": [{
                "index": 0, "packageId": "capsa_x", "createdAt": "2026-01-01T00:00:00Z",
                "recipientKeyFingerprints": [
                    { "party": "party_creator", "fingerprint": "a".repeat(64) },
                    { "party": "party_recipient", "fingerprint": "b".repeat(64) }
                ]
            }]
        }))
        .unwrap();
        let listed = &result.created[0].recipient_key_fingerprints;
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[1].party, "party_recipient");
        assert_eq!(listed[1].fingerprint, "b".repeat(64));
        let back = serde_json::to_value(&result).unwrap();
        assert_eq!(
            back["created"][0]["recipientKeyFingerprints"][0]["party"],
            "party_creator"
        );
    }

    #[test]
    fn null_passthrough_fields_serialize_as_null() {
        let entry: KeyHistoryEntry = serde_json::from_value(json!({
            "keyFingerprint": "f", "rotatedAt": "t", "rotatedBy": "p", "envelopesAffected": null
        }))
        .unwrap();
        assert_eq!(entry.envelopes_affected, None);
        assert_eq!(entry.reason, None);
        let text = serde_json::to_string(&entry).unwrap();
        assert!(text.contains("\"envelopesAffected\":null"), "{text}");
        assert!(!text.contains("reason"), "{text}");

        let pagination = OffsetPagination::default();
        assert_eq!(
            serde_json::to_value(pagination).unwrap(),
            json!({ "page": null, "limit": null, "total": null, "totalPages": null })
        );
        let response: AuditEntriesResponse = serde_json::from_value(json!({
            "auditEntries": [], "pagination": { "page": 1, "limit": 20, "total": null, "totalPages": null }
        }))
        .unwrap();
        assert_eq!(response.pagination.page, Some(1));
        assert_eq!(response.pagination.total, None);
    }

    #[test]
    fn system_limits_fallback_matches_the_parity_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("../tests/fixtures/parity-vectors.json")).unwrap();
        let expected: SystemLimits =
            serde_json::from_value(vectors["limits"]["fallback"].clone()).unwrap();
        assert_eq!(SystemLimits::fallback(), expected);
        assert!((SystemLimits::fallback().max_expiration_days - 3650.0).abs() < f64::EPSILON);
        let back: SystemLimits =
            serde_json::from_value(serde_json::to_value(SystemLimits::fallback()).unwrap())
                .unwrap();
        assert_eq!(back, expected);
    }

    #[test]
    fn metadata_is_empty_only_when_every_field_is_unset_or_empty() {
        assert!(CapsaMetadata::new().is_empty());
        let mut metadata = CapsaMetadata {
            tags: Some(Vec::new()),
            label: Some(String::new()),
            ..CapsaMetadata::default()
        };
        assert!(metadata.is_empty());
        metadata.notes = Some("n".to_owned());
        assert!(!metadata.is_empty());
        assert_eq!(serde_json::to_string(&CapsaMetadata::new()).unwrap(), "{}");
    }

    #[test]
    fn audit_write_action_serializes_lowercase() {
        assert_eq!(AuditWriteAction::Log.as_str(), "log");
        assert_eq!(AuditWriteAction::Processed.as_str(), "processed");
        let entry = CreateAuditEntry::new(AuditWriteAction::Processed);
        assert_eq!(
            serde_json::to_value(&entry).unwrap(),
            json!({ "action": "processed" })
        );
        let mut details = serde_json::Map::new();
        details.insert("note".to_owned(), json!("x"));
        let logged = CreateAuditEntry::with_details(AuditWriteAction::Log, details);
        assert_eq!(
            serde_json::to_value(&logged).unwrap(),
            json!({ "action": "log", "details": { "note": "x" } })
        );
    }

    #[test]
    fn generated_key_bundle_carries_the_suite_and_redacts_the_private_key() {
        let generated = GeneratedKeyBundle::generate().unwrap();
        assert_eq!(generated.suite, "CAPSARA-PQ1");
        assert_eq!(generated.public_key_fingerprint.len(), 64);
        assert_eq!(generated.public_key_bundle.suite(), Some("CAPSARA-PQ1"));
        assert_eq!(
            generated.public_key_bundle.fingerprint().unwrap(),
            generated.public_key_fingerprint
        );
        let private = generated.private_key_bundle.as_str();
        assert!(private.contains("capsara-private-key-bundle"));
        assert!(private.contains(&generated.public_key_fingerprint));
        let seed_line = private
            .lines()
            .find(|line| line.contains("mlKem1024Seed"))
            .unwrap();
        let seed = seed_line.split('"').nth(3).unwrap();
        let printed = format!("{generated:?}");
        assert!(
            printed.contains("PrivateKeyBundle(<redacted>)"),
            "{printed}"
        );
        assert!(!printed.contains(seed), "{printed}");
    }

    #[test]
    fn key_rotation_pairs_the_bundle_with_the_servers_record() {
        let generated = GeneratedKeyBundle::generate().unwrap();
        let info: PublicKeyInfo = serde_json::from_value(json!({
            "publicKeyBundle": generated.public_key_bundle.as_json(),
            "keyFingerprint": generated.public_key_fingerprint,
            "createdAt": "2026-01-01T00:00:00Z",
            "isActive": true
        }))
        .unwrap();
        assert_eq!(info.public_key_bundle, generated.public_key_bundle);
        let rotation = KeyRotation::new(generated, info.clone());
        assert_eq!(
            rotation.key_bundle.public_key_fingerprint,
            rotation.server_info.key_fingerprint
        );
        assert_eq!(rotation.server_info, info);
    }
}
