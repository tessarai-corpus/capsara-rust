//! Fluent capsa builder for creating encrypted capsas.
//!
//! Files, message and recipient go in; `build()` gives back the upload JSON and the encrypted
//! file bodies. Every check happens where the other SDKs make it, with the same message: the
//! add-time refusals are `VALIDATION_ERROR`, the build-time ones `BUILD_FAILED` with a reason. A
//! build that could be refused for more than one reason is refused for the first in the
//! builder's fixed validation order.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use capsara_crypto::aead as primitive_aead;
use capsara_crypto::encoding::base64url_encode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::crypto::suite::bundle::{LoadedPrivateBundle, RawPublic, check_public_bundle};
use crate::crypto::suite::digest::{CanonicalContext, all_ivs, canonical_string, entry_digest};
use crate::crypto::suite::shape::{CheckedEntry, MAX_SIZE, checked_total};
use crate::crypto::suite::sign::sign_canonical_string;
use crate::crypto::suite::wrap::{
    derive_wrap_key, encapsulate, key_commitment_of, wrap_binding, wrap_master_key,
};
use crate::crypto::suite::{
    CAPSA_VERSION, SUITE, SuiteCode, SuiteError, has_duplicate, pattern, validation_message,
};
use crate::crypto::{PrimitiveError, compression, hash, random};
use crate::error::{
    BuildError, BuildErrorCode, BuildReason, Error, Result, StateError, StateErrorCode,
};
use crate::ids::{CapsaId, FileId, PartyId};
use crate::secrets::MasterKey;
use crate::types::{
    AccessControl, CapsaMetadata, CapsaSignature, EncryptedFile, IsDelegate, Keychain,
    KeychainEntry, PartyKey, RecipientKeyFingerprint, SystemLimits,
};
use crate::util::filename_check::filename_send_problem;
use crate::util::mimetype::lookup_mime_type;
use crate::util::time::{
    DAY_MS, RFC3339_RULE, floor_to_minute, format_iso_ms, now_ms, parse_date_ms, system_time_ms,
};

/// Server-aligned validation constants, the same in every SDK.
#[derive(Debug, Clone, Copy)]
pub struct ServerLimits;

impl ServerLimits {
    /// Maximum keychain entries (creator, recipients and delegates).
    pub const MAX_KEYCHAIN_KEYS: usize = 100;
    /// Maximum base64url-encoded encrypted subject length.
    pub const MAX_ENCRYPTED_SUBJECT: usize = 65_536;
    /// Maximum base64url-encoded encrypted body length.
    pub const MAX_ENCRYPTED_BODY: usize = 1_048_576;
    /// Maximum base64url-encoded encrypted structured data length.
    pub const MAX_ENCRYPTED_STRUCTURED: usize = 1_048_576;
    /// Maximum metadata label length.
    pub const MAX_METADATA_LABEL: usize = 512;
    /// Maximum tags per capsa.
    pub const MAX_METADATA_TAGS: usize = 100;
    /// Maximum characters per tag.
    pub const MAX_TAG_LENGTH: usize = 100;
    /// Maximum metadata notes length.
    pub const MAX_METADATA_NOTES: usize = 10_240;
    /// Maximum related packages.
    pub const MAX_RELATED_PACKAGES: usize = 50;
    /// Maximum party id length.
    pub const MAX_PARTY_ID_LENGTH: usize = 100;
    /// Maximum characters per related package reference: the length of a capsa ID,
    /// `capsa_` and 22 characters.
    pub const MAX_RELATED_PACKAGE_LENGTH: usize = 28;
    /// Maximum MIME type length.
    pub const MAX_MIMETYPE_LENGTH: usize = 255;
    /// Maximum transform reference length.
    pub const MAX_TRANSFORM_LENGTH: usize = 2_048;
    /// Maximum base64url-encoded encrypted file name length.
    pub const MAX_ENCRYPTED_FILENAME: usize = 2_048;
    /// Maximum UTF-8 bytes of one JSON part in the upload request (the serialized capsa).
    pub const MAX_JSON_FIELD: usize = 1_048_576;
}

/// Fallback when the server gave no usable `maxExpirationDays`.
const FALLBACK_MAX_EXPIRATION_DAYS: f64 = 3650.0;

/// Message of the `NO_RECIPIENT` build failure.
const NO_RECIPIENT_MESSAGE: &str =
    "Capsa has no recipient. Call addRecipient() with the party this capsa is sent to.";

/// JavaScript string length: UTF-16 code units.
fn js_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// JavaScript `slice(0, n)`: the first `n` UTF-16 code units, whole characters only.
fn js_prefix(text: &str, units: usize) -> String {
    let mut taken = 0usize;
    text.chars()
        .take_while(|ch| {
            taken = taken.saturating_add(ch.len_utf16());
            taken <= units
        })
        .collect()
}

/// Whole mebibytes of `bytes`, as `Math.floor(bytes / 1024 / 1024)`.
const fn whole_mib(bytes: u64) -> u64 {
    bytes.div_euclid(1_048_576)
}

/// A JavaScript number as `${n}` prints it: no trailing `.0` for whole values.
fn js_number(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e21 {
        format!("{value:.0}")
    } else {
        value.to_string()
    }
}

/// When a capsa or file expires: a point in time, or an RFC 3339 date-time string to parse
/// (`YYYY-MM-DDTHH:mm:ss`, optional fraction, `Z` or `±HH:mm`; the one form the server accepts).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpiresAt {
    /// A point in time; rounded down to the minute when applied.
    At(SystemTime),
    /// An ISO 8601 date or date-time (`2027-12-31T23:59:00Z`); refused if it does not parse.
    Iso(String),
}

impl ExpiresAt {
    /// `duration` from now.
    #[must_use]
    pub fn from_now(duration: Duration) -> Self {
        Self::At(
            SystemTime::now()
                .checked_add(duration)
                .unwrap_or(SystemTime::UNIX_EPOCH),
        )
    }

    /// Milliseconds since the epoch, or `None` when the value does not resolve.
    fn to_ms(&self) -> Option<i64> {
        match self {
            Self::At(time) => system_time_ms(*time),
            Self::Iso(text) => parse_date_ms(text),
        }
    }
}

impl fmt::Display for ExpiresAt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::At(time) => match system_time_ms(*time) {
                Some(ms) => f.write_str(&format_iso_ms(ms)),
                None => f.write_str("Invalid Date"),
            },
            Self::Iso(text) => f.write_str(text),
        }
    }
}

impl From<SystemTime> for ExpiresAt {
    fn from(time: SystemTime) -> Self {
        Self::At(time)
    }
}

impl From<&str> for ExpiresAt {
    fn from(text: &str) -> Self {
        Self::Iso(text.to_owned())
    }
}

impl From<String> for ExpiresAt {
    fn from(text: String) -> Self {
        Self::Iso(text)
    }
}

/// Where a file's bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileSource {
    /// Read from disk at build time.
    Path(PathBuf),
    /// Already in memory.
    Bytes(Vec<u8>),
}

/// One file to add to a capsa.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileInput {
    /// Where the bytes come from.
    pub source: FileSource,
    /// The file name the recipient sees; a plain name, no path.
    pub filename: String,
    /// MIME type; looked up from the path, else `application/octet-stream`, when `None`.
    pub mimetype: Option<String>,
    /// Whether to gzip before encryption (kept only when smaller). Default `true`.
    pub compress: bool,
    /// File-level expiration, at or before the capsa's.
    pub expires_at: Option<ExpiresAt>,
    /// One-way transform reference (URL or `@partyId/id`).
    pub transform: Option<String>,
}

impl FileInput {
    /// A file read from `path` at build time; the name defaults to the path's last segment.
    pub fn from_path(
        path: impl Into<PathBuf>,
        filename: Option<&str>,
        mimetype: Option<&str>,
    ) -> Self {
        let path = path.into();
        let filename = filename.map_or_else(
            || {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            },
            str::to_owned,
        );
        Self {
            source: FileSource::Path(path),
            filename,
            mimetype: mimetype.map(str::to_owned),
            compress: true,
            expires_at: None,
            transform: None,
        }
    }

    /// A file from bytes in memory.
    pub fn from_bytes(data: Vec<u8>, filename: impl Into<String>, mimetype: Option<&str>) -> Self {
        Self {
            source: FileSource::Bytes(data),
            filename: filename.into(),
            mimetype: mimetype.map(str::to_owned),
            compress: true,
            expires_at: None,
            transform: None,
        }
    }

    /// Sends the bytes as they are, never gzipped.
    #[must_use]
    pub const fn without_compression(mut self) -> Self {
        self.compress = false;
        self
    }

    /// Sets a file-level expiration.
    #[must_use]
    pub fn with_expiration(mut self, expires_at: impl Into<ExpiresAt>) -> Self {
        self.expires_at = Some(expires_at.into());
        self
    }

    /// Sets the MIME type.
    #[must_use]
    pub fn with_mimetype(mut self, mimetype: impl Into<String>) -> Self {
        self.mimetype = Some(mimetype.into());
        self
    }

    /// Sets the transform reference.
    #[must_use]
    pub fn with_transform(mut self, transform: impl Into<String>) -> Self {
        self.transform = Some(transform.into());
        self
    }
}

/// The capsa JSON part of an upload, keys in the order the other SDKs
/// write them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CapsaUploadData {
    /// `capsa_` + 22 URL-safe characters.
    pub package_id: CapsaId,
    /// Capsa format version: `3.0.0`.
    pub version: String,
    /// Cryptographic suite: `CAPSARA-PQ1`.
    pub suite: String,
    /// Commitment to the master key, 64 lowercase hex characters.
    pub key_commitment: String,
    /// Every party's wrapped master key.
    pub keychain: Keychain,
    /// Exactly two: ML-DSA-87, then ECDSA-P384-SHA384, both over the canonical string.
    pub signatures: Vec<CapsaSignature>,
    /// Encrypted file metadata, in the order the files were added.
    pub files: Vec<EncryptedFile>,
    /// The capsa's expiration.
    pub access_control: AccessControl,
    /// Unencrypted metadata, when any was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<CapsaMetadata>,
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
}

/// One encrypted file body with its metadata.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuiltFile {
    /// The metadata as it appears in the capsa JSON.
    pub metadata: EncryptedFile,
    /// The encrypted bytes, hashed in `metadata.hash`.
    pub data: Vec<u8>,
}

impl fmt::Debug for BuiltFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuiltFile")
            .field("metadata", &self.metadata)
            .field("data", &format_args!("<{} bytes>", self.data.len()))
            .finish()
    }
}

/// A built capsa, ready for upload.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuiltCapsa {
    /// The capsa JSON part.
    pub capsa: CapsaUploadData,
    /// The encrypted files, in the order of `capsa.files`.
    pub files: Vec<BuiltFile>,
    /// One element per keychain entry, in keychain order: the party and the fingerprint
    /// computed from the key bundle that entry was built for. Log it to record which keys a
    /// capsa went to.
    pub recipient_key_fingerprints: Vec<RecipientKeyFingerprint>,
}

/// An encrypted file before its metadata is assembled.
struct EncryptedBody {
    data: Vec<u8>,
    iv: String,
    auth_tag: String,
    hash: String,
    compressed: bool,
    original_size: u64,
}

/// The expiration window `build()` checks against.
struct ExpirationWindow {
    now: i64,
    max_days: f64,
    latest: f64,
    capsa_expiry: i64,
    capsa_expiry_iso: String,
}

impl ExpirationWindow {
    const fn is_past(&self, ms: i64) -> bool {
        ms <= self.now
    }

    const fn is_too_far(&self, ms: i64) -> bool {
        ms_to_f64(ms) > self.latest
    }
}

/// An `i64` millisecond count as JavaScript's number.
const fn ms_to_f64(ms: i64) -> f64 {
    // reason: milliseconds since the epoch fit a double exactly up to the year 285,616
    #[allow(clippy::cast_precision_loss)]
    let value = ms as f64;
    value
}

/// A recipient's party id is not empty and fits the server's limit.
fn check_recipient_id(party: &PartyId) -> Result<()> {
    if party.as_str().is_empty() {
        return Err(Error::validation("Party ID cannot be empty."));
    }
    let length = js_len(party.as_str());
    if length > ServerLimits::MAX_PARTY_ID_LENGTH {
        return Err(Error::validation(format!(
            "Party ID ({length} chars) exceeds server limit of {} chars.",
            ServerLimits::MAX_PARTY_ID_LENGTH
        )));
    }
    Ok(())
}

/// Builds one capsa: recipients, files, message, metadata and expiration, then `build()`.
///
/// Methods take and return the builder by value so they chain; a refusal is returned at the
/// call that would have raised it in the TypeScript SDK, with the same message.
pub struct CapsaBuilder {
    creator_id: PartyId,
    creator_key: LoadedPrivateBundle,
    limits: SystemLimits,
    recipients: Vec<PartyId>,
    files: Vec<FileInput>,
    subject: Option<String>,
    body: Option<String>,
    structured: Map<String, Value>,
    metadata: CapsaMetadata,
    expires_at: Option<i64>,
    /// Whether the capsa is built without a keychain entry for its creator.
    without_creator_access: bool,
    /// A fixed "now" for the expiration checks (tests only); `None` reads the system clock.
    fixed_now_ms: Option<i64>,
    /// Hooks of the SDK's own tests. They exist only in test builds and are reachable only
    /// from inside the crate: an application cannot choose IVs or state a recipient's
    /// permissions.
    #[cfg(test)]
    test_hooks: TestHooks,
}

/// What the SDK's own tests can override in a builder.
#[cfg(test)]
#[derive(Default)]
struct TestHooks {
    /// Replaces the allocator of 12-byte AES-GCM IVs, and nothing else: keys, salts, the
    /// master key and ephemeral keys still come from the real random source.
    allocate_iv: Option<std::sync::Arc<dyn Fn() -> [u8; 12] + Send + Sync>>,
    /// States the recipient's permissions and `actingFor`. The public `add_recipient` always
    /// gives the recipient the `read` permission.
    recipient: Option<(Vec<String>, Option<Vec<PartyId>>)>,
}

/// One keychain entry the builder is about to make.
struct PlannedEntry<'a> {
    party: PartyId,
    /// The key service's record for the party. `None` only for the creator's own entry when
    /// the service returned no record for the creator: that entry is built from the keys
    /// the creator holds either way.
    record: Option<&'a PartyKey>,
    permissions: Vec<String>,
    acting_for: Option<Vec<PartyId>>,
    /// False for a delegated recipient, whose entry carries no key.
    has_key: bool,
}

/// Text or a file name sealed under the master key, in base64url.
struct SealedText {
    encrypted_data: String,
    iv: String,
    auth_tag: String,
}

impl fmt::Debug for CapsaBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapsaBuilder")
            .field("creator_id", &self.creator_id)
            .field("recipients", &self.recipients)
            .field("files", &self.files.len())
            .field("subject", &self.subject)
            .field("body", &self.body)
            .field("structured", &self.structured)
            .field("metadata", &self.metadata)
            .field("expires_at", &self.expires_at())
            .finish_non_exhaustive()
    }
}

impl CapsaBuilder {
    /// A builder for `creator_id`, signing with `creator_key`, checked against `limits`.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` when the creator id is over 100 characters.
    pub(crate) fn new(
        creator_id: PartyId,
        creator_key: LoadedPrivateBundle,
        limits: SystemLimits,
    ) -> Result<Self> {
        let length = js_len(creator_id.as_str());
        if length > ServerLimits::MAX_PARTY_ID_LENGTH {
            return Err(Error::validation(format!(
                "Party ID ({length} chars) exceeds server limit of {} chars.",
                ServerLimits::MAX_PARTY_ID_LENGTH
            )));
        }
        Ok(Self {
            creator_id,
            creator_key,
            limits,
            recipients: Vec::new(),
            files: Vec::new(),
            subject: None,
            body: None,
            structured: Map::new(),
            metadata: CapsaMetadata::default(),
            expires_at: None,
            without_creator_access: false,
            fixed_now_ms: None,
            #[cfg(test)]
            test_hooks: TestHooks::default(),
        })
    }

    /// Builds the capsa without a keychain entry for its creator.
    ///
    /// By default the creator has an entry, so it can open its own capsa. With this option a
    /// capsa to another party has no entry for the creator, and the key service's record for
    /// the creator, if there is one, is not used for the keychain. The creator's private
    /// bundle is still loaded and still signs the capsa; only the recipient (and its delegates)
    /// can open it. The server accepts such a capsa.
    ///
    /// On a self-send the creator is the recipient, so `build` refuses the option with
    /// `VALIDATION_ERROR` and `details.reason` `CREATOR_IS_RECIPIENT`.
    #[must_use]
    pub const fn without_creator_access(mut self) -> Self {
        self.without_creator_access = true;
        self
    }

    /// Adds a recipient to the capsa. Call it again for each further recipient.
    ///
    /// A capsa is one matter and may go to several recipients. Each recipient's registered
    /// delegates are added automatically at send time, so every party on the matter reaches
    /// the capsa with its own key. A recipient added twice counts once. A recipient may be the
    /// creator itself; when the creator is the only recipient, the creator's own delegates
    /// are added, acting for the creator.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` when the id is empty or over 100 characters.
    pub fn add_recipient(mut self, party: impl Into<PartyId>) -> Result<Self> {
        let party = party.into();
        check_recipient_id(&party)?;
        if !self.recipients.contains(&party) {
            self.recipients.push(party);
        }
        Ok(self)
    }

    /// Adds several recipients at once, in order. The same as calling
    /// [`add_recipient`](Self::add_recipient) for each: a recipient given twice counts once.
    /// Nothing is added if any id is invalid.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` when an id is empty or over 100 characters.
    pub fn add_recipients<I, P>(mut self, parties: I) -> Result<Self>
    where
        I: IntoIterator<Item = P>,
        P: Into<PartyId>,
    {
        let parties: Vec<PartyId> = parties.into_iter().map(Into::into).collect();
        for party in &parties {
            check_recipient_id(party)?;
        }
        for party in parties {
            if !self.recipients.contains(&party) {
                self.recipients.push(party);
            }
        }
        Ok(self)
    }

    /// Adds a file.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` when the file name contains `/`, `\` or control characters, is empty
    /// or only spaces, or is `.` or `..`; when the capsa already has `maxFilesPerCapsa` files;
    /// when a path cannot be read; or when the file exceeds `maxFileSize`.
    pub fn add_file(mut self, input: FileInput) -> Result<Self> {
        if let Some(problem) = filename_send_problem(&input.filename) {
            return Err(Error::validation(problem));
        }
        if let Some(problem) = file_field_problem(&input) {
            return Err(Error::validation(problem));
        }
        // A date format error is VALIDATION_ERROR at input time, like the capsa's own expiration
        if let Some(value) = &input.expires_at {
            if value.to_ms().is_none() {
                return Err(Error::validation(file_expiration_format_problem(
                    &input.filename,
                    value,
                )));
            }
        }
        let max_files = usize::try_from(self.limits.max_files_per_capsa).unwrap_or(usize::MAX);
        if self.files.len() >= max_files {
            return Err(Error::validation(format!(
                "Cannot add file: capsa already has {} files (max: {})",
                self.files.len(),
                self.limits.max_files_per_capsa
            )));
        }
        let file_size = match &input.source {
            FileSource::Bytes(data) => u64::try_from(data.len()).unwrap_or(u64::MAX),
            FileSource::Path(path) => std::fs::metadata(path)
                .map(|metadata| metadata.len())
                .map_err(|error| {
                    Error::validation(format!("Cannot read file \"{}\": {error}", path.display()))
                })?,
        };
        if file_size > self.limits.max_file_size {
            return Err(Error::validation(format!(
                "File \"{}\" exceeds maximum size of {}MB ({file_size} bytes)",
                input.filename,
                whole_mib(self.limits.max_file_size)
            )));
        }
        self.files.push(input);
        Ok(self)
    }

    /// Adds a file from a path; the name defaults to the path's last segment.
    ///
    /// # Errors
    ///
    /// As [`CapsaBuilder::add_file`].
    pub fn add_file_from_path(
        self,
        path: impl AsRef<Path>,
        filename: Option<&str>,
        mimetype: Option<&str>,
    ) -> Result<Self> {
        self.add_file(FileInput::from_path(
            path.as_ref().to_path_buf(),
            filename,
            mimetype,
        ))
    }

    /// Adds a file from bytes.
    ///
    /// # Errors
    ///
    /// As [`CapsaBuilder::add_file`].
    pub fn add_file_from_bytes(
        self,
        data: Vec<u8>,
        filename: &str,
        mimetype: Option<&str>,
    ) -> Result<Self> {
        self.add_file(FileInput::from_bytes(data, filename, mimetype))
    }

    /// Adds several files from paths.
    ///
    /// # Errors
    ///
    /// As [`CapsaBuilder::add_file`]; files before the failing one stay added.
    pub fn add_files<I: IntoIterator<Item = PathBuf>>(mut self, paths: I) -> Result<Self> {
        for path in paths {
            self = self.add_file_from_path(path, None, None)?;
        }
        Ok(self)
    }

    /// Adds several files from inputs.
    ///
    /// # Errors
    ///
    /// As [`CapsaBuilder::add_file`]; files before the failing one stay added.
    pub fn add_files_from_inputs<I: IntoIterator<Item = FileInput>>(
        mut self,
        files: I,
    ) -> Result<Self> {
        for file in files {
            self = self.add_file(file)?;
        }
        Ok(self)
    }

    /// Adds a `text/plain` file from a string.
    ///
    /// # Errors
    ///
    /// As [`CapsaBuilder::add_file`].
    pub fn add_text_file(self, filename: &str, content: &str) -> Result<Self> {
        self.add_file(FileInput::from_bytes(
            content.as_bytes().to_vec(),
            filename,
            Some("text/plain"),
        ))
    }

    /// Adds an `application/json` file serialized from `data`.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` when `data` cannot be serialized; otherwise as
    /// [`CapsaBuilder::add_file`].
    pub fn add_json_file<T: Serialize>(self, filename: &str, data: &T) -> Result<Self> {
        let json = serde_json::to_vec(data).map_err(|error| {
            Error::validation(format!(
                "Cannot serialize JSON file \"{filename}\": {error}"
            ))
        })?;
        self.add_file(FileInput::from_bytes(
            json,
            filename,
            Some("application/json"),
        ))
    }

    /// Sets the subject.
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// Sets the body.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<String>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Sets one structured data field.
    #[must_use]
    pub fn with_structured_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.structured.insert(key.into(), value);
        self
    }

    /// Sets several structured data fields, overwriting any already set.
    #[must_use]
    pub fn with_structured(mut self, data: Map<String, Value>) -> Self {
        for (key, value) in data {
            self.structured.insert(key, value);
        }
        self
    }

    /// Sets the unencrypted metadata.
    #[must_use]
    pub fn with_metadata(mut self, metadata: CapsaMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    /// Sets the expiration, rounded down to the minute and kept as UTC.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` when the value does not resolve to a date.
    pub fn with_expiration(mut self, expires_at: impl Into<ExpiresAt>) -> Result<Self> {
        let expires_at = expires_at.into();
        let ms = expires_at.to_ms().ok_or_else(|| {
            Error::validation(format!(
                "Invalid expiration date: {expires_at}. {RFC3339_RULE}"
            ))
        })?;
        self.expires_at = Some(floor_to_minute(ms));
        Ok(self)
    }

    /// The recipients, in the order they were added.
    #[must_use]
    pub fn recipient_ids(&self) -> &[PartyId] {
        &self.recipients
    }

    /// How many files have been added.
    #[must_use]
    pub const fn file_count(&self) -> usize {
        self.files.len()
    }

    /// The subject, if set.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// The body, if set.
    #[must_use]
    pub fn body(&self) -> Option<&str> {
        self.body.as_deref()
    }

    /// The structured data fields.
    #[must_use]
    pub const fn structured(&self) -> &Map<String, Value> {
        &self.structured
    }

    /// The unencrypted metadata.
    #[must_use]
    pub const fn metadata(&self) -> &CapsaMetadata {
        &self.metadata
    }

    /// The expiration as the capsa will carry it (`YYYY-MM-DDTHH:mm:00.000Z`), if set.
    #[must_use]
    pub fn expires_at(&self) -> Option<String> {
        self.expires_at.map(format_iso_ms)
    }

    /// Builds the capsa: encrypts, wraps the master key to every party, signs.
    ///
    /// `party_keys` are the public key bundles of the creator, the recipient and its delegates;
    /// other parties in the list are ignored. Each build has its own master key, zeroized when
    /// the build ends, whatever its outcome; the built capsa carries it only wrapped.
    ///
    /// # Errors
    ///
    /// A build that could be refused for more than one reason is refused for the first in
    /// the builder's fixed validation order: `VALIDATION_ERROR` for a value twice in an entry's
    /// permissions or `actingFor`; `BUILD_FAILED` with `details.reason` for an empty file
    /// (`EMPTY_FILE`) or a media type that cannot be normalized (`INVALID_MIMETYPE`);
    /// `INVALID_PUBLIC_KEY` or `FINGERPRINT_MISMATCH` for a party's key bundle, with the party
    /// in `details`; `VALIDATION_ERROR` for a size out of range; `BUILD_FAILED` with reason
    /// `DUPLICATE_IV`. The other refusals keep their places: `NO_CONTENT` (a capsa with no file
    /// and no subject, body or structured data); `INVALID_PERMISSIONS` for permissions stated for
    /// the recipient that are not those of its role; `VALIDATION_ERROR` with a `details.reason`
    /// for the metadata limits; `FIELD_TOO_LARGE` with the reason `CAPSA_JSON_TOO_LARGE`;
    /// `INVALID_FILE_EXPIRATION` (with the reason `FILE_EXPIRATION_TOO_FAR` for one beyond
    /// `maxExpirationDays`); `BUILD_FAILED` with the reasons `NO_RECIPIENT`, the capsa
    /// expiration and the size limits; `RECIPIENT_KEY_NOT_FOUND` when the recipient has no
    /// registered key bundle; `INVALID_RESPONSE` for a party key record that states no
    /// fingerprint, and for a party named twice (with the id in `details.partyId`).
    pub fn build(&self, party_keys: &[PartyKey]) -> Result<BuiltCapsa> {
        // Dropped, and zeroized as it goes, at the end of this call on every path.
        let master_key = random::generate_master_key().map_err(primitive_failure)?;
        self.build_with(&master_key, party_keys)
    }

    // reason: one linear pipeline mirroring the other SDKs' build(), kept in order so each
    // check happens where they make it
    #[allow(clippy::too_many_lines)]
    fn build_with(&self, master_key: &MasterKey, party_keys: &[PartyKey]) -> Result<BuiltCapsa> {
        if self.recipients.is_empty() {
            return Err(build_failed(BuildReason::NoRecipient, NO_RECIPIENT_MESSAGE));
        }

        // Before anything else: the permissions stated for each recipient
        // have the content of its role: `read`, or none for a delegated recipient, or `delegate`
        // where it is given an `actingFor`. Order does not matter. An invalid set is refused
        // even on a self-send; a valid one is then ignored there (the creator's own entry
        // carries none). A value listed twice is a `VALIDATION_ERROR`, checked later.
        let (stated, acting_for) = self.recipient_config();
        if !has_duplicate(&stated) && !acting_for.as_deref().is_some_and(has_duplicate) {
            let acts = acting_for.as_deref().is_some_and(|list| !list.is_empty());
            let mut sorted: Vec<&str> = stated.iter().map(String::as_str).collect();
            sorted.sort_unstable();
            // On a self-send the only recipient is the creator, whose own entry is `[]`: the
            // set stated for it is checked against the recipient's row (`read`, never none,
            // which would be a delegated recipient the creator cannot be) and then ignored.
            let allowed = if acts {
                sorted == ["delegate"]
            } else if self.is_self_send() {
                sorted == ["read"]
            } else {
                sorted.is_empty() || sorted == ["read"]
            };
            if !allowed {
                return Err(Error::build_coded(
                    BuildErrorCode::InvalidPermissions,
                    None,
                    "Keychain permissions do not match the role of the entry.",
                ));
            }
        }
        // Without creator access when the creator is a recipient: its entry is the
        // recipient's, so it cannot be left out.
        if self.without_creator_access && self.recipients.contains(&self.creator_id) {
            return Err(Error::validation_with_reason(
                BuildReason::CreatorIsRecipient,
                "A capsa sent to its own creator cannot be built without creator access: the \
                 creator is a recipient.",
            ));
        }

        // A party appears once in the key service's answer. Records handed to the
        // builder directly, without the reader, are refused the same way, with the repeated id
        // in `details.partyId`; the builder never picks the first or the last record.
        if let Some((_, record)) = party_keys.iter().enumerate().find(|(index, record)| {
            party_keys
                .iter()
                .take(*index)
                .any(|earlier| earlier.id == record.id)
        }) {
            return Err(Error::State(
                StateError::new(
                    StateErrorCode::InvalidResponse,
                    "The server returned an unexpected party keys response body.",
                )
                .with_details(json!({ "partyId": record.id.as_str() })),
            ));
        }

        // No-content guard: a file, or a subject, body or structured data. An empty
        // text is omitted, so it does not count; structured data does, as on the server.
        // The code is `NO_CONTENT`, not a reason of `BUILD_FAILED`.
        let subject = non_empty(self.subject.as_deref());
        let body = non_empty(self.body.as_deref());
        if self.files.is_empty()
            && subject.is_none()
            && body.is_none()
            && self.structured.is_empty()
        {
            return Err(Error::build_coded(
                BuildErrorCode::NoContent,
                None,
                "This capsa has no content: it needs a file, a subject, a body or structured data.",
            ));
        }

        let capsa_expiry = self.expires_at.ok_or_else(|| {
            build_failed(
                BuildReason::ExpirationRequired,
                "Expiration is required. Call withExpiration() with the date this capsa should \
                 expire, based on how long the record needs to be retained.",
            )
        })?;
        let window = self.expiration_window(capsa_expiry);
        if window.is_past(capsa_expiry) {
            return Err(build_failed(
                BuildReason::ExpirationInPast,
                format!(
                    "Expiration {} is in the past. Set an expiration after the current time.",
                    window.capsa_expiry_iso
                ),
            ));
        }
        if window.is_too_far(capsa_expiry) {
            let days = js_number(window.max_days);
            return Err(build_failed(
                BuildReason::ExpirationTooFar,
                format!(
                    "Expiration {} is more than {days} days in the future. The latest allowed expiration is {days} days from now.",
                    window.capsa_expiry_iso
                ),
            ));
        }

        // The creator's own entry needs no record: a capsa sent to oneself can be built
        // without one.
        // Every recipient needs a record, checked in the order they were added.
        for recipient in &self.recipients {
            let recipient_key = party_keys.iter().find(|key| key.id == *recipient);
            if *recipient != self.creator_id
                && recipient_key.is_none_or(|key| key.public_key_bundle.as_json().is_null())
            {
                return Err(Error::recipient_key_not_found(recipient.as_str()));
            }
        }

        let plan = self.plan_keychain(party_keys);
        // A party key record always states a fingerprint. One that does not is not a record
        // the key service sends: the answer is refused, before any build check, and the
        // fingerprint the builder computes is never used in its place.
        if let Some(record) = plan
            .iter()
            .filter_map(|entry| entry.record)
            .find(|record| record.fingerprint.is_empty())
        {
            return Err(Error::State(
                StateError::new(
                    StateErrorCode::InvalidResponse,
                    "The server returned an unexpected party keys response body.",
                )
                .with_details(json!({ "partyId": record.id.as_str() })),
            ));
        }

        // No value twice in an entry's permissions or actingFor, before anything is
        // encrypted.
        let twice = |entry: &PlannedEntry<'_>| {
            has_duplicate(&entry.permissions)
                || entry.acting_for.as_deref().is_some_and(has_duplicate)
        };
        // The recipients' stated values are looked at as stated, whichever entries they end up on.
        let (stated_permissions, stated_acting_for) = self.recipient_config();
        if has_duplicate(&stated_permissions)
            || stated_acting_for.as_deref().is_some_and(has_duplicate)
            || plan.iter().any(twice)
        {
            return Err(Error::validation(validation_message::DUPLICATE_VALUE));
        }
        if plan.len() > ServerLimits::MAX_KEYCHAIN_KEYS {
            return Err(build_failed(
                BuildReason::TooManyKeychainEntries,
                format!(
                    "Keychain has {} entries (creator, recipients and delegates), exceeding the server limit of {}.",
                    plan.len(),
                    ServerLimits::MAX_KEYCHAIN_KEYS
                ),
            ));
        }

        // Each file in the order given: empty content, then the media type. (A file
        // name that cannot be sent, an empty one included, was refused when the file was
        // added.)
        let mut mimetypes: Vec<String> = Vec::with_capacity(self.files.len());
        for input in &self.files {
            let size = match &input.source {
                FileSource::Bytes(data) => u64::try_from(data.len()).unwrap_or(u64::MAX),
                FileSource::Path(path) => std::fs::metadata(path)
                    .map(|metadata| metadata.len())
                    .map_err(|error| {
                        build_failed(
                            BuildReason::FileReadFailed,
                            format!("Cannot read file \"{}\": {error}", path.display()),
                        )
                    })?,
            };
            if size == 0 {
                return Err(build_failed(
                    BuildReason::EmptyFile,
                    format!("File \"{}\" is empty", input.filename),
                ));
            }
            let stated = non_empty(input.mimetype.as_deref())
                .or_else(|| match &input.source {
                    FileSource::Path(path) => lookup_mime_type(&path.to_string_lossy()),
                    FileSource::Bytes(_) => None,
                })
                .unwrap_or("application/octet-stream");
            let mimetype = normalize_mime_type(stated).ok_or_else(|| {
                build_failed(
                    BuildReason::InvalidMimetype,
                    format!(
                        "MIME type of \"{}\" is not a valid media type (type/subtype, for example \"application/pdf\").",
                        input.filename
                    ),
                )
            })?;
            mimetypes.push(mimetype);
        }

        // The keys. The creator's private bundle was validated when it was given to
        // the client. Then the key service's record for the creator, if it returned one,
        // against the local fingerprint; then each other party's bundle in keychain order. Every entry, the
        // delegated recipient's included, is labelled with the fingerprint computed from the
        // bundle it was built for, never with one it was told; a stated fingerprint must be
        // the computed one.
        let check_record = |party_key: &PartyKey| -> Result<(RawPublic, String)> {
            let key_error = |error: &SuiteError| {
                Error::from_suite(error, json!({ "partyId": party_key.id.as_str() }))
            };
            let fetched = check_public_bundle(
                party_key.public_key_bundle.as_json(),
                Some(party_key.fingerprint.as_str()),
            )
            .map_err(|error| key_error(&error))?;
            if party_key.id != self.creator_id {
                return Ok(fetched);
            }
            // The creator's own entry is built from the keys this creator holds, never from
            // what the key service returned for it: a substituted bundle would otherwise
            // receive the master key under the creator's name. A record that is not the
            // creator's own bundle is refused, and nothing is encrypted.
            if fetched.1 != self.creator_key.fingerprint {
                return Err(key_error(&SuiteError::new(
                    SuiteCode::FingerprintMismatch,
                    "the bundle fetched for the creator is not the creator's own",
                )));
            }
            Ok((
                self.creator_key.public.clone(),
                self.creator_key.fingerprint.clone(),
            ))
        };
        let own_keys = || {
            (
                self.creator_key.public.clone(),
                self.creator_key.fingerprint.clone(),
            )
        };
        let mut checked: Vec<Option<(RawPublic, String)>> = plan.iter().map(|_| None).collect();
        for creator_pass in [true, false] {
            for (entry, slot) in plan.iter().zip(checked.iter_mut()) {
                if (entry.party == self.creator_id) == creator_pass {
                    *slot = Some(match entry.record {
                        Some(record) => check_record(record)?,
                        // No record for the creator: nothing to compare, and the entry is
                        // the creator's own all the same.
                        None => own_keys(),
                    });
                }
            }
        }
        let checked: Vec<(RawPublic, String)> = checked.into_iter().flatten().collect();

        let package_id = CapsaId::new(format!("capsa_{}", nanoid(22)?));
        let mut files: Vec<BuiltFile> = Vec::with_capacity(self.files.len());
        let mut total_size: u64 = 0;

        for (input, mimetype) in self.files.iter().zip(mimetypes) {
            let encrypted = self.encrypt_file(master_key, input)?;
            let sealed_name = self.seal_text(master_key, input.filename.as_bytes().to_vec())?;
            if sealed_name.encrypted_data.len() > ServerLimits::MAX_ENCRYPTED_FILENAME {
                return Err(Error::validation_with_reason(
                    BuildReason::FilenameTooLong,
                    format!(
                        "Encrypted filename for \"{}...\" ({} chars) exceeds server limit of {} chars. Use a shorter filename.",
                        js_prefix(&input.filename, 30),
                        sealed_name.encrypted_data.len(),
                        ServerLimits::MAX_ENCRYPTED_FILENAME
                    ),
                ));
            }

            let expires_at = match &input.expires_at {
                None => None,
                Some(value) => Some(self.file_expiration(input, value, &window)?),
            };

            let metadata = EncryptedFile {
                file_id: FileId::new(format!("file_{}.enc", nanoid(16)?)),
                encrypted_filename: sealed_name.encrypted_data,
                filename_iv: sealed_name.iv,
                filename_auth_tag: sealed_name.auth_tag,
                iv: encrypted.iv,
                auth_tag: encrypted.auth_tag,
                mimetype,
                size: u64::try_from(encrypted.data.len()).unwrap_or(u64::MAX),
                hash: encrypted.hash,
                hash_algorithm: "SHA-256".to_owned(),
                compressed: encrypted.compressed.then_some(true),
                compression_algorithm: encrypted
                    .compressed
                    .then(|| compression::ALGORITHM.to_owned()),
                original_size: encrypted.compressed.then_some(encrypted.original_size),
                expires_at,
                transform: non_empty(input.transform.as_deref()).map(str::to_owned),
            };
            total_size = total_size.saturating_add(metadata.size);
            files.push(BuiltFile {
                metadata,
                data: encrypted.data,
            });
        }

        if total_size > self.limits.max_total_size {
            return Err(build_failed(
                BuildReason::TotalSizeExceeded,
                format!(
                    "Total capsa size {total_size} bytes exceeds maximum of {}MB",
                    whole_mib(self.limits.max_total_size)
                ),
            ));
        }

        let key_commitment = key_commitment_of(master_key.as_bytes(), package_id.as_str())
            .ok_or_else(|| primitive_failure(PrimitiveError::EncryptionFailed))?;

        // An empty text value is omitted, never encrypted: the capsa then has none of the
        // field's three members.
        let sealed_subject = match subject {
            Some(text) => {
                let sealed = self.seal_text(master_key, text.as_bytes().to_vec())?;
                if sealed.encrypted_data.len() > ServerLimits::MAX_ENCRYPTED_SUBJECT {
                    return Err(Error::validation_with_reason(
                        BuildReason::SubjectTooLarge,
                        format!(
                            "Encrypted subject ({} chars) exceeds server limit of {} chars. Reduce subject length.",
                            sealed.encrypted_data.len(),
                            ServerLimits::MAX_ENCRYPTED_SUBJECT
                        ),
                    ));
                }
                Some(sealed)
            }
            None => None,
        };

        let sealed_body = match body {
            Some(text) => {
                let sealed = self.seal_text(master_key, text.as_bytes().to_vec())?;
                if sealed.encrypted_data.len() > ServerLimits::MAX_ENCRYPTED_BODY {
                    // The capsa JSON limit of 1 MiB trips first: the same code.
                    return Err(Error::build_coded(
                        BuildErrorCode::FieldTooLarge,
                        Some(BuildReason::CapsaJsonTooLarge),
                        format!(
                            "Encrypted body ({} chars) exceeds server limit of {} chars. Reduce body length.",
                            sealed.encrypted_data.len(),
                            ServerLimits::MAX_ENCRYPTED_BODY
                        ),
                    ));
                }
                Some(sealed)
            }
            None => None,
        };

        let sealed_structured = if self.structured.is_empty() {
            None
        } else {
            // A receiver refuses structured data nested deeper than 64, so the
            // builder does not make it.
            if structured_depth(&self.structured) > MAX_STRUCTURED_DEPTH {
                return Err(Error::validation_with_reason(
                    BuildReason::StructuredTooDeep,
                    format!("Structured data is nested deeper than {MAX_STRUCTURED_DEPTH} levels."),
                ));
            }
            let json = serde_json::to_vec(&self.structured).map_err(|error| {
                build_failed(
                    BuildReason::CapsaJsonTooLarge,
                    format!("Structured data cannot be serialized: {error}"),
                )
            })?;
            let sealed = self.seal_text(master_key, json)?;
            if sealed.encrypted_data.len() > ServerLimits::MAX_ENCRYPTED_STRUCTURED {
                // The capsa JSON limit of 1 MiB trips first: the same code.
                return Err(Error::build_coded(
                    BuildErrorCode::FieldTooLarge,
                    Some(BuildReason::CapsaJsonTooLarge),
                    format!(
                        "Encrypted structured data ({} chars) exceeds server limit of {} chars. Reduce structured data size.",
                        sealed.encrypted_data.len(),
                        ServerLimits::MAX_ENCRYPTED_STRUCTURED
                    ),
                ));
            }
            Some(sealed)
        };

        if !self.metadata.is_empty() {
            self.check_metadata()?;
        }

        // One keychain entry per planned party. Each entry with a key gets its own
        // encapsulation, with a fresh ephemeral key, and a wrap key bound to this capsa, the
        // party and its bundle.
        let failed = || primitive_failure(PrimitiveError::EncryptionFailed);
        let mut keychain: Vec<KeychainEntry> = Vec::with_capacity(plan.len());
        let mut signed_entries: Vec<CheckedEntry> = Vec::with_capacity(plan.len());
        for (entry, (keys, fingerprint)) in plan.iter().zip(checked) {
            let party = entry.party.clone();
            let iv = self.allocate_iv()?;
            let (encrypted_key, kem_ciphertext) = if entry.has_key {
                let (kem_ciphertext, shared_secret) = encapsulate(&keys).map_err(|error| {
                    Error::from_suite(&error, json!({ "partyId": party.as_str() }))
                })?;
                let binding = wrap_binding(package_id.as_str(), party.as_str(), &fingerprint)
                    .ok_or_else(failed)?;
                let wrap_key =
                    derive_wrap_key(shared_secret.as_bytes(), &binding).ok_or_else(failed)?;
                let wrapped =
                    wrap_master_key(wrap_key.as_bytes(), &iv, &binding, master_key.as_bytes())
                        .ok_or_else(failed)?;
                (Some(wrapped), Some(kem_ciphertext))
            } else {
                (None, None)
            };
            let salt = capsara_crypto::random::bytes(16).map_err(|_| failed())?;
            keychain.push(KeychainEntry {
                party: party.clone(),
                encrypted_key: encrypted_key
                    .as_deref()
                    .map(base64url_encode)
                    .unwrap_or_default(),
                kem_ciphertext: kem_ciphertext
                    .as_deref()
                    .map(base64url_encode)
                    .unwrap_or_default(),
                iv: base64url_encode(&iv),
                salt: base64url_encode(&salt),
                fingerprint: fingerprint.clone(),
                permissions: entry.permissions.clone(),
                acting_for: entry.acting_for.clone(),
            });
            signed_entries.push(CheckedEntry {
                party: party.as_str().to_owned(),
                fingerprint,
                permissions: entry.permissions.clone(),
                acting_for: entry
                    .acting_for
                    .iter()
                    .flatten()
                    .map(|principal| principal.as_str().to_owned())
                    .collect(),
                salt,
                iv: iv.to_vec(),
                encrypted_key,
                kem_ciphertext,
            });
        }

        let recipient_key_fingerprints = keychain
            .iter()
            .map(|entry| RecipientKeyFingerprint {
                party: entry.party.clone(),
                fingerprint: entry.fingerprint.clone(),
            })
            .collect();

        let mut capsa = CapsaUploadData {
            package_id,
            version: CAPSA_VERSION.to_owned(),
            suite: SUITE.to_owned(),
            key_commitment,
            keychain: Keychain {
                keys: keychain,
                digests: None,
            },
            signatures: Vec::new(),
            files: files.iter().map(|file| file.metadata.clone()).collect(),
            access_control: AccessControl {
                expires_at: Some(window.capsa_expiry_iso),
            },
            metadata: (!self.metadata.is_empty()).then(|| self.metadata.clone()),
            encrypted_subject: None,
            subject_iv: None,
            subject_auth_tag: None,
            encrypted_body: None,
            body_iv: None,
            body_auth_tag: None,
            encrypted_structured: None,
            structured_iv: None,
            structured_auth_tag: None,
        };
        if let Some(sealed) = sealed_subject {
            capsa.encrypted_subject = Some(sealed.encrypted_data);
            capsa.subject_iv = Some(sealed.iv);
            capsa.subject_auth_tag = Some(sealed.auth_tag);
        }
        if let Some(sealed) = sealed_body {
            capsa.encrypted_body = Some(sealed.encrypted_data);
            capsa.body_iv = Some(sealed.iv);
            capsa.body_auth_tag = Some(sealed.auth_tag);
        }
        if let Some(sealed) = sealed_structured {
            capsa.encrypted_structured = Some(sealed.encrypted_data);
            capsa.structured_iv = Some(sealed.iv);
            capsa.structured_auth_tag = Some(sealed.auth_tag);
        }

        // Sizes in range, with a checked sum.
        let in_range = |size: u64| (1..=MAX_SIZE).contains(&size);
        let sizes_ok = capsa
            .files
            .iter()
            .all(|file| in_range(file.size) && file.original_size.is_none_or(in_range));
        if !sizes_ok || checked_total(capsa.files.iter().map(|file| file.size)).is_none() {
            return Err(Error::validation(validation_message::SIZE));
        }

        // What is signed is computed from the capsa exactly as it will be uploaded.
        let unsigned = serde_json::to_value(&capsa).map_err(|error| {
            build_failed(
                BuildReason::CapsaJsonTooLarge,
                format!("Capsa metadata cannot be serialized: {error}"),
            )
        })?;

        // Every IV in the capsa is distinct, checked over the complete set before
        // signing. The server performs the same check and rejects duplicates.
        if has_duplicate(&all_ivs(&unsigned)) {
            return Err(build_failed(
                BuildReason::DuplicateIv,
                "Duplicate IV detected across capsa fields. This indicates a CSPRNG failure. Do not send this capsa.",
            ));
        }

        let creator = self.creator_id.as_str();
        let capsa_id = capsa.package_id.as_str();
        let entry_digests = signed_entries
            .iter()
            .map(|entry| entry_digest(capsa_id, creator, entry))
            .collect::<core::result::Result<Vec<String>, _>>()
            .map_err(|_| failed())?;
        let canonical = canonical_string(
            &unsigned,
            CanonicalContext {
                capsa_id,
                creator_party_id: creator,
                creator_fingerprint: &self.creator_key.fingerprint,
                entry_digests: &entry_digests,
            },
        )
        .map_err(|_| failed())?;
        // Both signatures, always both, with the creator's own signing keys.
        let signed =
            sign_canonical_string(&canonical, &self.creator_key.keys).ok_or_else(failed)?;
        capsa.signatures = signed
            .into_iter()
            .map(|(algorithm, signature)| CapsaSignature::new(algorithm.to_owned(), signature))
            .collect();

        let json_bytes = serde_json::to_vec(&capsa)
            .map_err(|error| {
                build_failed(
                    BuildReason::CapsaJsonTooLarge,
                    format!("Capsa metadata cannot be serialized: {error}"),
                )
            })?
            .len();
        if json_bytes > ServerLimits::MAX_JSON_FIELD {
            return Err(Error::build_coded(
                BuildErrorCode::FieldTooLarge,
                Some(BuildReason::CapsaJsonTooLarge),
                format!(
                    "Capsa metadata ({json_bytes} bytes) exceeds the server limit of {} bytes per JSON field. \
                     Reduce the body, structured data or metadata.",
                    ServerLimits::MAX_JSON_FIELD
                ),
            ));
        }

        Ok(BuiltCapsa {
            capsa,
            files,
            recipient_key_fingerprints,
        })
    }

    /// Whether the creator is the only recipient.
    fn is_self_send(&self) -> bool {
        self.recipients.len() == 1 && self.recipients.first() == Some(&self.creator_id)
    }

    /// The keychain entries this capsa will have: the creator, each recipient and each
    /// delegate of a recipient, in the order of `party_keys`. A delegate registered by several
    /// recipients has one entry acting for all of them, in the order the recipients were
    /// added. Every capsa has an entry for its creator: where `party_keys` holds no record for
    /// the creator, that entry comes first, before the entries built from the records.
    fn plan_keychain<'a>(&self, party_keys: &'a [PartyKey]) -> Vec<PlannedEntry<'a>> {
        let (principal_permissions, principal_acting_for) = self.recipient_config();
        // Whom a delegate may act for: the recipients other than the creator, or the creator
        // alone when it sends to itself. The creator's own delegates are not added when it is
        // one of several recipients.
        let principals: Vec<&PartyId> = if self.is_self_send() {
            vec![&self.creator_id]
        } else {
            self.recipients
                .iter()
                .filter(|party| **party != self.creator_id)
                .collect()
        };
        let mut plan = Vec::new();
        // Without creator access there is no entry for the creator, and the key service's
        // record for it, if any, is not used for the keychain.
        if !self.without_creator_access && !party_keys.iter().any(|key| key.id == self.creator_id) {
            plan.push(PlannedEntry {
                party: self.creator_id.clone(),
                record: None,
                permissions: Vec::new(),
                acting_for: None,
                has_key: true,
            });
        }
        for party_key in party_keys {
            let is_creator = party_key.id == self.creator_id;
            if is_creator && self.without_creator_access {
                continue;
            }
            let is_recipient = self.recipients.contains(&party_key.id);
            // Each recipient that registered this party as its delegate, named once, in the
            // order the recipients were added.
            let acting_for: Vec<PartyId> = match &party_key.is_delegate {
                Some(IsDelegate::ActingFor(list)) => principals
                    .iter()
                    .filter(|principal| ***principal != party_key.id && list.contains(**principal))
                    .map(|principal| (**principal).clone())
                    .collect(),
                _ => Vec::new(),
            };
            let party = party_key.id.clone();
            let record = Some(party_key);
            if is_creator {
                // The creator's own entry, or its delegate entry when it is a delegate of a
                // recipient.
                if acting_for.is_empty() {
                    plan.push(PlannedEntry {
                        party,
                        record,
                        permissions: Vec::new(),
                        acting_for: None,
                        has_key: true,
                    });
                } else {
                    plan.push(PlannedEntry {
                        party,
                        record,
                        permissions: vec!["delegate".to_owned()],
                        acting_for: Some(acting_for),
                        has_key: true,
                    });
                }
            } else if is_recipient {
                // A recipient with no permissions is a delegated recipient: its entry has no key.
                plan.push(PlannedEntry {
                    party,
                    record,
                    has_key: !principal_permissions.is_empty(),
                    permissions: principal_permissions.clone(),
                    acting_for: principal_acting_for.clone(),
                });
            } else if !acting_for.is_empty() {
                plan.push(PlannedEntry {
                    party,
                    record,
                    permissions: vec!["delegate".to_owned()],
                    acting_for: Some(acting_for),
                    has_key: true,
                });
            }
        }
        plan
    }

    /// The recipient's permissions and `actingFor`: always `read` and none, unless a test
    /// states otherwise.
    fn recipient_config(&self) -> (Vec<String>, Option<Vec<PartyId>>) {
        #[cfg(test)]
        if let Some(stated) = &self.test_hooks.recipient {
            return stated.clone();
        }
        let _ = self;
        (vec!["read".to_owned()], None)
    }

    /// A fresh 12-byte AES-GCM IV from the CSPRNG.
    fn allocate_iv(&self) -> Result<[u8; 12]> {
        #[cfg(test)]
        if let Some(allocate) = &self.test_hooks.allocate_iv {
            return Ok(allocate());
        }
        let _ = self;
        random::generate_iv().map_err(primitive_failure)
    }

    /// Seals text or a file name under the master key with an IV from the builder's allocator.
    fn seal_text(&self, master_key: &MasterKey, plaintext: Vec<u8>) -> Result<SealedText> {
        let iv = self.allocate_iv()?;
        let sealed = primitive_aead::seal_owned(master_key.as_bytes(), &iv, &[], plaintext)
            .map_err(|_| primitive_failure(PrimitiveError::EncryptionFailed))?;
        Ok(SealedText {
            encrypted_data: base64url_encode(&sealed.ciphertext),
            iv: base64url_encode(&iv),
            auth_tag: base64url_encode(&sealed.tag),
        })
    }

    /// Replaces the IV allocator (tests only; see [`TestHooks`]).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_iv_allocator(
        mut self,
        allocate: impl Fn() -> [u8; 12] + Send + Sync + 'static,
    ) -> Self {
        self.test_hooks.allocate_iv = Some(std::sync::Arc::new(allocate));
        self
    }

    /// Sets the recipient with stated permissions and `actingFor` (tests only; see
    /// [`TestHooks`]).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_recipient_config(
        mut self,
        party: PartyId,
        permissions: Vec<String>,
        acting_for: Option<Vec<PartyId>>,
    ) -> Self {
        self.recipients = vec![party];
        self.test_hooks.recipient = Some((permissions, acting_for));
        self
    }

    /// Pins "now" for the expiration checks, like Java's `setClock` and .NET's `Clock` (tests only).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn with_clock_ms(mut self, now_ms: i64) -> Self {
        self.fixed_now_ms = Some(now_ms);
        self
    }

    /// The expiration window: now, the allowed days and the capsa's own expiry.
    // reason: the other SDKs compute the bound as a plain multiply then add; a fused mul_add can
    // round differently in the last bit, and the bound must match them exactly
    #[allow(clippy::suboptimal_flops)]
    fn expiration_window(&self, capsa_expiry: i64) -> ExpirationWindow {
        let now = self.fixed_now_ms.unwrap_or_else(now_ms);
        let configured = self.limits.max_expiration_days;
        let max_days = if configured.is_finite() && configured > 0.0 {
            configured
        } else {
            FALLBACK_MAX_EXPIRATION_DAYS
        };
        ExpirationWindow {
            now,
            max_days,
            latest: ms_to_f64(now) + max_days * DAY_MS,
            capsa_expiry,
            capsa_expiry_iso: format_iso_ms(capsa_expiry),
        }
    }

    /// Normalizes and checks a file's expiration: parses, rounds to the minute, then past, too
    /// far, outlives the capsa, in that order.
    fn file_expiration(
        &self,
        input: &FileInput,
        value: &ExpiresAt,
        window: &ExpirationWindow,
    ) -> Result<String> {
        // add_file has already refused a malformed date with VALIDATION_ERROR (a format error is
        // never a build reason); this cannot be reached with a checked input
        let ms = value.to_ms().ok_or_else(|| {
            Error::validation(file_expiration_format_problem(&input.filename, value))
        })?;
        let ms = floor_to_minute(ms);
        let iso = format_iso_ms(ms);
        // INVALID_FILE_EXPIRATION means what it means on the server: a file expiry in the past or
        // later than the capsa's; the format is never this code
        if window.is_past(ms) {
            return Err(Error::build_coded(
                BuildErrorCode::InvalidFileExpiration,
                None,
                format!(
                    "Expiration for \"{}\" ({iso}) is in the past. Set an expiration after the current time.",
                    input.filename
                ),
            ));
        }
        if window.is_too_far(ms) {
            let days = js_number(window.max_days);
            return Err(Error::build_coded(
                BuildErrorCode::InvalidFileExpiration,
                Some(BuildReason::FileExpirationTooFar),
                format!(
                    "Expiration for \"{}\" ({iso}) is more than {days} days in the future. The latest allowed expiration is {days} days from now.",
                    input.filename
                ),
            ));
        }
        if ms > window.capsa_expiry {
            return Err(Error::build_coded(
                BuildErrorCode::InvalidFileExpiration,
                None,
                format!(
                    "Expiration for \"{}\" ({iso}) is after the capsa expires ({}). A file cannot outlive the capsa that carries it.",
                    input.filename, window.capsa_expiry_iso
                ),
            ));
        }
        let _ = self;
        Ok(iso)
    }

    /// Reads, optionally gzips, and seals one file under this build's master key.
    fn encrypt_file(&self, master_key: &MasterKey, input: &FileInput) -> Result<EncryptedBody> {
        let data = match &input.source {
            FileSource::Bytes(data) => data.clone(),
            FileSource::Path(path) => std::fs::read(path).map_err(|error| {
                build_failed(
                    BuildReason::FileReadFailed,
                    format!("Cannot read file \"{}\": {error}", path.display()),
                )
            })?,
        };
        if data.is_empty() {
            return Err(build_failed(
                BuildReason::EmptyFile,
                format!("File \"{}\" is empty", input.filename),
            ));
        }
        let original_size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let (to_encrypt, compressed) = if input.compress {
            let outcome = compression::compress_if_beneficial(data).map_err(primitive_failure)?;
            (outcome.data, outcome.compressed)
        } else {
            (data, false)
        };
        let iv = self.allocate_iv()?;
        let sealed = primitive_aead::seal_owned(master_key.as_bytes(), &iv, &[], to_encrypt)
            .map_err(|_| primitive_failure(PrimitiveError::EncryptionFailed))?;
        // SHA-256 of the encrypted blob exactly as uploaded: the ciphertext, without the tag.
        let hash = hash::sha256_hex(&sealed.ciphertext);
        Ok(EncryptedBody {
            data: sealed.ciphertext,
            iv: base64url_encode(&iv),
            auth_tag: base64url_encode(&sealed.tag),
            hash,
            compressed,
            original_size,
        })
    }

    /// The metadata limits, checked only when some metadata is set.
    fn check_metadata(&self) -> Result<()> {
        let metadata = &self.metadata;
        if let Some(label) = &metadata.label {
            let length = js_len(label);
            if length > ServerLimits::MAX_METADATA_LABEL {
                return Err(Error::validation_with_reason(
                    BuildReason::MetadataLabelTooLong,
                    format!(
                        "Metadata label ({length} chars) exceeds server limit of {} chars.",
                        ServerLimits::MAX_METADATA_LABEL
                    ),
                ));
            }
        }
        if let Some(tags) = &metadata.tags {
            if tags.len() > ServerLimits::MAX_METADATA_TAGS {
                return Err(Error::validation_with_reason(
                    BuildReason::TooManyTags,
                    format!(
                        "Metadata tags count ({}) exceeds server limit of {}.",
                        tags.len(),
                        ServerLimits::MAX_METADATA_TAGS
                    ),
                ));
            }
            for tag in tags {
                let length = js_len(tag);
                if length > ServerLimits::MAX_TAG_LENGTH {
                    return Err(Error::validation_with_reason(
                        BuildReason::TagTooLong,
                        format!(
                            "Metadata tag \"{}...\" ({length} chars) exceeds server limit of {} chars.",
                            js_prefix(tag, 20),
                            ServerLimits::MAX_TAG_LENGTH
                        ),
                    ));
                }
            }
        }
        if let Some(notes) = &metadata.notes {
            let length = js_len(notes);
            if length > ServerLimits::MAX_METADATA_NOTES {
                return Err(Error::validation_with_reason(
                    BuildReason::MetadataNotesTooLong,
                    format!(
                        "Metadata notes ({length} chars) exceeds server limit of {} chars.",
                        ServerLimits::MAX_METADATA_NOTES
                    ),
                ));
            }
        }
        if let Some(related) = &metadata.related_packages {
            if related.len() > ServerLimits::MAX_RELATED_PACKAGES {
                return Err(Error::validation_with_reason(
                    BuildReason::TooManyRelatedPackages,
                    format!(
                        "Related packages count ({}) exceeds server limit of {}.",
                        related.len(),
                        ServerLimits::MAX_RELATED_PACKAGES
                    ),
                ));
            }
            for reference in related {
                let length = js_len(reference);
                if length > ServerLimits::MAX_RELATED_PACKAGE_LENGTH {
                    return Err(Error::validation_with_reason(
                        BuildReason::RelatedPackageTooLong,
                        format!(
                            "Related package reference \"{}...\" ({length} chars) exceeds server limit of {} chars.",
                            js_prefix(reference, 20),
                            ServerLimits::MAX_RELATED_PACKAGE_LENGTH
                        ),
                    ));
                }
                // A related package is signed, so it must be a capsa ID.
                if !pattern::is_capsa_id(reference) {
                    return Err(Error::validation(format!(
                        "Related package reference \"{}\" is not a capsa ID.",
                        js_prefix(reference, 28)
                    )));
                }
            }
        }
        Ok(())
    }
}

/// The most arrays and objects that may be open at once in structured data: the
/// structured object itself is the first.
const MAX_STRUCTURED_DEPTH: usize = 64;

/// How many arrays and objects are open at the deepest point of the structured data, the
/// structured object itself counted. Counted without recursion, so no input can overflow the
/// stack.
fn structured_depth(structured: &Map<String, Value>) -> usize {
    let mut deepest = 1_usize;
    let mut pending: Vec<(&Value, usize)> = structured.values().map(|value| (value, 1)).collect();
    while let Some((value, open)) = pending.pop() {
        match value {
            Value::Array(items) => {
                let inside = open.saturating_add(1);
                deepest = deepest.max(inside);
                pending.extend(items.iter().map(|item| (item, inside)));
            }
            Value::Object(members) => {
                let inside = open.saturating_add(1);
                deepest = deepest.max(inside);
                pending.extend(members.values().map(|member| (member, inside)));
            }
            _ => {}
        }
    }
    deepest
}

/// `Some` for a non-empty string, like a JavaScript truthiness check on a string.
fn non_empty(text: Option<&str>) -> Option<&str> {
    text.filter(|value| !value.is_empty())
}

/// The server's rule for a file transform reference: `@partyId/id` (party and id of
/// `[A-Za-z0-9_-]`), otherwise an http(s) URL.
fn is_transform_reference(value: &str) -> bool {
    let Some(rest) = value.strip_prefix('@') else {
        return false;
    };
    let Some((party, id)) = rest.split_once('/') else {
        return false;
    };
    let allowed = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    allowed(party) && allowed(id)
}

fn is_transform_url(value: &str) -> bool {
    reqwest::Url::parse(value)
        .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
}

fn file_expiration_format_problem(filename: &str, value: &ExpiresAt) -> String {
    format!("Expiration for \"{filename}\" is not a valid date: {value}. {RFC3339_RULE}")
}

/// Why a file input's optional fields would be refused by the server, or `None`.
fn file_field_problem(input: &FileInput) -> Option<String> {
    if let Some(mimetype) = &input.mimetype {
        let length = js_len(mimetype);
        if length > ServerLimits::MAX_MIMETYPE_LENGTH {
            return Some(format!(
                "MIME type ({length} chars) exceeds server limit of {} chars.",
                ServerLimits::MAX_MIMETYPE_LENGTH
            ));
        }
    }
    if let Some(transform) = non_empty(input.transform.as_deref()) {
        let length = js_len(transform);
        if length > ServerLimits::MAX_TRANSFORM_LENGTH {
            return Some(format!(
                "Transform ({length} chars) exceeds server limit of {} chars.",
                ServerLimits::MAX_TRANSFORM_LENGTH
            ));
        }
        if !is_transform_reference(transform) && !is_transform_url(transform) {
            return Some(
                "Transform must be a valid URL (http/https) or a prefixed reference (@partyId/id)."
                    .to_owned(),
            );
        }
        // A transform is signed, so it is printable ASCII with no space.
        if !pattern::is_transform(transform) {
            return Some(
                "Transform must contain only printable ASCII characters and no spaces. Percent-encode any other character."
                    .to_owned(),
            );
        }
    }
    None
}

/// A media type in the form that is signed: the text before the first `;`,
/// without leading and trailing spaces and tabs, with `A` to `Z` in lowercase. `None` when the
/// result is not a `type/subtype` media type.
pub(crate) fn normalize_mime_type(mimetype: &str) -> Option<String> {
    let before_parameters = mimetype.split(';').next().unwrap_or(mimetype);
    let normalized = before_parameters
        .trim_matches([' ', '\t'])
        .to_ascii_lowercase();
    (normalized.len() <= ServerLimits::MAX_MIMETYPE_LENGTH && pattern::is_mimetype(&normalized))
        .then_some(normalized)
}

fn build_failed(reason: BuildReason, message: impl Into<String>) -> Error {
    Error::build_failed(reason, message)
}

// reason: a map_err adapter must take the error by value; the primitive carries no owned data
// worth borrowing
#[allow(clippy::needless_pass_by_value)]
fn primitive_failure(error: PrimitiveError) -> Error {
    Error::Build(BuildError::from_primitive(&error))
}

fn nanoid(size: usize) -> Result<String> {
    random::nanoid(size).map_err(primitive_failure)
}
