//! Verifies and decrypts a received capsa, and a downloaded file, in the fixed order every SDK
//! uses.
//!
//! The order is what makes each failure produce exactly one code, the same code every SDK and
//! the server give. Nothing is released when a step fails: not a field that decrypted before
//! another one failed, and not the master key.
//!
//! The capsa is read as parsed JSON until its signatures have verified, because the rules of
//! the specification are about what the JSON holds (a member of the wrong type, a missing
//! member, a size written with an exponent). Only a capsa that passed every step is turned
//! into the typed [`Capsa`] the application sees.

use core::fmt;
use std::io::Read as _;

use capsara_crypto::aead;
use capsara_crypto::encoding::{base64url_decode, base64url_decode_exact, hex_encode};
use capsara_crypto::hash::sha256;
use serde_json::{Map, Value, json};

use crate::crypto::keyring::PrivateKeyRing;
use crate::crypto::suite::bundle::{
    CreatorSigning, LoadedPrivateBundle, check_creator_signing_keys,
};
use crate::crypto::suite::digest::{CanonicalContext, canonical_string, entry_digest};
use crate::crypto::suite::json_text::{
    Refused, capsa_fault_code, parse_json_body, parse_json_text,
};
use crate::crypto::suite::shape::{
    CheckedEntry, NotThisFormat, TEXT_FIELDS, check_capsa_shape, check_signature_set, shape_rule,
    text_member,
};
use crate::crypto::suite::sign::verify_canonical_string;
use crate::crypto::suite::wrap::{
    decapsulate, derive_wrap_key, key_commitment_matches, unwrap_master_key, wrap_binding,
};
use crate::crypto::suite::{
    SuiteCode, SuiteError, SuiteResult, has_duplicate, len, pattern, validation_message,
};
use crate::error::{Error, Result, StateError, StateErrorCode};
use crate::ids::{CapsaId, PartyId};
use crate::secrets::MasterKey;
use crate::types::{AccessControl, Capsa, CapsaMetadata, CapsaSignature, EncryptedFile, Keychain};

/// Default of the receiver's own decompression limit: 1 GiB.
pub(crate) const DEFAULT_MAX_DECOMPRESSED_SIZE: u64 = 1_073_741_824;

/// Size figures of a decrypted capsa.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapsaStats {
    /// Sum of the signed sizes of the encrypted files.
    pub total_size: u64,
    /// Number of files.
    pub file_count: usize,
    /// When the capsa was last accessed, if the server said.
    pub last_accessed_at: Option<String>,
}

/// A capsa whose signatures were verified and whose content was opened with the caller's
/// private key bundle.
///
/// The master key stays inside, zeroized on drop and never printed; downloads use it through
/// the client's cache. [`DecryptedCapsa::clear_master_key`] drops it early.
#[derive(Clone)]
#[non_exhaustive]
pub struct DecryptedCapsa {
    /// The capsa id.
    pub id: CapsaId,
    /// The creator party.
    pub creator: PartyId,
    /// Fingerprint of the creator key bundle both signatures were verified against, computed
    /// from the capsa's `creatorSigningKeys`. Compare
    /// it with a fingerprint you obtained from the creator to know which key signed this
    /// capsa.
    pub creator_key_fingerprint: String,
    /// ISO 8601 creation time.
    pub created_at: String,
    /// ISO 8601 last update time.
    pub updated_at: String,
    /// Status as the server sent it.
    pub status: Option<String>,
    /// Capsa format version: `3.0.0`.
    pub version: String,
    /// Cryptographic suite: `CAPSARA-PQ1`.
    pub suite: String,
    /// The decrypted subject, when the capsa carries one.
    pub subject: Option<String>,
    /// The decrypted body, when the capsa carries one.
    pub body: Option<String>,
    /// The decrypted structured data, when the capsa carries some.
    pub structured: Option<Map<String, Value>>,
    /// The encrypted files; download them with the client.
    pub files: Vec<EncryptedFile>,
    /// Expiration.
    pub access_control: AccessControl,
    /// The keychain as received.
    pub keychain: Keychain,
    /// The creator's two signatures, both already verified.
    pub signatures: Vec<CapsaSignature>,
    /// Unencrypted metadata, when any.
    pub metadata: Option<CapsaMetadata>,
    /// Size figures.
    pub stats: CapsaStats,
    /// For a delegate: the recipients the server recorded this open for, as it stated them.
    /// Empty when it recorded none (a delegate of several recipients that did not say whom it
    /// acted for). `None` for a party that is not a delegate on the capsa.
    pub on_behalf_of: Option<Vec<PartyId>>,
    /// The capsa exactly as the server returned it.
    pub encrypted: Capsa,
    master_key: Option<MasterKey>,
}

impl DecryptedCapsa {
    /// Zeroizes and drops the master key held by this copy.
    pub fn clear_master_key(&mut self) {
        self.master_key = None;
    }

    /// The master key, until cleared.
    pub(crate) const fn master_key(&self) -> Option<&MasterKey> {
        self.master_key.as_ref()
    }
}

impl fmt::Debug for DecryptedCapsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedCapsa")
            .field("id", &self.id)
            .field("creator", &self.creator)
            .field("creator_key_fingerprint", &self.creator_key_fingerprint)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("status", &self.status)
            .field("version", &self.version)
            .field("suite", &self.suite)
            .field("subject", &self.subject)
            .field("body", &self.body)
            .field("structured", &self.structured)
            .field("files", &self.files)
            .field("access_control", &self.access_control)
            .field("keychain", &self.keychain)
            .field("signatures", &self.signatures)
            .field("metadata", &self.metadata)
            .field("stats", &self.stats)
            .field("on_behalf_of", &self.on_behalf_of)
            .field("encrypted", &self.encrypted)
            .field(
                "master_key",
                &self.master_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

fn fail<T>(code: SuiteCode, detail: &str) -> SuiteResult<T> {
    Err(SuiteError::new(code, detail))
}

/// Turns a suite failure into the SDK error with the same code and message, with the capsa
/// ID in `details`.
fn capsa_error(error: &SuiteError, capsa_id: &str) -> Error {
    Error::from_suite(error, json!({ "capsaId": capsa_id }))
}

/// A capsa that passed verification: it is what its creator signed for the requested ID.
struct Verified<'a> {
    capsa: &'a Map<String, Value>,
    creator_key_fingerprint: String,
    /// Every returned keychain entry, in array order, with its key material decoded.
    entries: Vec<CheckedEntry>,
}

/// The `keychain.digests` checks, then the canonical
/// string, every part of which is built from the capsa.
fn signed_string(
    capsa: &Value,
    object: &Map<String, Value>,
    requested_id: &str,
    entries: &[CheckedEntry],
    creator_key_fingerprint: &str,
    local_keychain: bool,
) -> SuiteResult<String> {
    let not_signed = |detail: &str| SuiteError::new(SuiteCode::SignatureVerificationFailed, detail);
    let creator = object
        .get("creator")
        .and_then(Value::as_str)
        .ok_or_else(|| not_signed("creator"))?;
    let computed = entries
        .iter()
        .map(|entry| entry_digest(requested_id, creator, entry))
        .collect::<core::result::Result<Vec<String>, _>>()
        .map_err(|error| not_signed(&error.0))?;
    let listed = object
        .get("keychain")
        .and_then(Value::as_object)
        .and_then(|keychain| keychain.get("digests"));
    let digests = if local_keychain {
        // A local capsa that holds its complete keychain: the digests are those of its
        // entries. It has no `digests` member; one that states it is refused, so neither the
        // stated digests nor the computed ones are silently ignored.
        if listed.is_some() {
            return Err(not_signed("a local capsa states keychain.digests"));
        }
        computed
    } else {
        // A capsa from the server: missing, not an array and empty are all refused. The
        // digests are never computed from `keychain.keys` for such a capsa, even when the
        // returned keychain happens to be complete.
        let items = listed
            .and_then(Value::as_array)
            .filter(|items| (1..=100).contains(&items.len()))
            .ok_or_else(|| not_signed("digests list"))?;
        let items = items
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|digest| pattern::is_hex64(digest))
                    .map(str::to_owned)
            })
            .collect::<Option<Vec<String>>>()
            .ok_or_else(|| not_signed("digest format"))?;
        if has_duplicate(&items) {
            return Err(not_signed("a digest is listed twice"));
        }
        if !computed.iter().all(|digest| items.contains(digest)) {
            return Err(not_signed("an entry digest is not in keychain.digests"));
        }
        items
    };
    canonical_string(
        capsa,
        CanonicalContext {
            capsa_id: requested_id,
            creator_party_id: creator,
            creator_fingerprint: creator_key_fingerprint,
            entry_digests: &digests,
        },
    )
    .map_err(|error| not_signed(&format!("a signed part cannot be built: {}", error.0)))
}

/// Verifies the capsa. No key material is touched here.
fn verify<'a>(
    received: &'a Value,
    requested_id: &str,
    local_keychain: bool,
) -> SuiteResult<Verified<'a>> {
    // The response is the capsa that was asked for.
    let Some(object) = received
        .as_object()
        .filter(|object| object.get("id").and_then(Value::as_str) == Some(requested_id))
    else {
        return fail(
            SuiteCode::SignatureVerificationFailed,
            "the capsa is not the one requested",
        );
    };
    // The eight format checks, with UNSUPPORTED_SUITE where the server answers 426.
    match shape_rule(object) {
        Ok(()) => {}
        Err(NotThisFormat::Malformed) => {
            return Err(SuiteError::shape("version or suite is not a string"));
        }
        Err(NotThisFormat::Old) => return fail(SuiteCode::UnsupportedSuite, "old"),
        Err(NotThisFormat::Unsupported) => return fail(SuiteCode::UnsupportedSuite, "unsupported"),
    }
    // A response that carries a member named `creatorKeyBundle` (the whole bundle, the
    // shape of an earlier revision) is refused whether or not `creatorSigningKeys` is also
    // present: creator keys are never read from that member.
    if object.contains_key("creatorKeyBundle") {
        return fail(
            SuiteCode::InvalidPublicKey,
            "the capsa carries a creatorKeyBundle member",
        );
    }
    // The member is present whatever its value: `null`, a string or any other value that is
    // not the object is refused below as invalid keys, never reported as missing ones.
    let Some(creator_signing_keys) = object.get("creatorSigningKeys") else {
        return fail(SuiteCode::SignatureKeyMissing, "no creatorSigningKeys");
    };
    // The four members, the two signing keys and the form of encryptionKeysHash. The
    // creator fingerprint is computed here from the signing keys and that hash; it is
    // compared with the creator's keychain entry and bound by the signatures.
    let CreatorSigning {
        keys: creator_keys,
        fingerprint: creator_key_fingerprint,
    } = check_creator_signing_keys(creator_signing_keys)?;
    // The signature set.
    let signatures = check_signature_set(object.get("signatures"))?;
    // The shape pass over the capsa and every entry, then the key material pass in array order.
    let entries = check_capsa_shape(received, false, "id")?;
    // Only if the creator's entry is among the returned entries. It runs after those passes, so
    // the entry it reads has been validated.
    let creator = object.get("creator").and_then(Value::as_str);
    let creator_entry_differs = entries.iter().any(|entry| {
        Some(entry.party.as_str()) == creator && entry.fingerprint != creator_key_fingerprint
    });
    if creator_entry_differs {
        return fail(
            SuiteCode::FingerprintMismatch,
            "the creator entry does not carry the computed creator fingerprint",
        );
    }
    // The canonical string.
    let canonical = signed_string(
        received,
        object,
        requested_id,
        &entries,
        &creator_key_fingerprint,
        local_keychain,
    )?;
    // Both signatures, always both, with the creator's two signing keys, over the string
    // whose creator fingerprint part is the fingerprint computed above.
    if !verify_canonical_string(&canonical, &creator_keys, &signatures) {
        return fail(
            SuiteCode::SignatureVerificationFailed,
            "the signatures do not verify",
        );
    }
    Ok(Verified {
        capsa: object,
        creator_key_fingerprint,
        entries,
    })
}

/// The caller's entry. With a party ID: the entry whose `party`
/// is the caller, else the first whose `actingFor` names it; a `party` match always wins.
/// Without one: the only entry.
fn find_caller_entry<'a>(
    entries: &'a [CheckedEntry],
    party_id: Option<&str>,
) -> SuiteResult<&'a CheckedEntry> {
    if let Some(party) = party_id.filter(|party| !party.is_empty()) {
        return entries
            .iter()
            .find(|entry| entry.party == party)
            .or_else(|| {
                entries
                    .iter()
                    .find(|entry| entry.acting_for.iter().any(|principal| principal == party))
            })
            .ok_or_else(|| SuiteError::new(SuiteCode::NotInKeychain, "no entry for the caller"));
    }
    match entries {
        [] => fail(SuiteCode::NotInKeychain, "the keychain has no entries"),
        [only] => Ok(only),
        _ => fail(
            SuiteCode::PrivateKeyNotAvailable,
            "several entries and no caller party ID",
        ),
    }
}

/// Opens one keychain entry with a key: decapsulate, derive the wrap key and
/// unwrap the master key. The binding is built from the entry's own party and fingerprint.
pub(crate) fn unwrap_entry(
    capsa_id: &str,
    entry: &CheckedEntry,
    bundle: &LoadedPrivateBundle,
) -> SuiteResult<MasterKey> {
    let (Some(encrypted_key), Some(kem_ciphertext)) = (
        entry.encrypted_key.as_deref(),
        entry.kem_ciphertext.as_deref(),
    ) else {
        return fail(SuiteCode::NoEncryptedKey, "the entry has no key");
    };
    let failed = |detail: &str| SuiteError::new(SuiteCode::KeyDecryptionFailed, detail);
    // The ephemeral point is validated before any secret is used.
    let shared_secret = decapsulate(bundle, kem_ciphertext)?;
    // The wrap key and the master key.
    let binding = wrap_binding(capsa_id, &entry.party, &entry.fingerprint)
        .ok_or_else(|| failed("the binding cannot be built"))?;
    let wrap_key = derive_wrap_key(shared_secret.as_bytes(), &binding)
        .ok_or_else(|| failed("the wrap key cannot be derived"))?;
    let master_key = unwrap_master_key(wrap_key.as_bytes(), &entry.iv, &binding, encrypted_key)
        .ok_or_else(|| failed("the wrapped key does not open"))?;
    MasterKey::from_slice(master_key.as_bytes()).ok_or_else(|| failed("master key length"))
}

/// One field under the master key: AES-256-GCM, a 12-byte IV, a 16-byte tag, no associated
/// data.
fn open_field(key: &MasterKey, data: &str, iv: &str, tag: &str) -> Option<Vec<u8>> {
    let data = base64url_decode(data)
        .ok()
        .filter(|bytes| !bytes.is_empty())?;
    let iv = base64url_decode_exact(iv, len::IV).ok()?;
    let tag = base64url_decode_exact(tag, len::TAG).ok()?;
    aead::open_owned(key.as_bytes(), &iv, &[], data, &tag).ok()
}

/// Decrypted text is UTF-8: bytes that are not are refused, never replaced with
/// U+FFFD, and a leading byte order mark is content.
fn strict_text(plain: Vec<u8>) -> SuiteResult<String> {
    String::from_utf8(plain).or_else(|_| {
        fail(
            SuiteCode::ContentDecryptionFailed,
            "decrypted text is not valid UTF-8",
        )
    })
}

/// Subject, body and structured data, decrypted.
type DecryptedContent = (Option<String>, Option<String>, Option<Map<String, Value>>);

/// Every text field that is present and every file's encrypted filename is
/// decrypted before anything is returned, so one bad tag yields nothing.
fn decrypt_content(capsa: &Map<String, Value>, key: &MasterKey) -> SuiteResult<DecryptedContent> {
    let closed = || {
        SuiteError::new(
            SuiteCode::ContentDecryptionFailed,
            "a field does not open under the master key",
        )
    };
    let mut texts: [Option<String>; 3] = [None, None, None];
    for (slot, [_, data, iv, tag]) in texts.iter_mut().zip(TEXT_FIELDS) {
        // A missing member and the empty string are both absent.
        let member = |name: &str| text_member(capsa, name).flatten();
        if let Some(data) = member(data) {
            let plain = open_field(
                key,
                data,
                member(iv).unwrap_or(""),
                member(tag).unwrap_or(""),
            )
            .ok_or_else(closed)?;
            *slot = Some(strict_text(plain)?);
        }
    }
    let files = capsa.get("files").and_then(Value::as_array);
    for file in files.into_iter().flatten() {
        let member = |name: &str| file.get(name).and_then(Value::as_str).unwrap_or("");
        let plain = open_field(
            key,
            member("encryptedFilename"),
            member("filenameIV"),
            member("filenameAuthTag"),
        )
        .ok_or_else(closed)?;
        strict_text(plain)?;
    }
    let [structured, subject, body] = texts;
    // Structured data is exactly one JSON object, under the strict rules for JSON text and
    // 3.4 in full: one well-formed value nested no deeper than 64, numbers in the binary64
    // range, no member name twice (serde's own `Value` would keep the last), no unpaired
    // surrogate escape, and nothing after the value but JSON whitespace. Any other JSON value,
    // like text that breaks a rule, is a malformed capsa, in every SDK alike, and one code.
    let structured = match structured {
        None => None,
        Some(text) => match parse_json_text(&text, &|_| SuiteCode::ValidationError) {
            Ok(Value::Object(map)) => Some(map),
            Ok(_) => {
                return fail(
                    SuiteCode::ContentDecryptionFailed,
                    "structured data is not a JSON object",
                );
            }
            Err(_) => {
                return fail(
                    SuiteCode::ContentDecryptionFailed,
                    "structured data is not JSON",
                );
            }
        },
    };
    Ok((subject, body, structured))
}

/// Opens a verified capsa: the caller's entry, the master key and the content, with the bundles
/// of a ring that was validated when they entered it.
fn open(
    verified: &Verified<'_>,
    requested_id: &str,
    ring: &PrivateKeyRing,
    party_id: Option<&str>,
) -> SuiteResult<(MasterKey, DecryptedContent)> {
    // The caller's entry.
    let entry = find_caller_entry(&verified.entries, party_id)?;
    // The entry must carry a key.
    if !entry.has_key() {
        return fail(SuiteCode::NoEncryptedKey, "the entry has no key");
    }
    // The current bundle, then earlier ones in the order they were added.
    let Some(bundle) = ring.select(&entry.fingerprint) else {
        return fail(
            SuiteCode::PrivateKeyNotAvailable,
            "no configured bundle has the entry fingerprint",
        );
    };
    // Decapsulate and unwrap the master key.
    let master_key = unwrap_entry(requested_id, entry, bundle)?;
    // No content is decrypted with a key that is not the committed one.
    let stated = verified
        .capsa
        .get("keyCommitment")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !key_commitment_matches(master_key.as_bytes(), requested_id, stated) {
        return fail(
            SuiteCode::KeyDecryptionFailed,
            "the master key is not the committed one",
        );
    }
    // Decrypt the content. On failure the master key is dropped here, and zeroized as it goes.
    let content = decrypt_content(verified.capsa, &master_key)?;
    Ok((master_key, content))
}

/// Which keychain rule applies to a capsa. The rule is the
/// caller's statement, never inferred from what the capsa leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeychainSource {
    /// A capsa from the server: `keychain.digests` must be present.
    Fetched,
    /// A capsa the caller states is local and holds its complete keychain, such as one just
    /// built: its entry digests are computed from `keychain.keys`, and it must not state
    /// `keychain.digests`. No public path states it: it is the entry point of the SDK's own
    /// tests.
    #[cfg(test)]
    Local,
}

impl KeychainSource {
    const fn is_local(self) -> bool {
        match self {
            Self::Fetched => false,
            #[cfg(test)]
            Self::Local => true,
        }
    }
}

fn missing_private_key() -> Error {
    Error::State(StateError::new(
        StateErrorCode::MissingPrivateKey,
        "Private key required. Call setPrivateKey() first.",
    ))
}

/// The typed capsa and the result the application sees, from a capsa that passed every step.
fn finish(
    received: &Value,
    creator_key_fingerprint: String,
    master_key: MasterKey,
    content: DecryptedContent,
) -> Result<DecryptedCapsa> {
    let capsa: Capsa = serde_json::from_value(received.clone())
        .map_err(|_| Error::State(StateError::invalid_response()))?;
    let (subject, body, structured) = content;
    // The signed total: the sum of the file sizes. The capsa's `totalSize` member is not
    // signed and is never read.
    let total_size = capsa
        .files
        .iter()
        .fold(0_u64, |sum, file| sum.saturating_add(file.size));
    Ok(DecryptedCapsa {
        id: capsa.id.clone(),
        creator: capsa.creator.clone(),
        creator_key_fingerprint,
        created_at: capsa.created_at.clone(),
        updated_at: capsa.updated_at.clone(),
        status: capsa.status.clone(),
        version: capsa.version.clone(),
        suite: capsa.suite.clone(),
        subject,
        body,
        structured,
        files: capsa.files.clone(),
        access_control: capsa.access_control.clone(),
        keychain: capsa.keychain.clone(),
        signatures: capsa.signatures.clone(),
        metadata: capsa.metadata.clone(),
        stats: CapsaStats {
            total_size,
            file_count: capsa.files.len(),
            last_accessed_at: None,
        },
        on_behalf_of: None,
        encrypted: capsa,
        master_key: Some(master_key),
    })
}

/// Verify, then decrypt, a capsa in response shape with the bundles of
/// `ring`. `requested_id` is the ID the caller asked for: there is no form that
/// accepts whatever ID the object states. `party_id` is the logged-in party; with `None` the
/// keychain must hold exactly one entry. Signature verification is never skipped.
///
/// # Errors
///
/// The code of the first step that fails, with `details.capsaId` (and, for
/// `PRIVATE_KEY_NOT_AVAILABLE`, `details.fingerprint` of the caller's entry);
/// `MISSING_PRIVATE_KEY` when the signatures verify and the ring has no current bundle.
pub(crate) fn decrypt_capsa(
    received: &Value,
    requested_id: &str,
    ring: &PrivateKeyRing,
    party_id: Option<&PartyId>,
    source: KeychainSource,
) -> Result<DecryptedCapsa> {
    let verified = verify(received, requested_id, source.is_local())
        .map_err(|error| capsa_error(&error, requested_id))?;
    if !ring.has_current() {
        return Err(missing_private_key());
    }
    let caller = party_id.map(PartyId::as_str);
    let (master_key, content) = open(&verified, requested_id, ring, caller).map_err(|error| {
        let mut details = Map::new();
        details.insert("capsaId".to_owned(), json!(requested_id));
        // No configured bundle has the caller's entry fingerprint: the error names it, so the
        // application can tell which key to supply.
        if error.code == SuiteCode::PrivateKeyNotAvailable {
            if let Ok(entry) = find_caller_entry(&verified.entries, caller) {
                details.insert("fingerprint".to_owned(), json!(entry.fingerprint));
            }
        }
        Error::from_suite(&error, Value::Object(details))
    })?;
    finish(
        received,
        verified.creator_key_fingerprint,
        master_key,
        content,
    )
}

/// The stateless form of [`decrypt_capsa`], which takes private bundle texts with the capsa
/// (the `decrypt-capsa` vector operation). Every supplied bundle is validated
/// after both signatures verify and before the caller's entry is looked up.
///
/// # Errors
///
/// As [`decrypt_capsa`], and `INVALID_PRIVATE_KEY` for a bundle that does not validate.
#[cfg(test)]
pub(crate) fn decrypt_capsa_stateless(
    received: &Value,
    requested_id: &str,
    private_bundle_texts: &[&str],
    party_id: Option<&str>,
    source: KeychainSource,
) -> core::result::Result<(DecryptedCapsa, Vec<u8>), SuiteError> {
    let verified = verify(received, requested_id, source.is_local())?;
    // Validate every supplied bundle.
    let mut ring = PrivateKeyRing::new();
    for (index, text) in private_bundle_texts.iter().enumerate() {
        if index == 0 {
            ring.set_current(text)?;
        } else {
            ring.add_previous(text)?;
        }
    }
    let (master_key, content) = open(&verified, requested_id, &ring, party_id)?;
    let master_key_bytes = master_key.as_bytes().to_vec();
    let decrypted = finish(
        received,
        verified.creator_key_fingerprint,
        master_key,
        content,
    )
    .map_err(|_| SuiteError::shape("the capsa is not in response shape"))?;
    Ok((decrypted, master_key_bytes))
}

/// Parses a capsa response from its bytes, as the format requires: valid UTF-8, no duplicate
/// member name and no unpaired surrogate, each refused with the code of the object that holds
/// it. `Ok(None)` when the body is not JSON at all; the caller reports that as an unexpected
/// response.
///
/// # Errors
///
/// The code of a JSON text fault, with `details.capsaId`.
pub(crate) fn parse_capsa_body(body: &[u8], capsa_id: &str) -> Result<Option<Value>> {
    match parse_json_body(body, &capsa_fault_code) {
        Ok(value) => Ok(Some(value)),
        Err(Refused::Fault(error)) => Err(capsa_error(&error, capsa_id)),
        // A capsa whose bytes are not valid UTF-8 is an invalid capsa, the code the server
        // gives the same fault in a capsa it receives.
        Err(Refused::NotUtf8) => Err(capsa_error(
            &SuiteError::with_message(
                SuiteCode::ValidationError,
                "the capsa is not valid UTF-8",
                validation_message::NOT_WELL_FORMED,
            ),
            capsa_id,
        )),
        Err(Refused::NotJson) => Ok(None),
    }
}

/// The members of a verified file entry that a download needs (they come from the
/// capsa, never from the download response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedFile {
    /// The signed size of the encrypted blob in bytes.
    pub(crate) size: u64,
    /// SHA-256 of the encrypted blob, lowercase hex.
    pub(crate) hash: String,
    pub(crate) iv: String,
    pub(crate) auth_tag: String,
    pub(crate) compressed: bool,
    /// The signed size of the content before compression; set when `compressed` is true.
    pub(crate) original_size: Option<u64>,
    pub(crate) encrypted_filename: String,
    pub(crate) filename_iv: String,
    pub(crate) filename_auth_tag: String,
}

impl From<&EncryptedFile> for VerifiedFile {
    fn from(file: &EncryptedFile) -> Self {
        Self {
            size: file.size,
            hash: file.hash.clone(),
            iv: file.iv.clone(),
            auth_tag: file.auth_tag.clone(),
            compressed: file.compressed == Some(true),
            original_size: file.original_size,
            encrypted_filename: file.encrypted_filename.clone(),
            filename_iv: file.filename_iv.clone(),
            filename_auth_tag: file.filename_auth_tag.clone(),
        }
    }
}

/// Checks and decrypts the complete downloaded bytes of one file. The
/// whole blob is hashed and matched against the signed hash before a byte is decrypted; a
/// compressed file is decompressed to exactly its signed `originalSize`, which must not be
/// above `max_decompressed_size`. Nothing is returned unless every step passes.
///
/// # Errors
///
/// `FILE_HASH_MISMATCH` when the bytes are not the signed ones; `DOWNLOAD_FAILED` when the
/// file does not open or does not decompress to its signed size. Both carry `details.capsaId`
/// and `details.fileId`.
pub(crate) fn decrypt_file_blob(
    master_key: &MasterKey,
    file: &VerifiedFile,
    blob: Vec<u8>,
    capsa_id: &str,
    file_id: &str,
    max_decompressed_size: u64,
) -> Result<Vec<u8>> {
    let failure = |code: SuiteCode, detail: &str| {
        Error::from_suite(
            &SuiteError::new(code, detail),
            json!({ "capsaId": capsa_id, "fileId": file_id }),
        )
    };
    // A blob of another length cannot be the signed one, so it is refused before it is
    // hashed.
    if u64::try_from(blob.len()).ok() != Some(file.size) {
        return Err(failure(
            SuiteCode::FileHashMismatch,
            "the blob does not have the signed size",
        ));
    }
    if hex_encode(&sha256(&blob)) != file.hash {
        return Err(failure(
            SuiteCode::FileHashMismatch,
            "the blob is not the signed one",
        ));
    }
    // Decrypt with the signed IV and tag.
    let iv = base64url_decode_exact(&file.iv, len::IV).ok();
    let tag = base64url_decode_exact(&file.auth_tag, len::TAG).ok();
    let plain = iv
        .zip(tag)
        .and_then(|(iv, tag)| aead::open_owned(master_key.as_bytes(), &iv, &[], blob, &tag).ok())
        .ok_or_else(|| {
            failure(
                SuiteCode::DownloadFailed,
                "the file does not open under the master key",
            )
        })?;
    if !file.compressed {
        return Ok(plain);
    }
    let Some(original_size) = file.original_size.filter(|size| *size >= 1) else {
        return Err(failure(
            SuiteCode::DownloadFailed,
            "a compressed file has no signed originalSize",
        ));
    };
    // The receiver's own maximum is checked against the signed size before anything is
    // decompressed.
    if original_size > max_decompressed_size {
        return Err(failure(
            SuiteCode::DownloadFailed,
            "the signed originalSize is above maxDecompressedSize",
        ));
    }
    // Decompression stops as soon as the output would pass the signed size: reading at most
    // one byte more than the signed size is how "would pass" is seen.
    let mut content = Vec::new();
    // Concatenated gzip members decode as one stream, as in the other SDKs; bytes after the
    // last member are not a member and are refused.
    let read = flate2::read::MultiGzDecoder::new(plain.as_slice())
        .take(original_size.saturating_add(1))
        .read_to_end(&mut content);
    if read.is_err() || u64::try_from(content.len()).ok() != Some(original_size) {
        return Err(failure(
            SuiteCode::DownloadFailed,
            "the decompressed output is not the signed originalSize",
        ));
    }
    Ok(content)
}

/// Decrypts a file name; the message names the failure for the `DOWNLOAD_FAILED` wrapper.
///
/// # Errors
///
/// A message when the name does not open or is not valid UTF-8.
pub(crate) fn decrypt_filename(
    encrypted_filename: &str,
    key: &MasterKey,
    iv: &str,
    auth_tag: &str,
) -> core::result::Result<String, String> {
    let plain = open_field(key, encrypted_filename, iv, auth_tag).ok_or_else(|| {
        "Failed to decrypt filename: authentication failed or corrupted ciphertext".to_owned()
    })?;
    String::from_utf8(plain)
        .map_err(|_| "Failed to decrypt filename: the name is not valid UTF-8".to_owned())
}
