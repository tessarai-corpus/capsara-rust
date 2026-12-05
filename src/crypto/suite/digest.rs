//! What is signed: the entry, file, text and related digests and
//! canonical string v3.
//!
//! No variable-length or variable-count value is joined into the string directly. Each file,
//! each text field, the related packages and each keychain entry is first reduced to one
//! SHA-256 digest over a length-prefixed encoding, and the string carries only those digests,
//! each under a label.

use capsara_crypto::encoding::{base64url_decode, base64url_decode_exact, hex_decode, hex_encode};
use capsara_crypto::hash::sha256;
use serde_json::{Map, Value};

use super::shape::{CheckedEntry, TEXT_FIELDS, checked_total, files_of, size_of, text_member};
use super::{CAPSA_VERSION, SUITE, len, pattern, push_lp16, push_u16};

/// A part of the canonical string cannot be built or does not match its format.
/// The text says which, for logs and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CanonicalError(pub(crate) String);

type Canonical<T> = Result<T, CanonicalError>;

fn need<T>(value: Option<T>, what: &str) -> Canonical<T> {
    value.ok_or_else(|| CanonicalError(what.to_owned()))
}

fn lp16(out: &mut Vec<u8>, bytes: &[u8], what: &str) -> Canonical<()> {
    need(push_lp16(out, bytes), what)
}

/// `LIST(items)`, the items in ascending order of their UTF-8 bytes, so the
/// order of the JSON array does not matter.
fn sorted_list(out: &mut Vec<u8>, items: &[String], what: &str) -> Canonical<()> {
    let mut sorted: Vec<&[u8]> = items.iter().map(String::as_bytes).collect();
    sorted.sort_unstable();
    need(push_u16(out, sorted.len()), what)?;
    for item in sorted {
        lp16(out, item, what)?;
    }
    Ok(())
}

/// The bytes that are hashed into an entry digest.
pub(crate) fn entry_digest_input(
    capsa_id: &str,
    creator_party_id: &str,
    entry: &CheckedEntry,
) -> Canonical<Vec<u8>> {
    let fingerprint = need(
        Some(entry.fingerprint.as_str())
            .filter(|text| pattern::is_hex64(text))
            .and_then(|text| hex_decode(text).ok()),
        "entry fingerprint",
    )?;
    if entry.salt.len() != len::SALT {
        return Err(CanonicalError("entry salt".to_owned()));
    }
    let mut out = Vec::with_capacity(256);
    lp16(&mut out, SUITE.as_bytes(), "suite")?;
    lp16(&mut out, capsa_id.as_bytes(), "capsa ID")?;
    lp16(&mut out, creator_party_id.as_bytes(), "creator party ID")?;
    lp16(&mut out, entry.party.as_bytes(), "entry party")?;
    lp16(&mut out, &fingerprint, "entry fingerprint")?;
    lp16(&mut out, &entry.salt, "entry salt")?;
    // The inner hash is over the decoded ciphertext; for an entry with no key it is the hash
    // of the empty string. There is no special marker.
    let kem_ciphertext = entry.kem_ciphertext.as_deref().unwrap_or_default();
    lp16(&mut out, &sha256(kem_ciphertext), "entry kemCiphertext")?;
    sorted_list(&mut out, &entry.permissions, "entry permissions")?;
    sorted_list(&mut out, &entry.acting_for, "entry actingFor")?;
    Ok(out)
}

/// The entry digest, 64 lowercase hex characters.
pub(crate) fn entry_digest(
    capsa_id: &str,
    creator_party_id: &str,
    entry: &CheckedEntry,
) -> Canonical<String> {
    Ok(hex_encode(&sha256(&entry_digest_input(
        capsa_id,
        creator_party_id,
        entry,
    )?)))
}

fn exact(object: &Map<String, Value>, member: &str, length: usize) -> Canonical<Vec<u8>> {
    need(
        object
            .get(member)
            .and_then(Value::as_str)
            .and_then(|text| base64url_decode_exact(text, length).ok()),
        member,
    )
}

fn non_empty(text: &str, what: &str) -> Canonical<Vec<u8>> {
    need(
        base64url_decode(text)
            .ok()
            .filter(|bytes| !bytes.is_empty()),
        what,
    )
}

/// An optional string member: absent is the empty string.
fn optional_string<'a>(object: &'a Map<String, Value>, member: &str) -> Canonical<&'a str> {
    object
        .get(member)
        .map_or(Ok(""), |value| need(value.as_str(), member))
}

/// `SHA256(encryptedFilenameBytes ‖ filenameAuthTagBytes)`.
pub(crate) fn filename_inner_hash(file: &Map<String, Value>) -> Canonical<Vec<u8>> {
    let name = need(
        file.get("encryptedFilename").and_then(Value::as_str),
        "encryptedFilename",
    )?;
    let mut joined = non_empty(name, "encryptedFilename")?;
    joined.extend_from_slice(&exact(file, "filenameAuthTag", len::TAG)?);
    Ok(sha256(&joined))
}

/// The bytes that are hashed into a file digest. Absent and default values
/// encode the same.
pub(crate) fn file_digest_input(file: &Value) -> Canonical<Vec<u8>> {
    let object = need(file.as_object(), "file entry is not an object")?;
    let file_id = need(object.get("fileId").and_then(Value::as_str), "fileId")?;
    let mimetype = need(object.get("mimetype").and_then(Value::as_str), "mimetype")?;
    let compressed = match object.get("compressed") {
        None => false,
        Some(value) => need(value.as_bool(), "compressed")?,
    };
    let hash = need(
        object
            .get("hash")
            .and_then(Value::as_str)
            .filter(|text| pattern::is_hex64(text))
            .and_then(|text| hex_decode(text).ok()),
        "file hash",
    )?;
    let size = need(object.get("size").and_then(size_of), "size")?;
    let original_size = match object.get("originalSize") {
        None => 0,
        Some(value) => need(size_of(value), "originalSize")?,
    };
    let mut out = Vec::with_capacity(256);
    lp16(&mut out, file_id.as_bytes(), "fileId")?;
    lp16(&mut out, &hash, "file hash")?;
    lp16(&mut out, &exact(object, "iv", len::IV)?, "file iv")?;
    lp16(
        &mut out,
        &exact(object, "filenameIV", len::IV)?,
        "filenameIV",
    )?;
    lp16(&mut out, &filename_inner_hash(object)?, "encryptedFilename")?;
    lp16(&mut out, &exact(object, "authTag", len::TAG)?, "authTag")?;
    // U64(size): 8 bytes, big-endian.
    out.extend_from_slice(&size.to_be_bytes());
    lp16(&mut out, mimetype.as_bytes(), "mimetype")?;
    // U8(compressedFlag): absent and false are both 0.
    out.push(u8::from(compressed));
    let algorithm = optional_string(object, "compressionAlgorithm")?;
    lp16(&mut out, algorithm.as_bytes(), "compressionAlgorithm")?;
    out.extend_from_slice(&original_size.to_be_bytes());
    lp16(
        &mut out,
        optional_string(object, "transform")?.as_bytes(),
        "transform",
    )?;
    Ok(out)
}

/// The file digest, 64 lowercase hex characters.
pub(crate) fn file_digest(file: &Value) -> Canonical<String> {
    Ok(hex_encode(&sha256(&file_digest_input(file)?)))
}

/// One present text field, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TextField {
    pub(crate) iv: Vec<u8>,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) tag: Vec<u8>,
}

impl TextField {
    /// Reads one text field of a capsa. `Ok(None)` when the field is absent: its
    /// `encrypted*`, IV and tag are all missing or empty. An error when the field cannot be
    /// signed or verified: present without its IV or its tag, absent with either, a member
    /// that is not a string, a value that does not decode, or a wrong length.
    pub(crate) fn read(capsa: &Map<String, Value>, names: [&str; 4]) -> Canonical<Option<Self>> {
        let [field, data, iv, tag] = names;
        let member =
            |name: &str| need(text_member(capsa, name), &format!("{name} is not a string"));
        match (member(data)?, member(iv)?, member(tag)?) {
            (None, None, None) => Ok(None),
            (None, _, _) => Err(CanonicalError(format!(
                "{field}: an IV or a tag without the field"
            ))),
            (Some(ciphertext), Some(iv), Some(tag)) => Ok(Some(Self {
                iv: need(base64url_decode_exact(iv, len::IV).ok(), "text IV")?,
                ciphertext: non_empty(ciphertext, "text ciphertext")?,
                tag: need(base64url_decode_exact(tag, len::TAG).ok(), "text tag")?,
            })),
            (Some(_), _, _) => Err(CanonicalError(format!(
                "{field}: present without its IV or its tag"
            ))),
        }
    }

    /// `SHA256(ciphertextBytes ‖ tagBytes)`.
    pub(crate) fn inner_hash(&self) -> Vec<u8> {
        sha256(&[self.ciphertext.as_slice(), self.tag.as_slice()].concat())
    }

    /// The bytes that are hashed into the text digest of `field`. The field name
    /// is inside the digest as well as in the label, so a digest cannot be moved between
    /// fields.
    pub(crate) fn digest_input(&self, field: &str) -> Canonical<Vec<u8>> {
        let mut out = Vec::with_capacity(64);
        lp16(&mut out, field.as_bytes(), "text field name")?;
        lp16(&mut out, &self.iv, "text IV")?;
        lp16(&mut out, &self.inner_hash(), "text ciphertext")?;
        Ok(out)
    }

    /// The text digest, 64 lowercase hex characters.
    pub(crate) fn digest(&self, field: &str) -> Canonical<String> {
        Ok(hex_encode(&sha256(&self.digest_input(field)?)))
    }
}

/// The bytes that are hashed into the related digest, the items in array order
/// (this list is not sorted: its order is the creator's).
pub(crate) fn related_digest_input(items: &[&str]) -> Canonical<Vec<u8>> {
    let mut out = Vec::new();
    need(push_u16(&mut out, items.len()), "relatedPackages")?;
    for item in items {
        lp16(&mut out, item.as_bytes(), "relatedPackages item")?;
    }
    Ok(out)
}

/// The related digest, 64 lowercase hex characters.
pub(crate) fn related_digest(items: &[&str]) -> Canonical<String> {
    Ok(hex_encode(&sha256(&related_digest_input(items)?)))
}

/// What the canonical string takes from outside the capsa.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CanonicalContext<'a> {
    pub(crate) capsa_id: &'a str,
    pub(crate) creator_party_id: &'a str,
    pub(crate) creator_fingerprint: &'a str,
    /// Entry digests in keychain order, without the `key:` prefix.
    pub(crate) entry_digests: &'a [String],
}

/// The parts of the canonical string of a capsa in upload or response shape.
/// Part 3 is the checked sum of every file's size; the capsa's `totalSize` member is never
/// read.
pub(crate) fn canonical_parts(
    capsa: &Value,
    context: CanonicalContext<'_>,
) -> Canonical<Vec<String>> {
    let object = need(capsa.as_object(), "capsa is not an object")?;
    let check = |ok: bool, what: &str| need(ok.then_some(()), what);
    check(pattern::is_capsa_id(context.capsa_id), "capsa ID")?;
    check(
        pattern::is_party_id(context.creator_party_id),
        "creator party ID",
    )?;
    check(
        pattern::is_hex64(context.creator_fingerprint),
        "creator fingerprint",
    )?;
    let commitment = need(
        object
            .get("keyCommitment")
            .and_then(Value::as_str)
            .filter(|text| pattern::is_hex64(text)),
        "keyCommitment",
    )?;
    let files = need(files_of(object), "files")?;
    let mut sizes = Vec::with_capacity(files.len());
    let mut file_parts = Vec::with_capacity(files.len());
    for file in files {
        file_parts.push(format!("file:{}", file_digest(file)?));
        sizes.push(need(file.get("size").and_then(size_of), "file size")?);
    }
    let total_size = need(checked_total(sizes), "total size")?;
    let mut parts: Vec<String> = vec![
        context.capsa_id.to_owned(),
        CAPSA_VERSION.to_owned(),
        total_size.to_string(),
        SUITE.to_owned(),
        context.creator_party_id.to_owned(),
        context.creator_fingerprint.to_owned(),
        format!("mk:{commitment}"),
    ];
    parts.append(&mut file_parts);
    for names in TEXT_FIELDS {
        if let Some(text) = TextField::read(object, names)? {
            let [field, ..] = names;
            parts.push(format!("{field}:{}", text.digest(field)?));
        }
    }
    if let Some(metadata) = object.get("metadata") {
        let metadata = need(metadata.as_object(), "metadata")?;
        if let Some(related) = metadata.get("relatedPackages") {
            let items = need(related.as_array(), "relatedPackages")?;
            let items = need(
                items
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<&str>>>(),
                "relatedPackages item",
            )?;
            // An absent array and an empty array both give no part.
            if !items.is_empty() {
                parts.push(format!("related:{}", related_digest(&items)?));
            }
        }
    }
    check(
        !context.entry_digests.is_empty(),
        "no keychain entry digests",
    )?;
    for digest in context.entry_digests {
        check(pattern::is_hex64(digest), "entry digest")?;
        parts.push(format!("key:{digest}"));
    }
    check(
        parts.iter().all(|part| !part.contains('|')),
        "a part contains the separator",
    )?;
    Ok(parts)
}

/// The canonical string, the parts joined with `|`.
pub(crate) fn canonical_string(capsa: &Value, context: CanonicalContext<'_>) -> Canonical<String> {
    Ok(canonical_parts(capsa, context)?.join("|"))
}

fn iv_of<'a>(value: &'a Value, member: &str) -> Option<&'a str> {
    value.get(member)?.as_str().filter(|iv| !iv.is_empty())
}

fn list_at<'a>(capsa: &'a Value, pointer: &str) -> &'a [Value] {
    capsa
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Every IV of a capsa as written: file IVs and filename IVs, the three text
/// IVs and the keychain entry IVs. A builder refuses a capsa in which two are equal.
pub(crate) fn all_ivs(capsa: &Value) -> Vec<&str> {
    let mut ivs = Vec::new();
    for file in list_at(capsa, "/files") {
        ivs.extend(iv_of(file, "iv"));
        ivs.extend(iv_of(file, "filenameIV"));
    }
    for member in ["structuredIV", "subjectIV", "bodyIV"] {
        ivs.extend(iv_of(capsa, member));
    }
    for entry in list_at(capsa, "/keychain/keys") {
        ivs.extend(iv_of(entry, "iv"));
    }
    ivs
}
