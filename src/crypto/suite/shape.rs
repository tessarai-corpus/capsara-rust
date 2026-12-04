//! What a capsa must look like before anything in it is used: the signature set, the two
//! validation passes, and the eight checks that tell this format from an older or another one.
//!
//! These rules read the capsa as parsed JSON, not as a typed model, because they are about
//! what the JSON holds: a member of the wrong type, a size written with an exponent, a
//! missing member. A typed model would have refused or repaired those before the rule ran.

use capsara_crypto::encoding::{base64url_decode, base64url_decode_exact};
use serde_json::{Map, Value};

use super::sign::SignaturePair;
use super::{
    ALG_ECDSA, ALG_ML_DSA, CAPSA_VERSION, SUITE, SuiteCode, SuiteError, SuiteResult, has_duplicate,
    len, pattern, validation_message,
};

/// The largest size and the largest total: 2^53 − 1.
pub(crate) const MAX_SIZE: u64 = 9_007_199_254_740_991;
/// The same bound as a binary64 value.
const MAX_SIZE_F64: f64 = 9_007_199_254_740_991.0;

// The caps on counts and sizes.
const MAX_FILES: usize = 500;
const MAX_KEYCHAIN_ENTRIES: usize = 100;
const MAX_PERMISSIONS: usize = 16;
const MAX_ACTING_FOR: usize = 100;
const MAX_RELATED_PACKAGES: usize = 50;
const MAX_ENCRYPTED_FILENAME_CHARS: usize = 2048;
const MAX_MIMETYPE_CHARS: usize = 255;
const MAX_ENCRYPTED_SUBJECT_CHARS: usize = 65_536;
const MAX_ENCRYPTED_TEXT_CHARS: usize = 1_048_576;

/// The text fields in canonical-string order, each with its three capsa members: the field
/// name, then `encrypted*`, `*IV` and `*AuthTag`.
pub(crate) const TEXT_FIELDS: [[&str; 4]; 3] = [
    [
        "structured",
        "encryptedStructured",
        "structuredIV",
        "structuredAuthTag",
    ],
    ["subject", "encryptedSubject", "subjectIV", "subjectAuthTag"],
    ["body", "encryptedBody", "bodyIV", "bodyAuthTag"],
];

/// The set rules (`INVALID_SIGNATURE_SET`), then the encodings
/// (`INVALID_SIGNATURE_ENCODING`). Both elements are checked as a set before either encoding
/// is looked at. A 96-byte ECDSA value is always read as raw `r ‖ s`, never as DER.
pub(crate) fn check_signature_set(signatures: Option<&Value>) -> SuiteResult<SignaturePair> {
    let bad_set = |detail: &str| SuiteError::new(SuiteCode::InvalidSignatureSet, detail);
    let [first, second] = signatures
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| bad_set("not an array"))?
    else {
        return Err(bad_set("not an array of two"));
    };
    let read = |element: &'_ Value, algorithm: &str| -> SuiteResult<String> {
        let object = element
            .as_object()
            .filter(|object| object.len() == 2)
            .ok_or_else(|| bad_set("element members"))?;
        let (Some(stated), Some(signature)) = (
            object.get("algorithm").and_then(Value::as_str),
            object.get("signature").and_then(Value::as_str),
        ) else {
            return Err(bad_set("element types"));
        };
        if stated != algorithm {
            return Err(bad_set("element algorithm"));
        }
        Ok(signature.to_owned())
    };
    let ml_dsa_text = read(first, ALG_ML_DSA)?;
    let ecdsa_text = read(second, ALG_ECDSA)?;
    let bad_encoding =
        |algorithm: &str| SuiteError::new(SuiteCode::InvalidSignatureEncoding, algorithm);
    Ok(SignaturePair {
        ml_dsa: base64url_decode_exact(&ml_dsa_text, len::ML_DSA_SIGNATURE)
            .map_err(|_| bad_encoding(ALG_ML_DSA))?,
        ecdsa: base64url_decode_exact(&ecdsa_text, len::ECDSA_SIGNATURE)
            .map_err(|_| bad_encoding(ALG_ECDSA))?,
    })
}

/// A keychain entry that passed both the shape and the key material passes, with its key
/// material decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckedEntry {
    pub(crate) party: String,
    /// 64 lowercase hex characters.
    pub(crate) fingerprint: String,
    pub(crate) permissions: Vec<String>,
    /// Absent and `[]` are the same list.
    pub(crate) acting_for: Vec<String>,
    pub(crate) salt: Vec<u8>,
    pub(crate) iv: Vec<u8>,
    /// `None` when the entry has no key (the delegated recipient's entry).
    pub(crate) encrypted_key: Option<Vec<u8>>,
    /// `None` when the entry has no key.
    pub(crate) kem_ciphertext: Option<Vec<u8>>,
}

impl CheckedEntry {
    /// Whether the entry carries a key.
    pub(crate) const fn has_key(&self) -> bool {
        self.encrypted_key.is_some() && self.kem_ciphertext.is_some()
    }
}

fn string_list(value: &Value, cap: usize, matches: fn(&str) -> bool) -> Option<Vec<String>> {
    let items = value.as_array().filter(|items| items.len() <= cap)?;
    items
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|text| matches(text))
                .map(str::to_owned)
        })
        .collect()
}

fn decode_exact(value: Option<&Value>, length: usize) -> Option<Vec<u8>> {
    base64url_decode_exact(value?.as_str()?, length).ok()
}

/// Canonical base64url of at least one byte.
fn decode_non_empty(text: &str) -> Option<Vec<u8>> {
    base64url_decode(text)
        .ok()
        .filter(|bytes| !bytes.is_empty())
}

/// The shape pass for one entry. The key material is left for the key material pass.
fn entry_shape(entry: &Value) -> SuiteResult<(CheckedEntry, &Map<String, Value>)> {
    let object = entry
        .as_object()
        .ok_or_else(|| SuiteError::shape("a keychain entry is not an object"))?;
    let party = object
        .get("party")
        .and_then(Value::as_str)
        .filter(|party| pattern::is_party_id(party))
        .ok_or_else(|| SuiteError::shape("a keychain entry has a malformed party"))?;
    let fingerprint = object
        .get("fingerprint")
        .and_then(Value::as_str)
        .filter(|fingerprint| pattern::is_hex64(fingerprint))
        .ok_or_else(|| SuiteError::shape("a keychain entry has a malformed fingerprint"))?;
    let permissions = object
        .get("permissions")
        .and_then(|list| string_list(list, MAX_PERMISSIONS, pattern::is_permission))
        .ok_or_else(|| SuiteError::shape("a keychain entry has malformed permissions"))?;
    let acting_for = match object.get("actingFor") {
        None => Vec::new(),
        Some(list) => string_list(list, MAX_ACTING_FOR, pattern::is_party_id)
            .ok_or_else(|| SuiteError::shape("a keychain entry has a malformed actingFor"))?,
    };
    if has_duplicate(&permissions) || has_duplicate(&acting_for) {
        return Err(SuiteError::with_message(
            SuiteCode::ValidationError,
            "duplicate value in permissions or actingFor",
            validation_message::DUPLICATE_VALUE,
        ));
    }
    let salt = decode_exact(object.get("salt"), len::SALT).ok_or_else(|| {
        SuiteError::with_message(SuiteCode::ValidationError, "salt", validation_message::SALT)
    })?;
    // Present and strings; their content is the key material pass's business.
    for member in ["iv", "encryptedKey", "kemCiphertext"] {
        if !object.get(member).is_some_and(Value::is_string) {
            return Err(SuiteError::shape(
                "a keychain entry has no iv, encryptedKey or kemCiphertext string",
            ));
        }
    }
    let checked = CheckedEntry {
        party: party.to_owned(),
        fingerprint: fingerprint.to_owned(),
        permissions,
        acting_for,
        salt,
        iv: Vec::new(),
        encrypted_key: None,
        kem_ciphertext: None,
    };
    Ok((checked, object))
}

/// `""` is no key; anything else decodes strictly to exactly `length` bytes.
// reason: three outcomes, each handled by the caller: not a string or badly encoded (`None`),
// no key (`Some(None)`), a key (`Some(Some(_))`)
#[allow(clippy::option_option)]
fn empty_or_exact(
    object: &Map<String, Value>,
    member: &str,
    length: usize,
) -> Option<Option<Vec<u8>>> {
    let text = object.get(member)?.as_str()?;
    if text.is_empty() {
        Some(None)
    } else {
        base64url_decode_exact(text, length).ok().map(Some)
    }
}

/// The key material pass for one entry that passed the shape pass: `iv`, `encryptedKey`,
/// `kemCiphertext`, then both-or-neither, in that order.
fn entry_key_material(
    mut checked: CheckedEntry,
    object: &Map<String, Value>,
) -> SuiteResult<CheckedEntry> {
    checked.iv = decode_exact(object.get("iv"), len::IV)
        .ok_or_else(|| SuiteError::new(SuiteCode::InvalidEncryptedKey, "iv"))?;
    checked.encrypted_key = empty_or_exact(object, "encryptedKey", len::ENCRYPTED_KEY)
        .ok_or_else(|| SuiteError::new(SuiteCode::InvalidEncryptedKey, "encryptedKey"))?;
    checked.kem_ciphertext = empty_or_exact(object, "kemCiphertext", len::KEM_CIPHERTEXT)
        .ok_or_else(|| SuiteError::new(SuiteCode::InvalidKemCiphertext, "kemCiphertext"))?;
    if checked.encrypted_key.is_some() != checked.kem_ciphertext.is_some() {
        return Err(SuiteError::new(
            SuiteCode::InvalidKeychain,
            "one of encryptedKey and kemCiphertext is empty",
        ));
    }
    Ok(checked)
}

/// The shape pass over the keychain (`VALIDATION_ERROR`), then key material pass in array order:
/// `iv` and `encryptedKey` (`INVALID_ENCRYPTED_KEY`), `kemCiphertext`
/// (`INVALID_KEM_CIPHERTEXT`), both empty or both present (`INVALID_KEYCHAIN`). No curve point
/// is validated here.
pub(crate) fn check_keychain(
    keychain: Option<&Value>,
    require_entry: bool,
) -> SuiteResult<Vec<CheckedEntry>> {
    // Shape pass.
    let keys = keychain
        .and_then(Value::as_object)
        .ok_or_else(|| SuiteError::shape("keychain is not an object"))?
        .get("keys")
        .and_then(Value::as_array)
        .filter(|keys| keys.len() <= MAX_KEYCHAIN_ENTRIES)
        .ok_or_else(|| SuiteError::shape("keychain.keys is not an array of at most 100"))?;
    if require_entry && keys.is_empty() {
        return Err(SuiteError::shape("keychain.keys is empty"));
    }
    let mut shapes: Vec<(CheckedEntry, &Map<String, Value>)> = Vec::with_capacity(keys.len());
    for entry in keys {
        let shape = entry_shape(entry)?;
        if shapes.iter().any(|(known, _)| known.party == shape.0.party) {
            return Err(SuiteError::with_message(
                SuiteCode::ValidationError,
                "a party appears twice in the keychain",
                validation_message::PARTY_TWICE,
            ));
        }
        shapes.push(shape);
    }
    // Key material pass.
    shapes
        .into_iter()
        .map(|(checked, object)| entry_key_material(checked, object))
        .collect()
}

/// One size, an integer from 1 to 2^53 − 1, judged by the value an IEEE 754
/// binary64 parser gives the JSON number: `1000`, `1000.0` and `1e3` are the same size,
/// `1000.5` is refused, and a JSON string is not a number. An integer the JSON library holds
/// exactly is in range under both readings or under neither, so it is taken as it is.
pub(crate) fn size_of(value: &Value) -> Option<u64> {
    let size = match value.as_u64() {
        Some(integer) => integer,
        None => whole_number(value.as_f64()?)?,
    };
    (1..=MAX_SIZE).contains(&size).then_some(size)
}

/// A binary64 that is a whole number from 1 to 2^53 − 1, as the integer it is.
// reason: the value has just been checked to be a non-negative whole number that every u64
// holds exactly, so the conversion neither truncates nor loses a sign
// reason (float_cmp): a binary64 is a whole number exactly when truncation leaves it unchanged;
// the comparison is exact by intent
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::float_cmp
)]
fn whole_number(value: f64) -> Option<u64> {
    (value.trunc() == value && (1.0..=MAX_SIZE_F64).contains(&value)).then_some(value as u64)
}

/// The `files` array of a capsa; absent is the empty list. `None` if the member is present
/// and is not an array.
pub(crate) fn files_of(capsa: &Map<String, Value>) -> Option<&[Value]> {
    capsa
        .get("files")
        .map_or(Some(&[][..]), |value| value.as_array().map(Vec::as_slice))
}

/// The checked sum of sizes. `None` if the sum passes 2^53 − 1.
pub(crate) fn checked_total(sizes: impl IntoIterator<Item = u64>) -> Option<u64> {
    let mut total: u64 = 0;
    for size in sizes {
        total = total.checked_add(size).filter(|sum| *sum <= MAX_SIZE)?;
    }
    Some(total)
}

fn size_error(detail: &str) -> SuiteError {
    SuiteError::with_message(SuiteCode::ValidationError, detail, validation_message::SIZE)
}

/// The shape pass for one file entry. Returns its size.
fn file_shape(file: &Value) -> SuiteResult<u64> {
    let object = file
        .as_object()
        .ok_or_else(|| SuiteError::shape("a file entry is not an object"))?;
    let text = |member: &str| object.get(member).and_then(Value::as_str);
    let size = object
        .get("size")
        .and_then(size_of)
        .ok_or_else(|| size_error("file size"))?;
    let original_size = object.get("originalSize");
    if original_size.is_some_and(|value| size_of(value).is_none()) {
        return Err(size_error("file originalSize"));
    }
    if !text("fileId").is_some_and(pattern::is_file_id) {
        return Err(SuiteError::shape("a file has a malformed fileId"));
    }
    if !text("mimetype").is_some_and(|m| m.len() <= MAX_MIMETYPE_CHARS && pattern::is_mimetype(m)) {
        return Err(SuiteError::shape("a file has a malformed mimetype"));
    }
    let algorithm = object.get("compressionAlgorithm");
    if algorithm.is_some_and(|value| value.as_str() != Some("gzip")) {
        return Err(SuiteError::shape(
            "a file has an unknown compressionAlgorithm",
        ));
    }
    if object
        .get("transform")
        .is_some_and(|value| !value.as_str().is_some_and(pattern::is_transform))
    {
        return Err(SuiteError::shape("a file has a malformed transform"));
    }
    // `compressed`, if present, is a boolean; a compressed file has both `compressionAlgorithm`
    // and `originalSize`, and a file that is not compressed has neither.
    let compressed = match object.get("compressed") {
        None => false,
        Some(value) => value.as_bool().ok_or_else(|| {
            SuiteError::shape("a file has a compressed member that is not a boolean")
        })?,
    };
    if compressed && (algorithm.is_none() || original_size.is_none()) {
        return Err(SuiteError::shape(
            "a compressed file has no compressionAlgorithm or originalSize",
        ));
    }
    if !compressed && (algorithm.is_some() || original_size.is_some()) {
        return Err(SuiteError::shape(
            "a file that is not compressed has compression members",
        ));
    }
    for (member, length) in [
        ("iv", len::IV),
        ("filenameIV", len::IV),
        ("authTag", len::TAG),
        ("filenameAuthTag", len::TAG),
    ] {
        if decode_exact(object.get(member), length).is_none() {
            return Err(SuiteError::shape(&format!(
                "a file has a malformed {member}"
            )));
        }
    }
    if !text("hash").is_some_and(pattern::is_hex64) {
        return Err(SuiteError::shape("a file has a malformed hash"));
    }
    let filename_ok = text("encryptedFilename").is_some_and(|name| {
        name.len() <= MAX_ENCRYPTED_FILENAME_CHARS && decode_non_empty(name).is_some()
    });
    if !filename_ok {
        return Err(SuiteError::shape(
            "a file has a malformed encryptedFilename",
        ));
    }
    Ok(size)
}

/// One `encrypted*`, `*IV` or `*AuthTag` member. Missing or the empty string is
/// absent (`Some(None)`); a non-empty string is present; any other JSON type is `None`.
// reason: three outcomes, each handled by the caller: another JSON type (`None`), absent
// (`Some(None)`), present (`Some(Some(_))`)
#[allow(clippy::option_option)]
pub(crate) fn text_member<'a>(
    capsa: &'a Map<String, Value>,
    member: &str,
) -> Option<Option<&'a str>> {
    capsa.get(member).map_or(Some(None), |value| {
        value
            .as_str()
            .map(|text| Some(text).filter(|t| !t.is_empty()))
    })
}

/// The shape pass for the three text fields: each member is a string or is missing, and each
/// that is present has its format and is within its cap. A field whose IV or tag is absent
/// passes here and fails where the canonical string is built.
fn text_shape(capsa: &Map<String, Value>) -> SuiteResult<()> {
    for [field, data, iv, tag] in TEXT_FIELDS {
        let cap = if field == "subject" {
            MAX_ENCRYPTED_SUBJECT_CHARS
        } else {
            MAX_ENCRYPTED_TEXT_CHARS
        };
        let member = |name: &str| {
            text_member(capsa, name)
                .ok_or_else(|| SuiteError::shape(&format!("{name} is not a string")))
        };
        if member(data)?.is_some_and(|text| text.len() > cap || decode_non_empty(text).is_none()) {
            return Err(SuiteError::shape(&format!("{data} is malformed")));
        }
        if member(iv)?.is_some_and(|text| base64url_decode_exact(text, len::IV).is_err()) {
            return Err(SuiteError::shape(&format!("{iv} is malformed")));
        }
        if member(tag)?.is_some_and(|text| base64url_decode_exact(text, len::TAG).is_err()) {
            return Err(SuiteError::shape(&format!("{tag} is malformed")));
        }
    }
    Ok(())
}

/// The shape and key material checks for a whole capsa: the capsa's own shape and
/// every keychain entry, then the key material of the entries. `id_member` is `id` for a
/// response and `packageId` for an upload body.
pub(crate) fn check_capsa_shape(
    capsa: &Value,
    require_entry: bool,
    id_member: &str,
) -> SuiteResult<Vec<CheckedEntry>> {
    let object = capsa
        .as_object()
        .ok_or_else(|| SuiteError::shape("the capsa is not an object"))?;
    if !object
        .get("keyCommitment")
        .and_then(Value::as_str)
        .is_some_and(pattern::is_hex64)
    {
        return Err(SuiteError::with_message(
            SuiteCode::ValidationError,
            "keyCommitment",
            validation_message::KEY_COMMITMENT,
        ));
    }
    if !object
        .get(id_member)
        .and_then(Value::as_str)
        .is_some_and(pattern::is_capsa_id)
    {
        return Err(SuiteError::shape("the capsa ID is malformed"));
    }
    if object
        .get("creator")
        .is_some_and(|creator| !creator.as_str().is_some_and(pattern::is_party_id))
    {
        return Err(SuiteError::shape("the creator party ID is malformed"));
    }
    let files = files_of(object)
        .filter(|files| files.len() <= MAX_FILES)
        .ok_or_else(|| SuiteError::shape("files is not an array of at most 500"))?;
    let sizes = files
        .iter()
        .map(file_shape)
        .collect::<SuiteResult<Vec<u64>>>()?;
    if checked_total(sizes).is_none() {
        return Err(size_error("total size"));
    }
    text_shape(object)?;
    if let Some(related) = object
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|metadata| metadata.get("relatedPackages"))
    {
        if string_list(related, MAX_RELATED_PACKAGES, pattern::is_capsa_id).is_none() {
            return Err(SuiteError::shape("metadata.relatedPackages is malformed"));
        }
    }
    check_keychain(object.get("keychain"), require_entry)
}

/// What the eight format checks make of a capsa that is not this format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotThisFormat {
    /// Older than version 3, or carrying an old-shape marker: what the server answers with
    /// `426`. A receiver gives `UNSUPPORTED_SUITE`.
    Old,
    /// A `version` or `suite` that is not a JSON string: `VALIDATION_ERROR`.
    Malformed,
    /// Not old, but not this version or suite: `UNSUPPORTED_SUITE`.
    Unsupported,
}

/// The eight checks, in order; the first that applies decides. `Ok` means the
/// capsa is version 3.0.0 of this suite.
pub(crate) fn shape_rule(capsa: &Map<String, Value>) -> Result<(), NotThisFormat> {
    // 1. The legacy `signature` member is present.
    if capsa.contains_key("signature") {
        return Err(NotThisFormat::Old);
    }
    // 2. `version` is missing.
    let Some(version) = capsa.get("version") else {
        return Err(NotThisFormat::Old);
    };
    // 3. `version` is not a JSON string.
    let Some(version) = version.as_str() else {
        return Err(NotThisFormat::Malformed);
    };
    // 4. `version` parses with a major number below 3.
    if pattern::version_major(version).is_some_and(|major| major < 3) {
        return Err(NotThisFormat::Old);
    }
    // 5. `version` is not exactly "3.0.0", whether or not `suite` is present.
    if version != CAPSA_VERSION {
        return Err(NotThisFormat::Unsupported);
    }
    // 6. `suite` is missing.
    let Some(suite) = capsa.get("suite") else {
        return Err(NotThisFormat::Old);
    };
    // 7. `suite` is not a JSON string.
    let Some(suite) = suite.as_str() else {
        return Err(NotThisFormat::Malformed);
    };
    // 8. `suite` is not CAPSARA-PQ1.
    if suite != SUITE {
        return Err(NotThisFormat::Unsupported);
    }
    Ok(())
}
