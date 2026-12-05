//! Party key bundles: the public bundle and its fingerprint, the private
//! bundle text, and key generation.

use core::fmt;

use capsara_crypto::SecretBytes;
use capsara_crypto::encoding::{base64url_decode_exact, base64url_encode, hex_decode, hex_encode};
use capsara_crypto::{hash, kem, p384, sig};
use serde_json::{Map, Value};
use zeroize::{Zeroize as _, Zeroizing};

use super::json_text::{Refused, parse_json_text};
use super::{SUITE, SuiteCode, SuiteError, SuiteResult, len, pattern, push_lp16};

/// The `type` member of a private bundle.
pub(crate) const PRIVATE_BUNDLE_TYPE: &str = "capsara-private-key-bundle";

const PUBLIC_MEMBERS: [&str; 5] = [
    "suite",
    "mlKem1024PublicKey",
    "ecdhP384PublicKey",
    "mlDsa87PublicKey",
    "ecdsaP384PublicKey",
];

const PRIVATE_MEMBERS: [&str; 6] = [
    "type",
    "suite",
    "mlKem1024Seed",
    "ecdhP384PrivateKey",
    "mlDsa87Seed",
    "ecdsaP384PrivateKey",
];

/// The four raw public keys of a bundle, decoded and validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawPublic {
    pub(crate) ml_kem: Vec<u8>,
    pub(crate) ecdh: Vec<u8>,
    pub(crate) ml_dsa: Vec<u8>,
    pub(crate) ecdsa: Vec<u8>,
}

/// The four raw private values of a bundle. Each is zeroized when dropped, and none is ever
/// printed.
#[derive(Clone)]
pub(crate) struct RawPrivate {
    pub(crate) ml_kem_seed: SecretBytes,
    pub(crate) ecdh_scalar: SecretBytes,
    pub(crate) ml_dsa_seed: SecretBytes,
    pub(crate) ecdsa_scalar: SecretBytes,
}

impl fmt::Debug for RawPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawPrivate(<redacted>)")
    }
}

/// The members of a JSON object, only if it has exactly the given names. Returned in the
/// order of `names`.
fn exact_members<'a>(object: &'a Map<String, Value>, names: &[&str]) -> Option<Vec<&'a Value>> {
    if object.len() != names.len() {
        return None;
    }
    names.iter().map(|name| object.get(*name)).collect()
}

fn decode(value: &Value, length: usize) -> Option<Vec<u8>> {
    base64url_decode_exact(value.as_str()?, length).ok()
}

/// Validates a public bundle. Any failure is `INVALID_PUBLIC_KEY`.
pub(crate) fn validate_public_bundle(bundle: &Value) -> SuiteResult<RawPublic> {
    let fail = |detail: &str| SuiteError::new(SuiteCode::InvalidPublicKey, detail);
    let object = bundle.as_object().ok_or_else(|| fail("not an object"))?;
    let members = exact_members(object, &PUBLIC_MEMBERS).ok_or_else(|| fail("members"))?;
    let [suite, ml_kem, ecdh, ml_dsa, ecdsa] = members.as_slice() else {
        return Err(fail("members"));
    };
    if suite.as_str() != Some(SUITE) {
        return Err(fail("suite"));
    }
    // Each member decodes strictly to its exact length.
    let keys = RawPublic {
        ml_kem: decode(ml_kem, len::ML_KEM_PUBLIC)
            .ok_or_else(|| fail("mlKem1024PublicKey encoding or length"))?,
        ecdh: decode(ecdh, len::P384_PUBLIC)
            .ok_or_else(|| fail("ecdhP384PublicKey encoding or length"))?,
        ml_dsa: decode(ml_dsa, len::ML_DSA_PUBLIC)
            .ok_or_else(|| fail("mlDsa87PublicKey encoding or length"))?,
        ecdsa: decode(ecdsa, len::P384_PUBLIC)
            .ok_or_else(|| fail("ecdsaP384PublicKey encoding or length"))?,
    };
    // The FIPS 203 encapsulation key check.
    kem::validate_ml_kem_public_key(&keys.ml_kem)
        .map_err(|_| fail("mlKem1024PublicKey fails the FIPS 203 encapsulation key check"))?;
    // Both P-384 keys are uncompressed points on the curve (the length and the 0x04
    // prefix are checked before the library's point decoder sees the bytes).
    p384::validate_public_key(&keys.ecdh)
        .map_err(|_| fail("ecdhP384PublicKey is not a valid uncompressed point"))?;
    p384::validate_public_key(&keys.ecdsa)
        .map_err(|_| fail("ecdsaP384PublicKey is not a valid uncompressed point"))?;
    // The two P-384 keys differ.
    if keys.ecdh == keys.ecdsa {
        return Err(fail("the ECDH and ECDSA keys are the same point"));
    }
    Ok(keys)
}

/// The JSON text of a key bundle read from a file or a string : one
/// leading byte order mark is removed, then any run of the four JSON whitespace characters
/// (space, tab, line feed, carriage return) at each end. Nothing else is trimmed: the
/// languages' own trim functions disagree about what whitespace is, so a no-break space or a
/// second byte order mark stays in the text and makes it fail to parse.
pub(crate) fn bundle_text_of(input: &str) -> &str {
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    text.trim_matches([' ', '\t', '\n', '\r'])
}

/// A public bundle given as JSON text: the bundle text trimming, the duplicate-name rule, then
/// the public bundle checks.
#[cfg(test)]
pub(crate) fn validate_public_bundle_text(text: &str) -> SuiteResult<RawPublic> {
    match parse_json_text(bundle_text_of(text), &|_| SuiteCode::InvalidPublicKey) {
        Ok(value) => validate_public_bundle(&value),
        Err(Refused::Fault(error)) => Err(error),
        Err(Refused::NotJson | Refused::NotUtf8) => {
            Err(SuiteError::new(SuiteCode::InvalidPublicKey, "not JSON"))
        }
    }
}

/// The wire form of a public bundle, members in the order the bundle is written.
pub(crate) fn public_bundle_json(keys: &RawPublic) -> Value {
    let mut object = Map::new();
    object.insert("suite".to_owned(), Value::from(SUITE));
    for (name, key) in [
        ("mlKem1024PublicKey", &keys.ml_kem),
        ("ecdhP384PublicKey", &keys.ecdh),
        ("mlDsa87PublicKey", &keys.ml_dsa),
        ("ecdsaP384PublicKey", &keys.ecdsa),
    ] {
        object.insert(name.to_owned(), Value::from(base64url_encode(key)));
    }
    Value::Object(object)
}

/// Label of the hash of the two encryption keys.
const LABEL_ENCRYPTION_KEYS: &[u8] = b"CAPSARA-PQ1-BUNDLE-ENC";
/// Label of the hash of the two signing keys.
const LABEL_SIGNING_KEYS: &[u8] = b"CAPSARA-PQ1-BUNDLE-SIG";
/// Label of the outer hash, the fingerprint.
const LABEL_BUNDLE: &[u8] = b"CAPSARA-PQ1-BUNDLE";

/// SHA-256 over a label and two operands, each with its two-byte length prefix: the form of
/// all three fingerprint hashes.
fn labelled_hash(label: &[u8], first: &[u8], second: &[u8]) -> Vec<u8> {
    let capacity = label
        .len()
        .saturating_add(first.len())
        .saturating_add(second.len())
        .saturating_add(6);
    let mut input = Vec::with_capacity(capacity);
    for field in [label, first, second] {
        // Every length is fixed and below 65536, so the prefix always fits.
        let _ = push_lp16(&mut input, field);
    }
    hash::sha256(&input)
}

/// `encHashBytes`, the hash of the two encryption keys.
fn encryption_keys_hash(ml_kem: &[u8], ecdh: &[u8]) -> Vec<u8> {
    labelled_hash(LABEL_ENCRYPTION_KEYS, ml_kem, ecdh)
}

/// `sigHashBytes`, the hash of the two signing keys.
fn signing_keys_hash(ml_dsa: &[u8], ecdsa: &[u8]) -> Vec<u8> {
    labelled_hash(LABEL_SIGNING_KEYS, ml_dsa, ecdsa)
}

/// The fingerprint from the two inner hashes, each entering as its raw 32 bytes.
fn fingerprint_from_hashes(encryption_keys_hash: &[u8], signing_keys_hash: &[u8]) -> String {
    hex_encode(&labelled_hash(
        LABEL_BUNDLE,
        encryption_keys_hash,
        signing_keys_hash,
    ))
}

/// The fingerprint of a whole bundle, 64 lowercase hex characters.
pub(crate) fn fingerprint_of(keys: &RawPublic) -> String {
    fingerprint_from_hashes(
        &encryption_keys_hash(&keys.ml_kem, &keys.ecdh),
        &signing_keys_hash(&keys.ml_dsa, &keys.ecdsa),
    )
}

/// The two raw signing public keys of a bundle, decoded and validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawSigningPublic {
    pub(crate) ml_dsa: Vec<u8>,
    pub(crate) ecdsa: Vec<u8>,
}

#[cfg(test)]
impl RawPublic {
    /// The two signing keys of the bundle.
    pub(crate) fn signing(&self) -> RawSigningPublic {
        RawSigningPublic {
            ml_dsa: self.ml_dsa.clone(),
            ecdsa: self.ecdsa.clone(),
        }
    }
}

const CREATOR_SIGNING_MEMBERS: [&str; 3] = [
    "mlDsa87PublicKey",
    "ecdsaP384PublicKey",
    "encryptionKeysHash",
];

/// What a capsa carries of its creator, validated: the two signing keys, and
/// the creator fingerprint computed from them and the stated hash of the encryption keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreatorSigning {
    pub(crate) keys: RawSigningPublic,
    /// The creator fingerprint as a receiver computes it. It is bound by the signatures, whose
    /// canonical string carries it, never by this object alone.
    pub(crate) fingerprint: String,
}

/// Validates a capsa's `creatorSigningKeys` and computes the creator
/// fingerprint from it. Any failure is `INVALID_PUBLIC_KEY`.
pub(crate) fn check_creator_signing_keys(value: &Value) -> SuiteResult<CreatorSigning> {
    let fail = |detail: &str| SuiteError::new(SuiteCode::InvalidPublicKey, detail);
    let object = value.as_object().ok_or_else(|| fail("not an object"))?;
    // Exactly the three members. The creator's encryption keys are not in a capsa, and
    // there is no `suite` member: the suite of a capsa is its signed top-level `suite`, and a
    // copy here is refused like any other extra member.
    let members = exact_members(object, &CREATOR_SIGNING_MEMBERS).ok_or_else(|| fail("members"))?;
    let [ml_dsa, ecdsa, encryption_keys_hash] = members.as_slice() else {
        return Err(fail("members"));
    };
    // The ML-DSA-87 key decodes to its exact length.
    let ml_dsa = decode(ml_dsa, len::ML_DSA_PUBLIC)
        .ok_or_else(|| fail("mlDsa87PublicKey encoding or length"))?;
    // The length and the 0x04 prefix are checked before the library's point decoder
    // sees the bytes.
    let ecdsa = decode(ecdsa, len::P384_PUBLIC)
        .ok_or_else(|| fail("ecdsaP384PublicKey encoding or length"))?;
    p384::validate_public_key(&ecdsa)
        .map_err(|_| fail("ecdsaP384PublicKey is not a valid uncompressed point"))?;
    // The stated hash of the creator's encryption keys is 64 hex characters.
    let stated_hash = encryption_keys_hash
        .as_str()
        .filter(|text| pattern::is_hex64(text))
        .and_then(|text| hex_decode(text).ok())
        .filter(|bytes| bytes.len() == len::FINGERPRINT)
        .ok_or_else(|| fail("encryptionKeysHash format"))?;
    let fingerprint = fingerprint_from_hashes(&stated_hash, &signing_keys_hash(&ml_dsa, &ecdsa));
    Ok(CreatorSigning {
        keys: RawSigningPublic { ml_dsa, ecdsa },
        fingerprint,
    })
}

/// The `creatorSigningKeys` object of a bundle, members in the order the
/// section shows.
#[cfg(test)]
pub(crate) fn creator_signing_keys_json(keys: &RawPublic) -> Value {
    serde_json::json!({
        "mlDsa87PublicKey": base64url_encode(&keys.ml_dsa),
        "ecdsaP384PublicKey": base64url_encode(&keys.ecdsa),
        "encryptionKeysHash": hex_encode(&encryption_keys_hash(&keys.ml_kem, &keys.ecdh)),
    })
}

/// A validated public bundle with its fingerprint. A stated fingerprint must be the computed
/// one: `INVALID_PUBLIC_KEY` first, then `FINGERPRINT_MISMATCH`.
pub(crate) fn check_public_bundle(
    bundle: &Value,
    stated_fingerprint: Option<&str>,
) -> SuiteResult<(RawPublic, String)> {
    let keys = validate_public_bundle(bundle)?;
    let fingerprint = fingerprint_of(&keys);
    if stated_fingerprint.is_some_and(|stated| stated != fingerprint) {
        return Err(SuiteError::new(
            SuiteCode::FingerprintMismatch,
            "stated fingerprint is not the computed one",
        ));
    }
    Ok((keys, fingerprint))
}

/// A private key bundle that has been validated and loaded. It holds the
/// decoded seeds and scalars only, never the text it was loaded from; they are zeroized when
/// the value is dropped. `Debug` prints the fingerprint and nothing else.
#[derive(Clone)]
pub(crate) struct LoadedPrivateBundle {
    pub(crate) keys: RawPrivate,
    /// The public keys the private values derive.
    pub(crate) public: RawPublic,
    /// The fingerprint of the derived public bundle.
    pub(crate) fingerprint: String,
}

impl fmt::Debug for LoadedPrivateBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LoadedPrivateBundle(fingerprint: {})", self.fingerprint)
    }
}

/// The four public keys a private bundle's seeds and scalars derive. The scalar
/// range is checked before a scalar reaches the library.
fn derive_public(keys: &RawPrivate) -> Option<RawPublic> {
    Some(RawPublic {
        ml_kem: kem::ml_kem_public_key_from_seed(keys.ml_kem_seed.as_bytes()).ok()?,
        ecdh: p384::public_key_from_scalar(keys.ecdh_scalar.as_bytes()).ok()?,
        ml_dsa: sig::ml_dsa_public_key_from_seed(keys.ml_dsa_seed.as_bytes()).ok()?,
        ecdsa: p384::public_key_from_scalar(keys.ecdsa_scalar.as_bytes()).ok()?,
    })
}

fn decode_secret(value: &Value, length: usize) -> Option<SecretBytes> {
    decode(value, length).map(SecretBytes::new)
}

/// Loads a private bundle from its text. Derives the public keys and
/// the fingerprint, and checks the stated `fingerprint` when the text carries one. Any failure
/// is `INVALID_PRIVATE_KEY`.
pub(crate) fn parse_private_bundle(input: &str) -> SuiteResult<LoadedPrivateBundle> {
    let mut value = match parse_json_text(bundle_text_of(input), &|_| SuiteCode::InvalidPrivateKey)
    {
        Ok(value) => value,
        Err(Refused::Fault(error)) => return Err(error),
        Err(Refused::NotJson | Refused::NotUtf8) => {
            return Err(SuiteError::new(SuiteCode::InvalidPrivateKey, "not JSON"));
        }
    };
    let loaded = load_private_bundle(&mut value);
    // The parsed text holds the seeds and scalars as strings: they are overwritten whatever
    // the outcome, so only the loaded bundle (zeroized on drop) keeps them.
    if let Some(object) = value.as_object_mut() {
        for member in object.values_mut() {
            if let Value::String(text) = member {
                text.zeroize();
            }
        }
    }
    loaded
}

/// Loads a private bundle read as bytes, as a file would be: bytes that are not valid UTF-8
/// are not a private bundle. The SDK's own API takes the text, which is always valid UTF-8,
/// so only the tests that are given raw bytes need this.
#[cfg(test)]
pub(crate) fn parse_private_bundle_bytes(input: &[u8]) -> SuiteResult<LoadedPrivateBundle> {
    let text = core::str::from_utf8(input)
        .map_err(|_| SuiteError::new(SuiteCode::InvalidPrivateKey, "not valid UTF-8"))?;
    parse_private_bundle(text)
}

fn load_private_bundle(value: &mut Value) -> SuiteResult<LoadedPrivateBundle> {
    let fail = |detail: &str| SuiteError::new(SuiteCode::InvalidPrivateKey, detail);
    let object = value.as_object_mut().ok_or_else(|| fail("not an object"))?;
    // `fingerprint` is optional for a reader; the other six members are required.
    let stated_fingerprint = object.remove("fingerprint");
    let members = exact_members(object, &PRIVATE_MEMBERS).ok_or_else(|| fail("members"))?;
    let [
        kind,
        suite,
        ml_kem_seed,
        ecdh_scalar,
        ml_dsa_seed,
        ecdsa_scalar,
    ] = members.as_slice()
    else {
        return Err(fail("members"));
    };
    if kind.as_str() != Some(PRIVATE_BUNDLE_TYPE) {
        return Err(fail("type"));
    }
    if suite.as_str() != Some(SUITE) {
        return Err(fail("suite"));
    }
    let keys = RawPrivate {
        ml_kem_seed: decode_secret(ml_kem_seed, len::ML_KEM_SEED)
            .ok_or_else(|| fail("mlKem1024Seed encoding or length"))?,
        ecdh_scalar: decode_secret(ecdh_scalar, len::P384_SCALAR)
            .ok_or_else(|| fail("ecdhP384PrivateKey encoding or length"))?,
        ml_dsa_seed: decode_secret(ml_dsa_seed, len::ML_DSA_SEED)
            .ok_or_else(|| fail("mlDsa87Seed encoding or length"))?,
        ecdsa_scalar: decode_secret(ecdsa_scalar, len::P384_SCALAR)
            .ok_or_else(|| fail("ecdsaP384PrivateKey encoding or length"))?,
    };
    // The scalar range, checked by this SDK's crypto crate before any import.
    p384::validate_scalar(keys.ecdh_scalar.as_bytes())
        .map_err(|_| fail("ecdhP384PrivateKey out of range"))?;
    p384::validate_scalar(keys.ecdsa_scalar.as_bytes())
        .map_err(|_| fail("ecdsaP384PrivateKey out of range"))?;
    if hash::constant_time_eq(keys.ecdh_scalar.as_bytes(), keys.ecdsa_scalar.as_bytes()) {
        return Err(fail("the two scalars are equal"));
    }
    let public = derive_public(&keys).ok_or_else(|| fail("the public keys cannot be derived"))?;
    let fingerprint = fingerprint_of(&public);
    // The check value: when present it is 64 lowercase hex characters and is the fingerprint
    // these keys derive.
    if let Some(stated) = stated_fingerprint {
        let stated = stated
            .as_str()
            .filter(|text| pattern::is_hex64(text))
            .ok_or_else(|| fail("fingerprint format"))?;
        if stated != fingerprint {
            return Err(fail("fingerprint is not the one these keys derive"));
        }
    }
    Ok(LoadedPrivateBundle {
        keys,
        public,
        fingerprint,
    })
}

/// Writes a private bundle: members in order, two-space indentation, LF, one trailing newline, no
/// byte order mark. The text is secret material and is zeroized when dropped.
pub(crate) fn private_bundle_text(keys: &RawPrivate, fingerprint: &str) -> Zeroizing<String> {
    let members = [
        ("mlKem1024Seed", &keys.ml_kem_seed),
        ("ecdhP384PrivateKey", &keys.ecdh_scalar),
        ("mlDsa87Seed", &keys.ml_dsa_seed),
        ("ecdsaP384PrivateKey", &keys.ecdsa_scalar),
    ];
    // base64url, the type, the suite and a hex fingerprint need no JSON escaping.
    let mut text = Zeroizing::new(String::with_capacity(512));
    for piece in [
        "{\n  \"type\": \"",
        PRIVATE_BUNDLE_TYPE,
        "\",\n  \"suite\": \"",
        SUITE,
        "\",\n  \"fingerprint\": \"",
        fingerprint,
        "\"",
    ] {
        text.push_str(piece);
    }
    for (name, secret) in members {
        let encoded = Zeroizing::new(base64url_encode(secret.as_bytes()));
        text.push_str(",\n  \"");
        text.push_str(name);
        text.push_str("\": \"");
        text.push_str(&encoded);
        text.push('"');
    }
    text.push_str("\n}\n");
    text
}

/// A freshly generated key bundle.
pub(crate) struct GeneratedBundle {
    pub(crate) public: RawPublic,
    pub(crate) fingerprint: String,
    /// The private bundle text.
    pub(crate) private_text: Zeroizing<String>,
}

/// An ML-KEM-1024 seed and an ML-DSA-87 seed from the CSPRNG, and two
/// independent P-384 key pairs from the library's key generation. Every key is generated for
/// this bundle.
pub(crate) fn generate_bundle() -> Result<GeneratedBundle, capsara_crypto::Error> {
    let ecdh_scalar = p384::generate_scalar()?;
    let mut ecdsa_scalar = p384::generate_scalar()?;
    // The two P-384 keys of a bundle must differ; two fresh scalars are equal only if the
    // CSPRNG failed, and a bounded number of retries cannot loop on a broken one.
    let mut attempts = 0_u8;
    while hash::constant_time_eq(ecdh_scalar.as_bytes(), ecdsa_scalar.as_bytes()) {
        attempts = attempts.saturating_add(1);
        if attempts > 8 {
            return Err(capsara_crypto::Error::Random);
        }
        ecdsa_scalar = p384::generate_scalar()?;
    }
    let keys = RawPrivate {
        ml_kem_seed: kem::generate_ml_kem_seed()?,
        ecdh_scalar,
        ml_dsa_seed: sig::generate_ml_dsa_seed()?,
        ecdsa_scalar,
    };
    let public = derive_public(&keys).ok_or(capsara_crypto::Error::Internal)?;
    let fingerprint = fingerprint_of(&public);
    let private_text = private_bundle_text(&keys, &fingerprint);
    Ok(GeneratedBundle {
        public,
        fingerprint,
        private_text,
    })
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{
        RawPublic, bundle_text_of, check_creator_signing_keys, check_public_bundle,
        creator_signing_keys_json, encryption_keys_hash, fingerprint_of, generate_bundle,
        parse_private_bundle, public_bundle_json, signing_keys_hash, validate_public_bundle_text,
    };
    use crate::crypto::suite::SuiteCode;
    use capsara_crypto::encoding::hex_encode;

    #[test]
    fn the_fingerprint_matches_the_worked_example() {
        // The worked example of a key bundle fingerprint.
        let keys = RawPublic {
            ml_kem: vec![0xa1; 1568],
            ecdh: [vec![0x04], vec![0xb2; 96]].concat(),
            ml_dsa: vec![0xc3; 2592],
            ecdsa: [vec![0x04], vec![0xd4; 96]].concat(),
        };
        assert_eq!(
            hex_encode(&encryption_keys_hash(&keys.ml_kem, &keys.ecdh)),
            "44af14d465bc538798fcd586523f8b891d1a33b8dfa79fa71dd5d06115d319a5"
        );
        assert_eq!(
            hex_encode(&signing_keys_hash(&keys.ml_dsa, &keys.ecdsa)),
            "6f077ba89908ad76866ed030883f64f26723cb1798dd8bfbbd82037052aa4801"
        );
        assert_eq!(
            fingerprint_of(&keys),
            "9d2bd8668db4fa61d991a02612082c8812b11d5ea1dd64b0d783121e48269955"
        );
    }

    #[test]
    fn creator_signing_keys_give_the_fingerprint_of_the_whole_bundle() {
        let generated = generate_bundle().unwrap();
        let json = creator_signing_keys_json(&generated.public);
        let checked = check_creator_signing_keys(&json).unwrap();
        assert_eq!(checked.fingerprint, generated.fingerprint);
        assert_eq!(checked.keys, generated.public.signing());

        // Another hash of the encryption keys gives another fingerprint, never an error here:
        // the signatures are what bind it.
        let mut other = json.clone();
        other["encryptionKeysHash"] = "0".repeat(64).into();
        assert_ne!(
            check_creator_signing_keys(&other).unwrap().fingerprint,
            generated.fingerprint
        );

        let mut extra = json.clone();
        extra["mlKem1024PublicKey"] =
            public_bundle_json(&generated.public)["mlKem1024PublicKey"].clone();
        let mut upper = json.clone();
        upper["encryptionKeysHash"] = "A".repeat(64).into();
        let mut number = json.clone();
        number["encryptionKeysHash"] = 1.into();
        let mut missing = json.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("encryptionKeysHash");
        // The four-member object of an earlier revision: a `suite` member is an extra member.
        let mut with_suite = json;
        with_suite["suite"] = "CAPSARA-PQ1".into();
        for bad in [
            extra,
            upper,
            number,
            missing,
            with_suite,
            public_bundle_json(&generated.public),
        ] {
            assert_eq!(
                check_creator_signing_keys(&bad).unwrap_err().code,
                SuiteCode::InvalidPublicKey
            );
        }
    }

    #[test]
    fn a_generated_bundle_loads_and_matches_itself() {
        let generated = generate_bundle().unwrap();
        let loaded = parse_private_bundle(&generated.private_text).unwrap();
        assert_eq!(loaded.public, generated.public);
        assert_eq!(loaded.fingerprint, generated.fingerprint);
        assert_eq!(loaded.fingerprint.len(), 64);
        let json = public_bundle_json(&generated.public);
        let (keys, fingerprint) = check_public_bundle(&json, Some(&generated.fingerprint)).unwrap();
        assert_eq!(keys, generated.public);
        assert_eq!(fingerprint, generated.fingerprint);
        let wrong = format!("0{}", &generated.fingerprint[1..]);
        let wrong = if wrong == generated.fingerprint {
            format!("1{}", &wrong[1..])
        } else {
            wrong
        };
        assert_eq!(
            check_public_bundle(&json, Some(&wrong)).unwrap_err().code,
            SuiteCode::FingerprintMismatch
        );
    }

    #[test]
    fn the_written_text_has_the_layout_of_the_specification() {
        let generated = generate_bundle().unwrap();
        let text: &str = &generated.private_text;
        assert!(text.starts_with("{\n  \"type\": \"capsara-private-key-bundle\",\n  \"suite\": \"CAPSARA-PQ1\",\n  \"fingerprint\": \""));
        assert!(text.ends_with("\"\n}\n"));
        assert!(!text.contains('\r'));
        assert_eq!(text.lines().count(), 9);
    }

    #[test]
    fn debug_never_prints_private_values() {
        let generated = generate_bundle().unwrap();
        let loaded = parse_private_bundle(&generated.private_text).unwrap();
        let printed = format!("{loaded:?} {:?}", loaded.keys);
        assert!(printed.contains(&loaded.fingerprint));
        assert!(printed.contains("<redacted>"));
        for line in generated
            .private_text
            .lines()
            .filter(|line| line.contains("Seed") || line.contains("PrivateKey"))
        {
            let value = line.split('"').nth(3).unwrap();
            assert!(!printed.contains(value));
        }
    }

    #[test]
    fn only_json_whitespace_and_one_byte_order_mark_are_trimmed() {
        assert_eq!(bundle_text_of("\u{feff} \t\r\n{}\n\r\t "), "{}");
        assert_eq!(bundle_text_of("{}\u{a0}"), "{}\u{a0}");
        assert_eq!(bundle_text_of("\u{feff}\u{feff}{}"), "\u{feff}{}");
        let generated = generate_bundle().unwrap();
        let text: &str = &generated.private_text;
        assert!(parse_private_bundle(&format!("\u{feff}\r\n\t {text}\r\n")).is_ok());
        for bad in [
            format!("{text}\u{a0}"),
            format!("\u{feff}\u{feff}{text}"),
            format!("\u{2028}{text}"),
        ] {
            assert_eq!(
                parse_private_bundle(&bad).unwrap_err().code,
                SuiteCode::InvalidPrivateKey
            );
        }
    }

    #[test]
    fn a_private_bundle_given_as_a_public_one_is_refused() {
        let generated = generate_bundle().unwrap();
        assert_eq!(
            validate_public_bundle_text(&generated.private_text)
                .unwrap_err()
                .code,
            SuiteCode::InvalidPublicKey
        );
        let public_text = public_bundle_json(&generated.public).to_string();
        assert!(validate_public_bundle_text(&format!(" {public_text}\n")).is_ok());
        assert_eq!(
            parse_private_bundle(&public_text).unwrap_err().code,
            SuiteCode::InvalidPrivateKey
        );
    }
}
