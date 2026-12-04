//! Shared fixtures for the ported crypto tests.

use std::sync::OnceLock;

use crate::crypto::suite::bundle::{
    GeneratedBundle, LoadedPrivateBundle, generate_bundle, parse_private_bundle,
};
use crate::crypto::suite::json_text::Step;
use crate::crypto::suite::{SuiteCode, SuiteResult};
use crate::secrets::MasterKey;

/// A well-formed fingerprint that no test bundle has (`OTHER_FINGERPRINT` in the TS fixtures).
pub(super) const OTHER_FINGERPRINT: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// Characters that are invisible in source, written as escapes so each use is readable.
/// U+FEFF, the byte order mark: one is allowed at the very start of a bundle text.
pub(super) const BOM: char = '\u{feff}';
/// U+00A0, no-break space: not JSON whitespace, never trimmed.
pub(super) const NBSP: char = '\u{00a0}';
/// U+2028, line separator: not JSON whitespace, never trimmed.
pub(super) const LINE_SEPARATOR: char = '\u{2028}';
/// U+3000, ideographic space: not JSON whitespace, never trimmed.
pub(super) const IDEOGRAPHIC_SPACE: char = '\u{3000}';

/// A generated bundle together with the private bundle loaded back from its text
/// (`testKeyBundle(index)` in the TS fixtures).
pub(super) struct TestBundle {
    pub(super) generated: GeneratedBundle,
    pub(super) loaded: LoadedPrivateBundle,
}

impl TestBundle {
    fn new() -> Self {
        let generated = generate_bundle().unwrap();
        let loaded = parse_private_bundle(&generated.private_text).unwrap();
        Self { generated, loaded }
    }
}

/// Two distinct bundles, generated once per test binary. `index` is 0 or 1.
pub(super) fn bundle(index: usize) -> &'static TestBundle {
    static BUNDLES: OnceLock<[TestBundle; 2]> = OnceLock::new();
    &BUNDLES.get_or_init(|| [TestBundle::new(), TestBundle::new()])[index]
}

/// Checks that a suite rule failed with `code` and the one fixed message of that code.
pub(super) fn expect_code<T>(result: SuiteResult<T>, code: SuiteCode) {
    match result {
        Ok(_) => panic!("expected {}, got success", code.as_str()),
        Err(error) => {
            assert_eq!(error.code, code, "{error:?}");
            assert_eq!(error.message, code.message());
        }
    }
}

/// A copy of the bytes with one bit flipped at the given index.
pub(super) fn flip_bit(bytes: &[u8], index: usize) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    copy[index] ^= 0x01;
    copy
}

pub(super) fn master_key() -> MasterKey {
    crate::crypto::random::generate_master_key().unwrap()
}

/// Every byte value 0..=255.
pub(super) fn all_bytes() -> Vec<u8> {
    (0..=255u8).collect()
}

/// Pseudo-random test bytes (not security relevant).
pub(super) fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    crate::crypto::random::fill(&mut out).unwrap();
    out
}

/// A path of the JSON text checks: a part that is all digits is an array index, any other part
/// is a member name (no test uses a member name made of digits).
pub(super) fn path(parts: &[&str]) -> Vec<Step> {
    parts
        .iter()
        .map(|part| {
            if !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) {
                Step::Index(part.parse().unwrap())
            } else {
                Step::Name((*part).to_owned())
            }
        })
        .collect()
}
