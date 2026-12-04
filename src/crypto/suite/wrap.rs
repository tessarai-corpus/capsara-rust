//! The hybrid KEM as the suite uses it, the master key wrap and
//! the key commitment.

use capsara_crypto::SecretBytes;
use capsara_crypto::encoding::{hex_decode, hex_encode};
use capsara_crypto::{aead, hash, kem};

use super::bundle::{LoadedPrivateBundle, RawPublic};
use super::{SUITE, SuiteCode, SuiteError, SuiteResult, len, pattern, push_lp16};

/// The fixed HKDF salt of the wrap key, the 16 ASCII bytes `CAPSARA-PQ1-WRAP`.
const WRAP_SALT: &[u8] = b"CAPSARA-PQ1-WRAP";
/// The HKDF salt of the key commitment, the 18 ASCII bytes `CAPSARA-PQ1-COMMIT`.
const KEY_COMMIT_SALT: &[u8] = b"CAPSARA-PQ1-COMMIT";
/// The HMAC label of the key commitment, the 22 ASCII bytes `CAPSARA-PQ1-KEY-COMMIT`.
const KEY_COMMIT_LABEL: &[u8] = b"CAPSARA-PQ1-KEY-COMMIT";

fn internal(detail: &str) -> SuiteError {
    // A library refusal that valid input cannot cause. It is reported as a failed key
    // operation, never as success.
    SuiteError::new(SuiteCode::KeyDecryptionFailed, detail)
}

/// Encapsulates to a validated recipient bundle. One fresh ML-KEM encapsulation
/// and one fresh ephemeral P-384 key pair per call. Returns the 1665-byte `kemCiphertext` and
/// the shared secret.
pub(crate) fn encapsulate(recipient: &RawPublic) -> SuiteResult<(Vec<u8>, SecretBytes)> {
    let sent = kem::encapsulate(&recipient.ml_kem, &recipient.ecdh)
        .map_err(|_| SuiteError::new(SuiteCode::InvalidPublicKey, "encapsulation failed"))?;
    Ok((sent.ciphertext, sent.shared_secret))
}

/// Decapsulates with a loaded private bundle. The ephemeral point is validated
/// before any secret is used. `INVALID_KEM_CIPHERTEXT` for a ciphertext that is not 1665
/// bytes or whose ephemeral point is not a valid P-384 point.
pub(crate) fn decapsulate(
    bundle: &LoadedPrivateBundle,
    kem_ciphertext: &[u8],
) -> SuiteResult<SecretBytes> {
    kem::decapsulate(
        bundle.keys.ml_kem_seed.as_bytes(),
        bundle.keys.ecdh_scalar.as_bytes(),
        kem_ciphertext,
    )
    .map_err(|error| match error {
        capsara_crypto::Error::InvalidCiphertext => {
            SuiteError::new(SuiteCode::InvalidKemCiphertext, "length or ephemeral point")
        }
        _ => internal("decapsulation failed"),
    })
}

/// The binding, used as the HKDF `info` and as the AES-GCM associated data.
/// `fingerprint` is the 64-character hex form; its 32 raw bytes are bound.
pub(crate) fn wrap_binding(capsa_id: &str, party_id: &str, fingerprint: &str) -> Option<Vec<u8>> {
    let fingerprint_bytes = Some(fingerprint)
        .filter(|text| pattern::is_hex64(text))
        .and_then(|text| hex_decode(text).ok())
        .filter(|bytes| bytes.len() == len::FINGERPRINT)?;
    let mut out = Vec::with_capacity(128);
    push_lp16(&mut out, SUITE.as_bytes())?;
    push_lp16(&mut out, capsa_id.as_bytes())?;
    push_lp16(&mut out, party_id.as_bytes())?;
    push_lp16(&mut out, &fingerprint_bytes)?;
    Some(out)
}

/// HKDF-SHA-256 with the fixed salt and the binding as info.
pub(crate) fn derive_wrap_key(shared_secret: &[u8], binding: &[u8]) -> Option<SecretBytes> {
    hash::hkdf_sha256(shared_secret, WRAP_SALT, binding, len::MASTER_KEY).ok()
}

/// AES-256-GCM with the binding as associated data; `ciphertext ‖ tag`, 48 bytes.
pub(crate) fn wrap_master_key(
    wrap_key: &[u8],
    iv: &[u8],
    binding: &[u8],
    master_key: &[u8],
) -> Option<Vec<u8>> {
    if master_key.len() != len::MASTER_KEY {
        return None;
    }
    let sealed = aead::seal(wrap_key, iv, binding, master_key).ok()?;
    let wrapped = [sealed.ciphertext.as_slice(), sealed.tag.as_slice()].concat();
    (wrapped.len() == len::ENCRYPTED_KEY).then_some(wrapped)
}

/// Unwraps the master key. `None` on a tag failure or a wrong length.
pub(crate) fn unwrap_master_key(
    wrap_key: &[u8],
    iv: &[u8],
    binding: &[u8],
    encrypted_key: &[u8],
) -> Option<SecretBytes> {
    if encrypted_key.len() != len::ENCRYPTED_KEY {
        return None;
    }
    let (ciphertext, tag) = encrypted_key.split_at_checked(len::MASTER_KEY)?;
    let master_key = aead::open(wrap_key, iv, binding, ciphertext, tag).ok()?;
    Some(SecretBytes::new(master_key)).filter(|key| key.len() == len::MASTER_KEY)
}

/// The 32 commitment bytes.
fn key_commitment_bytes(master_key: &[u8], capsa_id: &str) -> Option<Vec<u8>> {
    if master_key.len() != len::MASTER_KEY {
        return None;
    }
    let mut info = Vec::with_capacity(48);
    push_lp16(&mut info, SUITE.as_bytes())?;
    push_lp16(&mut info, capsa_id.as_bytes())?;
    let mut data = KEY_COMMIT_LABEL.to_vec();
    push_lp16(&mut data, capsa_id.as_bytes())?;
    hash::key_commitment(master_key, KEY_COMMIT_SALT, &info, &data).ok()
}

/// The key commitment, 64 lowercase hex characters.
pub(crate) fn key_commitment_of(master_key: &[u8], capsa_id: &str) -> Option<String> {
    key_commitment_bytes(master_key, capsa_id).map(|bytes| hex_encode(&bytes))
}

/// The recomputed commitment equals the stated one, compared in constant time.
pub(crate) fn key_commitment_matches(master_key: &[u8], capsa_id: &str, stated: &str) -> bool {
    if !pattern::is_hex64(stated) {
        return false;
    }
    match (
        key_commitment_bytes(master_key, capsa_id),
        hex_decode(stated),
    ) {
        (Some(computed), Ok(stated)) => hash::constant_time_eq(&computed, &stated),
        _ => false,
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use capsara_crypto::encoding::hex_encode;

    use super::{
        derive_wrap_key, key_commitment_matches, key_commitment_of, unwrap_master_key,
        wrap_binding, wrap_master_key,
    };

    // Worked example values.
    const CAPSA: &str = "capsa_AAAAAAAAAAAAAAAAAAAAAA";
    const FINGERPRINT: &str = "9d2bd8668db4fa61d991a02612082c8812b11d5ea1dd64b0d783121e48269955";

    #[test]
    fn the_wrap_matches_the_worked_example() {
        let shared_secret = capsara_crypto::encoding::hex_decode(
            "a26cb87036da324185265ccccdc97048ba2f495c687d833bad37afb8acac4084",
        )
        .unwrap();
        let binding = wrap_binding(CAPSA, "party_BBBBBBBBBBBBBBBBBBBBB", FINGERPRINT).unwrap();
        assert_eq!(binding.len(), 106);
        let wrap_key = derive_wrap_key(&shared_secret, &binding).unwrap();
        assert_eq!(
            hex_encode(wrap_key.as_bytes()),
            "13e0efa6f15f16f640d602154f731a97d38fc53052e675424277780d7330be19"
        );
        let iv: Vec<u8> = (0u8..12).collect();
        let wrapped = wrap_master_key(wrap_key.as_bytes(), &iv, &binding, &[0x4d; 32]).unwrap();
        assert_eq!(
            hex_encode(&wrapped),
            "66370cfcd6e6d7ba645492d336464ed3e6f46999d7394ace3c28c192daa730706aa5ddd689a3f6e924b507be90b01e75"
        );
        let opened = unwrap_master_key(wrap_key.as_bytes(), &iv, &binding, &wrapped).unwrap();
        assert_eq!(opened.as_bytes(), [0x4d; 32]);
        let mut changed = wrapped;
        changed[47] ^= 1;
        assert!(unwrap_master_key(wrap_key.as_bytes(), &iv, &binding, &changed).is_none());
    }

    #[test]
    fn the_key_commitment_matches_the_worked_example() {
        let commitment = key_commitment_of(&[0x4d; 32], CAPSA).unwrap();
        assert_eq!(
            commitment,
            "9584d49e51b66d5218fd824da7b8c2ed863c2109f6147f38af4c01effe48f7e1"
        );
        assert!(key_commitment_matches(&[0x4d; 32], CAPSA, &commitment));
        assert!(!key_commitment_matches(&[0x4e; 32], CAPSA, &commitment));
        assert!(!key_commitment_matches(
            &[0x4d; 32],
            CAPSA,
            &commitment.to_uppercase()
        ));
        assert!(!key_commitment_matches(&[0x4d; 32], CAPSA, "9584"));
    }

    #[test]
    fn a_malformed_fingerprint_gives_no_binding() {
        assert!(wrap_binding(CAPSA, "party_x", &FINGERPRINT.to_uppercase()).is_none());
        assert!(wrap_binding(CAPSA, "party_x", "abc").is_none());
    }
}
