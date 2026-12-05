//! SHA-256, as lowercase hex, over encrypted file bytes and DER key encodings.

use capsara_crypto::encoding::hex_encode;

/// Computes the SHA-256 of `data` as 64 lowercase hex characters.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&capsara_crypto::hash::sha256(data))
}

#[cfg(test)]
mod tests {
    use super::sha256_hex;

    #[test]
    fn known_vector_for_hello() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn known_vector_for_the_empty_input() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn output_is_64_lowercase_hex_chars() {
        let hex = sha256_hex(&[0u8; 1024]);
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }
}
