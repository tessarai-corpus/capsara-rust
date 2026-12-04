//! Strict encodings: unpadded base64url and lowercase hex.
//!
//! Decoding is strict on purpose. A value that is signed or hashed must have one spelling, so
//! a decoder that tolerates padding, the standard alphabet, whitespace or stray trailing bits
//! lets two different texts stand for the same bytes.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use crate::error::Error;

/// RFC 4648 section 5 without padding: none written, none accepted, and no trailing bits that
/// are not zero.
const BASE64URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(false),
);

/// Encodes bytes as base64url without padding.
#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> String {
    BASE64URL.encode(bytes)
}

/// Decodes canonical base64url.
///
/// A text is accepted only if it uses the base64url alphabet alone (no `=`, `+`, `/`,
/// whitespace or line breaks), has a possible length, and encodes back to exactly itself. The
/// last test is what refuses a final character whose unused bits are not zero.
///
/// # Errors
///
/// [`Error::InvalidEncoding`] for any other text.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>, Error> {
    let bytes = BASE64URL.decode(text).map_err(|_| Error::InvalidEncoding)?;
    if base64url_encode(&bytes) == text {
        Ok(bytes)
    } else {
        Err(Error::InvalidEncoding)
    }
}

/// Decodes canonical base64url to exactly `len` bytes.
///
/// # Errors
///
/// [`Error::InvalidEncoding`] when the text is not canonical base64url or decodes to another
/// length.
pub fn base64url_decode_exact(text: &str, len: usize) -> Result<Vec<u8>, Error> {
    base64url_decode(text).and_then(|bytes| {
        if bytes.len() == len {
            Ok(bytes)
        } else {
            Err(Error::InvalidEncoding)
        }
    })
}

/// Encodes bytes as lowercase hex, two characters per byte.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    out
}

/// One lowercase hex digit.
fn hex_digit(character: u8) -> Option<u8> {
    match character {
        b'0'..=b'9' => character.checked_sub(b'0'),
        b'a'..=b'f' => character.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}

/// Decodes lowercase hex. Uppercase digits, an odd length and any other character are
/// refused.
///
/// # Errors
///
/// [`Error::InvalidEncoding`] when the text is not lowercase hex.
pub fn hex_decode(text: &str) -> Result<Vec<u8>, Error> {
    let pairs = text.as_bytes().chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return Err(Error::InvalidEncoding);
    }
    pairs
        .map(|pair| {
            let high = hex_digit(*pair.first()?)?;
            let low = hex_digit(*pair.get(1)?)?;
            high.checked_mul(16)?.checked_add(low)
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or(Error::InvalidEncoding)
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        base64url_decode, base64url_decode_exact, base64url_encode, hex_decode, hex_encode,
    };
    use crate::error::Error;

    #[test]
    fn base64url_is_unpadded_and_url_safe() {
        assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(base64url_encode(b"hello"), "aGVsbG8");
        assert_eq!(base64url_encode(&[]), "");
        assert_eq!(base64url_decode("aGVsbG8").unwrap(), b"hello");
        assert_eq!(base64url_decode("-_8").unwrap(), [0xfb, 0xff]);
        assert_eq!(base64url_decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn base64url_decode_refuses_everything_that_is_not_canonical() {
        let refused = Err(Error::InvalidEncoding);
        // Padding, the standard alphabet, whitespace, a length of 1 modulo 4.
        assert_eq!(base64url_decode("aGVsbG8="), refused);
        assert_eq!(base64url_decode("+/8"), refused);
        assert_eq!(base64url_decode("aGVs bG8"), refused);
        assert_eq!(base64url_decode("aGVsbG8\n"), refused);
        assert_eq!(base64url_decode("aGVsb"), refused);
        // "-_8" with its last character's unused bits set: a lenient decoder gives the same bytes.
        assert_eq!(base64url_decode("-_9"), refused);
    }

    #[test]
    fn base64url_decode_exact_checks_the_length() {
        assert_eq!(base64url_decode_exact("aGVsbG8", 5).unwrap(), b"hello");
        assert_eq!(
            base64url_decode_exact("aGVsbG8", 4),
            Err(Error::InvalidEncoding)
        );
        assert_eq!(base64url_decode_exact("", 12), Err(Error::InvalidEncoding));
    }

    #[test]
    fn hex_is_lowercase_and_two_characters_per_byte() {
        assert_eq!(hex_encode(&[0x00, 0x0a, 0xff, 0x7b]), "000aff7b");
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_decode("000aff7b").unwrap(), [0x00, 0x0a, 0xff, 0x7b]);
        assert_eq!(hex_decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn hex_decode_refuses_uppercase_odd_lengths_and_other_characters() {
        let refused = Err(Error::InvalidEncoding);
        assert_eq!(hex_decode("0A"), refused);
        assert_eq!(hex_decode("abc"), refused);
        assert_eq!(hex_decode("zz"), refused);
        assert_eq!(hex_decode("0 "), refused);
    }
}
