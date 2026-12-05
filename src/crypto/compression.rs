//! Gzip before encryption: compress at 150 bytes and above, and keep the result only when it is
//! smaller than the original.

use std::io::Write as _;

use flate2::Compression;
use flate2::write::GzEncoder;

use super::PrimitiveError;

/// Files below this size are never compressed: the gzip header outweighs the saving.
pub(crate) const MIN_COMPRESSION_SIZE: usize = 150;

/// The only compression algorithm the SDKs use, as the wire names it.
pub(crate) const ALGORITHM: &str = "gzip";

/// The bytes to encrypt, and whether they are the gzip of the original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompressionOutcome {
    /// The gzip output when `compressed`, otherwise the original data.
    pub(crate) data: Vec<u8>,
    /// Whether `data` is compressed.
    pub(crate) compressed: bool,
    /// The size of the original data.
    pub(crate) original_size: usize,
}

/// Whether a file of `size` bytes is a candidate for compression.
pub(crate) const fn should_compress(size: usize) -> bool {
    size >= MIN_COMPRESSION_SIZE
}

/// Compresses `data` with gzip at the default level.
///
/// # Errors
///
/// [`PrimitiveError::Compression`] when the encoder fails.
pub(crate) fn compress(data: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(data.len()), Compression::default());
    encoder
        .write_all(data)
        .and_then(|()| encoder.finish())
        .map_err(|error| PrimitiveError::Compression(error.to_string()))
}

/// Decompresses gzip data, every concatenated member. The receiver does not use it: a
/// download is decompressed under the signed size (`decrypt_file_blob`).
#[cfg(test)]
pub(crate) fn decompress(data: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut output = Vec::new();
    flate2::read::MultiGzDecoder::new(data)
        .read_to_end(&mut output)
        .map(|_| output)
}

/// Gzips data of at least [`MIN_COMPRESSION_SIZE`] bytes, keeping the gzip only when it is
/// smaller than the original. Otherwise the original data comes back with `compressed: false`.
///
/// # Errors
///
/// [`PrimitiveError::Compression`] when the encoder fails.
pub(crate) fn compress_if_beneficial(data: Vec<u8>) -> Result<CompressionOutcome, PrimitiveError> {
    let original_size = data.len();
    if should_compress(original_size) {
        let compressed = compress(&data)?;
        if compressed.len() < original_size {
            return Ok(CompressionOutcome {
                data: compressed,
                compressed: true,
                original_size,
            });
        }
    }
    Ok(CompressionOutcome {
        data,
        compressed: false,
        original_size,
    })
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{
        MIN_COMPRESSION_SIZE, compress, compress_if_beneficial, decompress, should_compress,
    };

    #[test]
    fn multi_member_gzip_decodes_every_member_like_node_gunzip() {
        let first = vec![b'a'; 300];
        let second = vec![b'b'; 200];
        let mut concatenated = compress(&first).unwrap();
        concatenated.extend(compress(&second).unwrap());
        let decoded = decompress(&concatenated).unwrap();
        assert_eq!(decoded.len(), 500);
        assert_eq!(&decoded[..300], first.as_slice());
        assert_eq!(&decoded[300..], second.as_slice());
    }

    #[test]
    fn threshold_is_150_bytes() {
        assert_eq!(MIN_COMPRESSION_SIZE, 150);
        assert!(!should_compress(0));
        assert!(!should_compress(149));
        assert!(should_compress(150));
        assert!(should_compress(151));
    }

    #[test]
    fn gzip_output_starts_with_the_magic_bytes_and_round_trips() {
        let data = b"Capsara ".repeat(100);
        let gz = compress(&data).unwrap();
        assert_eq!(&gz[..2], &[0x1f, 0x8b]);
        assert!(gz.len() < data.len());
        assert_eq!(decompress(&gz).unwrap(), data);
    }

    #[test]
    fn empty_input_round_trips_through_gzip() {
        let gz = compress(b"").unwrap();
        assert_eq!(decompress(&gz).unwrap(), b"");
    }

    #[test]
    fn decompress_rejects_non_gzip_truncated_and_corrupt_input() {
        assert!(decompress(b"not gzip at all").is_err());
        assert!(decompress(&[0x1f, 0x8b]).is_err());
        let gz = compress(&b"x".repeat(500)).unwrap();
        assert!(decompress(&gz[..gz.len() / 2]).is_err());
        let mut corrupt = gz;
        corrupt[12] ^= 0xff;
        assert!(decompress(&corrupt).is_err());
    }

    #[test]
    fn keeps_the_gzip_only_when_it_is_smaller() {
        let below = vec![b'A'; 149];
        let outcome = compress_if_beneficial(below.clone()).unwrap();
        assert!(!outcome.compressed);
        assert_eq!(outcome.data, below);
        assert_eq!(outcome.original_size, 149);

        let repetitive = vec![b'A'; 150];
        let outcome = compress_if_beneficial(repetitive.clone()).unwrap();
        assert!(outcome.compressed);
        assert!(outcome.data.len() < 150);
        assert_eq!(outcome.original_size, 150);
        assert_eq!(decompress(&outcome.data).unwrap(), repetitive);

        // A gzip member is itself incompressible: the plain bytes are kept.
        let already = compress(&b"Capsara ".repeat(200)).unwrap();
        let outcome = compress_if_beneficial(already.clone()).unwrap();
        assert!(!outcome.compressed);
        assert_eq!(outcome.data, already);
    }
}
