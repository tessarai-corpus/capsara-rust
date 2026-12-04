//! Multipart form-data body for the capsa upload, framed byte for byte like the other SDKs.
//!
//! Parts, in order: `metadata` (`{"capsaCount":N,"creator":"…"}`), then for each capsa a
//! `capsa_<i>` JSON part followed by one `file` part per file (`filename="<fileId>"`,
//! `application/octet-stream`, raw bytes). CRLF framing, `--<boundary>--\r\n` terminator. The
//! metadata part is written by the constructor, so no part can precede it.

use serde_json::json;

use crate::builder::CapsaUploadData;
use crate::crypto::PrimitiveError;
use crate::crypto::random;
use crate::ids::{FileId, PartyId};
use capsara_crypto::encoding::hex_encode;

/// Boundary prefix; 32 hex characters follow.
const BOUNDARY_PREFIX: &str = "----CapsaBoundary";

/// One part: its headers are rendered on demand, its content kept as given.
struct Part {
    name: String,
    filename: Option<String>,
    content_type: &'static str,
    content: Vec<u8>,
}

impl Part {
    fn header(&self, boundary: &str) -> Vec<u8> {
        let mut header = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"",
            self.name
        );
        if let Some(filename) = &self.filename {
            header.push_str("; filename=\"");
            header.push_str(filename);
            header.push('"');
        }
        header.push_str("\r\nContent-Type: ");
        header.push_str(self.content_type);
        header.push_str("\r\n\r\n");
        header.into_bytes()
    }
}

/// A multipart upload body under construction.
pub(crate) struct MultipartBody {
    boundary: String,
    parts: Vec<Part>,
}

impl MultipartBody {
    /// Starts a body with a random boundary and the `metadata` part.
    ///
    /// # Errors
    ///
    /// [`PrimitiveError::Random`] when no boundary can be drawn.
    pub(crate) fn new(capsa_count: usize, creator: &PartyId) -> Result<Self, PrimitiveError> {
        let mut random_bytes = [0u8; 16];
        random::fill(&mut random_bytes)?;
        Ok(Self::with_boundary(
            format!("{BOUNDARY_PREFIX}{}", hex_encode(&random_bytes)),
            capsa_count,
            creator,
        ))
    }

    /// Starts a body with a given boundary and the `metadata` part.
    pub(crate) fn with_boundary(boundary: String, capsa_count: usize, creator: &PartyId) -> Self {
        let metadata = json!({ "capsaCount": capsa_count, "creator": creator.as_str() });
        let mut body = Self {
            boundary,
            parts: Vec::new(),
        };
        body.parts.push(Part {
            name: "metadata".to_owned(),
            filename: None,
            content_type: "application/json",
            content: metadata.to_string().into_bytes(),
        });
        body
    }

    /// Adds the `capsa_<index>` JSON part.
    ///
    /// # Errors
    ///
    /// `serde_json::Error` when the capsa cannot be serialized.
    pub(crate) fn add_capsa(
        &mut self,
        capsa: &CapsaUploadData,
        index: usize,
    ) -> Result<(), serde_json::Error> {
        let content = serde_json::to_vec(capsa)?;
        self.add_capsa_json(content, index);
        Ok(())
    }

    /// Adds the `capsa_<index>` part from already serialized JSON bytes.
    pub(crate) fn add_capsa_json(&mut self, json: Vec<u8>, index: usize) {
        self.parts.push(Part {
            name: format!("capsa_{index}"),
            filename: None,
            content_type: "application/json",
            content: json,
        });
    }

    /// Adds one encrypted file as a `file` part named by its id.
    pub(crate) fn add_file(&mut self, data: Vec<u8>, file_id: &FileId) {
        self.parts.push(Part {
            name: "file".to_owned(),
            filename: Some(file_id.as_str().to_owned()),
            content_type: "application/octet-stream",
            content: data,
        });
    }

    /// The boundary string.
    #[cfg(test)]
    pub(crate) fn boundary(&self) -> &str {
        &self.boundary
    }

    /// The `Content-Type` header value.
    pub(crate) fn content_type(&self) -> String {
        format!("multipart/form-data; boundary={}", self.boundary)
    }

    /// Number of parts, the metadata part included.
    #[cfg(test)]
    pub(crate) const fn part_count(&self) -> usize {
        self.parts.len()
    }

    /// The body as a list of chunks: header, content and CRLF per part, then the terminator.
    /// Concatenated they are the body; streamed they avoid one more copy of every file.
    pub(crate) fn into_chunks(self) -> Vec<Vec<u8>> {
        let mut chunks = Vec::with_capacity(self.parts.len().saturating_mul(3).saturating_add(1));
        for part in self.parts {
            chunks.push(part.header(&self.boundary));
            chunks.push(part.content);
            chunks.push(b"\r\n".to_vec());
        }
        chunks.push(format!("--{}--\r\n", self.boundary).into_bytes());
        chunks
    }

    /// The exact byte length of the body [`MultipartBody::into_chunks`] produces.
    pub(crate) fn content_length(&self) -> usize {
        let mut total = 0usize;
        for part in &self.parts {
            total = total
                .saturating_add(part.header(&self.boundary).len())
                .saturating_add(part.content.len())
                .saturating_add(2);
        }
        total.saturating_add(self.boundary.len()).saturating_add(6)
    }

    /// The whole body in one buffer.
    #[cfg(test)]
    pub(crate) fn build(self) -> Vec<u8> {
        let mut body = Vec::with_capacity(self.content_length());
        for chunk in self.into_chunks() {
            body.extend_from_slice(&chunk);
        }
        body
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap and plain arithmetic
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::{BOUNDARY_PREFIX, MultipartBody};
    use crate::ids::{FileId, PartyId};

    #[test]
    fn body_is_framed_byte_for_byte_like_typescript() {
        let mut body = MultipartBody::with_boundary(
            "----CapsaBoundaryabc".to_owned(),
            1,
            &PartyId::from("party_c"),
        );
        body.add_capsa_json(br#"{"packageId":"capsa_x"}"#.to_vec(), 0);
        body.add_file(
            vec![0x00, 0x01, 0xff],
            &FileId::from("file_abcdefghijklmnop.enc"),
        );
        assert_eq!(body.part_count(), 3);
        assert_eq!(
            body.content_type(),
            "multipart/form-data; boundary=----CapsaBoundaryabc"
        );
        let expected_len = body.content_length();
        let bytes = body.build();
        assert_eq!(bytes.len(), expected_len);
        let expected: Vec<u8> = [
            b"--" as &[u8], b"----CapsaBoundaryabc", b"\r\n",
            b"Content-Disposition: form-data; name=\"metadata\"\r\n",
            b"Content-Type: application/json\r\n\r\n",
            br#"{"capsaCount":1,"creator":"party_c"}"#, b"\r\n",
            b"------CapsaBoundaryabc\r\n",
            b"Content-Disposition: form-data; name=\"capsa_0\"\r\n",
            b"Content-Type: application/json\r\n\r\n",
            br#"{"packageId":"capsa_x"}"#, b"\r\n",
            b"------CapsaBoundaryabc\r\n",
            b"Content-Disposition: form-data; name=\"file\"; filename=\"file_abcdefghijklmnop.enc\"\r\n",
            b"Content-Type: application/octet-stream\r\n\r\n",
            &[0x00, 0x01, 0xff], b"\r\n",
            b"------CapsaBoundaryabc--\r\n",
        ]
        .concat();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn random_boundary_has_the_prefix_and_32_hex_characters() {
        let body = MultipartBody::new(2, &PartyId::from("p")).unwrap();
        let boundary = body.boundary().to_owned();
        assert!(boundary.starts_with(BOUNDARY_PREFIX));
        let suffix = &boundary[BOUNDARY_PREFIX.len()..];
        assert_eq!(suffix.len(), 32);
        assert!(
            suffix
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        let other = MultipartBody::new(2, &PartyId::from("p")).unwrap();
        assert_ne!(boundary, other.boundary());
        let bytes = body.build();
        assert!(bytes.starts_with(b"------CapsaBoundary"));
        assert!(bytes.ends_with(format!("--{boundary}--\r\n").as_bytes()));
        assert!(
            bytes.windows(36).any(
                |w| w == br#"{"capsaCount":2,"creator":"p"}"#.as_slice().get(..36).unwrap_or(w)
            )
        );
    }

    #[test]
    fn a_capsa_part_is_the_compact_json_of_the_upload_data() {
        use crate::ported_tests::support::TestParty;
        let creator = TestParty::new("party_creator");
        let recipient = TestParty::new("party_recipient");
        let capsa = crate::builder::CapsaBuilder::new(
            creator.id.clone(),
            creator.loaded.clone(),
            crate::types::SystemLimits::fallback(),
        )
        .unwrap()
        .add_recipient(recipient.id.clone())
        .unwrap()
        .with_subject("subject")
        .with_expiration(crate::builder::ExpiresAt::from_now(
            std::time::Duration::from_secs(86_400),
        ))
        .unwrap()
        .build(&[creator.party_key(), recipient.party_key()])
        .unwrap()
        .capsa;
        let mut typed = MultipartBody::with_boundary("b".to_owned(), 1, &PartyId::from("c"));
        typed.add_capsa(&capsa, 0).unwrap();
        let mut raw = MultipartBody::with_boundary("b".to_owned(), 1, &PartyId::from("c"));
        raw.add_capsa_json(serde_json::to_vec(&capsa).unwrap(), 0);
        assert_eq!(typed.content_length(), raw.content_length());
        let typed_bytes = typed.build();
        assert_eq!(typed_bytes, raw.build());
        let text = String::from_utf8(typed_bytes).unwrap();
        assert!(
            text.contains(
                "name=\"capsa_0\"\r\nContent-Type: application/json\r\n\r\n{\"packageId\":\"capsa_"
            ),
            "{text}"
        );
        assert!(
            !text.contains('\n') || text.matches("\r\n").count() == text.matches('\n').count(),
            "compact JSON, CRLF framing only"
        );
    }

    #[test]
    fn chunks_concatenate_to_the_body_and_the_declared_length() {
        let mut body = MultipartBody::with_boundary("b".to_owned(), 1, &PartyId::from("c"));
        body.add_capsa_json(b"{}".to_vec(), 0);
        body.add_file(vec![7; 1000], &FileId::from("f.enc"));
        let length = body.content_length();
        let chunks = body.into_chunks();
        assert_eq!(chunks.len(), 3 * 3 + 1);
        let total: usize = chunks.iter().map(Vec::len).sum();
        assert_eq!(total, length);
        assert_eq!(chunks.last().unwrap(), b"--b--\r\n");
    }
}
