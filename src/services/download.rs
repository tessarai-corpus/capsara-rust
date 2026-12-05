//! File download: the SAS URL from the API, the encrypted bytes from blob
//! storage, then the signed size and hash before anything is decrypted, and the safe
//! file name.

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};

use crate::crypto::suite::{SuiteCode, SuiteError};
use crate::decrypt::{VerifiedFile, decrypt_file_blob, decrypt_filename};
use crate::error::{ApiDomain, CryptoError, Error, Result, StateError, StateErrorCode};
use crate::http::{ApiRequest, Fetched};
use crate::ids::{CapsaId, FileId};
use crate::secrets::MasterKey;
use crate::services::auth::AuthService;
use crate::types::{DecryptedFile, DecryptedFileInfo};
use crate::util::ids::{assert_capsa_id, assert_file_id};
use crate::util::on_behalf_of::OnBehalfOf;
use crate::util::safe_filename::sanitize_filename;

/// The download URL is requested with this validity, in minutes.
pub(crate) const DOWNLOAD_URL_EXPIRES_MINUTES: u32 = 60;

/// The text a blob transport failure contributes to `DOWNLOAD_FAILED`: the transport's own
/// words (`details.originalError`, e.g. `timeout of 60000ms exceeded` or a dropped connection),
/// as the TypeScript `downloadFailed` wraps the axios error's message; the error's message
/// when there are none.
fn transport_text(error: &Error) -> String {
    error
        .details()
        .and_then(|details| details.get("originalError"))
        .and_then(Value::as_str)
        .map_or_else(|| error.message(), str::to_owned)
}

/// Why the blob of a file was not fetched.
enum BlobFailure {
    /// More bytes arrived than the signed size: they cannot be the signed blob.
    LongerThanSigned,
    /// The transport or the storage service failed; the text goes into `DOWNLOAD_FAILED`.
    Failed(String),
}

/// `/api/capsas/{id}/files/{fileId}/download` and the blob fetch.
pub(crate) struct DownloadService {
    auth: Arc<AuthService>,
    http: Arc<crate::http::HttpClient>,
}

impl DownloadService {
    /// A service sending API requests through `auth` and blob requests through `http`.
    pub(crate) const fn new(auth: Arc<AuthService>, http: Arc<crate::http::HttpClient>) -> Self {
        Self { auth, http }
    }

    /// Asks the API for a time-limited download URL.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for a capsa or file id that is not one, before any request; the
    /// server's error (capsa domain); `NETWORK_ERROR`; `INVALID_RESPONSE` with
    /// `details.capsaId` and `details.fileId` for a body that carries no download URL.
    pub(crate) async fn get_file_download_url(
        &self,
        capsa_id: &CapsaId,
        file_id: &FileId,
        on_behalf_of: Option<&OnBehalfOf>,
    ) -> Result<(String, String)> {
        // Both ids and `on_behalf_of` are checked before they are placed in the request.
        assert_capsa_id(capsa_id)?;
        assert_file_id(file_id)?;
        if let Some(value) = on_behalf_of {
            value.check()?;
        }
        let request = OnBehalfOf::add_to_query(
            on_behalf_of,
            ApiRequest::get(format!("/api/capsas/{capsa_id}/files/{file_id}/download"))
                .query("expires", &DOWNLOAD_URL_EXPIRES_MINUTES),
        );
        let response = self
            .auth
            .send_authenticated(request)
            .await
            .map_err(|error| error.for_domain(ApiDomain::Capsa))?
            .into_result(ApiDomain::Capsa)?;
        let body = response.json();
        let text = |name: &str| {
            body.as_ref()
                .and_then(Value::as_object)
                .and_then(|body| body.get(name))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        // The body must be an object that carries the URL: without one there is nothing to fetch.
        let download_url = text("downloadUrl");
        if download_url.is_empty() {
            return Err(StateError::new(
                StateErrorCode::InvalidResponse,
                format!("The server returned an unexpected download response body for file {file_id} in capsa {capsa_id}."),
            )
            .with_details(json!({ "capsaId": capsa_id.as_str(), "fileId": file_id.as_str() }))
            .into());
        }
        Ok((download_url, text("expiresAt")))
    }

    /// Fetches the encrypted bytes from the SAS URL with the shared retry policy. The body is
    /// streamed, counted as it arrives and bounded by the file's signed size; a transfer on
    /// which nothing arrives for the download timeout is abandoned.
    async fn fetch_blob(
        &self,
        url: &str,
        signed_size: u64,
    ) -> std::result::Result<Vec<u8>, BlobFailure> {
        // A signed size this platform cannot address is larger than any body it could hold.
        let limit = usize::try_from(signed_size).unwrap_or(usize::MAX);
        let mut budget = 0;
        let fetched = self
            .http
            .send_blob_of_size(url, &mut budget, limit)
            .await
            .map_err(|error| BlobFailure::Failed(transport_text(&error)))?;
        match fetched {
            Fetched::TooLarge(_) => Err(BlobFailure::LongerThanSigned),
            Fetched::Response(response) if response.is_success() => Ok(response.body),
            Fetched::Response(response) => Err(BlobFailure::Failed(format!(
                "Request failed with status code {}",
                response.status
            ))),
        }
    }

    /// Fetches one file of a verified capsa, checks it against the signed size and hash, then
    /// decrypts it, decompresses it within the limits, and decrypts its name.
    async fn fetch_and_open(
        &self,
        capsa_id: &CapsaId,
        file_id: &FileId,
        master_key: &MasterKey,
        metadata: &VerifiedFile,
        max_decompressed_size: u64,
        on_behalf_of: Option<&OnBehalfOf>,
    ) -> Result<(Vec<u8>, String)> {
        let (download_url, _) = self
            .get_file_download_url(capsa_id, file_id, on_behalf_of)
            .await?;
        let wrap = |cause: &str| -> Error {
            CryptoError::download_failed(capsa_id.as_str(), file_id.as_str(), cause).into()
        };
        let blob = match self.fetch_blob(&download_url, metadata.size).await {
            Ok(blob) => blob,
            // More bytes than the signed size cannot be the signed blob: refused before
            // anything is hashed.
            Err(BlobFailure::LongerThanSigned) => {
                return Err(Error::from_suite(
                    &SuiteError::new(
                        SuiteCode::FileHashMismatch,
                        "the blob is longer than the signed size",
                    ),
                    json!({ "capsaId": capsa_id.as_str(), "fileId": file_id.as_str() }),
                ));
            }
            Err(BlobFailure::Failed(cause)) => return Err(wrap(&cause)),
        };
        // Nothing is decrypted until the whole blob matches its signed hash.
        let data = decrypt_file_blob(
            master_key,
            metadata,
            blob,
            capsa_id.as_str(),
            file_id.as_str(),
            max_decompressed_size,
        )?;
        let filename = decrypt_filename(
            &metadata.encrypted_filename,
            master_key,
            &metadata.filename_iv,
            &metadata.filename_auth_tag,
        )
        .map_err(|cause| wrap(&cause))?;
        Ok((data, filename))
    }

    /// Downloads and decrypts one file into memory. `metadata` is the file's entry from the
    /// verified capsa, never from a download response.
    ///
    /// # Errors
    ///
    /// The errors of [`DownloadService::get_file_download_url`]; `FILE_HASH_MISMATCH` when the
    /// bytes are not the signed ones; `DOWNLOAD_FAILED` when the file cannot be fetched,
    /// decrypted or decompressed within the limits, or its name cannot be decrypted.
    pub(crate) async fn download_and_decrypt(
        &self,
        capsa_id: &CapsaId,
        file_id: &FileId,
        master_key: &MasterKey,
        metadata: &VerifiedFile,
        max_decompressed_size: u64,
        on_behalf_of: Option<&OnBehalfOf>,
    ) -> Result<DecryptedFile> {
        let (data, filename) = self
            .fetch_and_open(
                capsa_id,
                file_id,
                master_key,
                metadata,
                max_decompressed_size,
                on_behalf_of,
            )
            .await?;
        let safe_filename = sanitize_filename(&filename);
        Ok(DecryptedFile::new(data, filename, safe_filename))
    }

    /// Downloads and decrypts one file into `sink`. Nothing is written until the whole blob has
    /// matched its signed hash, been decrypted and, when compressed, decompressed to exactly its
    /// signed size.
    ///
    /// # Errors
    ///
    /// As [`DownloadService::download_and_decrypt`]; a write failure on the sink is `Io`.
    // reason: the file's identity, its verified metadata, the size limit, whom it is for and
    // the sink are all needed, as in `download_and_decrypt`
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn download_and_decrypt_to<W: AsyncWrite + Unpin>(
        &self,
        capsa_id: &CapsaId,
        file_id: &FileId,
        master_key: &MasterKey,
        metadata: &VerifiedFile,
        max_decompressed_size: u64,
        on_behalf_of: Option<&OnBehalfOf>,
        mut sink: W,
    ) -> Result<DecryptedFileInfo> {
        let (data, filename) = self
            .fetch_and_open(
                capsa_id,
                file_id,
                master_key,
                metadata,
                max_decompressed_size,
                on_behalf_of,
            )
            .await?;
        let safe_filename = sanitize_filename(&filename);
        sink.write_all(&data).await?;
        sink.flush().await?;
        let written = u64::try_from(data.len()).unwrap_or(u64::MAX);
        Ok(DecryptedFileInfo::new(filename, safe_filename, written))
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used)]
mod tests {
    use super::transport_text;
    use crate::error::{CryptoError, Error};

    #[test]
    fn download_failed_carries_the_transport_words_like_typescript() {
        // A blob timeout: NETWORK_ERROR with the axios wording in originalError
        let timeout = Error::network("timeout of 60000ms exceeded");
        assert_eq!(transport_text(&timeout), "timeout of 60000ms exceeded");
        let failed =
            CryptoError::download_failed("capsa_x", "file_y.enc", &transport_text(&timeout));
        assert_eq!(
            failed.message,
            "Failed to download file file_y.enc from capsa capsa_x: timeout of 60000ms exceeded"
        );
        assert_eq!(
            failed.details.as_ref().unwrap()["originalError"],
            "timeout of 60000ms exceeded"
        );
        // An error without transport details falls back to its message
        let other = Error::validation("x");
        assert_eq!(transport_text(&other), "x");
    }
}
