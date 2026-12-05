//! Checks for the capsa and file ids a caller passes in, made before an id is placed in a URL path.

use crate::crypto::suite::pattern::{is_capsa_id, is_file_id};
use crate::error::{Error, Result};
use crate::ids::{CapsaId, FileId};

/// Message of the `VALIDATION_ERROR` for a capsa id that is not one.
pub(crate) const INVALID_CAPSA_ID_MESSAGE: &str =
    "Invalid capsa ID: expected \"capsa_\" followed by 22 URL-safe characters.";

/// Message of the `VALIDATION_ERROR` for a file id that is not one.
pub(crate) const INVALID_FILE_ID_MESSAGE: &str = "Invalid file ID: expected \"file_\" followed by URL-safe characters and \".enc\", at most 100 characters.";

/// Refuses a capsa id that does not match the id pattern, before it is placed in a URL path: a
/// value with `/`, `?`, `#` or `..` would otherwise address another route.
///
/// # Errors
///
/// `VALIDATION_ERROR` when `id` is not `capsa_` followed by 22 URL-safe characters.
pub(crate) fn assert_capsa_id(id: &CapsaId) -> Result<()> {
    if is_capsa_id(id.as_str()) {
        Ok(())
    } else {
        Err(Error::validation(INVALID_CAPSA_ID_MESSAGE))
    }
}

/// Refuses a file id that does not match the id pattern, before it is placed
/// in a URL path, for the same reason as a capsa id.
///
/// # Errors
///
/// `VALIDATION_ERROR` when `id` is not a file id.
pub(crate) fn assert_file_id(id: &FileId) -> Result<()> {
    if is_file_id(id.as_str()) {
        Ok(())
    } else {
        Err(Error::validation(INVALID_FILE_ID_MESSAGE))
    }
}
