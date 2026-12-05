//! Small utilities shared by the builder and the services: file-name checks, MIME lookup and
//! JavaScript-compatible UTC time handling.

pub(crate) mod clock;
pub(crate) mod filename_check;
pub(crate) mod ids;
pub(crate) mod mimetype;
pub(crate) mod on_behalf_of;
pub(crate) mod safe_filename;
pub(crate) mod time;
pub(crate) mod version;
