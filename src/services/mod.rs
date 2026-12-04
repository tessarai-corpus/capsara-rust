//! Service layer: one module per API resource, all sending through the shared transport and
//! the authenticated request path.

pub(crate) mod account;
pub(crate) mod audit;
pub(crate) mod auth;
pub(crate) mod capsa;
pub(crate) mod download;
pub(crate) mod keys;
pub(crate) mod limits;
pub(crate) mod upload;
