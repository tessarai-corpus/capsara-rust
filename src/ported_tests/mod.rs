//! Ports of the TypeScript unit tests for the error, limits and model layers.
//!
//! Every case cites its TS file; cases with no Rust counterpart are not ported.

mod auth;
mod builder;
mod cache;
mod client;
mod decrypt;
mod download;
mod errors;
mod filename_check;
mod http;
mod keys;
mod limits;
mod mimetype;
mod models;
mod multipart;
mod real_time;
mod services;
pub(crate) mod support;
mod upload;
mod version;
