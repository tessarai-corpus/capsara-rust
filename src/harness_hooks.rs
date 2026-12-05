//! Token hooks for the golden test harness, compiled only with the `harness-hooks` cargo feature.
//!
//! The goldens corrupt a stored token and watch the client refresh it, the way the .NET harness
//! reaches its auth service by reflection. These functions exist for that harness alone: they
//! are hidden from the documentation, off by default, and no application should enable them.

use crate::client::CapsaraClient;
use crate::secrets::{AccessToken, RefreshToken};

/// The access token the client holds, when it has one.
#[must_use]
pub fn get_access_token(client: &CapsaraClient) -> Option<AccessToken> {
    client.auth_service().token()
}

/// Replaces the stored access token; its claims are checked and a mismatch is reported through
/// the logger, as for a token the caller supplies.
pub fn set_access_token(client: &CapsaraClient, token: AccessToken) {
    client.auth_service().set_token(token);
}

/// The refresh token the client holds, when it has one.
#[must_use]
pub fn get_refresh_token(client: &CapsaraClient) -> Option<RefreshToken> {
    client.auth_service().refresh_token()
}

/// Replaces the stored refresh token.
pub fn set_refresh_token(client: &CapsaraClient, token: RefreshToken) {
    client.auth_service().set_refresh_token(token);
}

/// The public key bundle and fingerprint a private key bundle text derives, as the SDK's own
/// loader computes them.
///
/// # Errors
///
/// `INVALID_PRIVATE_KEY` when the text is not a valid private key bundle.
pub fn load_private_key_bundle(
    text: &str,
) -> crate::Result<(crate::types::PublicKeyBundle, String)> {
    let loaded = crate::crypto::suite::bundle::parse_private_bundle(text)
        .map_err(|error| crate::error::Error::from_suite(&error, serde_json::Value::Null))?;
    Ok((
        crate::types::PublicKeyBundle::from_json(crate::crypto::suite::bundle::public_bundle_json(
            &loaded.public,
        )),
        loaded.fingerprint.clone(),
    ))
}
