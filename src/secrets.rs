//! Secret-bearing newtypes: zeroized on drop, never printed, never serialized.
//!
//! `Debug` and `Display` on every secret print `<redacted>`. The one deliberate way to read a
//! secret is its `as_str` method, documented under `# Security`.

use core::fmt;

use serde::Deserialize;
use zeroize::Zeroizing;

macro_rules! secret_string {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name(Zeroizing<String>);

        impl $name {
            /// Wraps the secret text.
            pub fn new(secret: impl Into<String>) -> Self {
                Self(Zeroizing::new(secret.into()))
            }

            /// The secret text.
            ///
            /// # Security
            ///
            /// This is the only way to read the value. Pass the result straight to the operation
            /// that needs it; do not log or store the returned `&str`.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Whether the secret is the empty string.
            #[must_use]
            pub fn is_empty(&self) -> bool {
                self.0.is_empty()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(<redacted>)", stringify!($name))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("<redacted>")
            }
        }

        impl From<String> for $name {
            fn from(secret: String) -> Self {
                Self::new(secret)
            }
        }

        impl From<&str> for $name {
            fn from(secret: &str) -> Self {
                Self::new(secret)
            }
        }
    };
}

secret_string! {
    /// A private key bundle as text, the value `set_private_key` takes.
    ///
    /// It is the JSON text file with `"type": "capsara-private-key-bundle"`. It is plaintext
    /// secret material; storing it securely is the application's responsibility.
    PrivateKeyBundle
}

secret_string! {
    /// A party's login password.
    Password
}

secret_string! {
    /// A bearer access token.
    AccessToken
}

secret_string! {
    /// A refresh token.
    RefreshToken
}

/// Tokens arrive in the login and refresh responses, so they deserialize; they never serialize.
impl<'de> Deserialize<'de> for AccessToken {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

impl<'de> Deserialize<'de> for RefreshToken {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// The AES-256-GCM master key of one capsa.
///
/// Every copy zeroizes its bytes when dropped, and `Debug` prints a placeholder instead of
/// the key.
#[derive(Clone)]
pub(crate) struct MasterKey(Zeroizing<[u8; Self::LEN]>);

impl MasterKey {
    /// Length of an AES-256 key in bytes.
    pub(crate) const LEN: usize = 32;

    /// Creates an all-zero key for a caller that fills it in place.
    pub(crate) fn zeroed() -> Self {
        Self(Zeroizing::new([0u8; Self::LEN]))
    }

    /// Copies a 32-byte slice into a new key; `None` when the length is wrong.
    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::LEN {
            return None;
        }
        let mut key = Self::zeroed();
        key.0.copy_from_slice(bytes);
        Some(key)
    }

    /// The raw key bytes.
    pub(crate) fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The raw key bytes, writable, for filling from the CSPRNG.
    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8; Self::LEN] {
        &mut self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap, indexing and plain arithmetic
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::{AccessToken, MasterKey, Password, PrivateKeyBundle, RefreshToken};

    #[test]
    fn master_key_debug_output_never_contains_key_bytes() {
        let key = MasterKey::from_slice(&[0xAB; 32]).unwrap();
        let printed = format!("{key:?}");
        assert_eq!(printed, "MasterKey(<redacted>)");
        assert!(!printed.contains("ab"), "{printed}");
    }

    #[test]
    fn master_key_from_slice_rejects_every_length_but_32() {
        for len in [0usize, 1, 16, 31, 33, 64] {
            assert!(
                MasterKey::from_slice(&vec![1u8; len]).is_none(),
                "len {len}"
            );
        }
        assert!(MasterKey::from_slice(&[1u8; 32]).is_some());
    }

    #[test]
    fn master_key_clones_are_independent_copies() {
        let mut key = MasterKey::zeroed();
        key.as_mut_bytes()[0] = 7;
        let copy = key.clone();
        key.as_mut_bytes()[0] = 9;
        assert_eq!(copy.as_bytes()[0], 7);
        assert_eq!(key.as_bytes()[0], 9);
    }

    #[test]
    fn secret_strings_redact_debug_and_display_but_expose_as_str() {
        let secret = "{\n  \"type\": \"capsara-private-key-bundle\",\n  \"mlKem1024Seed\": \"SECRETMATERIAL\"\n}\n";
        let key = PrivateKeyBundle::from(secret);
        assert_eq!(format!("{key:?}"), "PrivateKeyBundle(<redacted>)");
        assert_eq!(key.to_string(), "<redacted>");
        assert_eq!(key.as_str(), secret);
        assert!(!format!("{key:?}").contains("SECRET"));

        let password = Password::new("hunter2");
        assert_eq!(format!("{password:?}"), "Password(<redacted>)");
        assert!(!format!("{password:?}").contains("hunter2"));
        assert!(!password.is_empty());
        assert!(Password::new("").is_empty());

        let access = AccessToken::from(String::from("eyJ.access.sig"));
        let refresh = RefreshToken::from("refresh-token");
        assert_eq!(
            format!("{access:?} {refresh}"),
            "AccessToken(<redacted>) <redacted>"
        );
        assert_eq!(format!("{refresh:?}"), "RefreshToken(<redacted>)");
        assert_eq!(access.as_str(), "eyJ.access.sig");
        assert_eq!(access.clone().as_str(), access.as_str());
    }

    #[test]
    fn tokens_deserialize_from_json_strings() {
        let access: AccessToken = serde_json::from_str("\"abc\"").unwrap();
        assert_eq!(access.as_str(), "abc");
        let refresh: RefreshToken = serde_json::from_str("\"def\"").unwrap();
        assert_eq!(refresh.as_str(), "def");
    }
}
