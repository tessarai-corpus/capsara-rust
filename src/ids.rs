//! Identifier newtypes: capsa, file, party and batch ids.
//!
//! Each wraps the server's string form unchanged and serializes transparently, so a
//! `CapsaId` in JSON is the plain `"capsa_..."` string. Typing them apart keeps an id from being
//! passed where another kind belongs.

use core::convert::Infallible;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Wraps an id string.
            pub fn new(id: impl Into<String>) -> Self {
                Self(id.into())
            }

            /// The id as the server writes it.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consumes the id and returns the inner string.
            #[must_use]
            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", stringify!($name), self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for $name {
            fn from(id: String) -> Self {
                Self(id)
            }
        }

        impl From<&str> for $name {
            fn from(id: &str) -> Self {
                Self(id.to_owned())
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> Self {
                id.0
            }
        }

        impl FromStr for $name {
            type Err = Infallible;

            fn from_str(id: &str) -> Result<Self, Self::Err> {
                Ok(Self(id.to_owned()))
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }
    };
}

id_type! {
    /// A capsa id: `capsa_` followed by 22 URL-safe characters.
    CapsaId
}

id_type! {
    /// A file id inside a capsa: `file_` followed by 16 URL-safe characters and `.enc`.
    FileId
}

id_type! {
    /// A party id: the account a capsa is sent by or to.
    PartyId
}

id_type! {
    /// A batch id returned by an upload, or `batch_<unix ms>` when the server sent none.
    BatchId
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashSet;

    use super::{BatchId, CapsaId, FileId, PartyId};

    #[test]
    fn ids_serialize_as_plain_strings() {
        let id = CapsaId::from("capsa_S7g3qx5jViQ63hdgkYsxqu");
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            "\"capsa_S7g3qx5jViQ63hdgkYsxqu\""
        );
        let back: CapsaId = serde_json::from_str("\"capsa_S7g3qx5jViQ63hdgkYsxqu\"").unwrap();
        assert_eq!(back, id);
        assert_eq!(back, "capsa_S7g3qx5jViQ63hdgkYsxqu");
    }

    #[test]
    fn ids_convert_from_and_to_strings() {
        let party: PartyId = "party_1".parse().unwrap();
        assert_eq!(party.as_str(), "party_1");
        assert_eq!(party.to_string(), "party_1");
        assert_eq!(format!("{party:?}"), "PartyId(\"party_1\")");
        assert_eq!(String::from(party.clone()), "party_1");
        assert_eq!(PartyId::from(String::from("party_1")), party);
        assert_eq!(PartyId::new("party_1").into_string(), "party_1");
        assert_eq!(FileId::from("file_a.enc").as_ref(), "file_a.enc");
        assert_eq!(BatchId::from("batch_1").as_str(), "batch_1");
    }

    #[test]
    fn ids_hash_and_order_by_their_string() {
        let set: HashSet<CapsaId> = ["capsa_b", "capsa_a", "capsa_b"]
            .into_iter()
            .map(CapsaId::from)
            .collect();
        assert_eq!(set.len(), 2);
        let first = CapsaId::from("capsa_a");
        let second = CapsaId::from("capsa_b");
        assert!(first < second);
    }
}
