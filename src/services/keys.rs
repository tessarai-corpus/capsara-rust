//! Party key management: fetching public keys for the creator, the recipients and their delegates.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::crypto::suite::SuiteCode;
use crate::crypto::suite::json_text::{Refused, Step, parse_json_body};
use crate::error::{ApiDomain, Error, Result, StateError, StateErrorCode};
use crate::http::ApiRequest;
use crate::ids::PartyId;
use crate::services::auth::AuthService;
use crate::types::{IsDelegate, PartyKey};

/// A fault inside a party's public key bundle is that bundle's error; anywhere else it is the
/// response's.
fn party_keys_fault_code(path: &[Step]) -> SuiteCode {
    match path {
        [first, second, third, ..]
            if first.is_name("parties")
                && second.is_index()
                && third.is_name("publicKeyBundle") =>
        {
            SuiteCode::InvalidPublicKey
        }
        _ => SuiteCode::ValidationError,
    }
}

/// The party record the server sends: `id` and `fingerprint` are always written and are non-empty
/// strings, `publicKeyBundle` is always written and is not null; `isDelegate` is sent only for a
/// delegate and is then a list of party ids. Anything else is not the server's shape. Whether the
/// bundle is a valid CAPSARA-PQ1 bundle (`INVALID_PUBLIC_KEY`), and whether the fingerprint is its
/// fingerprint (`FINGERPRINT_MISMATCH`), is checked by the builder before it wraps to it. The
/// same rule in every SDK.
fn is_party_key(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let non_empty = |name: &str| {
        object
            .get(name)
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty())
    };
    let delegate_ok = match object.get("isDelegate") {
        None => true,
        Some(Value::Array(ids)) => ids.iter().all(Value::is_string),
        Some(_) => false,
    };
    non_empty("id")
        && object
            .get("publicKeyBundle")
            .is_some_and(|bundle| !bundle.is_null())
        && non_empty("fingerprint")
        && delegate_ok
}

/// Ids are requested in pages of this many.
pub(crate) const MAX_PARTY_IDS_PER_REQUEST: usize = 500;

/// Merges two records of one party: their `isDelegate` lists are united; a flag gives way to a
/// list; an existing value is otherwise kept.
pub(crate) fn merge_party_key(existing: PartyKey, next: PartyKey) -> PartyKey {
    let mut acting_for: Vec<PartyId> = Vec::new();
    for value in [&existing.is_delegate, &next.is_delegate] {
        if let Some(IsDelegate::ActingFor(list)) = value {
            for party in list {
                if !acting_for.contains(party) {
                    acting_for.push(party.clone());
                }
            }
        }
    }
    if acting_for.is_empty() {
        if existing.is_delegate.is_none() && next.is_delegate.is_some() {
            return PartyKey {
                is_delegate: next.is_delegate,
                ..existing
            };
        }
        return existing;
    }
    PartyKey {
        is_delegate: Some(IsDelegate::ActingFor(acting_for)),
        ..existing
    }
}

/// `POST /api/party/keys`.
pub(crate) struct KeyService {
    auth: Arc<AuthService>,
}

impl KeyService {
    /// A service sending through `auth`.
    pub(crate) const fn new(auth: Arc<AuthService>) -> Self {
        Self { auth }
    }

    /// Fetches the registered public keys of `party_ids`, de-duplicated, in pages of 500.
    ///
    /// # Errors
    ///
    /// The server's error (base domain), `NETWORK_ERROR`, the code of a JSON text fault
    /// (`INVALID_PUBLIC_KEY` inside a bundle, else `VALIDATION_ERROR`), or `INVALID_RESPONSE` for
    /// a body that is not an object.
    pub(crate) async fn fetch_party_keys(&self, party_ids: &[PartyId]) -> Result<Vec<PartyKey>> {
        let mut ids: Vec<&PartyId> = Vec::new();
        for id in party_ids {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        let mut parties: Vec<PartyKey> = Vec::new();
        for page in ids.chunks(MAX_PARTY_IDS_PER_REQUEST) {
            let body = json!({ "ids": page.iter().map(|id| id.as_str()).collect::<Vec<_>>() });
            let response = self
                .auth
                .send_authenticated(ApiRequest::post("/api/party/keys", body))
                .await?
                .into_result(ApiDomain::Base)?;
            let invalid = || {
                Error::State(StateError::new(
                    StateErrorCode::InvalidResponse,
                    "The server returned an unexpected party keys response body.",
                ))
            };
            // The response holds public key bundles, so the SDK parses the bytes itself: a
            // member name that appears twice is refused, never silently resolved to one of the
            // two values.
            let parsed = match parse_json_body(&response.body, &party_keys_fault_code) {
                Ok(value) => value,
                Err(Refused::Fault(error)) => return Err(Error::from_suite(&error, Value::Null)),
                Err(Refused::NotJson | Refused::NotUtf8) => return Err(invalid()),
            };
            let Value::Object(object) = parsed else {
                return Err(invalid());
            };
            // The body is what the server sends (`parties` always an array; every record with
            // non-empty string `id` and `fingerprint`, a `publicKeyBundle`; `isDelegate` only as a
            // list of party ids) or the whole call fails, in every SDK alike: nothing is dropped
            // or defaulted silently.
            let received = object
                .get("parties")
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(invalid)?;
            // A party appears once in one answer: an answer that names one party twice is
            // refused whole, when it is read. (The records of different pages of a long request
            // are merged below, as before: a page is its own answer.)
            let mut named_in_this_answer: Vec<PartyId> = Vec::new();
            for value in received {
                if !is_party_key(&value) {
                    return Err(invalid());
                }
                let party = serde_json::from_value::<PartyKey>(value).map_err(|_| invalid())?;
                if named_in_this_answer.contains(&party.id) {
                    return Err(invalid());
                }
                named_in_this_answer.push(party.id.clone());
                match parties.iter().position(|known| known.id == party.id) {
                    Some(index) => {
                        if let Some(existing) = parties.get_mut(index) {
                            let merged = merge_party_key(existing.clone(), party);
                            *existing = merged;
                        }
                    }
                    None => parties.push(party),
                }
            }
        }
        Ok(parties)
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap; the helper wraps on purpose
#[allow(clippy::unwrap_used, clippy::unnecessary_wraps)]
mod tests {
    use super::{MAX_PARTY_IDS_PER_REQUEST, merge_party_key};
    use crate::ids::PartyId;
    use crate::types::{IsDelegate, PartyKey, PublicKeyBundle};

    fn key(id: &str, is_delegate: Option<IsDelegate>) -> PartyKey {
        PartyKey {
            id: PartyId::from(id),
            public_key_bundle: PublicKeyBundle::from_json(
                serde_json::json!({ "suite": "CAPSARA-PQ1" }),
            ),
            fingerprint: "fp".to_owned(),
            is_delegate,
        }
    }

    fn acting(list: &[&str]) -> Option<IsDelegate> {
        Some(IsDelegate::ActingFor(
            list.iter().map(|p| PartyId::from(*p)).collect(),
        ))
    }

    #[test]
    fn merging_unites_delegate_lists_and_keeps_order() {
        let merged = merge_party_key(key("d", acting(&["a", "b"])), key("d", acting(&["b", "c"])));
        assert_eq!(merged.is_delegate, acting(&["a", "b", "c"]));
        let merged = merge_party_key(key("d", None), key("d", acting(&["a"])));
        assert_eq!(merged.is_delegate, acting(&["a"]));
        let merged = merge_party_key(
            key("d", Some(IsDelegate::Flag(true))),
            key("d", acting(&["a"])),
        );
        assert_eq!(
            merged.is_delegate,
            acting(&["a"]),
            "a flag gives way to a list"
        );
    }

    #[test]
    fn merging_without_lists_keeps_the_existing_record_unless_it_had_nothing() {
        let merged = merge_party_key(key("d", Some(IsDelegate::Flag(true))), key("d", None));
        assert_eq!(merged.is_delegate, Some(IsDelegate::Flag(true)));
        let merged = merge_party_key(key("d", None), key("d", Some(IsDelegate::Flag(false))));
        assert_eq!(merged.is_delegate, Some(IsDelegate::Flag(false)));
        let merged = merge_party_key(key("d", None), key("d", None));
        assert_eq!(merged.is_delegate, None);
        assert_eq!(MAX_PARTY_IDS_PER_REQUEST, 500);
    }
}
