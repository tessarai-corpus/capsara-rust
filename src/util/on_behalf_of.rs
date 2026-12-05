//! Whom a delegate acts for in one call, checked and put into a request.

use crate::crypto::suite::pattern::is_party_id;
use crate::error::{Error, Result};
use crate::http::ApiRequest;
use crate::ids::PartyId;

/// Message of the `VALIDATION_ERROR` for an `OnBehalfOf` value that cannot be sent.
pub(crate) const INVALID_ON_BEHALF_OF_MESSAGE: &str =
    "onBehalfOf must be 'all' or a list of one or more distinct party IDs.";

/// The most party IDs one list may hold, as many as a delegate entry's `actingFor`.
const MAX_ON_BEHALF_OF: usize = 100;

/// Whom a delegate acts for in one call: one or more of the recipients it acts for on the
/// capsa, or all of them.
///
/// Leave it out to let the server record the action for the delegate's only recipient; a
/// delegate shared by several recipients that leaves it out is seen by none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnBehalfOf {
    /// These recipients, each named once.
    Parties(Vec<PartyId>),
    /// Every recipient the delegate acts for on the capsa.
    All,
}

impl OnBehalfOf {
    /// A list of recipients.
    pub fn parties<I, P>(parties: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PartyId>,
    {
        Self::Parties(parties.into_iter().map(Into::into).collect())
    }

    /// Refuses a value before any request: an empty list, an id that is not a party id, a
    /// party named twice, or more than 100 parties. The server checks each party against the
    /// delegate's own recipients.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR`.
    pub(crate) fn check(&self) -> Result<()> {
        let Self::Parties(list) = self else {
            return Ok(());
        };
        let distinct = list
            .iter()
            .enumerate()
            .all(|(index, party)| !list.iter().take(index).any(|earlier| earlier == party));
        if !list.is_empty()
            && list.len() <= MAX_ON_BEHALF_OF
            && list.iter().all(|party| is_party_id(party.as_str()))
            && distinct
        {
            Ok(())
        } else {
            Err(Error::validation(INVALID_ON_BEHALF_OF_MESSAGE))
        }
    }

    /// A key that tells two values apart, for requests that are shared while in flight.
    pub(crate) fn key(value: Option<&Self>) -> String {
        match value {
            None => String::new(),
            Some(Self::All) => "*all".to_owned(),
            Some(Self::Parties(list)) => list
                .iter()
                .map(PartyId::as_str)
                .collect::<Vec<_>>()
                .join(","),
        }
    }

    /// `onBehalfOf` once per party, or `onBehalfOfAll=true`, on a GET request.
    pub(crate) fn add_to_query(value: Option<&Self>, request: ApiRequest) -> ApiRequest {
        match value {
            None => request,
            Some(Self::All) => request.query("onBehalfOfAll", &true),
            Some(Self::Parties(list)) => list
                .iter()
                .fold(request, |request, party| request.query("onBehalfOf", party)),
        }
    }

    /// The members to add to a request body: `onBehalfOf` or `onBehalfOfAll`.
    pub(crate) fn add_to_body(value: Option<&Self>, body: &mut serde_json::Value) {
        let Some(object) = body.as_object_mut() else {
            return;
        };
        match value {
            None => {}
            Some(Self::All) => {
                object.insert("onBehalfOfAll".to_owned(), serde_json::Value::Bool(true));
            }
            Some(Self::Parties(list)) => {
                object.insert(
                    "onBehalfOf".to_owned(),
                    serde_json::Value::Array(
                        list.iter()
                            .map(|party| serde_json::Value::String(party.as_str().to_owned()))
                            .collect(),
                    ),
                );
            }
        }
    }
}

/// The `onBehalfOf` member of a capsa response was not a list of party ids.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotAPartyList;

/// Takes the top-level `onBehalfOf` member off a capsa response and returns whom the server
/// recorded a delegate's open for: the party ids, or an empty list when it recorded none.
/// `None` when the member is absent (the caller is not a delegate). The member is not part of
/// the capsa, so it is removed from `capsa` before the capsa is verified or bound to its model.
///
/// # Errors
///
/// [`NotAPartyList`] when the member is anything but an array of party ids; the member is
/// removed all the same.
pub(crate) fn take_recorded_on_behalf_of(
    capsa: &mut serde_json::Value,
) -> std::result::Result<Option<Vec<PartyId>>, NotAPartyList> {
    let Some(stated) = capsa
        .as_object_mut()
        .and_then(|object| object.remove("onBehalfOf"))
    else {
        return Ok(None);
    };
    let serde_json::Value::Array(items) = stated else {
        return Err(NotAPartyList);
    };
    items
        .into_iter()
        .map(|item| match item {
            serde_json::Value::String(party) if is_party_id(&party) => Ok(PartyId::from(party)),
            _ => Err(NotAPartyList),
        })
        .collect::<std::result::Result<Vec<_>, _>>()
        .map(Some)
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{
        INVALID_ON_BEHALF_OF_MESSAGE, NotAPartyList, OnBehalfOf, take_recorded_on_behalf_of,
    };
    use crate::http::ApiRequest;
    use crate::ids::PartyId;

    fn refused(value: &OnBehalfOf) {
        let error = value.check().unwrap_err();
        assert_eq!(error.code(), "VALIDATION_ERROR");
        assert_eq!(error.message(), INVALID_ON_BEHALF_OF_MESSAGE);
    }

    #[test]
    fn all_and_a_list_of_distinct_party_ids_pass() {
        OnBehalfOf::All.check().unwrap();
        OnBehalfOf::parties(["party_a", "party_b"]).check().unwrap();
        OnBehalfOf::parties(["a".repeat(100)]).check().unwrap();
        OnBehalfOf::parties((0..100).map(|n| format!("p{n}")))
            .check()
            .unwrap();
    }

    #[test]
    fn an_empty_list_is_refused() {
        refused(&OnBehalfOf::Parties(Vec::new()));
    }

    #[test]
    fn an_id_that_is_not_a_party_id_is_refused() {
        refused(&OnBehalfOf::parties(["bad id"]));
        refused(&OnBehalfOf::parties([""]));
        refused(&OnBehalfOf::parties(["a".repeat(101)]));
        refused(&OnBehalfOf::parties(["a/b"]));
    }

    #[test]
    fn a_duplicate_is_refused() {
        refused(&OnBehalfOf::parties(["party_a", "party_a"]));
    }

    #[test]
    fn more_than_one_hundred_ids_are_refused() {
        refused(&OnBehalfOf::parties((0..101).map(|n| format!("p{n}"))));
    }

    #[test]
    fn keys_tell_values_apart() {
        assert_eq!(OnBehalfOf::key(None), "");
        assert_eq!(OnBehalfOf::key(Some(&OnBehalfOf::All)), "*all");
        assert_eq!(
            OnBehalfOf::key(Some(&OnBehalfOf::parties(["a", "b"]))),
            "a,b"
        );
    }

    #[test]
    fn the_query_repeats_on_behalf_of_or_names_all() {
        let none = OnBehalfOf::add_to_query(None, ApiRequest::get("/x"));
        assert!(format!("{none:?}").contains("query: []"));
        let list = OnBehalfOf::add_to_query(
            Some(&OnBehalfOf::parties(["a", "b"])),
            ApiRequest::get("/x"),
        );
        let text = format!("{list:?}");
        assert!(
            text.contains(r#"("onBehalfOf", "a"), ("onBehalfOf", "b")"#),
            "{text}"
        );
        let all = OnBehalfOf::add_to_query(Some(&OnBehalfOf::All), ApiRequest::get("/x"));
        assert!(format!("{all:?}").contains(r#"("onBehalfOfAll", "true")"#));
    }

    #[test]
    fn the_body_carries_a_list_or_the_all_flag() {
        let mut body = serde_json::json!({ "action": "processed" });
        OnBehalfOf::add_to_body(None, &mut body);
        assert_eq!(body, serde_json::json!({ "action": "processed" }));
        OnBehalfOf::add_to_body(Some(&OnBehalfOf::parties(["a", "b"])), &mut body);
        assert_eq!(body["onBehalfOf"], serde_json::json!(["a", "b"]));
        let mut all = serde_json::json!({ "action": "processed" });
        OnBehalfOf::add_to_body(Some(&OnBehalfOf::All), &mut all);
        assert_eq!(all["onBehalfOfAll"], serde_json::json!(true));
        assert!(all.get("onBehalfOf").is_none());
    }

    #[test]
    fn the_member_is_taken_off_the_capsa_and_read_as_party_ids() {
        let mut absent = serde_json::json!({ "id": "capsa_x" });
        assert_eq!(take_recorded_on_behalf_of(&mut absent), Ok(None));
        assert_eq!(absent, serde_json::json!({ "id": "capsa_x" }));

        let mut listed = serde_json::json!({ "id": "capsa_x", "onBehalfOf": ["a", "b"] });
        assert_eq!(
            take_recorded_on_behalf_of(&mut listed),
            Ok(Some(vec![PartyId::from("a"), PartyId::from("b")]))
        );
        assert_eq!(listed, serde_json::json!({ "id": "capsa_x" }));

        let mut empty = serde_json::json!({ "id": "capsa_x", "onBehalfOf": [] });
        assert_eq!(take_recorded_on_behalf_of(&mut empty), Ok(Some(Vec::new())));
        assert_eq!(empty, serde_json::json!({ "id": "capsa_x" }));
    }

    #[test]
    fn a_member_that_is_not_a_list_of_party_ids_is_refused() {
        for bad in [
            serde_json::json!("party_a"),
            serde_json::json!(null),
            serde_json::json!({}),
            serde_json::json!([1]),
            serde_json::json!(["bad id"]),
            serde_json::json!([""]),
            serde_json::json!([["a"]]),
        ] {
            let mut capsa = serde_json::json!({ "id": "capsa_x", "onBehalfOf": bad });
            assert_eq!(take_recorded_on_behalf_of(&mut capsa), Err(NotAPartyList));
        }
    }
}
