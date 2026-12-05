//! Capsa CRUD: fetch, list and delete.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::decrypt::parse_capsa_body;
use crate::error::{ApiDomain, Error, Result, StateError, StateErrorCode};
use crate::http::ApiRequest;
use crate::ids::{CapsaId, PartyId};
use crate::services::auth::AuthService;
use crate::types::{Capsa, CapsaListFilters, CapsaListResponse, CapsaSummary, CursorPagination};
use crate::util::ids::assert_capsa_id;
use crate::util::on_behalf_of::{OnBehalfOf, take_recorded_on_behalf_of};
use crate::util::time::{RFC3339_RULE, parse_date_ms};

/// Page size assumed when neither the server nor the caller named one.
const DEFAULT_LIST_LIMIT: u32 = 20;

/// Message of the `INVALID_RESPONSE` for a list body that is not what the server sends; the same
/// text in every SDK.
pub(crate) const INVALID_LIST_RESPONSE_MESSAGE: &str =
    "The server returned an unexpected capsa list response body.";

const fn is_optional_string(value: Option<&Value>) -> bool {
    matches!(value, None | Some(Value::Null | Value::String(_)))
}

/// The list item the server sends: non-empty string `id`, string `createdAt` and `creator`,
/// `status` an optional string or null, `expiresAt` an optional string.
fn is_capsa_summary(item: &Value) -> bool {
    let Some(object) = item.as_object() else {
        return false;
    };
    object
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|id| !id.is_empty())
        && object.get("createdAt").is_some_and(Value::is_string)
        && object.get("creator").is_some_and(Value::is_string)
        && is_optional_string(object.get("status"))
        && matches!(object.get("expiresAt"), None | Some(Value::String(_)))
}

/// The pagination the server sends. One rule in every SDK: a missing or null `pagination`, or a
/// null field inside it, counts as absent (defaults apply, the caller's limit is kept); a limit
/// that is not a non-negative integer, or any other field of the wrong type, is `INVALID_RESPONSE`.
/// The largest pagination limit any SDK represents (a signed 32-bit integer).
const MAX_PAGINATION_LIMIT: f64 = 2_147_483_647.0;

/// A pagination limit is a JSON number with an integral value in `[0, 2147483647]`: `20.0` counts
/// as 20, while `20.5`, a negative value and anything above the maximum are not the server's
/// shape. The same rule in every SDK.
fn is_pagination_limit(limit: f64) -> bool {
    limit.fract() == 0.0 && (0.0..=MAX_PAGINATION_LIMIT).contains(&limit)
}

/// The limit a checked pagination carries, as the SDK's integer (`None` when absent or null).
/// Already checked integral and within range by `is_pagination_limit`, so the cast cannot truncate.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn pagination_limit(page: &Value) -> Option<u32> {
    let limit = page.get("limit")?.as_f64()?;
    Some(limit as u32)
}

fn is_pagination(page: &Value) -> bool {
    let Some(object) = page.as_object() else {
        return false;
    };
    matches!(
        object.get("limit"),
        None | Some(Value::Null | Value::Number(_))
    ) && object
        .get("limit")
        .and_then(Value::as_f64)
        .is_none_or(is_pagination_limit)
        && matches!(
            object.get("hasMore"),
            None | Some(Value::Null | Value::Bool(_))
        )
        && is_optional_string(object.get("nextCursor"))
        && is_optional_string(object.get("prevCursor"))
}

/// The server reads the three date filters as RFC 3339 only; every SDK refuses anything else
/// before the request, with `VALIDATION_ERROR` and the shared rule, as it does for a capsa's
/// expiration.
fn check_date_filters(filters: &CapsaListFilters) -> Result<()> {
    for (name, value) in [
        ("startDate", filters.start_date.as_deref()),
        ("endDate", filters.end_date.as_deref()),
        ("expiringBefore", filters.expiring_before.as_deref()),
    ] {
        if let Some(text) = value {
            if parse_date_ms(text).is_none() {
                return Err(Error::validation(format!(
                    "Invalid {name}: {text}. {RFC3339_RULE}"
                )));
            }
        }
    }
    Ok(())
}

/// `/api/capsas`.
pub(crate) struct CapsaService {
    auth: Arc<AuthService>,
}

impl CapsaService {
    /// A service sending through `auth`.
    pub(crate) const fn new(auth: Arc<AuthService>) -> Self {
        Self { auth }
    }

    /// `GET /api/capsas/{id}`: the capsa as the JSON the server sent, still encrypted and
    /// unverified. The response is read as bytes and parsed by the SDK itself, so that a
    /// duplicate member name is refused instead of silently dropped; decryption needs the JSON
    /// exactly as parsed.
    ///
    /// A delegate says whom it opens the capsa for with `on_behalf_of`. The result also
    /// carries the recipients the server recorded the open for, read from the top-level
    /// `onBehalfOf` member of the response (`None` when the member is absent). The member is
    /// taken off the capsa that is returned.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for a capsa id that is not one, or an `on_behalf_of` that cannot be
    /// sent; the server's error (capsa domain),
    /// `NETWORK_ERROR`, the code of a JSON text fault with `details.capsaId`, or
    /// `INVALID_RESPONSE` with `details.capsaId` for a body that is not a capsa object, or whose
    /// `onBehalfOf` member is not a list of party ids.
    pub(crate) async fn fetch_capsa_value(
        &self,
        capsa_id: &CapsaId,
        on_behalf_of: Option<&OnBehalfOf>,
    ) -> Result<(Value, Option<Vec<PartyId>>)> {
        assert_capsa_id(capsa_id)?;
        if let Some(value) = on_behalf_of {
            value.check()?;
        }
        let request = OnBehalfOf::add_to_query(
            on_behalf_of,
            ApiRequest::get(format!("/api/capsas/{capsa_id}")),
        );
        let response = self
            .auth
            .send_authenticated(request)
            .await
            .map_err(|error| error.for_domain(ApiDomain::Capsa))?
            .into_result(ApiDomain::Capsa)?;
        let invalid = || -> Error {
            StateError::new(
                StateErrorCode::InvalidResponse,
                format!("The server returned an unexpected response body for capsa {capsa_id}."),
            )
            .with_details(json!({ "capsaId": capsa_id.as_str() }))
            .into()
        };
        match parse_capsa_body(&response.body, capsa_id.as_str())? {
            Some(mut value @ Value::Object(_)) => {
                // For a delegate, the server states whom it recorded this open for next to the
                // capsa. It is not part of the capsa, so it is taken off before the capsa is
                // verified.
                let recorded_for = take_recorded_on_behalf_of(&mut value).map_err(|_| invalid())?;
                Ok((value, recorded_for))
            }
            _ => Err(invalid()),
        }
    }

    /// `GET /api/capsas/{id}`: the capsa, still encrypted.
    ///
    /// # Errors
    ///
    /// As [`CapsaService::fetch_capsa_value`], and `INVALID_RESPONSE` with `details.capsaId` for
    /// an object that is not a capsa.
    #[cfg(test)]
    pub(crate) async fn get_capsa(&self, capsa_id: &CapsaId) -> Result<Capsa> {
        self.get_capsa_for(capsa_id, None).await
    }

    /// As [`CapsaService::get_capsa`] for a delegate that says whom it opens the capsa for.
    ///
    /// # Errors
    ///
    /// As [`CapsaService::get_capsa`]; `VALIDATION_ERROR` for an `on_behalf_of` that cannot be
    /// sent.
    pub(crate) async fn get_capsa_for(
        &self,
        capsa_id: &CapsaId,
        on_behalf_of: Option<&OnBehalfOf>,
    ) -> Result<Capsa> {
        let (value, _) = self.fetch_capsa_value(capsa_id, on_behalf_of).await?;
        serde_json::from_value(value).map_err(|_| {
            StateError::new(
                StateErrorCode::InvalidResponse,
                format!("The server returned an unexpected response body for capsa {capsa_id}."),
            )
            .with_details(json!({ "capsaId": capsa_id.as_str() }))
            .into()
        })
    }

    /// `GET /api/capsas` with the filters as query parameters.
    ///
    /// The body must be what the server sends: `capsas` an array of
    /// items with string `id`, `createdAt` and `creator` (status and expiresAt optional), and
    /// `pagination`, when present, an object whose fields have their types. Anything else is a
    /// malformed server response and fails the whole call, in every SDK alike: nothing is dropped
    /// or defaulted silently.
    ///
    /// # Errors
    ///
    /// The server's error (capsa domain), `NETWORK_ERROR`, or `INVALID_RESPONSE` for a body, item
    /// or pagination that is not the server's shape.
    pub(crate) async fn list_capsas(
        &self,
        filters: &CapsaListFilters,
    ) -> Result<CapsaListResponse> {
        check_date_filters(filters)?;
        let request = ApiRequest::get("/api/capsas")
            .query_opt("status", filters.status.as_deref())
            .query_opt(
                "createdBy",
                filters.created_by.as_ref().map(PartyId::as_str),
            )
            .query_opt("startDate", filters.start_date.as_deref())
            .query_opt("endDate", filters.end_date.as_deref())
            .query_opt("expiringBefore", filters.expiring_before.as_deref())
            .query_opt("limit", filters.limit)
            .query_opt("after", filters.after.as_deref())
            .query_opt("before", filters.before.as_deref());
        let response = self
            .auth
            .send_authenticated(request)
            .await
            .map_err(|error| error.for_domain(ApiDomain::Capsa))?
            .into_result(ApiDomain::Capsa)?;
        let invalid = || -> Error {
            StateError::new(
                StateErrorCode::InvalidResponse,
                INVALID_LIST_RESPONSE_MESSAGE,
            )
            .into()
        };
        let body = response.json().unwrap_or(Value::Null);
        if !body.is_object() {
            return Err(invalid());
        }
        let items = body
            .get("capsas")
            .and_then(Value::as_array)
            .ok_or_else(invalid)?;
        let capsas = items
            .iter()
            .map(|item| {
                if !is_capsa_summary(item) {
                    return Err(invalid());
                }
                serde_json::from_value::<CapsaSummary>(item.clone()).map_err(|_| invalid())
            })
            .collect::<Result<Vec<CapsaSummary>>>()?;
        let pagination = match body.get("pagination") {
            None | Some(Value::Null) => None,
            Some(page) if is_pagination(page) => Some(page),
            Some(_) => return Err(invalid()),
        };
        let limit = pagination
            .and_then(pagination_limit)
            .or(filters.limit)
            .unwrap_or(DEFAULT_LIST_LIMIT);
        let has_more = pagination
            .and_then(|p| p.get("hasMore"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let cursor = |name: &str| {
            pagination
                .and_then(|p| p.get(name))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let mut page = CursorPagination::single_page(limit);
        page.has_more = has_more;
        page.next_cursor = cursor("nextCursor");
        page.prev_cursor = cursor("prevCursor");
        Ok(CapsaListResponse {
            capsas,
            pagination: page,
        })
    }

    /// `DELETE /api/capsas/{id}`: soft delete.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for a capsa id that is not one; the server's error (capsa domain) or
    /// `NETWORK_ERROR`.
    pub(crate) async fn delete_capsa(&self, capsa_id: &CapsaId) -> Result<()> {
        assert_capsa_id(capsa_id)?;
        self.auth
            .send_authenticated(ApiRequest::delete(format!("/api/capsas/{capsa_id}")))
            .await
            .map_err(|error| error.for_domain(ApiDomain::Capsa))?
            .into_result(ApiDomain::Capsa)?;
        Ok(())
    }
}
