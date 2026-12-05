//! Audit trail: reading a capsa's entries and writing one.

use std::sync::Arc;

use serde_json::Value;

use crate::error::{ApiDomain, Error, Result, StateError};
use crate::http::ApiRequest;
use crate::ids::{CapsaId, PartyId};
use crate::services::auth::AuthService;
use crate::types::{
    AuditEntriesResponse, AuditEntry, AuditFilters, AuditWriteAction, CreateAuditEntry,
    CreateAuditEntryResponse, OffsetPagination,
};
use crate::util::ids::assert_capsa_id;
use crate::util::on_behalf_of::OnBehalfOf;

/// `/api/capsas/{id}/audit`.
pub(crate) struct AuditService {
    auth: Arc<AuthService>,
}

impl AuditService {
    /// A service sending through `auth`.
    pub(crate) const fn new(auth: Arc<AuthService>) -> Self {
        Self { auth }
    }

    /// `GET /api/capsas/{id}/audit` with the filters as query parameters; page-based pagination
    /// with `null` for the fields the server left out.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for a capsa id that is not one; the server's error (audit domain),
    /// `NETWORK_ERROR`, or `INVALID_RESPONSE` for a body that is not an object.
    pub(crate) async fn get_audit_entries(
        &self,
        capsa_id: &CapsaId,
        filters: &AuditFilters,
    ) -> Result<AuditEntriesResponse> {
        assert_capsa_id(capsa_id)?;
        let request = ApiRequest::get(format!("/api/capsas/{capsa_id}/audit"))
            .query_opt("action", filters.action.as_deref())
            .query_opt("party", filters.party.as_ref().map(PartyId::as_str))
            .query_opt("page", filters.page)
            .query_opt("limit", filters.limit);
        let response = self
            .auth
            .send_authenticated(request)
            .await
            .map_err(|error| error.for_domain(ApiDomain::Audit))?
            .into_result(ApiDomain::Audit)?;
        let Some(Value::Object(body)) = response.json() else {
            return Err(Error::State(StateError::invalid_response()));
        };
        let audit_entries: Vec<AuditEntry> = body
            .get("auditEntries")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| serde_json::from_value(item.clone()).ok())
                    .collect()
            })
            .unwrap_or_default();
        let raw = body.get("pagination").and_then(Value::as_object);
        let number = |name: &str| raw.and_then(|p| p.get(name)).and_then(Value::as_u64);
        let pagination = OffsetPagination {
            page: number("page").and_then(|n| u32::try_from(n).ok()),
            limit: number("limit").and_then(|n| u32::try_from(n).ok()),
            total: number("total"),
            total_pages: number("totalPages").and_then(|n| u32::try_from(n).ok()),
        };
        Ok(AuditEntriesResponse {
            audit_entries,
            pagination,
        })
    }

    /// `POST /api/capsas/{id}/audit`.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for a capsa id that is not one; `MISSING_DETAILS` for a `log` entry
    /// without details; `VALIDATION_ERROR` for an `on_behalf_of` that cannot be sent; the
    /// server's error (audit domain);
    /// `NETWORK_ERROR`.
    pub(crate) async fn create_audit_entry(
        &self,
        capsa_id: &CapsaId,
        entry: &CreateAuditEntry,
    ) -> Result<CreateAuditEntryResponse> {
        // The id is checked before any other argument, so a bad id gives the same error
        // whatever else is wrong.
        assert_capsa_id(capsa_id)?;
        if entry.action == AuditWriteAction::Log
            && entry.details.as_ref().is_none_or(serde_json::Map::is_empty)
        {
            return Err(Error::State(StateError::missing_details()));
        }
        if let Some(value) = &entry.on_behalf_of {
            value.check()?;
        }
        // `onBehalfOf` is sent as a list, or as `onBehalfOfAll` for all
        let mut body = serde_json::to_value(entry)
            .map_err(|_| Error::State(StateError::invalid_response()))?;
        OnBehalfOf::add_to_body(entry.on_behalf_of.as_ref(), &mut body);
        let response = self
            .auth
            .send_authenticated(ApiRequest::post(
                format!("/api/capsas/{capsa_id}/audit"),
                body,
            ))
            .await
            .map_err(|error| error.for_domain(ApiDomain::Audit))?
            .into_result(ApiDomain::Audit)?;
        let success = response
            .json()
            .and_then(|json| json.get("success")?.as_bool())
            .unwrap_or(false);
        Ok(CreateAuditEntryResponse { success })
    }
}
