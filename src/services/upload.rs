//! Capsa upload: batching, request-size grouping, the streamed multipart body with its idle
//! watchdog, the 401 replay, retries, and the keychain rebuild when the party graph changed.

use std::sync::Arc;

use reqwest::Method;
use serde_json::{Value, json};

use crate::builder::{BuiltCapsa, CapsaBuilder};
use crate::error::{
    ApiDomain, Error, NetworkError, NetworkErrorCode, Result, StateError, StateErrorCode,
    is_sdk_upgrade_required,
};
use crate::http::body::{Activity, IdleTimedOut, UploadStream, with_idle_timeout};
use crate::http::multipart::MultipartBody;
use crate::http::{HttpClient, HttpResponse, TransportFailure, retry, upload_headers};
use crate::ids::{BatchId, CapsaId, PartyId};
use crate::secrets::AccessToken;
use crate::services::auth::{AuthService, RefreshOutcome};
use crate::services::keys::KeyService;
use crate::services::limits::LimitsService;
use crate::types::{PartyKey, SendCreated, SendFailure, SendResult, SystemLimits};
use crate::util::time::now_ms;

/// Server codes that mean the party graph changed under the batch: fetch keys again and rebuild.
const STALE_PARTY_GRAPH_CODES: [&str; 2] = ["KEYCHAIN_DELEGATES_MISMATCH", "KEYCHAIN_KEY_OUTDATED"];

/// How many times a group is rebuilt after a stale-party-graph answer.
const MAX_KEYCHAIN_REBUILDS: u32 = 1;

/// Most capsas one `send_capsas` call accepts.
pub(crate) const MAX_CAPSAS_PER_SEND: usize = 500;

/// Default capsas per upload request when the caller sets no `max_batch_size`.
pub(crate) const DEFAULT_MAX_BATCH_SIZE: usize = 150;

const FALLBACK_MAX_REQUEST_SIZE: u64 = 2 * 1024 * 1024 * 1024;
const FALLBACK_MAX_REQUEST_FIELD_BYTES: u64 = 64 * 1024 * 1024;
const FALLBACK_MAX_FILES_PER_REQUEST: usize = 500;

/// The request-level limits a batch is cut by.
// reason: the names are the server's limit names
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, Copy)]
struct RequestLimits {
    max_request_size: u64,
    max_request_field_bytes: u64,
    max_files_per_request: usize,
}

impl RequestLimits {
    fn from_limits(limits: &SystemLimits) -> Self {
        let positive = |value: u64, fallback: u64| if value > 0 { value } else { fallback };
        Self {
            max_request_size: positive(limits.max_request_size, FALLBACK_MAX_REQUEST_SIZE),
            max_request_field_bytes: positive(
                limits.max_request_field_bytes,
                FALLBACK_MAX_REQUEST_FIELD_BYTES,
            ),
            max_files_per_request: usize::try_from(positive(
                limits.max_files_per_request,
                u64::try_from(FALLBACK_MAX_FILES_PER_REQUEST).unwrap_or(u64::MAX),
            ))
            .unwrap_or(usize::MAX),
        }
    }
}

/// One built capsa and its position in the caller's list.
struct BuiltPair {
    position: usize,
    built: BuiltCapsa,
}

/// What one upload request produced, mapped back to caller positions.
struct GroupOutcome {
    batch_id: Option<BatchId>,
    created: Vec<SendCreated>,
    errors: Vec<SendFailure>,
}

/// A failure row for `position` from an SDK error.
fn to_failure(position: usize, error: &Error, package_id: Option<&CapsaId>) -> SendFailure {
    SendFailure {
        index: position,
        package_id: package_id.cloned(),
        code: error.code().to_owned(),
        error: error.message(),
    }
}

fn invalid_response(pair: &BuiltPair, message: &str) -> SendFailure {
    SendFailure {
        index: pair.position,
        package_id: Some(pair.built.capsa.package_id.clone()),
        code: "INVALID_RESPONSE".to_owned(),
        error: message.to_owned(),
    }
}

fn validation(message: String, index: Option<usize>) -> Error {
    match index {
        Some(index) => Error::validation_with_details(message, json!({ "index": index })),
        None => Error::validation(message),
    }
}

/// Whether a 422 body is a batch result rather than an error.
fn is_send_response_body(value: &Value) -> bool {
    value.get("created").is_some_and(Value::is_array)
        || value.get("errors").is_some_and(Value::is_array)
}

/// `POST /api/capsas`.
pub(crate) struct UploadService {
    http: Arc<HttpClient>,
    auth: Arc<AuthService>,
    keys: Arc<KeyService>,
    limits: Arc<LimitsService>,
    max_batch_size: usize,
}

impl UploadService {
    /// A service over the shared transport, auth, key and limits services.
    pub(crate) const fn new(
        http: Arc<HttpClient>,
        auth: Arc<AuthService>,
        keys: Arc<KeyService>,
        limits: Arc<LimitsService>,
        max_batch_size: usize,
    ) -> Self {
        Self {
            http,
            auth,
            keys,
            limits,
            max_batch_size,
        }
    }

    fn log(&self, message: &str) {
        self.http.retry().log(message);
    }

    /// Builds, batches and sends `builders` for `creator_id`, returning one row per capsa.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for an empty list, more than 500 builders, a builder without a
    /// recipient (`details.index`) or with more files than one request allows. Everything after
    /// that is reported per capsa in the result, never as an error.
    pub(crate) async fn send_capsas(
        &self,
        builders: Vec<CapsaBuilder>,
        creator_id: &PartyId,
    ) -> Result<SendResult> {
        if builders.is_empty() {
            return Err(validation("No capsas provided to send".to_owned(), None));
        }
        if builders.len() > MAX_CAPSAS_PER_SEND {
            return Err(validation(
                "Send limited to 500 capsas per request".to_owned(),
                None,
            ));
        }
        let limits = RequestLimits::from_limits(&self.limits.get_limits().await);
        for (index, builder) in builders.iter().enumerate() {
            if builder.recipient_ids().is_empty() {
                return Err(validation(
                    format!(
                        "Capsa at index {index} has no recipient. Call addRecipient() with the party this capsa is sent to."
                    ),
                    Some(index),
                ));
            }
            let file_count = builder.file_count();
            if file_count > limits.max_files_per_request {
                return Err(validation(
                    format!(
                        "Capsa at index {index} has {file_count} files, exceeding the batch limit of {} files.",
                        limits.max_files_per_request
                    ),
                    Some(index),
                ));
            }
        }
        self.send_in_balanced_batches(Arc::new(builders), creator_id, limits)
            .await
    }

    /// Cuts the builders into chunks of at most `max_batch_size` capsas and
    /// `max_files_per_request` files.
    fn chunk_builders(
        &self,
        builders: &[CapsaBuilder],
        max_files_per_request: usize,
    ) -> Vec<Vec<usize>> {
        let mut chunks: Vec<Vec<usize>> = Vec::new();
        let mut current: Vec<usize> = Vec::new();
        let mut current_files = 0usize;
        for (position, builder) in builders.iter().enumerate() {
            let files = builder.file_count();
            let over_capsas = current.len() >= self.max_batch_size;
            let over_files = current_files.saturating_add(files) > max_files_per_request;
            if !current.is_empty() && (over_capsas || over_files) {
                chunks.push(std::mem::take(&mut current));
                current_files = 0;
            }
            current.push(position);
            current_files = current_files.saturating_add(files);
        }
        if !current.is_empty() {
            chunks.push(current);
        }
        chunks
    }

    // reason: one linear pipeline mirroring the TypeScript sendInBalancedBatches, kept in order
    #[allow(clippy::too_many_lines)]
    async fn send_in_balanced_batches(
        &self,
        builders: Arc<Vec<CapsaBuilder>>,
        creator_id: &PartyId,
        limits: RequestLimits,
    ) -> Result<SendResult> {
        let chunks = self.chunk_builders(&builders, limits.max_files_per_request);
        let retry = self.http.retry();
        if retry.enable_logging {
            let total_files: usize = builders
                .iter()
                .map(CapsaBuilder::file_count)
                .fold(0, usize::saturating_add);
            let summary: Vec<String> = chunks
                .iter()
                .map(|chunk| {
                    let files = chunk
                        .iter()
                        .filter_map(|&p| builders.get(p))
                        .map(CapsaBuilder::file_count)
                        .fold(0usize, usize::saturating_add);
                    format!("{}capsa/{files}files", chunk.len())
                })
                .collect();
            self.log(&format!(
                "[Capsara SDK] Smart auto-split: {} capsas ({total_files} files) \u{2192} {} batches ({})",
                builders.len(),
                chunks.len(),
                summary.join(", ")
            ));
        }

        let mut created: Vec<SendCreated> = Vec::new();
        let mut errors: Vec<SendFailure> = Vec::new();
        let mut batch_ids: Vec<BatchId> = Vec::new();
        let chunk_count = chunks.len();

        for (chunk_index, chunk) in chunks.into_iter().enumerate() {
            let batch_number = chunk_index.saturating_add(1);
            self.log(&format!(
                "[Capsara SDK] Sending batch {batch_number}/{chunk_count} ({} capsas, offset: {})",
                chunk.len(),
                chunk.first().copied().unwrap_or(0)
            ));

            let mut party_ids: Vec<PartyId> = vec![creator_id.clone()];
            for &position in &chunk {
                if let Some(builder) = builders.get(position) {
                    for id in builder.recipient_ids() {
                        if !party_ids.contains(id) {
                            party_ids.push(id.clone());
                        }
                    }
                }
            }

            let party_keys = match self.keys.fetch_party_keys(&party_ids).await {
                Ok(keys) => keys,
                Err(error) => {
                    errors.extend(chunk.iter().map(|&p| to_failure(p, &error, None)));
                    self.log_batch_failure(batch_number, chunk_count, &error);
                    continue;
                }
            };

            let pairs = Self::build_all(&builders, &chunk, Arc::new(party_keys), &mut errors).await;
            if pairs.is_empty() {
                continue;
            }

            let groups = split_by_request_size(pairs, limits);
            if groups.len() > 1 {
                self.log(&format!(
                    "[Capsara SDK] Batch {batch_number} split into {} requests to stay within the request size limit",
                    groups.len()
                ));
            }

            for group in groups {
                match self
                    .send_group(&builders, group, creator_id, &party_ids, batch_number)
                    .await
                {
                    Ok(outcome) => {
                        created.extend(outcome.created);
                        errors.extend(outcome.errors);
                        if let Some(batch_id) = outcome.batch_id {
                            batch_ids.push(batch_id);
                        }
                    }
                    Err(failure) => {
                        let (group, error) = *failure;
                        errors.extend(group.iter().map(|pair| {
                            to_failure(pair.position, &error, Some(&pair.built.capsa.package_id))
                        }));
                        self.log_batch_failure(batch_number, chunk_count, &error);
                    }
                }
            }

            self.log(&format!(
                "[Capsara SDK] Batch {batch_number}/{chunk_count} completed"
            ));
        }

        created.sort_by_key(|row| row.index);
        errors.sort_by_key(|row| row.index);
        let total = builders.len();
        let result = SendResult {
            batch_id: batch_ids
                .into_iter()
                .next()
                .unwrap_or_else(|| BatchId::new(format!("batch_{}", now_ms()))),
            successful: created.len(),
            failed: errors.len(),
            created,
            errors: (!errors.is_empty()).then_some(errors),
        };
        self.log(&format!(
            "[Capsara SDK] All batches completed: {}/{total} succeeded, {}/{total} failed",
            result.successful, result.failed
        ));
        Ok(result)
    }

    fn log_batch_failure(&self, batch_number: usize, chunk_count: usize, error: &Error) {
        self.log(&format!(
            "[Capsara SDK] Batch {batch_number}/{chunk_count} failed: {}",
            error.message()
        ));
    }

    /// Builds the capsas at `positions` off the async runtime; failures become rows.
    async fn build_all(
        builders: &Arc<Vec<CapsaBuilder>>,
        positions: &[usize],
        party_keys: Arc<Vec<PartyKey>>,
        errors: &mut Vec<SendFailure>,
    ) -> Vec<BuiltPair> {
        let builders = Arc::clone(builders);
        let positions: Vec<usize> = positions.to_vec();
        let task_positions = positions.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            task_positions
                .iter()
                .map(|&position| {
                    let result = builders.get(position).map_or_else(
                        || Err(Error::validation("builder position out of range")),
                        |b| b.build(&party_keys),
                    );
                    (position, result)
                })
                .collect::<Vec<_>>()
        })
        .await;
        let mut pairs = Vec::new();
        match outcome {
            Ok(results) => {
                for (position, result) in results {
                    match result {
                        Ok(built) => pairs.push(BuiltPair { position, built }),
                        Err(error) => errors.push(to_failure(position, &error, None)),
                    }
                }
            }
            Err(join_error) => {
                let error = Error::network(join_error.to_string());
                errors.extend(positions.iter().map(|&p| SendFailure {
                    index: p,
                    package_id: None,
                    code: "UPLOAD_FAILED".to_owned(),
                    error: error.message(),
                }));
            }
        }
        pairs
    }

    /// Sends one group, rebuilding it once when the server reports a stale party graph.
    async fn send_group(
        &self,
        builders: &Arc<Vec<CapsaBuilder>>,
        group: Vec<BuiltPair>,
        creator_id: &PartyId,
        party_ids: &[PartyId],
        batch_number: usize,
    ) -> std::result::Result<GroupOutcome, Box<(Vec<BuiltPair>, Error)>> {
        let mut current = group;
        let mut rebuild_errors: Vec<SendFailure> = Vec::new();
        let mut attempt = 0u32;
        loop {
            let mut body = match MultipartBody::new(current.len(), creator_id) {
                Ok(body) => body,
                Err(error) => {
                    return Err(Box::new((
                        current,
                        Error::Build(crate::error::BuildError::from_primitive(&error)),
                    )));
                }
            };
            for (capsa_index, pair) in current.iter().enumerate() {
                if let Err(error) = body.add_capsa(&pair.built.capsa, capsa_index) {
                    return Err(Box::new((
                        current,
                        Error::validation(format!("Capsa cannot be serialized: {error}")),
                    )));
                }
                for file in &pair.built.files {
                    body.add_file(file.data.clone(), &file.metadata.file_id);
                }
            }
            let content_type = body.content_type();
            let content_length = body.content_length();
            let chunks = Arc::new(body.into_chunks());

            match self
                .send_with_retry(chunks, &content_type, content_length)
                .await
            {
                Ok(response_body) => {
                    let mut outcome = map_response(&response_body, &current);
                    let mut errors = std::mem::take(&mut rebuild_errors);
                    errors.append(&mut outcome.errors);
                    outcome.errors = errors;
                    return Ok(outcome);
                }
                Err(error) => {
                    let stale = STALE_PARTY_GRAPH_CODES.contains(&error.code());
                    if !stale || attempt >= MAX_KEYCHAIN_REBUILDS {
                        return Err(Box::new((current, error)));
                    }
                    attempt = attempt.saturating_add(1);
                    self.log(&format!(
                        "[Capsara SDK] Recipient keys or delegates changed during upload \u{2014} re-fetching party keys and rebuilding batch {batch_number}"
                    ));
                    let party_keys = match self.keys.fetch_party_keys(party_ids).await {
                        Ok(keys) => keys,
                        Err(error) => return Err(Box::new((current, error))),
                    };
                    let positions: Vec<usize> = current.iter().map(|pair| pair.position).collect();
                    current = Self::build_all(
                        builders,
                        &positions,
                        Arc::new(party_keys),
                        &mut rebuild_errors,
                    )
                    .await;
                    if current.is_empty() {
                        return Ok(GroupOutcome {
                            batch_id: None,
                            created: Vec::new(),
                            errors: rebuild_errors,
                        });
                    }
                }
            }
        }
    }

    /// Streams the multipart body, with the idle watchdog, the 401 replay and the retry policy.
    // reason: one linear request loop mirroring the TypeScript sendWithRetry
    #[allow(clippy::too_many_lines)]
    async fn send_with_retry(
        &self,
        chunks: Arc<Vec<Vec<u8>>>,
        content_type: &str,
        content_length: usize,
    ) -> Result<Value> {
        let retry = self.http.retry();
        let upload_timeout = self.http.timeouts().upload;
        let url = self.http.url("/api/capsas");
        let mut retry_count = 0u32;
        let mut refreshed = false;
        loop {
            let token = self.auth.token();
            let activity = Activity::start();
            let stream = UploadStream::new(Arc::clone(&chunks), Arc::clone(&activity));
            let mut request = self.http.api_client().post(&url);
            for (name, value) in upload_headers(
                self.http.user_agent(),
                content_type,
                content_length,
                token.as_ref().map(AccessToken::as_str),
            )? {
                request = request.header(name, value);
            }
            let request = request.body(reqwest::Body::wrap_stream(stream));
            let attempt = async {
                let response = request.send().await.map_err(TransportFailure::Transport)?;
                crate::http::collect_response(response).await
            };
            let outcome: std::result::Result<
                std::result::Result<HttpResponse, TransportFailure>,
                IdleTimedOut,
            > = with_idle_timeout(upload_timeout, &activity, attempt).await;

            let response = match outcome {
                Err(IdleTimedOut) => {
                    return Err(NetworkError::new(
                        NetworkErrorCode::UploadTimeout,
                        format!("Upload timeout after {} seconds", upload_timeout.as_secs()),
                    )
                    .into());
                }
                Ok(Err(TransportFailure::TooLarge(limit))) => {
                    return Err(Error::network(format!(
                        "maxContentLength size of {limit} exceeded"
                    )));
                }
                Ok(Err(TransportFailure::Transport(transport))) => {
                    let kind = retry::classify_transport(&transport);
                    if retry::is_retryable(kind, &Method::POST) && retry.can_retry(retry_count) {
                        let delay = retry.delay(retry_count, None);
                        retry_count = retry_count.saturating_add(1);
                        retry.log_attempt(retry_count, "network error", delay);
                        retry.wait(delay).await;
                        continue;
                    }
                    let message = crate::http::transport_message(transport);
                    return Err(NetworkError::new(
                        NetworkErrorCode::NetworkError,
                        format!("Network error during upload: {message}"),
                    )
                    .with_details(json!({ "originalError": message }))
                    .into());
                }
                // The upload reads its response without a chunk deadline (the idle watchdog
                // above covers it), so this arm is not reached; it reports as the watchdog would.
                Ok(Err(TransportFailure::Timeout(limit))) => {
                    return Err(NetworkError::new(
                        NetworkErrorCode::UploadTimeout,
                        format!("Upload timeout after {} seconds", limit.as_secs()),
                    )
                    .into());
                }
                Ok(Ok(response)) => response,
            };

            if response.is_success() {
                return match serde_json::from_slice::<Value>(&response.body) {
                    Ok(value @ Value::Object(_)) => Ok(value),
                    Ok(_) => Err(StateError::new(
                        StateErrorCode::InvalidResponse,
                        "Send response body is not a JSON object",
                    )
                    .into()),
                    Err(error) => Err(StateError::new(
                        StateErrorCode::InvalidResponse,
                        format!("Failed to parse send response: {error}"),
                    )
                    .into()),
                };
            }

            // A server that no longer accepts this SDK version is never retried or
            // re-authenticated with: only upgrading the SDK can change the answer.
            let upgrade_required = is_sdk_upgrade_required(response.status, &response.body);

            if response.status == 401 && !upgrade_required && !refreshed && self.auth.can_refresh()
            {
                refreshed = true;
                match self.auth.refresh_outcome().await {
                    RefreshOutcome::Refreshed => continue,
                    RefreshOutcome::Failed(error) => return Err(error),
                    RefreshOutcome::NotPossible => {
                        return Err(response.into_api_error(ApiDomain::Base).into());
                    }
                }
            }

            if response.status == 422 {
                if let Some(value) = response.json().filter(is_send_response_body) {
                    return Ok(value);
                }
            }

            if retry::is_retryable_status(response.status)
                && !upgrade_required
                && retry.can_retry(retry_count)
            {
                let hint = retry::server_suggested_delay(&response.body, &response.headers);
                let delay = retry.delay(retry_count, hint);
                retry_count = retry_count.saturating_add(1);
                retry.log_attempt(retry_count, &response.status.to_string(), delay);
                retry.wait(delay).await;
                continue;
            }

            return Err(response.into_api_error(ApiDomain::Base).into());
        }
    }
}

/// Groups built capsas so each request stays within the size limits; an oversized capsa goes alone.
fn split_by_request_size(pairs: Vec<BuiltPair>, limits: RequestLimits) -> Vec<Vec<BuiltPair>> {
    let mut groups: Vec<Vec<BuiltPair>> = Vec::new();
    let mut group: Vec<BuiltPair> = Vec::new();
    let mut group_bytes = 0u64;
    let mut group_field_bytes = 0u64;
    for pair in pairs {
        let field_bytes = serde_json::to_vec(&pair.built.capsa)
            .map_or(0, |json| u64::try_from(json.len()).unwrap_or(u64::MAX));
        let encrypted: u64 = pair
            .built
            .files
            .iter()
            .map(|file| u64::try_from(file.data.len()).unwrap_or(u64::MAX))
            .fold(0, u64::saturating_add);
        let bytes = encrypted.saturating_add(field_bytes);
        if !group.is_empty()
            && (group_bytes.saturating_add(bytes) > limits.max_request_size
                || group_field_bytes.saturating_add(field_bytes) > limits.max_request_field_bytes)
        {
            groups.push(std::mem::take(&mut group));
            group_bytes = 0;
            group_field_bytes = 0;
        }
        group.push(pair);
        group_bytes = group_bytes.saturating_add(bytes);
        group_field_bytes = group_field_bytes.saturating_add(field_bytes);
    }
    if !group.is_empty() {
        groups.push(group);
    }
    groups
}

/// Maps the server's `created`/`errors` back to caller positions; a missing, duplicate or
/// out-of-range index fails the whole group with `INVALID_RESPONSE`.
fn map_response(body: &Value, sent: &[BuiltPair]) -> GroupOutcome {
    let batch_id = body
        .get("batchId")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .map(BatchId::from);
    let created_items: Vec<&Value> = body
        .get("created")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let error_items: Vec<&Value> = body
        .get("errors")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();

    let mut answered: Vec<usize> = Vec::new();
    let index_of = |item: &Value| -> Option<usize> {
        let index = item.get("index")?.as_u64()?;
        usize::try_from(index).ok().filter(|i| *i < sent.len())
    };
    let indexes_valid =
        created_items
            .iter()
            .chain(error_items.iter())
            .all(|item| match index_of(item) {
                Some(index) if !answered.contains(&index) => {
                    answered.push(index);
                    true
                }
                _ => false,
            });
    if !indexes_valid {
        return GroupOutcome {
            batch_id,
            created: Vec::new(),
            errors: sent
                .iter()
                .map(|pair| {
                    invalid_response(
                        pair,
                        "Send response has a missing, duplicate or out-of-range capsa index",
                    )
                })
                .collect(),
        };
    }

    let position_of = |item: &Value| {
        index_of(item)
            .and_then(|index| sent.get(index))
            .map_or(0, |pair| pair.position)
    };
    let text = |item: &Value, key: &str| item.get(key).and_then(Value::as_str).map(str::to_owned);
    let created = created_items
        .iter()
        .map(|item| SendCreated {
            index: position_of(item),
            package_id: CapsaId::new(text(item, "packageId").unwrap_or_default()),
            created_at: text(item, "createdAt").unwrap_or_default(),
            recipient_key_fingerprints: index_of(item)
                .and_then(|index| sent.get(index))
                .map(|pair| pair.built.recipient_key_fingerprints.clone())
                .unwrap_or_default(),
        })
        .collect();
    let mut errors: Vec<SendFailure> = error_items
        .iter()
        .map(|item| SendFailure {
            index: position_of(item),
            package_id: text(item, "packageId")
                .filter(|id| !id.is_empty())
                .map(CapsaId::new),
            code: text(item, "code").unwrap_or_else(|| "UNKNOWN_ERROR".to_owned()),
            error: text(item, "message").unwrap_or_else(|| "Capsa was not created".to_owned()),
        })
        .collect();
    errors.extend(
        sent.iter()
            .enumerate()
            .filter(|(index, _)| !answered.contains(index))
            .map(|(_, pair)| invalid_response(pair, "Send response did not report this capsa")),
    );
    GroupOutcome {
        batch_id,
        created,
        errors,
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
    use std::sync::OnceLock;

    use serde_json::json;

    use super::{
        BuiltPair, RequestLimits, is_send_response_body, map_response, split_by_request_size,
    };
    use crate::builder::{BuiltCapsa, CapsaBuilder};
    use crate::ported_tests::support::TestParty;
    use crate::types::SystemLimits;

    /// One real built capsa (a subject for one recipient), built once.
    fn template() -> &'static BuiltCapsa {
        static BUILT: OnceLock<BuiltCapsa> = OnceLock::new();
        BUILT.get_or_init(|| {
            let creator = TestParty::new("party_creator");
            let recipient = TestParty::new("party_recipient");
            let expires = crate::util::time::format_iso_ms(
                crate::util::time::now_ms() + 30 * 24 * 60 * 60 * 1000,
            );
            CapsaBuilder::new(
                creator.id.clone(),
                creator.loaded.clone(),
                SystemLimits::fallback(),
            )
            .unwrap()
            .with_expiration(expires)
            .unwrap()
            .add_recipient("party_recipient")
            .unwrap()
            .with_subject("Subject")
            .build(&[creator.party_key(), recipient.party_key()])
            .unwrap()
        })
    }

    fn pair(position: usize, package_id: &str) -> BuiltPair {
        let mut built = template().clone();
        built.capsa.package_id = package_id.into();
        BuiltPair { position, built }
    }

    #[test]
    fn request_limits_fall_back_for_zero_values() {
        let mut limits = SystemLimits::fallback();
        limits.max_request_size = 0;
        limits.max_files_per_request = 0;
        limits.max_request_field_bytes = 7;
        let resolved = RequestLimits::from_limits(&limits);
        assert_eq!(resolved.max_request_size, 2 * 1024 * 1024 * 1024);
        assert_eq!(resolved.max_files_per_request, 500);
        assert_eq!(resolved.max_request_field_bytes, 7);
    }

    #[test]
    fn a_422_body_counts_as_a_result_only_with_created_or_errors_arrays() {
        assert!(is_send_response_body(&json!({ "created": [] })));
        assert!(is_send_response_body(&json!({ "errors": [{}] })));
        assert!(!is_send_response_body(&json!({ "error": { "code": "X" } })));
        assert!(!is_send_response_body(&json!({ "created": "no" })));
    }

    #[test]
    fn responses_map_indexes_back_to_caller_positions() {
        let sent = vec![pair(4, "capsa_a"), pair(9, "capsa_b"), pair(2, "capsa_c")];
        let outcome = map_response(
            &json!({
                "batchId": "batch_1",
                "created": [{ "index": 1, "packageId": "capsa_b", "createdAt": "t" }],
                "errors": [{ "index": 0, "packageId": "capsa_a", "code": "DUPLICATE", "message": "dup" }, { "index": 2 }]
            }),
            &sent,
        );
        assert_eq!(outcome.batch_id.unwrap().as_str(), "batch_1");
        assert_eq!(outcome.created.len(), 1);
        assert_eq!(outcome.created[0].index, 9);
        assert_eq!(outcome.created[0].package_id.as_str(), "capsa_b");
        assert_eq!(outcome.errors.len(), 2);
        assert_eq!(outcome.errors[0].index, 4);
        assert_eq!(outcome.errors[0].code, "DUPLICATE");
        assert_eq!(outcome.errors[1].index, 2);
        assert_eq!(outcome.errors[1].code, "UNKNOWN_ERROR");
        assert_eq!(outcome.errors[1].error, "Capsa was not created");
        assert!(outcome.errors[1].package_id.is_none());
    }

    /// upload-service.test.ts (PQ1): each created capsa carries the fingerprint every keychain
    /// entry was built for, in keychain order; a failed capsa carries none.
    #[test]
    fn created_capsas_carry_the_recipient_key_fingerprints_of_their_build() {
        let sent = vec![pair(0, "capsa_a"), pair(1, "capsa_b")];
        let outcome = map_response(
            &json!({
                "created": [{ "index": 1, "packageId": "capsa_b", "createdAt": "t" }],
                "errors": [{ "index": 0, "packageId": "capsa_a", "code": "X", "message": "m" }]
            }),
            &sent,
        );
        let fingerprints = &outcome.created[0].recipient_key_fingerprints;
        assert_eq!(fingerprints, &template().recipient_key_fingerprints);
        assert_eq!(
            fingerprints
                .iter()
                .map(|entry| entry.party.as_str())
                .collect::<Vec<_>>(),
            ["party_creator", "party_recipient"]
        );
        assert!(
            fingerprints
                .iter()
                .all(|entry| entry.fingerprint.len() == 64)
        );
        assert_eq!(
            fingerprints.len(),
            template().capsa.keychain.keys.len(),
            "one per keychain entry"
        );
    }

    #[test]
    fn unreported_capsas_and_bad_indexes_become_invalid_response_rows() {
        let sent = vec![pair(0, "capsa_a"), pair(1, "capsa_b")];
        let partial = map_response(
            &json!({ "created": [{ "index": 0, "packageId": "capsa_a", "createdAt": "t" }] }),
            &sent,
        );
        assert_eq!(partial.created.len(), 1);
        assert_eq!(partial.errors.len(), 1);
        assert_eq!(partial.errors[0].code, "INVALID_RESPONSE");
        assert_eq!(
            partial.errors[0].error,
            "Send response did not report this capsa"
        );
        assert_eq!(
            partial.errors[0].package_id.as_ref().unwrap().as_str(),
            "capsa_b"
        );
        assert!(partial.batch_id.is_none());

        for body in [
            json!({ "created": [{ "index": 5 }] }),
            json!({ "created": [{ "index": 0 }, { "index": 0 }] }),
            json!({ "errors": [{ "index": -1 }] }),
            json!({ "created": [{ "packageId": "x" }] }),
        ] {
            let outcome = map_response(&body, &sent);
            assert!(outcome.created.is_empty(), "{body}");
            assert_eq!(outcome.errors.len(), 2, "{body}");
            assert!(
                outcome.errors.iter().all(|e| e.code == "INVALID_RESPONSE"
                    && e.error
                        == "Send response has a missing, duplicate or out-of-range capsa index"),
                "{body}"
            );
        }
    }

    #[test]
    fn groups_stay_within_the_request_size_and_an_oversized_capsa_goes_alone() {
        let limits = RequestLimits {
            max_request_size: u64::MAX,
            max_request_field_bytes: 5000,
            max_files_per_request: 500,
        };
        let groups = split_by_request_size(
            vec![pair(0, "capsa_a"), pair(1, "capsa_b"), pair(2, "capsa_c")],
            limits,
        );
        let field_bytes = serde_json::to_vec(&pair(0, "capsa_a").built.capsa)
            .unwrap()
            .len() as u64;
        let per_group = usize::try_from((5000 / field_bytes).max(1)).unwrap();
        let expected_groups = 3usize.div_ceil(per_group);
        assert_eq!(groups.len(), expected_groups);
        assert_eq!(groups.iter().map(Vec::len).sum::<usize>(), 3);
        let tiny = RequestLimits {
            max_request_size: 1,
            max_request_field_bytes: 1,
            max_files_per_request: 500,
        };
        let alone = split_by_request_size(vec![pair(0, "capsa_a"), pair(1, "capsa_b")], tiny);
        assert_eq!(alone.len(), 2, "each oversized capsa goes alone");
    }
}
