//! The client: the one entry point, holding the party's keys, tokens, services and cache.
//!
//! `CapsaraClient` is cheap to clone (an `Arc` inside) and is `Send + Sync`; every method's
//! future is `Send`. Dropping a future cancels its request. [`CapsaraClient::destroy`] zeroizes
//! the keys and cached master keys and logs out best-effort.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::AsyncWrite;
use tokio::sync::OnceCell;

use crate::builder::CapsaBuilder;
use crate::cache::DecryptedCapsaCache;
use crate::crypto::keyring::PrivateKeyRing;
use crate::decrypt::{
    DEFAULT_MAX_DECOMPRESSED_SIZE, DecryptedCapsa, KeychainSource, VerifiedFile, decrypt_capsa,
};
use crate::error::{CryptoError, CryptoErrorCode, Error, Result, StateError, StateErrorCode};
use crate::http::{HttpClient, RetryConfig, RetryPolicy, TimeoutConfig};
use crate::ids::{CapsaId, FileId, PartyId};
use crate::logging::{LogCallback, Logger};
use crate::secrets::{AccessToken, MasterKey, PrivateKeyBundle};
use crate::services::account::{AccountService, RotateKeyOptions};
use crate::services::audit::AuditService;
use crate::services::auth::AuthService;
use crate::services::capsa::CapsaService;
use crate::services::download::DownloadService;
use crate::services::keys::KeyService;
use crate::services::limits::LimitsService;
use crate::services::upload::{DEFAULT_MAX_BATCH_SIZE, UploadService};
use crate::types::{
    AuditEntriesResponse, AuditFilters, AuthCredentials, AuthResponse, Capsa, CapsaListFilters,
    CapsaListResponse, CreateAuditEntry, CreateAuditEntryResponse, DecryptedFile,
    DecryptedFileInfo, GeneratedKeyBundle, KeyHistoryEntry, KeyRotation, PublicKeyBundle,
    PublicKeyInfo, SendResult, SystemLimits,
};
use crate::util::on_behalf_of::OnBehalfOf;
use crate::util::version::{assert_valid_user_agent_suffix, build_user_agent};

/// Options of [`CapsaraClient::with_options`]; fill by assigning fields.
#[derive(Clone)]
#[non_exhaustive]
pub struct ClientOptions {
    /// An access token to start with, checked for issuer and audience.
    pub access_token: Option<AccessToken>,
    /// Expected JWT issuer (default `capsara.api`); a mismatch is reported, never fatal.
    pub expected_issuer: Option<String>,
    /// Expected JWT audience (default `capsara.api:app`); a mismatch is reported, never fatal.
    pub expected_audience: Option<String>,
    /// Timeouts.
    pub timeout: TimeoutConfig,
    /// Retry policy.
    pub retry: RetryConfig,
    /// Capsas per upload request (default 150).
    pub max_batch_size: usize,
    /// How long decrypted master keys stay cached (default 5 minutes).
    pub cache_ttl: Duration,
    /// Earlier private key bundles, for capsas wrapped to a key bundle since rotated.
    pub previous_private_keys: Vec<PrivateKeyBundle>,
    /// The largest decompressed file this client accepts, in bytes. A compressed file whose
    /// signed original size is larger fails with `DOWNLOAD_FAILED` before anything is
    /// decompressed. Default 1 073 741 824 (1 GiB); raise it knowingly if your application
    /// handles larger files.
    pub max_decompressed_size: u64,
    /// Appended to the default `User-Agent` after one space. CR or LF is refused.
    pub user_agent: Option<String>,
    /// Receives every message the SDK emits; retry attempts only with `retry.enable_logging`,
    /// and only when `retry.logger` is unset. With no logger the SDK writes nothing anywhere.
    pub logger: Option<LogCallback>,
}

impl ClientOptions {
    /// The defaults.
    #[must_use]
    pub fn new() -> Self {
        Self {
            access_token: None,
            expected_issuer: None,
            expected_audience: None,
            timeout: TimeoutConfig::default(),
            retry: RetryConfig::default(),
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            cache_ttl: crate::cache::DEFAULT_TTL,
            previous_private_keys: Vec::new(),
            max_decompressed_size: DEFAULT_MAX_DECOMPRESSED_SIZE,
            user_agent: None,
            logger: None,
        }
    }
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientOptions")
            .field("access_token", &self.access_token)
            .field("expected_issuer", &self.expected_issuer)
            .field("expected_audience", &self.expected_audience)
            .field("timeout", &self.timeout)
            .field("retry", &self.retry)
            .field("max_batch_size", &self.max_batch_size)
            .field("cache_ttl", &self.cache_ttl)
            .field("previous_private_keys", &self.previous_private_keys)
            .field("max_decompressed_size", &self.max_decompressed_size)
            .field("user_agent", &self.user_agent)
            .field("logger", &self.logger.as_ref().map(|_| "callback"))
            .finish()
    }
}

type InFlight = Arc<OnceCell<Result<DecryptedCapsa>>>;

struct Inner {
    http: Arc<HttpClient>,
    auth: Arc<AuthService>,
    limits: Arc<LimitsService>,
    account: AccountService,
    capsas: CapsaService,
    download: DownloadService,
    upload: UploadService,
    audit: AuditService,
    cache: DecryptedCapsaCache,
    ring: Mutex<PrivateKeyRing>,
    creator_id: Mutex<Option<PartyId>>,
    /// Shared fetches by capsa and by whom the open is for.
    in_flight: Mutex<HashMap<(CapsaId, String), InFlight>>,
    max_decompressed_size: u64,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A capsa id that goes into the path of a request has its form:
/// `^capsa_[A-Za-z0-9_-]{22}$`. A malformed one is `VALIDATION_ERROR` before any request is
/// sent, so a malformed id is never answered `404`.
fn checked_capsa_id(id: &CapsaId) -> Result<()> {
    if crate::crypto::suite::pattern::is_capsa_id(id.as_str()) {
        Ok(())
    } else {
        Err(Error::validation(
            "Invalid capsa ID: it must be \"capsa_\" followed by 22 characters of A-Z, a-z, 0-9, _ and -.",
        ))
    }
}

/// A file id that goes into the path of a request has its form:
/// `^file_[A-Za-z0-9_-]+\.enc$`, at most 100 characters.
fn checked_file_id(file_id: &FileId) -> Result<()> {
    if crate::crypto::suite::pattern::is_file_id(file_id.as_str()) {
        Ok(())
    } else {
        Err(Error::validation(
            "Invalid file ID: it must be \"file_\", then A-Z, a-z, 0-9, _ and -, then \".enc\", at most 100 characters.",
        ))
    }
}

fn not_logged_in() -> Error {
    Error::state(
        StateErrorCode::NotLoggedIn,
        "Creator identity not set. Call login() first.",
    )
}

fn missing_private_key() -> Error {
    Error::state(
        StateErrorCode::MissingPrivateKey,
        "Private key required. Call setPrivateKey() first.",
    )
}

/// The `INVALID_PRIVATE_KEY` (or other code) of a private key bundle the ring refused.
fn private_key_error(error: &crate::crypto::suite::SuiteError) -> Error {
    Error::from_suite(error, Value::Null)
}

/// The primary interface for zero-knowledge encrypted file sharing.
///
/// # Examples
///
/// ```no_run
/// use capsara_sdk::{AuthCredentials, CapsaraClient, ExpiresAt, PrivateKeyBundle};
///
/// # async fn run() -> capsara_sdk::Result<()> {
/// let client = CapsaraClient::new("https://api.capsara.com")?;
/// client.login(AuthCredentials::new("party_me", "password")).await?;
/// client.set_private_key(PrivateKeyBundle::from(std::fs::read_to_string("key-bundle.json")?))?;
///
/// let builder = client
///     .create_capsa_builder()
///     .await?
///     .add_recipient("party_them")?
///     .add_text_file("note.txt", "hello")?
///     .with_expiration(ExpiresAt::from("2030-01-01T00:00:00Z"))?;
/// let result = client.send_capsas(vec![builder]).await?;
/// println!("created {}", result.successful);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct CapsaraClient {
    inner: Arc<Inner>,
}

impl CapsaraClient {
    /// A client for `base_url` with the default options.
    ///
    /// # Errors
    ///
    /// `NETWORK_ERROR` when the TLS backend cannot be initialized.
    pub fn new(base_url: impl AsRef<str>) -> Result<Self> {
        Self::with_options(base_url, ClientOptions::default())
    }

    /// A client for `base_url` with `options`.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` when the user-agent suffix holds CR or LF; `INVALID_PRIVATE_KEY` when a
    /// previous private key is not a valid private key bundle; `NETWORK_ERROR` when the TLS
    /// backend cannot be initialized.
    pub fn with_options(base_url: impl AsRef<str>, options: ClientOptions) -> Result<Self> {
        assert_valid_user_agent_suffix(options.user_agent.as_deref())?;
        let logger = Logger::new(options.logger.clone());
        let retry = RetryPolicy::from_config(&options.retry, &logger);
        let http = Arc::new(HttpClient::new(
            base_url.as_ref(),
            build_user_agent(options.user_agent.as_deref()),
            options.timeout,
            retry,
        )?);
        let auth = Arc::new(AuthService::new(
            Arc::clone(&http),
            options.expected_issuer.clone(),
            options.expected_audience.clone(),
            logger.clone(),
        ));
        let keys = Arc::new(KeyService::new(Arc::clone(&auth)));
        let limits = Arc::new(LimitsService::new(Arc::clone(&http), logger));
        let inner = Inner {
            account: AccountService::new(Arc::clone(&auth)),
            capsas: CapsaService::new(Arc::clone(&auth)),
            download: DownloadService::new(Arc::clone(&auth), Arc::clone(&http)),
            upload: UploadService::new(
                Arc::clone(&http),
                Arc::clone(&auth),
                keys,
                Arc::clone(&limits),
                options.max_batch_size,
            ),
            audit: AuditService::new(Arc::clone(&auth)),
            cache: DecryptedCapsaCache::new(options.cache_ttl),
            ring: Mutex::new(PrivateKeyRing::new()),
            creator_id: Mutex::new(None),
            in_flight: Mutex::new(HashMap::new()),
            max_decompressed_size: options.max_decompressed_size,
            http,
            auth,
            limits,
        };
        let client = Self {
            inner: Arc::new(inner),
        };
        for key in &options.previous_private_keys {
            client.add_previous_private_key(key.clone())?;
        }
        if let Some(token) = options.access_token {
            client.inner.auth.set_token(token);
        }
        Ok(client)
    }

    /// Logs in and remembers the party as the creator of the capsas it sends.
    ///
    /// # Errors
    ///
    /// A 400 `VALIDATION_ERROR`, the auth error the server returned, or `NETWORK_ERROR`.
    pub async fn login(&self, credentials: AuthCredentials) -> Result<AuthResponse> {
        let response = self.inner.auth.login(&credentials).await?;
        *lock(&self.inner.creator_id) = Some(response.party.id.clone());
        Ok(response)
    }

    /// Clears the cache and local tokens, then tells the server.
    ///
    /// # Errors
    ///
    /// The auth error the server returned, or `NETWORK_ERROR`.
    pub async fn logout(&self) -> Result<bool> {
        self.inner.cache.clear_all();
        self.inner.auth.logout().await
    }

    /// Whether an access token is held.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.inner.auth.is_authenticated()
    }

    /// Installs the party's private key bundle, used to sign capsas and to open received ones.
    ///
    /// # Errors
    ///
    /// `INVALID_PRIVATE_KEY` when the text is not a valid private key bundle.
    // reason: the caller's copy of the secret is consumed and zeroized here
    #[allow(clippy::needless_pass_by_value)]
    pub fn set_private_key(&self, key: PrivateKeyBundle) -> Result<()> {
        lock(&self.inner.ring)
            .set_current(key.as_str())
            .map_err(|error| private_key_error(&error))
    }

    /// Keeps an earlier private key bundle so capsas wrapped to a key bundle this party has
    /// since rotated can still be opened. A capsa is never re-wrapped, so keep every earlier
    /// bundle you still need.
    ///
    /// # Errors
    ///
    /// `INVALID_PRIVATE_KEY` when the text is not a valid private key bundle.
    // reason: as for set_private_key
    #[allow(clippy::needless_pass_by_value)]
    pub fn add_previous_private_key(&self, key: PrivateKeyBundle) -> Result<()> {
        lock(&self.inner.ring)
            .add_previous(key.as_str())
            .map_err(|error| private_key_error(&error))
    }

    /// A builder for a new capsa, checked against the server's limits.
    ///
    /// # Errors
    ///
    /// `NOT_LOGGED_IN` before [`CapsaraClient::login`]; `MISSING_PRIVATE_KEY` before
    /// [`CapsaraClient::set_private_key`].
    pub async fn create_capsa_builder(&self) -> Result<CapsaBuilder> {
        let creator = lock(&self.inner.creator_id)
            .clone()
            .ok_or_else(not_logged_in)?;
        let creator_key = lock(&self.inner.ring)
            .current()
            .cloned()
            .ok_or_else(missing_private_key)?;
        let limits = self.inner.limits.get_limits().await;
        CapsaBuilder::new(creator, creator_key, limits)
    }

    /// Builds and sends capsas in batches; one row per capsa in the result.
    ///
    /// # Errors
    ///
    /// `NOT_LOGGED_IN` before [`CapsaraClient::login`]; `VALIDATION_ERROR` for an empty list,
    /// more than 500 builders, or a builder without a recipient. Build and upload failures are
    /// rows in the result, not errors.
    pub async fn send_capsas(&self, builders: Vec<CapsaBuilder>) -> Result<SendResult> {
        let creator = lock(&self.inner.creator_id)
            .clone()
            .ok_or_else(not_logged_in)?;
        self.inner.upload.send_capsas(builders, &creator).await
    }

    /// Fetches and decrypts a capsa. Concurrent calls for one id share a single fetch.
    ///
    /// # Errors
    ///
    /// `MISSING_PRIVATE_KEY`; the capsa error the server returned; the decrypt errors (see
    /// `CryptoErrorCode`); `NETWORK_ERROR`.
    pub async fn get_capsa(&self, id: &CapsaId) -> Result<DecryptedCapsa> {
        self.open_capsa(id, None).await
    }

    /// As [`CapsaraClient::get_capsa`] for a delegate that says whom it opens the capsa for:
    /// one or more of the recipients it acts for on this capsa, or all. The server records the
    /// open for them, and each sees it in its audit trail. Left out, the open is recorded for
    /// the delegate's only recipient; a delegate of several recipients that leaves it out is
    /// seen by none of them. The result's `on_behalf_of` is whom the server recorded it for.
    /// Concurrent calls share a fetch only when they name the same recipients.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for an `on_behalf_of` that cannot be sent, before any request; the
    /// errors of [`CapsaraClient::get_capsa`].
    pub async fn get_capsa_on_behalf_of(
        &self,
        id: &CapsaId,
        on_behalf_of: &OnBehalfOf,
    ) -> Result<DecryptedCapsa> {
        self.open_capsa(id, Some(on_behalf_of)).await
    }

    async fn open_capsa(
        &self,
        id: &CapsaId,
        on_behalf_of: Option<&OnBehalfOf>,
    ) -> Result<DecryptedCapsa> {
        // A malformed id or `on_behalf_of` is refused before the key check and any request
        checked_capsa_id(id)?;
        if let Some(value) = on_behalf_of {
            value.check()?;
        }
        let key = (id.clone(), OnBehalfOf::key(on_behalf_of));
        let cell: InFlight = {
            let mut in_flight = lock(&self.inner.in_flight);
            Arc::clone(
                in_flight
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(OnceCell::new())),
            )
        };
        let result = cell
            .get_or_init(|| self.fetch_and_decrypt(id, on_behalf_of))
            .await
            .clone();
        let mut in_flight = lock(&self.inner.in_flight);
        if in_flight
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, &cell))
        {
            in_flight.remove(&key);
        }
        result
    }

    async fn fetch_and_decrypt(
        &self,
        id: &CapsaId,
        on_behalf_of: Option<&OnBehalfOf>,
    ) -> Result<DecryptedCapsa> {
        if !lock(&self.inner.ring).has_current() {
            return Err(missing_private_key());
        }
        // Decryption needs the JSON exactly as parsed, so the untyped value is fetched
        let (value, recorded_for) = self
            .inner
            .capsas
            .fetch_capsa_value(id, on_behalf_of)
            .await?;
        let party = lock(&self.inner.creator_id).clone();
        let ring = lock(&self.inner.ring).clone();
        // A fetched capsa is never treated as a local one: its keychain.digests must be present
        let mut decrypted = decrypt_capsa(
            &value,
            id.as_str(),
            &ring,
            party.as_ref(),
            KeychainSource::Fetched,
        )?;
        decrypted.on_behalf_of = recorded_for;
        if let Some(master_key) = decrypted.master_key() {
            self.inner.cache.set(id, master_key, &decrypted.files);
        }
        Ok(decrypted)
    }

    /// Fetches a capsa without decrypting it.
    ///
    /// # Errors
    ///
    /// The capsa error the server returned, `INVALID_RESPONSE`, or `NETWORK_ERROR`.
    pub async fn get_capsa_raw(&self, id: &CapsaId) -> Result<Capsa> {
        checked_capsa_id(id)?;
        self.inner.capsas.get_capsa_for(id, None).await
    }

    /// As [`CapsaraClient::get_capsa_raw`] for a delegate that says whom it opens the capsa
    /// for, as for [`CapsaraClient::get_capsa_on_behalf_of`].
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for an `on_behalf_of` that cannot be sent, before any request; the
    /// errors of [`CapsaraClient::get_capsa_raw`].
    pub async fn get_capsa_raw_on_behalf_of(
        &self,
        id: &CapsaId,
        on_behalf_of: &OnBehalfOf,
    ) -> Result<Capsa> {
        checked_capsa_id(id)?;
        self.inner
            .capsas
            .get_capsa_for(id, Some(on_behalf_of))
            .await
    }

    /// Lists capsas.
    ///
    /// # Errors
    ///
    /// The capsa error the server returned, or `NETWORK_ERROR`.
    pub async fn list_capsas(&self, filters: &CapsaListFilters) -> Result<CapsaListResponse> {
        self.inner.capsas.list_capsas(filters).await
    }

    /// Soft-deletes a capsa and forgets its cached key.
    ///
    /// # Errors
    ///
    /// The capsa error the server returned, or `NETWORK_ERROR`.
    pub async fn delete_capsa(&self, id: &CapsaId) -> Result<()> {
        checked_capsa_id(id)?;
        self.inner.cache.clear(id);
        self.inner.capsas.delete_capsa(id).await
    }

    /// The cached master key and verified file metadata, fetching the capsa when they are
    /// missing.
    async fn cached_file(
        &self,
        id: &CapsaId,
        file_id: &FileId,
        on_behalf_of: Option<&OnBehalfOf>,
    ) -> Result<(MasterKey, VerifiedFile)> {
        // Both ids go into request paths (the capsa to fetch, the file to download): their form
        // and that of `on_behalf_of` are checked before anything is sent.
        checked_capsa_id(id)?;
        checked_file_id(file_id)?;
        if let Some(value) = on_behalf_of {
            value.check()?;
        }
        let lookup = || {
            self.inner
                .cache
                .master_key(id)
                .zip(self.inner.cache.file(id, file_id))
        };
        if let Some(found) = lookup() {
            return Ok(found);
        }
        self.open_capsa(id, on_behalf_of).await?;
        lookup().ok_or_else(|| {
            StateError::new(
                StateErrorCode::FileNotFound,
                format!("File {file_id} not found in capsa {id}"),
            )
            .with_details(serde_json::json!({ "capsaId": id.as_str(), "fileId": file_id.as_str() }))
            .into()
        })
    }

    /// Downloads and decrypts a file into memory. The file's metadata is taken from the capsa as
    /// this client verified it, and the download is checked against its signed hash before it is
    /// decrypted.
    ///
    /// The result's `filename` is the name the sender supplied and is untrusted; write the file
    /// under `safe_filename`, joined to a directory you chose.
    ///
    /// # Errors
    ///
    /// The errors of [`CapsaraClient::get_capsa`]; `FILE_NOT_FOUND` when the capsa has no such
    /// file; `DOWNLOAD_FAILED` when the blob cannot be fetched or decrypted.
    pub async fn download_file(&self, id: &CapsaId, file_id: &FileId) -> Result<DecryptedFile> {
        self.download_file_for(id, file_id, None).await
    }

    /// As [`CapsaraClient::download_file`] for a delegate that says whom it downloads the file
    /// for, as for [`CapsaraClient::get_capsa_on_behalf_of`]. The same value is used when the
    /// capsa has to be fetched first.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for an `on_behalf_of` that cannot be sent, before any request; the
    /// errors of [`CapsaraClient::download_file`].
    pub async fn download_file_on_behalf_of(
        &self,
        id: &CapsaId,
        file_id: &FileId,
        on_behalf_of: &OnBehalfOf,
    ) -> Result<DecryptedFile> {
        self.download_file_for(id, file_id, Some(on_behalf_of))
            .await
    }

    async fn download_file_for(
        &self,
        id: &CapsaId,
        file_id: &FileId,
        on_behalf_of: Option<&OnBehalfOf>,
    ) -> Result<DecryptedFile> {
        let (master_key, metadata) = self.cached_file(id, file_id, on_behalf_of).await?;
        self.inner
            .download
            .download_and_decrypt(
                id,
                file_id,
                &master_key,
                &metadata,
                self.inner.max_decompressed_size,
                on_behalf_of,
            )
            .await
    }

    /// Downloads and decrypts a file into `sink`, decompressing as it writes.
    ///
    /// # Errors
    ///
    /// As [`CapsaraClient::download_file`]; a write failure on the sink is `Io`.
    pub async fn download_file_to<W: AsyncWrite + Unpin + Send>(
        &self,
        id: &CapsaId,
        file_id: &FileId,
        sink: W,
    ) -> Result<DecryptedFileInfo> {
        self.download_file_to_for(id, file_id, None, sink).await
    }

    /// As [`CapsaraClient::download_file_to`] for a delegate that says whom it downloads the
    /// file for, as for [`CapsaraClient::download_file_on_behalf_of`].
    ///
    /// # Errors
    ///
    /// As [`CapsaraClient::download_file_on_behalf_of`]; a write failure on the sink is `Io`.
    pub async fn download_file_to_on_behalf_of<W: AsyncWrite + Unpin + Send>(
        &self,
        id: &CapsaId,
        file_id: &FileId,
        on_behalf_of: &OnBehalfOf,
        sink: W,
    ) -> Result<DecryptedFileInfo> {
        self.download_file_to_for(id, file_id, Some(on_behalf_of), sink)
            .await
    }

    async fn download_file_to_for<W: AsyncWrite + Unpin + Send>(
        &self,
        id: &CapsaId,
        file_id: &FileId,
        on_behalf_of: Option<&OnBehalfOf>,
        sink: W,
    ) -> Result<DecryptedFileInfo> {
        let (master_key, metadata) = self.cached_file(id, file_id, on_behalf_of).await?;
        self.inner
            .download
            .download_and_decrypt_to(
                id,
                file_id,
                &master_key,
                &metadata,
                self.inner.max_decompressed_size,
                on_behalf_of,
                sink,
            )
            .await
    }

    /// Reads a capsa's audit trail.
    ///
    /// # Errors
    ///
    /// `VALIDATION_ERROR` for a capsa id that is not one; the audit error the server returned, `INVALID_RESPONSE`, or `NETWORK_ERROR`.
    pub async fn get_audit_entries(
        &self,
        id: &CapsaId,
        filters: &AuditFilters,
    ) -> Result<AuditEntriesResponse> {
        checked_capsa_id(id)?;
        self.inner.audit.get_audit_entries(id, filters).await
    }

    /// Writes an audit entry.
    ///
    /// # Errors
    ///
    /// `MISSING_DETAILS` for a `log` entry without details; the audit error the server returned;
    /// `NETWORK_ERROR`.
    pub async fn create_audit_entry(
        &self,
        id: &CapsaId,
        entry: CreateAuditEntry,
    ) -> Result<CreateAuditEntryResponse> {
        checked_capsa_id(id)?;
        self.inner.audit.create_audit_entry(id, &entry).await
    }

    /// The party's current public key bundle, or `None` when none is registered.
    ///
    /// # Errors
    ///
    /// The account error the server returned, `INVALID_RESPONSE`, or `NETWORK_ERROR`.
    pub async fn get_current_public_key(&self) -> Result<Option<PublicKeyInfo>> {
        self.inner.account.get_current_public_key().await
    }

    /// Registers a public key bundle as this party's key, replacing the current one.
    /// `fingerprint` is the `public_key_fingerprint` of [`CapsaraClient::generate_key_bundle`].
    ///
    /// # Errors
    ///
    /// As [`CapsaraClient::get_current_public_key`].
    pub async fn add_public_key(
        &self,
        key: &PublicKeyBundle,
        fingerprint: &str,
        reason: Option<&str>,
    ) -> Result<PublicKeyInfo> {
        self.inner
            .account
            .add_public_key(key, fingerprint, reason)
            .await
    }

    /// The party's key rotations.
    ///
    /// # Errors
    ///
    /// As [`CapsaraClient::get_current_public_key`].
    pub async fn get_key_history(&self) -> Result<Vec<KeyHistoryEntry>> {
        self.inner.account.get_key_history().await
    }

    /// Generates a new key bundle, hands it to the callback, registers it, then makes it the
    /// current private key bundle; the whole bundle is replaced, the earlier one joins the kept
    /// set (no capsa is re-wrapped) and the cache is cleared.
    ///
    /// # Errors
    ///
    /// The callback's error, or as [`CapsaraClient::add_public_key`].
    pub async fn rotate_key(&self, options: RotateKeyOptions) -> Result<KeyRotation> {
        let rotation = self.inner.account.rotate_key(options).await?;
        {
            let mut ring = lock(&self.inner.ring);
            ring.rotate(rotation.key_bundle.private_key_bundle.as_str())
                .map_err(|error| private_key_error(&error))?;
        }
        self.inner.cache.clear_all();
        Ok(rotation)
    }

    /// The server's limits, cached; the fallback when they cannot be fetched.
    ///
    /// # Errors
    ///
    /// None in practice; the fallback covers every failure.
    pub async fn get_limits(&self) -> Result<SystemLimits> {
        Ok(self.inner.limits.get_limits().await)
    }

    /// Generates a key bundle for a party: the public key bundle to register with
    /// [`CapsaraClient::add_public_key`] and the private key bundle text to store securely and
    /// pass to [`CapsaraClient::set_private_key`]. Every key in it is generated for this bundle.
    ///
    /// # Errors
    ///
    /// `INVALID_PRIVATE_KEY` when the bundle cannot be generated.
    ///
    /// # Examples
    ///
    /// ```
    /// let bundle = capsara_sdk::CapsaraClient::generate_key_bundle()?;
    /// assert_eq!(bundle.suite, "CAPSARA-PQ1");
    /// assert_eq!(bundle.public_key_bundle.fingerprint()?, bundle.public_key_fingerprint);
    /// # Ok::<(), capsara_sdk::Error>(())
    /// ```
    pub fn generate_key_bundle() -> Result<GeneratedKeyBundle> {
        GeneratedKeyBundle::generate()
    }

    /// Generates a key bundle off the async runtime.
    ///
    /// # Errors
    ///
    /// As [`CapsaraClient::generate_key_bundle`].
    pub async fn generate_key_bundle_async() -> Result<GeneratedKeyBundle> {
        tokio::task::spawn_blocking(Self::generate_key_bundle)
            .await
            .map_err(|error| {
                Error::Crypto(
                    CryptoError::new(
                        CryptoErrorCode::InvalidPrivateKey,
                        "Key bundle generation failed",
                    )
                    .with_details(serde_json::json!({ "originalError": error.to_string() })),
                )
            })?
    }

    /// Drops every cached master key.
    pub fn clear_cache(&self) {
        self.inner.cache.clear_all();
    }

    /// Zeroizes keys and cached master keys, forgets the party, and logs out best-effort.
    pub async fn destroy(self) {
        self.inner.auth.abort_refresh();
        self.inner.cache.clear_all();
        lock(&self.inner.in_flight).clear();
        *lock(&self.inner.creator_id) = None;
        lock(&self.inner.ring).clear();
        // Server-side logout is best effort; its outcome does not matter here.
        drop(self.inner.auth.logout().await);
    }

    /// The `User-Agent` this client sends.
    #[must_use]
    pub fn user_agent(&self) -> &str {
        self.inner.http.user_agent()
    }

    /// The auth service, for the golden harness token hooks and for the SDK's own tests.
    #[cfg(any(test, feature = "harness-hooks"))]
    pub(crate) fn auth_service(&self) -> &AuthService {
        &self.inner.auth
    }
}

impl fmt::Debug for CapsaraClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapsaraClient")
            .field("base_url", &self.inner.http.base_url())
            .field("authenticated", &self.is_authenticated())
            .field("creator_id", &*lock(&self.inner.creator_id))
            .field("has_private_key", &lock(&self.inner.ring).has_current())
            .field("cached_capsas", &self.inner.cache.len())
            .finish_non_exhaustive()
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // No refresh task outlives the client.
        self.auth.abort_refresh();
        self.cache.clear_all();
        lock(&self.ring).clear();
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::time::Duration;

    use super::{CapsaraClient, ClientOptions};
    use crate::ids::CapsaId;
    use crate::secrets::PrivateKeyBundle;

    /// The private key bundle text of a freshly generated key bundle.
    fn private_bundle() -> PrivateKeyBundle {
        CapsaraClient::generate_key_bundle()
            .unwrap()
            .private_key_bundle
    }

    const INVALID_PRIVATE_KEY_MESSAGE: &str =
        "Invalid private key bundle: not a valid CAPSARA-PQ1 private key bundle.";

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn client_and_options_are_send_and_sync_and_default_like_typescript() {
        assert_send_sync::<CapsaraClient>();
        assert_send_sync::<ClientOptions>();
        let options = ClientOptions::new();
        assert_eq!(options.max_batch_size, 150);
        assert_eq!(options.cache_ttl, Duration::from_secs(300));
        assert!(options.access_token.is_none());
        assert!(options.logger.is_none());
        assert!(format!("{options:?}").contains("logger: None"));
    }

    #[test]
    fn construction_checks_the_user_agent_and_previous_keys() {
        let client = CapsaraClient::new("https://api.example.com/").unwrap();
        assert!(client.user_agent().starts_with("Capsara-SDK-rust/"));
        assert!(!client.is_authenticated());
        assert!(format!("{client:?}").contains("base_url: \"https://api.example.com\""));

        let options = ClientOptions {
            user_agent: Some(
                "bad
X-Injected: 1"
                    .to_owned(),
            ),
            ..ClientOptions::new()
        };
        let error = CapsaraClient::with_options("https://api.example.com", options).unwrap_err();
        assert_eq!(error.code(), "VALIDATION_ERROR");

        let options = ClientOptions {
            previous_private_keys: vec![PrivateKeyBundle::from("not a key")],
            ..ClientOptions::new()
        };
        let error = CapsaraClient::with_options("https://api.example.com", options).unwrap_err();
        assert_eq!(error.code(), "INVALID_PRIVATE_KEY");
        assert_eq!(error.message(), INVALID_PRIVATE_KEY_MESSAGE);

        let options = ClientOptions {
            previous_private_keys: vec![private_bundle()],
            ..ClientOptions::new()
        };
        assert!(CapsaraClient::with_options("https://api.example.com", options).is_ok());

        let options = ClientOptions {
            user_agent: Some("MyApp/1.0".to_owned()),
            ..ClientOptions::new()
        };
        let client = CapsaraClient::with_options("https://api.example.com", options).unwrap();
        assert!(
            client.user_agent().ends_with(") MyApp/1.0"),
            "{}",
            client.user_agent()
        );
    }

    #[test]
    fn private_key_state_gates_the_builder_and_rejects_unusable_bundles() {
        let client = CapsaraClient::new("https://api.example.com").unwrap();
        for text in ["nope", "", "{}", "[]"] {
            let error = client
                .set_private_key(PrivateKeyBundle::from(text))
                .unwrap_err();
            assert_eq!(error.code(), "INVALID_PRIVATE_KEY", "{text:?}");
            assert_eq!(error.status_code(), 0);
            assert_eq!(error.message(), INVALID_PRIVATE_KEY_MESSAGE, "{text:?}");
            let error = client
                .add_previous_private_key(PrivateKeyBundle::from(text))
                .unwrap_err();
            assert_eq!(error.code(), "INVALID_PRIVATE_KEY", "{text:?}");
        }
        assert!(format!("{client:?}").contains("has_private_key: false"));
        client.set_private_key(private_bundle()).unwrap();
        client.add_previous_private_key(private_bundle()).unwrap();
        assert!(format!("{client:?}").contains("has_private_key: true"));
        client.clear_cache();
    }

    #[tokio::test]
    async fn calls_that_need_a_login_refuse_before_it() {
        let client = CapsaraClient::new("https://api.example.com").unwrap();
        let error = client.create_capsa_builder().await.unwrap_err();
        assert_eq!(error.code(), "NOT_LOGGED_IN");
        assert_eq!(
            error.message(),
            "Creator identity not set. Call login() first."
        );
        let error = client.send_capsas(Vec::new()).await.unwrap_err();
        assert_eq!(error.code(), "NOT_LOGGED_IN");
        let error = client
            .get_capsa(&CapsaId::from("capsa_AAAAAAAAAAAAAAAAAAAAAA"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "MISSING_PRIVATE_KEY");
        assert_eq!(
            error.message(),
            "Private key required. Call setPrivateKey() first."
        );
        client.set_private_key(private_bundle()).unwrap();
        // A capsa id that is not one is refused before any request: nothing is listening here
        let error = client
            .get_capsa(&CapsaId::from("capsa_x"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "VALIDATION_ERROR");
        assert_eq!(error.status_code(), 0);
        client.destroy().await;
    }

    #[test]
    fn generate_key_bundle_gives_a_bundle_whose_fingerprint_matches_its_public_keys() {
        let bundle = CapsaraClient::generate_key_bundle().unwrap();
        assert_eq!(bundle.suite, "CAPSARA-PQ1");
        assert_eq!(
            bundle.public_key_bundle.fingerprint().unwrap(),
            bundle.public_key_fingerprint
        );
        assert_eq!(bundle.public_key_fingerprint.len(), 64);
        let other = CapsaraClient::generate_key_bundle().unwrap();
        assert_ne!(bundle.public_key_fingerprint, other.public_key_fingerprint);
    }

    #[tokio::test]
    async fn generate_key_bundle_async_gives_a_loadable_private_key_bundle() {
        let bundle = CapsaraClient::generate_key_bundle_async().await.unwrap();
        let client = CapsaraClient::new("https://api.example.com").unwrap();
        client.set_private_key(bundle.private_key_bundle).unwrap();
        assert_eq!(bundle.public_key_bundle.suite(), Some("CAPSARA-PQ1"));
        client.destroy().await;
    }
}
