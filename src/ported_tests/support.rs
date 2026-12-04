//! Shared helpers for the ported builder, multipart and fixture tests.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

use crate::builder::{BuiltCapsa, CapsaBuilder};
use crate::crypto::keyring::PrivateKeyRing;
use crate::crypto::suite::bundle::{
    GeneratedBundle, LoadedPrivateBundle, RawPublic, creator_signing_keys_json, generate_bundle,
    parse_private_bundle, public_bundle_json,
};
use crate::crypto::suite::digest::entry_digest;
use crate::crypto::suite::shape::check_capsa_shape;
use crate::decrypt::{
    KeychainSource, VerifiedFile, decrypt_capsa, decrypt_file_blob, decrypt_filename,
};
use crate::error::{BuildError, Error};
use crate::ids::PartyId;
use crate::secrets::MasterKey;
use crate::types::{IsDelegate, PartyKey, PublicKeyBundle, SystemLimits};
use crate::util::time::{DAY_MS, format_iso_ms, now_ms};

pub(super) fn parity_vectors() -> &'static Value {
    static VECTORS: OnceLock<Value> = OnceLock::new();
    VECTORS.get_or_init(|| {
        serde_json::from_str(include_str!("../../tests/fixtures/parity-vectors.json")).unwrap()
    })
}

/// A party with a freshly generated CAPSARA-PQ1 key bundle.
pub(crate) struct TestParty {
    pub(crate) id: PartyId,
    pub(crate) bundle: GeneratedBundle,
    pub(crate) loaded: LoadedPrivateBundle,
}

impl TestParty {
    /// A party called `id` with a new key bundle, loaded from its private text.
    pub(crate) fn new(id: &str) -> Self {
        let bundle = generate_bundle().unwrap();
        let loaded = parse_private_bundle(&bundle.private_text).unwrap();
        Self {
            id: PartyId::from(id),
            bundle,
            loaded,
        }
    }

    /// The party's key record as the key service returns it (no delegate).
    pub(crate) fn party_key(&self) -> PartyKey {
        PartyKey::new(
            self.id.clone(),
            PublicKeyBundle::from_json(public_bundle_json(&self.bundle.public)),
            self.bundle.fingerprint.clone(),
        )
    }
}

/// A private key ring whose current bundle is the party's.
pub(crate) fn ring_of(party: &TestParty) -> PrivateKeyRing {
    let mut ring = PrivateKeyRing::new();
    ring.set_current(&party.bundle.private_text).unwrap();
    ring
}

/// A capsa in the shape `GET /api/capsas/{id}` returns it, made from a built one: `id` for
/// `packageId`, the creator, its signing keys, and `keychain.digests` for every entry. With a
/// `caller`, `keychain.keys` keeps only that party's entry, as the server sends it; `None`
/// keeps the whole keychain.
pub(crate) fn response_capsa(
    built: &BuiltCapsa,
    creator: &PartyId,
    creator_public: &RawPublic,
    caller: Option<&PartyId>,
) -> Value {
    let mut capsa = serde_json::to_value(&built.capsa).unwrap();
    let entries = check_capsa_shape(&capsa, false, "packageId").unwrap();
    let capsa_id = built.capsa.package_id.as_str();
    let digests: Vec<Value> = entries
        .iter()
        .map(|entry| {
            Value::from(
                entry_digest(capsa_id, creator.as_str(), entry)
                    .unwrap_or_else(|error| panic!("entry digest: {error:?}")),
            )
        })
        .collect();
    let total: u64 = built.files.iter().map(|file| file.metadata.size).sum();
    let object = capsa.as_object_mut().unwrap();
    let id = object.remove("packageId").unwrap();
    object.insert("id".to_owned(), id);
    object.insert("creator".to_owned(), Value::from(creator.as_str()));
    object.insert(
        "createdAt".to_owned(),
        Value::from("2026-01-01T00:00:00.000Z"),
    );
    object.insert(
        "updatedAt".to_owned(),
        Value::from("2026-01-01T00:00:00.000Z"),
    );
    object.insert("status".to_owned(), Value::from("active"));
    object.insert("totalSize".to_owned(), Value::from(total));
    object.insert(
        "creatorSigningKeys".to_owned(),
        creator_signing_keys_json(creator_public),
    );
    let keychain = object.get_mut("keychain").unwrap().as_object_mut().unwrap();
    keychain.insert("digests".to_owned(), Value::from(digests));
    if let Some(caller) = caller {
        let keys = keychain.get_mut("keys").unwrap().as_array_mut().unwrap();
        keys.retain(|entry| entry["party"] == caller.as_str());
    }
    capsa
}

/// The creator used by the shared builder helpers; one bundle for the whole test run.
pub(super) fn creator() -> &'static TestParty {
    static CREATOR: OnceLock<TestParty> = OnceLock::new();
    CREATOR.get_or_init(|| TestParty::new("party_creator"))
}

/// The recipient used by the shared builder helpers; one bundle for the whole test run.
pub(super) fn recipient() -> &'static TestParty {
    static RECIPIENT: OnceLock<TestParty> = OnceLock::new();
    RECIPIENT.get_or_init(|| TestParty::new("party_recipient"))
}

/// `defaultLimits` of `capsa-builder.test.ts`: 50 MB file, 100 files, 500 MB total.
pub(super) fn default_limits() -> SystemLimits {
    SystemLimits {
        max_file_size: 50 * 1024 * 1024,
        max_files_per_capsa: 100,
        max_total_size: 500 * 1024 * 1024,
        ..SystemLimits::fallback()
    }
}

pub(super) fn builder_with(limits: SystemLimits) -> CapsaBuilder {
    CapsaBuilder::new(
        PartyId::from("party_creator"),
        creator().loaded.clone(),
        limits,
    )
    .unwrap()
}

pub(super) fn builder() -> CapsaBuilder {
    builder_with(default_limits())
}

/// An ISO 8601 UTC time `days` from now (negative for the past).
pub(super) fn in_days(days: f64) -> String {
    let offset = (days * DAY_MS) as i64;
    format_iso_ms(now_ms() + offset)
}

/// A builder with an expiration well in the future already set.
pub(super) fn buildable() -> CapsaBuilder {
    builder().with_expiration(in_days(400.0)).unwrap()
}

pub(super) fn creator_key() -> PartyKey {
    creator().party_key()
}

pub(super) fn recipient_key() -> PartyKey {
    recipient().party_key()
}

/// A delegate that acts for `acts_for`; the recipient's bundle serves as its key.
pub(super) fn delegate_key(id: &str, acts_for: &[&str]) -> PartyKey {
    let mut key = recipient().party_key();
    key.id = PartyId::from(id);
    key.is_delegate = Some(IsDelegate::ActingFor(
        acts_for.iter().map(|party| PartyId::from(*party)).collect(),
    ));
    key
}

pub(super) fn both_keys() -> Vec<PartyKey> {
    vec![creator_key(), recipient_key()]
}

pub(super) fn build_error(result: crate::error::Result<BuiltCapsa>) -> Error {
    result.unwrap_err()
}

/// The `BuildError` inside a failed build.
pub(super) fn as_build(error: &Error) -> &BuildError {
    match error {
        Error::Build(inner) => inner,
        other => panic!("expected a build error, got {other:?}"),
    }
}

/// The master key of a built capsa as `party` opens it: the built capsa is turned into a
/// response and decrypted with the party's private bundle.
pub(super) fn master_key_for(
    built: &BuiltCapsa,
    creator: &TestParty,
    party: &TestParty,
) -> MasterKey {
    let response = response_capsa(built, &creator.id, &creator.bundle.public, Some(&party.id));
    let decrypted = decrypt_capsa(
        &response,
        built.capsa.package_id.as_str(),
        &ring_of(party),
        Some(&party.id),
        KeychainSource::Fetched,
    )
    .unwrap();
    decrypted.master_key().unwrap().clone()
}

/// Opens built file `index` with `key`: checks the hash, decrypts and, when flagged, gunzips.
pub(super) fn open_file(built: &BuiltCapsa, index: usize, key: &MasterKey) -> Vec<u8> {
    let file = &built.files[index];
    decrypt_file_blob(
        key,
        &VerifiedFile::from(&file.metadata),
        file.data.clone(),
        built.capsa.package_id.as_str(),
        file.metadata.file_id.as_str(),
        u64::MAX,
    )
    .unwrap()
}

/// Opens the encrypted file name of built file `index`.
pub(super) fn open_name(built: &BuiltCapsa, index: usize, key: &MasterKey) -> String {
    let meta = &built.files[index].metadata;
    decrypt_filename(
        &meta.encrypted_filename,
        key,
        &meta.filename_iv,
        &meta.filename_auth_tag,
    )
    .unwrap()
}

/// Decodes standard base64 (with `+`, `/` and padding), as the shared vectors write it, by
/// turning it into the URL-safe form the SDK decodes.
pub(super) fn base64_decode(text: &str) -> Vec<u8> {
    let url_safe = text.replace('+', "-").replace('/', "_").replace('=', "");
    capsara_crypto::encoding::base64url_decode(&url_safe).unwrap()
}

/// Opens one encrypted text field (subject, body, structured data or file name) under `key`.
pub(super) fn open_text(key: &MasterKey, data: &str, iv: &str, tag: &str) -> String {
    decrypt_filename(data, key, iv, tag).unwrap()
}

/// A unique scratch file path under the system temp directory.
pub(super) fn scratch(name: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "capsara-sdk-ported-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

/// Writes `content` to a new scratch file called `name`.
pub(super) fn scratch_file(name: &str, content: &[u8]) -> PathBuf {
    let path = scratch(name);
    std::fs::write(&path, content).unwrap();
    path
}

/// A JWT with the expected claims and an `exp` `expires_in_secs` from now.
pub(super) fn fake_jwt(expires_in_secs: i64) -> String {
    let now = now_ms() / 1000;
    let payload = serde_json::json!({
        "exp": now + expires_in_secs, "iat": now, "iss": "capsara.api", "aud": "capsara.api:app"
    });
    let header = capsara_crypto::encoding::base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = capsara_crypto::encoding::base64url_encode(payload.to_string().as_bytes());
    format!(
        "{header}.{body}.{}",
        capsara_crypto::encoding::base64url_encode(b"sig")
    )
}

/// What the held-answer gate shares with its connection tasks.
struct HeldState {
    arrivals: tokio::sync::watch::Sender<usize>,
    released: tokio::sync::watch::Sender<bool>,
}

/// A gate in front of a wiremock server that holds the answer to one path until the test says so.
///
/// Wiremock's `Respond` is synchronous and runs on the mock server's single-threaded runtime,
/// so blocking inside it would stall every other request to that server. The gate is a small
/// forwarding server on the test's own runtime instead: point the code under test at
/// [`Held::uri`], keep mounting mocks on the real server. A request for the held path
/// is counted as arrived and then waits; every other request passes straight through. After
/// [`Held::release`] the held and all later requests pass through too.
pub(crate) struct Held {
    uri: String,
    state: std::sync::Arc<HeldState>,
}

impl Held {
    /// Starts a gate in front of `upstream` that holds requests whose path is `held_path`.
    pub(crate) async fn start(upstream: &wiremock::MockServer, held_path: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let state = std::sync::Arc::new(HeldState {
            arrivals: tokio::sync::watch::channel(0).0,
            released: tokio::sync::watch::channel(false).0,
        });
        let upstream_address = *upstream.address();
        let held_path = held_path.to_owned();
        let shared = std::sync::Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(forward_one_request(
                    stream,
                    upstream_address,
                    held_path.clone(),
                    std::sync::Arc::clone(&shared),
                ));
            }
        });
        Self { uri, state }
    }

    /// The base URL the code under test must use.
    pub(crate) fn uri(&self) -> &str {
        &self.uri
    }

    /// Resolves once at least `count` requests for the held path have reached the gate.
    ///
    /// Fails the test when they have not within ten seconds: a test that waits for a request
    /// which never comes fails with a message, it does not hang. The bound is far above
    /// anything a request needs, so it never decides the outcome of a working test.
    pub(crate) async fn arrived_count(&self, count: usize) {
        let mut arrivals = self.state.arrivals.subscribe();
        // The value the wait hands back borrows the channel; only whether it ended is kept.
        let reached = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            arrivals.wait_for(|seen| *seen >= count),
        )
        .await
        .map(|ended| ended.map(drop));
        let Ok(ended) = reached else {
            let seen = *self.state.arrivals.borrow();
            panic!("{seen} of {count} held requests had arrived after 10 seconds");
        };
        ended.unwrap();
    }

    /// Resolves once the first request for the held path has reached the gate.
    pub(crate) async fn arrived(&self) {
        self.arrived_count(1).await;
    }

    /// Lets every held request, and every later one, through.
    pub(crate) fn release(&self) {
        self.state.released.send_replace(true);
    }

    /// Holds requests for the held path again after a [`Held::release`].
    ///
    /// Arrivals keep counting across releases, so wait for the next one with
    /// `arrived_count(previous + 1)`.
    pub(crate) fn hold(&self) {
        self.state.released.send_replace(false);
    }
}

/// The raw bytes of one request, read up to the end of its body.
struct RawRequest {
    bytes: Vec<u8>,
    path: String,
}

async fn read_raw_request(stream: &mut tokio::net::TcpStream) -> Option<RawRequest> {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(at) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break at + 4;
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(chunk.get(..read)?);
    };
    let head = String::from_utf8_lossy(bytes.get(..head_end)?).into_owned();
    let target = head.lines().next()?.split(' ').nth(1)?.to_owned();
    let path = target.split('?').next()?.to_owned();
    let body_length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while bytes.len() < head_end + body_length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(chunk.get(..read)?);
    }
    Some(RawRequest { bytes, path })
}

/// Reads one request, holds it if it is for the held path, then relays it and its answer.
async fn forward_one_request(
    mut client: tokio::net::TcpStream,
    upstream: std::net::SocketAddr,
    held_path: String,
    state: std::sync::Arc<HeldState>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(request) = read_raw_request(&mut client).await else {
        return;
    };
    if request.path == held_path {
        state.arrivals.send_modify(|seen| *seen += 1);
        let mut released = state.released.subscribe();
        if released.wait_for(|open| *open).await.is_err() {
            return;
        }
    }
    let Some(line_end) = request.bytes.windows(2).position(|pair| pair == b"\r\n") else {
        return;
    };
    // One request per connection: the upstream closes after answering, so the answer can be
    // relayed up to the end of the stream.
    let mut forwarded = request
        .bytes
        .get(..line_end + 2)
        .unwrap_or_default()
        .to_vec();
    forwarded.extend_from_slice(b"connection: close\r\n");
    forwarded.extend_from_slice(request.bytes.get(line_end + 2..).unwrap_or_default());
    let Ok(mut upstream_stream) = tokio::net::TcpStream::connect(upstream).await else {
        return;
    };
    if upstream_stream.write_all(&forwarded).await.is_err() {
        return;
    }
    let mut answer = Vec::new();
    if upstream_stream.read_to_end(&mut answer).await.is_err() {
        return;
    }
    if client.write_all(&answer).await.is_ok() {
        client.shutdown().await.ok();
    }
}
