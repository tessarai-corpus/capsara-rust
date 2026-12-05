# Capsara SDK - Rust

A **capsa** is a zero-knowledge encrypted envelope for securely exchanging files and data between multiple parties. Each capsa is sealed with its own encryption key and can only be opened by the parties explicitly authorized to access it. Capsara never sees your content, your keys, or your metadata.

## Features

- **AES-256-GCM** encryption with unique keys per capsa
- **Post-quantum key wrapping**: the master key is wrapped for each party with a hybrid KEM (ML-KEM-1024 with ECDH P-384) and AES-256-GCM, for multi-party access
- **Compression** with gzip before encryption
- **Two digital signatures** on every capsa (ML-DSA-87 and ECDSA P-384 with SHA-384); both must verify
- **Suite CAPSARA-PQ1**, capsa format version 3.0.0
- **Encrypted subject, body, and structured data**
- **Batch sending** with automatic chunking
- **Async** API on Tokio, streaming uploads and downloads, secrets zeroized on drop

## Requirements

- Rust 1.87 or later (edition 2024)
- A [Tokio](https://tokio.rs) runtime
- Cryptography comes from [aws-lc-rs](https://crates.io/crates/aws-lc-rs) and TLS from rustls, so no system OpenSSL is needed. Building `aws-lc-sys` needs a C compiler and CMake; on Linux and macOS the usual toolchains suffice.

### Building on Windows

`aws-lc-sys` needs a C toolchain, CMake and NASM. With Visual Studio Build Tools (the "Desktop development with C++" workload, which includes CMake) the build works with two environment variables set:

```powershell
# CMake from Visual Studio Build Tools (adjust the edition and version to your install)
$env:CMAKE = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
# Use the prebuilt NASM objects shipped with aws-lc-sys instead of installing NASM
$env:AWS_LC_SYS_PREBUILT_NASM = '1'
cargo build
```

Install NASM from [nasm.us](https://www.nasm.us) and put it on `PATH` if you would rather build the assembly yourself; then `AWS_LC_SYS_PREBUILT_NASM` is not needed. A CMake already on `PATH` makes `CMAKE` unnecessary.

## Installation

```toml
[dependencies]
capsara-sdk = "3.1.0"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

## Initialize the Client

```rust
use capsara_sdk::CapsaraClient;

let client = CapsaraClient::new("https://capsara-env-api-url.com")?;
```

`CapsaraClient::with_options(url, ClientOptions)` sets timeouts, the retry policy, a `User-Agent` suffix, previous private key bundles, `max_decompressed_size` and an optional logger callback that receives every message the SDK emits (retries, token refresh failures, JWT claim mismatches). With no logger the SDK writes nothing anywhere. `max_decompressed_size` is the largest decompressed file the client accepts (default 1 GiB, 1 073 741 824 bytes); a compressed file whose signed original size is larger fails with `DOWNLOAD_FAILED` before anything is decompressed. The client is cheap to clone and `Send + Sync`.

## Authentication

Authentication requires two steps: login with your credentials, then set your private key bundle for cryptographic operations.

### Login

```rust
use capsara_sdk::AuthCredentials;

client.login(AuthCredentials::new("party_YourPartyId0000000000", "...")).await?;
```

### Set Private Key Bundle

A party's keys form a key bundle of four keys: ML-KEM-1024 and ECDH P-384 for encryption, ML-DSA-87 and ECDSA P-384 for signing. The public bundle is a JSON object (`PublicKeyBundle`) that you register with Capsara. The private bundle (`PrivateKeyBundle`) is a JSON text file with `"type": "capsara-private-key-bundle"`. It is plaintext, so you must store it securely.

Generate a bundle with `CapsaraClient::generate_key_bundle()` (or `generate_key_bundle_async()`), register the public bundle with `add_public_key()`, and store the private bundle securely. The returned `GeneratedKeyBundle` holds `public_key_bundle`, `private_key_bundle`, `public_key_fingerprint` and `suite`. The fingerprint is 64 lowercase hex characters computed from the bundle.

```rust
use capsara_sdk::CapsaraClient;

let bundle = CapsaraClient::generate_key_bundle()?;
// Store bundle.private_key_bundle.as_str() in secure storage first, then register the public bundle
client
    .add_public_key(&bundle.public_key_bundle, &bundle.public_key_fingerprint, None)
    .await?;
```

After logging in, set your private key bundle for signing and decryption:

```rust
use capsara_sdk::PrivateKeyBundle;

// Your code to load the private key bundle text from secure storage (key vault, HSM, etc.)
let private_key = load_private_key_from_secure_storage();

client.set_private_key(PrivateKeyBundle::new(private_key))?;
```

`PrivateKeyBundle` (like `Password`, `AccessToken` and `RefreshToken`) is zeroized when dropped and never prints its contents in `Debug` output.

## Sending Capsas

Use the `CapsaBuilder` to create capsas with recipients and files. Always use `send_capsas()` even for a single capsa since it handles encryption and batching efficiently.

Builder methods take and return the builder by value so they chain. A method that can refuse its input (a second recipient, a file name with path characters, an expiration in the past) returns `Result<CapsaBuilder>`, so chains use `?`.

```rust
use std::time::Duration;

use capsara_sdk::{CapsaraClient, Error, ExpiresAt, FileInput};
use serde_json::json;

async fn send(client: &CapsaraClient) -> Result<(), Error> {
    // Create a builder for each capsa you want to send
    let builder = client
        .create_capsa_builder()
        .await?
        // Add the recipient (one per capsa; their delegates are added automatically)
        .add_recipient("party_recipient1")?
        // Add files from a path or from bytes
        .add_file(FileInput::from_path("./documents/policy.pdf", None, None))?
        .add_file_from_bytes(b"Policy data here".to_vec(), "policy-data.txt", None)?
        // Add optional metadata
        .with_subject("Policy Documents - Q1 2025")
        .with_body("Please review the attached policy documents.")
        .with_structured_field("policyNumber", json!("POL-12345"))
        .with_structured_field("effectiveDate", json!("2025-01-01"))
        // Set expiration
        .with_expiration(ExpiresAt::from_now(Duration::from_secs(90 * 24 * 60 * 60)))?;

    // Send
    let result = client.send_capsas(vec![builder]).await?;
    println!("Sent {} capsa(s)", result.successful);

    if let Some(errors) = &result.errors {
        for error in errors {
            // `code` is the reason the capsa was rejected, e.g. RECIPIENT_KEY_NOT_FOUND
            eprintln!("Capsa {} failed: {} {}", error.index, error.code, error.error);
        }
    }
    Ok(())
}
```

A **capsa** maps one-to-one with a *matter*, which is a unique combination of sender, client, and action. You can send multiple capsas in one call:

```rust
let matter1 = client
    .create_capsa_builder()
    .await?
    .add_recipient("party_org_b")?
    .with_subject("Client 1 - New Home Policy")
    .add_file(FileInput::from_path("./policy.pdf", None, None))?
    .with_expiration("2027-12-31T23:59:00Z")?;

let matter2 = client
    .create_capsa_builder()
    .await?
    .add_recipient("party_org_b")?
    .with_subject("Client 1 - Auto Endorsement")
    .with_body("Endorsement effective 3/1. No documents required.")
    .with_expiration("2027-12-31T23:59:00Z")?;

client.send_capsas(vec![matter1, matter2]).await?;
```

A capsa can go to several recipients. Call `add_recipient()` again, or add several at once with `add_recipients()`; a recipient added twice counts once. Each recipient's registered delegates are added automatically, each with its own encrypted key. A delegate shared by several recipients gets one entry that acts for all of them. When you are one of several recipients you get your own plain entry and your delegates are not added; they are added only when you are the sole recipient (a send to yourself). A builder with no recipient is rejected before anything is sent.

```rust
let builder = client
    .create_capsa_builder()
    .await?
    .add_recipients(["party_recipient1", "party_recipient2"])?
    .with_subject("Policy Documents - Q1 2025")
    .add_file(FileInput::from_path("./documents/policy.pdf", None, None))?
    .with_expiration(ExpiresAt::from_now(Duration::from_secs(90 * 24 * 60 * 60)))?;

let result = client.send_capsas(vec![builder]).await?;
if let Some(errors) = &result.errors {
    for error in errors {
        // `code` is the reason the capsa was rejected, e.g. KEYCHAIN_PRINCIPAL_REQUIRED (no recipient in the
        // keychain) or DELEGATE_PRINCIPAL_MISMATCH (a delegate acts for a party that is not a recipient)
        eprintln!("Capsa {} failed: {} ({})", error.index, error.error, error.code);
    }
}
```

A delegate says whom it acts for with an `OnBehalfOf` value, `OnBehalfOf::Parties(vec![...])` or `OnBehalfOf::All`, through the `_on_behalf_of` variants of `get_capsa` and `download_file`, and the `on_behalf_of` field of a `processed` audit entry. Left out, the action is recorded for the delegate's only recipient; a delegate shared by several recipients that leaves it out is seen by no recipient, though the creator and the delegate still see it. The opened capsa and the audit entries carry `on_behalf_of`.

```rust
let capsa = client.get_capsa_on_behalf_of(&capsa_id, &OnBehalfOf::All).await?;
```

Every capsa needs an expiration: a `SystemTime`, `ExpiresAt::from_now(duration)`, or an ISO 8601 string. It is rounded down to the minute and must fall within the server's `maxExpirationDays` window. File bytes are read at build time; a `FileInput::from_path` file is streamed from disk, compressed and encrypted without being held whole in memory. The SDK automatically splits large batches to stay within server limits. Call `get_limits()` to read the current limits.

## Receiving Capsas

### List Capsas

```rust
use capsara_sdk::CapsaListFilters;

let mut filters = CapsaListFilters::default();
filters.status = Some("active".to_owned());
filters.limit = Some(50);

let response = client.list_capsas(&filters).await?;

println!("Found {} capsas", response.capsas.len());

for capsa in &response.capsas {
    println!("- {} ({:?})", capsa.id, capsa.status);
    println!("  Created: {}", capsa.created_at);
    println!("  From: {}", capsa.creator);
}

// Pagination
if response.pagination.has_more {
    let mut next = CapsaListFilters::default();
    next.after = response.pagination.next_cursor.clone();
    let next_page = client.list_capsas(&next).await?;
}
```

### Get Capsa and Download Files

A file's `filename` comes from the sender and is untrusted, so write each file under a directory you choose using `safe_filename`, which is always a single, safe path segment (see `sanitize_filename` for the rules). `get_capsa` verifies both of the creator's signatures and decrypts the subject, body and structured data; the returned `DecryptedCapsa` holds the capsa's master key until it is dropped (or `clear_master_key()` is called), and the client caches it briefly so file downloads do not fetch the capsa again. The decrypted capsa also exposes `creator_key_fingerprint`, the fingerprint of the creator keys both signatures were verified against. The SDK learns keys from the server, so if your application needs to know who the creator is, compare this fingerprint with one you obtained from the creator out of band:

```rust
use std::path::Path;

use capsara_sdk::{CapsaId, CapsaraClient, Error};

async fn download_all(client: &CapsaraClient) -> Result<(), Error> {
    let download_dir = Path::new("downloads");

    let capsa = client.get_capsa(&CapsaId::new("capsa_abc-123")).await?;
    println!("Subject: {:?}", capsa.subject);
    println!("Body: {:?}", capsa.body);
    println!("Structured data: {:?}", capsa.structured);
    println!("Creator key fingerprint: {}", capsa.creator_key_fingerprint);

    // Download each file
    for file in &capsa.files {
        let result = client.download_file(&capsa.id, &file.file_id).await?;
        tokio::fs::write(download_dir.join(&result.safe_filename), &result.data).await?;
    }
    Ok(())
}
```

`download_file_to(&capsa_id, &file_id, writer)` streams a file into any `AsyncWrite` (a `tokio::fs::File`, for instance), decrypting and decompressing as it writes, so large files never sit whole in memory. Before decrypting, a download checks the signed size and hash of the file, and decompression is bounded by the signed original size and by `max_decompressed_size`. `get_capsa_raw` returns the capsa as the server stores it, without decryption.

## Delegation

Capsara supports delegation for scenarios where a system acts on behalf of a party. For example, an agency management system (AMS) might process capsas on behalf of the agencies it serves. When a capsa is sent to a delegated recipient, the delegate receives its own wrapped copy of the master key (wrapped with the hybrid KEM to the delegate's key bundle). If the recipient also has a public key bundle registered in the system, they receive their own wrapped copy as well. Otherwise, only the delegate can decrypt on their behalf.

If you're a delegate, the flow is identical to receiving. To see which party a capsa belongs to, find your own entry in the capsa's keychain: its `acting_for` lists the party IDs you act for on that capsa. This lets you route the data to the correct recipient in your system.

```rust
use capsara_sdk::{AuthCredentials, CapsaListFilters, CapsaraClient, PrivateKeyBundle};

// Authenticate as the delegate (e.g., an AMS)
let client = CapsaraClient::new("https://capsara-env-api-url.com")?;
let auth = client
    .login(AuthCredentials::new("party_AmsPartyId00000000000", "..."))
    .await?;
client.set_private_key(PrivateKeyBundle::new(load_private_key_from_secure_storage()))?;
let my_party_id = auth.party.id.clone();

// List capsas (includes capsas for all parties you represent)
let response = client.list_capsas(&CapsaListFilters::default()).await?;

for summary in &response.capsas {
    let capsa = client.get_capsa(&summary.id).await?;

    // Check who this capsa is for
    let agency_id = capsa
        .keychain
        .keys
        .iter()
        .find(|entry| entry.party == my_party_id)
        .and_then(|entry| entry.acting_for.as_ref())
        .and_then(|acting_for| acting_for.first().cloned());
    if let Some(agency_id) = &agency_id {
        println!("Capsa {} is for agency {}", summary.id, agency_id);
        route_to_agency(agency_id, &capsa);
    }

    // Download and process files
    for file in &capsa.files {
        let result = client.download_file(&summary.id, &file.file_id).await?;
        process_file(agency_id.as_ref(), &result.safe_filename, &result.data);
    }
}
```

## Error Handling

Every SDK call returns `capsara_sdk::Result<T>`, whose error is the `Error` enum: `Api` for a response the server refused (with an `ApiDomain` of `Auth`, `Capsa`, `Account`, `Audit` or `Base` telling you which area failed), `Network` for a server that could not be reached, `Crypto` for a signature, key or content check that failed while opening a capsa, `Validation` for an input refused before anything was sent, `Build` for a capsa that could not be built, `State` for a call made out of order, and `Io` for a file that could not be read or written.

```rust
use capsara_sdk::{ApiDomain, CapsaId, Error};

match client.get_capsa(&CapsaId::new("capsa_abc-123")).await {
    Ok(capsa) => println!("Subject: {:?}", capsa.subject),
    Err(Error::Api(api)) if api.domain == ApiDomain::Auth => {
        eprintln!("Auth error: {} ({})", api.message, api.code);
    }
    Err(Error::Api(api)) if api.domain == ApiDomain::Capsa => {
        eprintln!("Capsa error: {} ({})", api.message, api.code);
    }
    Err(error) => eprintln!("Error: {} ({})", error.message(), error.code()),
}
```

Every `Error` exposes:

- `code()`: the API error code exactly as the server sent it (e.g. `ENVELOPE_NOT_FOUND`, `RATE_LIMIT_EXCEEDED`), or an SDK code for client-side failures. A response without a usable error body gets `HTTP_<status>`.
- `status_code()`: the HTTP status (0 for client-side failures).
- `message()`: the message as the server, or the SDK, phrased it.
- `details()`: the server's details as sent, when provided.
- `retry_after()`: seconds to wait on 429/503, when provided.
- `request_id()`: the server request ID, when provided.
- `is_retryable()`: whether a retry may succeed (a 429 or 503 answer, or a connection failure).

Expired and deleted capsas fail with an `Api` error of domain `Capsa`, status 410 and code `ENVELOPE_EXPIRED` or `ENVELOPE_DELETED`. Signature problems fail before decryption with `SIGNATURE_KEY_MISSING`, `FINGERPRINT_MISMATCH` or `SIGNATURE_VERIFICATION_FAILED`. A capsa wrapped to a key bundle you have not configured fails with `PRIVATE_KEY_NOT_AVAILABLE`.

`SDK_UPGRADE_REQUIRED` (HTTP 426, or that code on any status) means the server no longer accepts this SDK version; it is never retried and only upgrading the SDK changes the answer. Capsas and keys from the previous RSA suite are not readable or usable by this version.

The SDK's `Crypto` error codes are:

| Code | Meaning |
|------|---------|
| `SIGNATURE_KEY_MISSING` | The capsa carries no creator signing keys |
| `FINGERPRINT_MISMATCH` | A stated key bundle fingerprint is not the one computed from the bundle |
| `SIGNATURE_VERIFICATION_FAILED` | A signature does not verify, or the response is not the capsa that was requested |
| `INVALID_PUBLIC_KEY` | A public key bundle cannot be used (wrong shape, key length or encoding, point not on the curve, failed ML-KEM key check, or identical ECDH and ECDSA keys) |
| `UNSUPPORTED_SUITE` | The capsa uses a version or suite this SDK does not support, such as an RSA capsa |
| `INVALID_SIGNATURE_SET` | The signatures are not exactly one ML-DSA-87 and one ECDSA P-384 SHA-384 signature |
| `INVALID_SIGNATURE_ENCODING` | A signature is not valid base64url of the length its algorithm gives |
| `INVALID_KEM_CIPHERTEXT` | A keychain entry's KEM ciphertext is not valid |
| `INVALID_KEYCHAIN` | A keychain entry is incomplete or inconsistent |
| `NOT_IN_KEYCHAIN` | You have no keychain entry, directly or as a delegate |
| `NO_ENCRYPTED_KEY` | Your entry has no encrypted key (a delegated recipient) |
| `INVALID_ENCRYPTED_KEY` | Your wrapped master key is not valid |
| `PRIVATE_KEY_NOT_AVAILABLE` | No configured private key bundle matches your keychain entry |
| `INVALID_PRIVATE_KEY` | A configured private key bundle is not valid, or a bundle could not be generated |
| `KEY_DECRYPTION_FAILED` | The master key could not be unwrapped, or the key commitment does not match |
| `CONTENT_DECRYPTION_FAILED` | The subject, body or structured data failed to decrypt |
| `FILE_HASH_MISMATCH` | A downloaded file does not match its signed hash |
| `DOWNLOAD_FAILED` | A file download or its decryption failed, including a file over the size limit |

The client retries 429 and 503 answers and dropped connections with exponential backoff (3 attempts, 1 s base, 30 s cap, honouring `Retry-After`), refreshes an expired access token once and replays the call, and never retries a TLS failure. `RetryConfig` and `TimeoutConfig` on `ClientOptions` adjust the policy.

## Encryption

Capsas use the CAPSARA-PQ1 suite and format version 3.0.0. Every capsa is protected by its own AES-256-GCM key (the "master key"), generated in the SDK at send time. Files, filenames, and the subject, body and structured data are each encrypted with the master key under a fresh random IV, so any change to the ciphertext is detected on decryption. Files are gzip-compressed before encryption by default. The master key is wrapped for the sender, the recipient and each of the recipient's delegates with a hybrid KEM (ML-KEM-1024 with ECDH P-384) and AES-256-GCM, so only the holder of a matching private key bundle can recover it. A key commitment binds the master key, so a wrapped key that does not match the capsa is refused.

The creator signs every capsa twice, with ML-DSA-87 and with ECDSA P-384 and SHA-384, over a canonical string that binds the capsa ID, its size, the creator's party ID and key fingerprint, the SHA-256 hash of each encrypted file, the IVs, and the other signed fields of the capsa. The server checks both signatures at upload. On receive, the SDK checks the creator's keys against the creator's fingerprint, rebuilds the canonical string from the capsa it received, and requires both signatures to verify before decrypting anything, so a signature cannot be moved to another capsa or key. A downloaded file's signed size and hash are checked before decrypting, and decompression is bounded by the signed size and by `max_decompressed_size`.

Because the SDK learns public keys from the server, it cannot tell on its own that a key belongs to the person you expect. When sending, `BuiltCapsa` and each created capsa in a send result (`result.created`) expose `recipient_key_fingerprints`, the party and fingerprint for each keychain entry, which an application can log. When receiving, compare `creator_key_fingerprint` with a fingerprint obtained out of band if you need to know who the creator is.

Key fingerprints are 64 lowercase hex characters computed from the key bundle. All encryption, decryption, signing, and verification happen locally in the SDK; the primitives come from aws-lc-rs and, for ML-KEM-1024, the RustCrypto `ml-kem` crate. Capsara's servers only ever store ciphertext and cannot read your files, your metadata, or your keys.

Capsas and keys from the earlier RSA suite are not readable or usable by this version.

## Private Key Security

Your private key bundle is the sole point of access to every capsa encrypted for you. Capsara uses zero-knowledge encryption: your private keys never leave your environment, are never transmitted to Capsara's servers, and are never stored by Capsara. There is no recovery mechanism, no master backdoor, and no support override. If your private key bundle is lost, every capsa encrypted for your party becomes permanently inaccessible. No one (not Capsara, not the sender, not an administrator) can recover your data without it.

The private key bundle is a plaintext JSON text file with `"type": "capsara-private-key-bundle"`; it is not password protected, so storing it securely is your responsibility. You are fully responsible for its lifecycle: generation, secure storage, and backup. Store it in a cloud key vault (Azure Key Vault, AWS Secrets Manager, HashiCorp Vault), a hardware security module, or at minimum an encrypted secrets manager. Never store it in source code, configuration files, or logs. Back it up to a secondary secure location so that a single infrastructure failure does not result in permanent data loss.

The SDK provides a `rotate_key(options)` method that generates a new key bundle, passes it to your `on_key_bundle_generated` callback so you can store the private key bundle before anything is sent, and then registers the new public key bundle with Capsara. If the callback returns an error, nothing is registered. The returned `KeyRotation` holds the new bundle as `key_bundle` and the server's record as `server_info`. After a successful rotation the client uses the new private key bundle and keeps the old one as a previous key. New capsas sent to you will be wrapped to your new key bundle. However, capsas are immutable once created and their keychain and encrypted contents never change. Existing capsas remain accessible only with the private key bundle that was active when they were created. Keep prior private key bundles available for as long as you need access to capsas encrypted under them, and give them to the client with `add_previous_private_key(key)` (or `ClientOptions::previous_private_keys`). The SDK picks the bundle whose fingerprint matches your keychain entry; if none matches it fails with `PRIVATE_KEY_NOT_AVAILABLE`.

```rust
use capsara_sdk::RotateKeyOptions;

let options = RotateKeyOptions::new()
    .with_reason("scheduled rotation")
    .on_key_bundle_generated(|bundle| {
        Box::pin(async move {
            store_private_key_in_secure_storage(bundle.private_key_bundle.as_str()).await
        })
    });
let rotation = client.rotate_key(options).await?;
println!("New fingerprint: {}", rotation.server_info.key_fingerprint);
```

## API Reference

| Method | Description |
|--------|-------------|
| `CapsaraClient::generate_key_bundle()` | Generate a key bundle: public bundle, private bundle and fingerprint (`generate_key_bundle_async()` runs it off the async runtime) |
| `login(credentials)` | Authenticate with party ID and password |
| `logout()` | Clear tokens and cached data, then revoke the session (fails if the server does not confirm) |
| `is_authenticated()` | Check whether the client has an access token |
| `set_private_key(key)` | Set the private key bundle for signing and decryption |
| `add_previous_private_key(key)` | Keep a rotated-out private key bundle for older capsas |
| `create_capsa_builder()` | Create a `CapsaBuilder` pre-loaded with server limits |
| `send_capsas(builders)` | Encrypt and send one or more capsas |
| `get_capsa(id)` | Fetch, verify and decrypt a capsa |
| `get_capsa_raw(id)` | Fetch a capsa without decryption |
| `list_capsas(filters)` | List capsas; pass `CapsaListFilters::default()` for no filter |
| `delete_capsa(id)` | Soft-delete a capsa |
| `download_file(id, file_id)` | Download and decrypt a file into memory |
| `download_file_to(id, file_id, writer)` | Stream a decrypted file into an `AsyncWrite` |
| `get_audit_entries(id, filters)` | Get audit trail entries |
| `create_audit_entry(id, entry)` | Add an audit entry (`log` or `processed`) |
| `get_current_public_key()` | Get your current registered public key bundle |
| `add_public_key(key, fingerprint, reason)` | Register a new public key bundle |
| `rotate_key(options)` | Generate a key bundle, hand it to the callback to store, register it, then switch to it |
| `get_key_history()` | Get fingerprints of previous public keys |
| `get_limits()` | Get server-enforced limits |
| `clear_cache()` | Clear cached master keys |
| `destroy()` | Zeroize keys and cached master keys, forget the party and log out best-effort |
| `sanitize_filename(name)` | The safe single path segment the SDK derives from an untrusted file name |

## Support

Email support@tessarai.com.

## License

Capsara SDK License. See [LICENSE](./LICENSE) for details.

Copyright (c) 2024-2026 Tessarai, LLC and Laird Rixford. All rights reserved.
