# capsara-crypto

The cryptographic primitives the Capsara SDK is built on, and the composition of them that
needs no knowledge of Capsara: a hybrid key encapsulation mechanism (ML-KEM-1024 with ECDH
P-384), two signature schemes (ML-DSA-87 and ECDSA P-384), AES-256-GCM, HKDF-SHA-256,
HMAC-SHA-256, SHA-256 and SHA3-256, a key commitment, strict base64url, and the checks on raw
keys.

This crate holds no Capsara concept: no capsa, no keychain, no canonical string, no suite
identifier and no error code shared with the server. Those live in `capsara-sdk`, which depends
on this crate.

## What it does not do

It implements no primitive. Every cryptographic operation is a call into one of two libraries,
both pinned to an exact version:

| Primitive | Library |
|---|---|
| ML-KEM-1024 | RustCrypto `ml-kem` 0.3.4 |
| ML-DSA-87, P-384 ECDH and ECDSA, AES-256-GCM, HKDF, HMAC, SHA-2, SHA-3, the CSPRNG | `aws-lc-rs` 1.19.0 |

Neither library is a FIPS 140 validated module in this configuration, and `ml-kem` is an
unaudited pre-1.0 release.

## Shape of the API

Every function takes byte slices and returns owned bytes. There are no generics and no
lifetimes on the public surface, so a C interface can be put in front of it later. Secret
values come back as `SecretBytes`, which is zeroized when it is dropped and prints as
`<redacted>`.

`unsafe` code is forbidden in this crate.

## Requirements

Rust 1.87 or later. Windows builds need no NASM: the `prebuilt-nasm` feature of `aws-lc-rs` is
enabled.

## Tests

`cargo test -p capsara-crypto` reads the frozen CAPSARA-PQ1 vectors from
`tests/fixtures/pq1` in the SDK repository and checks every one that is pure
cryptography: encoding, decapsulation (including the vectors of
draft-irtf-cfrg-concrete-hybrid-kems-04), the combiner, the wrap, the key commitment, both
signature schemes, key derivation from seeds and scalars, and the refusal of malformed keys.
