//! Ports of the TypeScript crypto unit tests (`typescript/tests/unit/internal/crypto/`).
//!
//! Every case cites its TS file; cases with no Rust counterpart are not ported.
//!
//! - `keys`: `key-generator.test.ts` (key bundles, private bundle text, fingerprints).
//! - `signatures`: `signatures.test.ts` (the dual signature over the canonical string).
//! - `primitives`: `primitives.test.ts` (AES-GCM, hashes, the KEM, ML-DSA, ECDSA P-384).
//! - `suite`: `suite.test.ts` (shape rule, response bodies, media types, IV list).
//! - `json_text`: `json-text.test.ts` (duplicate member names, unpaired surrogates, UTF-8).
//! - `compression`: `compression.test.ts` and `gzip-vectors.test.ts`.
//! - `ids`: `id-generator.test.ts`.

mod compression;
mod ids;
mod json_text;
mod keys;
mod primitives;
mod signatures;
mod suite;
mod support;
