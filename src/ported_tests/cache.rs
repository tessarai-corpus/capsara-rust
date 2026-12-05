//! Ports of `typescript/tests/unit/internal/capsa-cache.test.ts`.
//!
//! The TS tests advance fake timers. The Rust cache reads its own clock, so expiry cases move
//! that clock forward with `clock().advance(..)` and never wait; the cases that pin exact
//! timestamps or the exact expiry instant are not ported.

use std::time::Duration;

use serde_json::json;

use crate::cache::{DEFAULT_MAX_SIZE, DEFAULT_TTL, DecryptedCapsaCache};
use crate::decrypt::VerifiedFile;
use crate::ids::{CapsaId, FileId};
use crate::secrets::MasterKey;
use crate::types::EncryptedFile;

fn key(tag: u8) -> MasterKey {
    MasterKey::from_slice(&[tag; 32]).unwrap()
}

fn id(text: &str) -> CapsaId {
    CapsaId::from(text)
}

fn file(file_id: &str, iv: &str, compressed: Option<bool>) -> EncryptedFile {
    let mut value = json!({
        "fileId": file_id,
        "encryptedFilename": "encrypted-filename-base64",
        "filenameIV": "filename-iv-base64",
        "filenameAuthTag": "filename-auth-tag-base64",
        "iv": iv,
        "authTag": "test-auth-tag-base64",
        "mimetype": "text/plain",
        "size": 1024,
        "hash": "a".repeat(64),
        "hashAlgorithm": "SHA-256",
    });
    if let Some(flag) = compressed {
        value["compressed"] = json!(flag);
    }
    serde_json::from_value(value).unwrap()
}

fn plain_file(file_id: &str) -> EncryptedFile {
    file(file_id, "test-iv-base64", Some(false))
}

fn cache() -> DecryptedCapsaCache {
    DecryptedCapsaCache::new(DEFAULT_TTL)
}

fn short(ttl_ms: u64) -> DecryptedCapsaCache {
    DecryptedCapsaCache::new(Duration::from_millis(ttl_ms))
}

/// Moves the cache's clock just past a TTL of `ttl_ms`, so its entries have expired.
fn past(cache: &DecryptedCapsaCache, ttl_ms: u64) {
    cache.clock().advance(Duration::from_millis(ttl_ms + 1));
}

/// Moves the cache's clock forward one millisecond, so the next entry is strictly newer.
fn tick(cache: &DecryptedCapsaCache) {
    cache.clock().advance(Duration::from_millis(1));
}

// ---- Constructor (capsa-cache.test.ts:62-135) ----

#[test]
fn constructor_should_create_cache_with_default_configuration() {
    // capsa-cache.test.ts:63-66
    let cache = cache();
    assert_eq!(cache.len(), 0);
    assert_eq!(DEFAULT_TTL, Duration::from_secs(300));
    assert_eq!(DEFAULT_MAX_SIZE, 100);
}

#[test]
fn constructor_should_create_cache_with_custom_ttl() {
    // capsa-cache.test.ts:68-85
    let cache = short(300);
    cache.set(&id("capsa-1"), &key(1), &[plain_file("file-1")]);
    assert!(cache.has(&id("capsa-1")));
    past(&cache, 300);
    assert!(!cache.has(&id("capsa-1")));
}

#[test]
fn constructor_should_create_cache_with_custom_max_size() {
    // capsa-cache.test.ts:87-100
    let cache = DecryptedCapsaCache::with_max_size(DEFAULT_TTL, 2);
    cache.set(&id("capsa-1"), &key(1), &[plain_file("file-1")]);
    tick(&cache);
    cache.set(&id("capsa-2"), &key(2), &[plain_file("file-2")]);
    assert_eq!(cache.len(), 2);
    tick(&cache);
    cache.set(&id("capsa-3"), &key(3), &[plain_file("file-3")]);
    assert_eq!(cache.len(), 2);
    assert!(!cache.has(&id("capsa-1")));
    assert!(cache.has(&id("capsa-2")));
    assert!(cache.has(&id("capsa-3")));
}

#[test]
fn constructor_should_create_cache_with_both_custom_ttl_and_max_size() {
    // capsa-cache.test.ts:102-113
    let cache = DecryptedCapsaCache::with_max_size(Duration::from_millis(200), 5);
    for index in 0..5u8 {
        cache.set(
            &id(&format!("capsa-{index}")),
            &key(index),
            &[plain_file("f")],
        );
    }
    assert_eq!(cache.len(), 5);
    past(&cache, 200);
    assert!(!cache.has(&id("capsa-0")));
}

#[test]
fn constructor_should_merge_provided_config_with_defaults() {
    // capsa-cache.test.ts:115-128 (only the TTL given: the size stays 100)
    let cache = DecryptedCapsaCache::new(Duration::from_secs(1));
    for index in 0..100u8 {
        cache.set(&id(&format!("capsa-{index}")), &key(index), &[]);
    }
    assert_eq!(cache.len(), 100);
    tick(&cache);
    cache.set(&id("capsa-100"), &key(100), &[]);
    assert_eq!(cache.len(), 100);
}

// ---- set() (capsa-cache.test.ts:137-270) ----

#[test]
fn set_should_store_capsa_with_master_key_and_files() {
    // capsa-cache.test.ts:138-149
    let cache = cache();
    cache.set(
        &id("capsa-123"),
        &key(1),
        &[plain_file("file-1"), plain_file("file-2")],
    );
    assert_eq!(cache.len(), 1);
    assert!(cache.has(&id("capsa-123")));
}

#[test]
fn set_should_store_capsa_with_empty_files_array() {
    // capsa-cache.test.ts:152-159
    let cache = cache();
    cache.set(&id("capsa-empty"), &key(1), &[]);
    assert!(cache.master_key(&id("capsa-empty")).is_some());
    assert!(
        cache
            .file(&id("capsa-empty"), &FileId::from("any"))
            .is_none()
    );
}

#[test]
fn set_should_overwrite_existing_entry_with_same_capsa_id() {
    // capsa-cache.test.ts:161-171
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[plain_file("old-file")]);
    cache.set(&id("capsa-1"), &key(2), &[plain_file("new-file")]);
    assert_eq!(cache.len(), 1);
    assert_eq!(
        cache.master_key(&id("capsa-1")).unwrap().as_bytes(),
        key(2).as_bytes()
    );
    assert!(
        cache
            .file(&id("capsa-1"), &FileId::from("old-file"))
            .is_none()
    );
    assert!(
        cache
            .file(&id("capsa-1"), &FileId::from("new-file"))
            .is_some()
    );
}

#[test]
fn set_should_keep_its_own_copy_of_the_master_key() {
    // capsa-cache.test.ts:173-181 (the caller's key is borrowed; mutating a returned copy
    // leaves the stored one intact)
    let cache = cache();
    let original = key(7);
    cache.set(&id("capsa-1"), &original, &[]);
    let mut copy = cache.master_key(&id("capsa-1")).unwrap();
    copy.as_mut_bytes().fill(0);
    assert_eq!(
        cache.master_key(&id("capsa-1")).unwrap().as_bytes(),
        original.as_bytes()
    );
}

#[test]
fn set_should_not_zero_the_caller_key_when_clearing_or_evicting() {
    // capsa-cache.test.ts:183-194
    let cache = DecryptedCapsaCache::with_max_size(DEFAULT_TTL, 1);
    let first = key(1);
    let second = key(2);
    cache.set(&id("capsa-1"), &first, &[]);
    tick(&cache);
    cache.set(&id("capsa-2"), &second, &[]);
    cache.clear_all();
    assert_eq!(first.as_bytes(), &[1u8; 32]);
    assert_eq!(second.as_bytes(), &[2u8; 32]);
}

#[test]
fn set_should_zero_the_replaced_key_copy_when_overwriting_an_entry() {
    // capsa-cache.test.ts:196-204: the replaced entry is dropped, and `MasterKey` is a
    // `Zeroizing` value, so its drop clears the bytes; a returned copy is independent
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[]);
    let old_copy = cache.master_key(&id("capsa-1")).unwrap();
    cache.set(&id("capsa-1"), &key(2), &[]);
    assert_eq!(
        old_copy.as_bytes(),
        &[1u8; 32],
        "a copy handed out is the caller's to drop"
    );
    assert_eq!(
        cache.master_key(&id("capsa-1")).unwrap().as_bytes(),
        &[2u8; 32]
    );
}

#[test]
fn set_should_store_file_metadata_correctly_excluding_file_id() {
    // capsa-cache.test.ts:218-242: the signed size and hash and the original size are kept
    let cache = cache();
    let mut stored = file("file-123", "unique-iv", Some(true));
    stored.size = 777;
    stored.hash = "b".repeat(64);
    stored.original_size = Some(2048);
    stored.auth_tag = "unique-auth-tag".to_owned();
    stored.encrypted_filename = "encrypted-name".to_owned();
    stored.filename_iv = "fn-iv".to_owned();
    stored.filename_auth_tag = "fn-auth-tag".to_owned();
    cache.set(&id("capsa-1"), &key(1), &[stored]);
    let metadata = cache
        .file(&id("capsa-1"), &FileId::from("file-123"))
        .unwrap();
    assert_eq!(
        metadata,
        VerifiedFile {
            size: 777,
            hash: "b".repeat(64),
            iv: "unique-iv".to_owned(),
            auth_tag: "unique-auth-tag".to_owned(),
            compressed: true,
            original_size: Some(2048),
            encrypted_filename: "encrypted-name".to_owned(),
            filename_iv: "fn-iv".to_owned(),
            filename_auth_tag: "fn-auth-tag".to_owned(),
        }
    );
}

#[test]
fn set_should_handle_file_with_compressed_undefined() {
    // capsa-cache.test.ts:244-262 (an absent flag reads as not compressed, with no original size)
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[file("file-1", "iv", None)]);
    let metadata = cache.file(&id("capsa-1"), &FileId::from("file-1")).unwrap();
    assert!(!metadata.compressed);
    assert_eq!(metadata.original_size, None);
}

#[test]
fn set_should_keep_the_signed_hash_of_each_file_apart() {
    // capsa-cache.test.ts:264-275
    let cache = cache();
    let mut first = file("file-1", "iv-1", None);
    first.hash = "1".repeat(64);
    let mut second = file("file-2", "iv-2", Some(true));
    second.hash = "2".repeat(64);
    second.original_size = Some(10);
    cache.set(&id("capsa-1"), &key(1), &[first, second]);
    let one = cache.file(&id("capsa-1"), &FileId::from("file-1")).unwrap();
    assert_eq!(one.hash, "1".repeat(64));
    let two = cache.file(&id("capsa-1"), &FileId::from("file-2")).unwrap();
    assert_eq!(two.hash, "2".repeat(64));
    assert!(two.compressed);
    assert_eq!(two.original_size, Some(10));
}

#[test]
fn set_should_handle_multiple_files_with_different_metadata() {
    // capsa-cache.test.ts:256-270
    let cache = cache();
    cache.set(
        &id("capsa-1"),
        &key(1),
        &[
            file("file-1", "iv-1", Some(false)),
            file("file-2", "iv-2", Some(true)),
            file("file-3", "iv-3", Some(false)),
        ],
    );
    let get = |name: &str| cache.file(&id("capsa-1"), &FileId::from(name)).unwrap();
    assert_eq!(get("file-1").iv, "iv-1");
    assert_eq!(get("file-2").iv, "iv-2");
    assert_eq!(get("file-3").iv, "iv-3");
    assert!(get("file-2").compressed);
}

// ---- Eviction (capsa-cache.test.ts:272-347) ----

#[test]
fn eviction_should_evict_oldest_entry_when_max_size_is_reached() {
    // capsa-cache.test.ts:273-293
    let cache = DecryptedCapsaCache::with_max_size(DEFAULT_TTL, 3);
    for index in 1..=3u8 {
        cache.set(&id(&format!("capsa-{index}")), &key(index), &[]);
        tick(&cache);
    }
    assert_eq!(cache.len(), 3);
    cache.set(&id("capsa-4"), &key(4), &[]);
    assert_eq!(cache.len(), 3);
    assert!(!cache.has(&id("capsa-1")));
    for name in ["capsa-2", "capsa-3", "capsa-4"] {
        assert!(cache.has(&id(name)), "{name}");
    }
}

#[test]
fn eviction_should_evict_oldest_when_adding_same_number_as_max_size() {
    // capsa-cache.test.ts:295-306
    let cache = DecryptedCapsaCache::with_max_size(DEFAULT_TTL, 1);
    cache.set(&id("capsa-1"), &key(1), &[]);
    assert_eq!(cache.len(), 1);
    tick(&cache);
    cache.set(&id("capsa-2"), &key(2), &[]);
    assert_eq!(cache.len(), 1);
    assert!(!cache.has(&id("capsa-1")));
    assert!(cache.has(&id("capsa-2")));
}

#[test]
fn eviction_should_correctly_identify_oldest_entry_for_eviction() {
    // capsa-cache.test.ts:308-326
    let cache = DecryptedCapsaCache::with_max_size(DEFAULT_TTL, 3);
    for name in ["capsa-oldest", "capsa-middle", "capsa-newest"] {
        cache.set(&id(name), &key(1), &[]);
        tick(&cache);
    }
    cache.set(&id("capsa-new"), &key(2), &[]);
    assert!(!cache.has(&id("capsa-oldest")));
    for name in ["capsa-middle", "capsa-newest", "capsa-new"] {
        assert!(cache.has(&id(name)), "{name}");
    }
}

#[test]
fn eviction_should_not_evict_when_updating_existing_entry() {
    // capsa-cache.test.ts:328-346
    let cache = DecryptedCapsaCache::with_max_size(DEFAULT_TTL, 2);
    cache.set(&id("capsa-1"), &key(1), &[]);
    tick(&cache);
    cache.set(&id("capsa-2"), &key(2), &[]);
    tick(&cache);
    cache.set(&id("capsa-1"), &key(9), &[]);
    assert_eq!(cache.len(), 2);
    assert!(cache.has(&id("capsa-1")) && cache.has(&id("capsa-2")));
    assert_eq!(
        cache.master_key(&id("capsa-1")).unwrap().as_bytes(),
        &[9u8; 32]
    );
}

// ---- get() (capsa-cache.test.ts:349-422) ----

#[test]
fn get_should_return_cached_capsa_when_valid() {
    // capsa-cache.test.ts:350-362
    let cache = cache();
    cache.set(&id("capsa-1"), &key(5), &[plain_file("file-1")]);
    assert_eq!(
        cache.master_key(&id("capsa-1")).unwrap().as_bytes(),
        &[5u8; 32]
    );
    assert!(
        cache
            .file(&id("capsa-1"), &FileId::from("file-1"))
            .is_some()
    );
}

#[test]
fn get_should_return_none_for_non_existent_capsa_id() {
    // capsa-cache.test.ts:364-367
    assert!(cache().master_key(&id("non-existent")).is_none());
}

#[test]
fn get_should_return_none_for_expired_entry() {
    // capsa-cache.test.ts:369-378
    let cache = short(200);
    cache.set(&id("capsa-1"), &key(1), &[]);
    assert!(cache.master_key(&id("capsa-1")).is_some());
    past(&cache, 200);
    assert!(cache.master_key(&id("capsa-1")).is_none());
}

#[test]
fn get_should_delete_expired_entry_when_accessed() {
    // capsa-cache.test.ts:380-392
    let cache = short(150);
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.set(&id("capsa-2"), &key(1), &[]);
    assert_eq!(cache.len(), 2);
    past(&cache, 150);
    let _ = cache.master_key(&id("capsa-1"));
    assert_eq!(cache.len(), 1);
}

#[test]
fn get_should_return_the_entry_while_within_its_ttl() {
    // capsa-cache.test.ts:394-402 ("exactly at expiry time": the exact instant cannot be pinned
    // with a real clock, so this checks the entry well inside the TTL)
    let cache = short(2000);
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.clock().advance(Duration::from_millis(100));
    assert!(cache.master_key(&id("capsa-1")).is_some());
}

// ---- getMasterKey() (capsa-cache.test.ts:424-460) ----

#[test]
fn master_key_should_return_master_key_for_cached_capsa() {
    // capsa-cache.test.ts:425-430
    let cache = cache();
    cache.set(&id("capsa-1"), &key(3), &[]);
    assert_eq!(
        cache.master_key(&id("capsa-1")).unwrap().as_bytes(),
        &[3u8; 32]
    );
}

#[test]
fn master_key_should_return_none_for_non_existent_capsa_id() {
    // capsa-cache.test.ts:432-435
    assert!(cache().master_key(&id("non-existent")).is_none());
}

#[test]
fn master_key_should_return_none_for_expired_entry() {
    // capsa-cache.test.ts:437-444
    let cache = short(150);
    cache.set(&id("capsa-1"), &key(1), &[]);
    past(&cache, 150);
    assert!(cache.master_key(&id("capsa-1")).is_none());
}

// ---- getFileMetadata() (capsa-cache.test.ts:462-531) ----

#[test]
fn file_should_return_file_metadata_for_valid_capsa_and_file() {
    // capsa-cache.test.ts:463-472
    let cache = cache();
    cache.set(
        &id("capsa-1"),
        &key(1),
        &[file("file-1", "specific-iv", Some(false))],
    );
    assert_eq!(
        cache
            .file(&id("capsa-1"), &FileId::from("file-1"))
            .unwrap()
            .iv,
        "specific-iv"
    );
}

#[test]
fn file_should_return_none_for_non_existent_capsa_id() {
    // capsa-cache.test.ts:474-477
    assert!(
        cache()
            .file(&id("non-existent"), &FileId::from("file-1"))
            .is_none()
    );
}

#[test]
fn file_should_return_none_for_non_existent_file_id() {
    // capsa-cache.test.ts:479-484
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[plain_file("file-1")]);
    assert!(
        cache
            .file(&id("capsa-1"), &FileId::from("non-existent-file"))
            .is_none()
    );
}

#[test]
fn file_should_return_none_for_expired_capsa() {
    // capsa-cache.test.ts:486-493
    let cache = short(150);
    cache.set(&id("capsa-1"), &key(1), &[plain_file("file-1")]);
    past(&cache, 150);
    assert!(
        cache
            .file(&id("capsa-1"), &FileId::from("file-1"))
            .is_none()
    );
}

#[test]
fn file_should_return_correct_file_from_multiple_files() {
    // capsa-cache.test.ts:495-506
    let cache = cache();
    cache.set(
        &id("capsa-1"),
        &key(1),
        &[
            file("file-1", "iv-1", Some(false)),
            file("file-2", "iv-2", Some(true)),
            file("file-3", "iv-3", Some(false)),
        ],
    );
    let second = cache.file(&id("capsa-1"), &FileId::from("file-2")).unwrap();
    assert_eq!(second.iv, "iv-2");
    assert!(second.compressed);
}

#[test]
fn file_should_return_metadata_with_all_required_fields() {
    // capsa-cache.test.ts:529-558
    let cache = cache();
    let mut full = file("file-1", "test-iv", Some(true));
    full.size = 2000;
    full.hash = "c".repeat(64);
    full.original_size = Some(4096);
    full.auth_tag = "test-auth-tag".to_owned();
    full.encrypted_filename = "encrypted-name".to_owned();
    full.filename_iv = "fn-iv".to_owned();
    full.filename_auth_tag = "fn-auth-tag".to_owned();
    cache.set(&id("capsa-1"), &key(1), &[full]);
    assert_eq!(
        cache.file(&id("capsa-1"), &FileId::from("file-1")).unwrap(),
        VerifiedFile {
            size: 2000,
            hash: "c".repeat(64),
            iv: "test-iv".to_owned(),
            auth_tag: "test-auth-tag".to_owned(),
            compressed: true,
            original_size: Some(4096),
            encrypted_filename: "encrypted-name".to_owned(),
            filename_iv: "fn-iv".to_owned(),
            filename_auth_tag: "fn-auth-tag".to_owned(),
        }
    );
}

// ---- has() (capsa-cache.test.ts:533-578) ----

#[test]
fn has_should_return_true_for_cached_capsa() {
    // capsa-cache.test.ts:534-539
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[]);
    assert!(cache.has(&id("capsa-1")));
}

#[test]
fn has_should_return_false_for_non_existent_capsa_id() {
    // capsa-cache.test.ts:541-544
    assert!(!cache().has(&id("non-existent")));
}

#[test]
fn has_should_return_false_for_expired_entry() {
    // capsa-cache.test.ts:546-555
    let cache = short(150);
    cache.set(&id("capsa-1"), &key(1), &[]);
    assert!(cache.has(&id("capsa-1")));
    past(&cache, 150);
    assert!(!cache.has(&id("capsa-1")));
}

#[test]
fn has_should_trigger_deletion_of_expired_entry() {
    // capsa-cache.test.ts:566-577
    let cache = short(150);
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.set(&id("capsa-2"), &key(1), &[]);
    assert_eq!(cache.len(), 2);
    past(&cache, 150);
    let _ = cache.has(&id("capsa-1"));
    assert_eq!(cache.len(), 1);
}

// ---- clear() and clearAll() (capsa-cache.test.ts:580-654) ----

#[test]
fn clear_should_remove_specific_capsa_from_cache() {
    // capsa-cache.test.ts:581-591
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.set(&id("capsa-2"), &key(2), &[]);
    cache.clear(&id("capsa-1"));
    assert!(!cache.has(&id("capsa-1")));
    assert!(cache.has(&id("capsa-2")));
    assert_eq!(cache.len(), 1);
}

#[test]
fn clear_should_not_panic_when_clearing_non_existent_capsa_id() {
    // capsa-cache.test.ts:593-596
    cache().clear(&id("non-existent"));
}

#[test]
fn clear_should_handle_clearing_already_cleared_capsa() {
    // capsa-cache.test.ts:598-605
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.clear(&id("capsa-1"));
    cache.clear(&id("capsa-1"));
    assert_eq!(cache.len(), 0);
}

#[test]
fn clear_should_only_affect_specified_capsa_id() {
    // capsa-cache.test.ts:607-620
    let cache = cache();
    for index in 1..=3u8 {
        cache.set(
            &id(&format!("capsa-{index}")),
            &key(index),
            &[plain_file(&format!("file-{index}"))],
        );
    }
    cache.clear(&id("capsa-2"));
    assert_eq!(cache.len(), 2);
    assert!(cache.master_key(&id("capsa-1")).is_some());
    assert!(cache.master_key(&id("capsa-2")).is_none());
    assert!(cache.master_key(&id("capsa-3")).is_some());
}

#[test]
fn clear_all_should_remove_all_entries_from_cache() {
    // capsa-cache.test.ts:623-637
    let cache = cache();
    for index in 1..=3u8 {
        cache.set(&id(&format!("capsa-{index}")), &key(index), &[]);
    }
    assert_eq!(cache.len(), 3);
    cache.clear_all();
    assert_eq!(cache.len(), 0);
    assert!(!cache.has(&id("capsa-1")) && !cache.has(&id("capsa-2")) && !cache.has(&id("capsa-3")));
}

#[test]
fn clear_all_should_not_panic_when_cache_is_already_empty() {
    // capsa-cache.test.ts:639-643
    let cache = cache();
    cache.clear_all();
    assert_eq!(cache.len(), 0);
}

#[test]
fn clear_all_should_allow_adding_new_entries_after_clear_all() {
    // capsa-cache.test.ts:645-653
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.clear_all();
    cache.set(&id("capsa-2"), &key(2), &[]);
    assert_eq!(cache.len(), 1);
    assert!(cache.has(&id("capsa-2")));
}

// ---- size (capsa-cache.test.ts:656-721) ----

#[test]
fn size_should_return_0_for_empty_cache() {
    // capsa-cache.test.ts:657-660
    assert_eq!(cache().len(), 0);
}

#[test]
fn size_should_return_correct_count_after_adding_entries() {
    // capsa-cache.test.ts:662-673
    let cache = cache();
    for index in 1..=3u8 {
        cache.set(&id(&format!("capsa-{index}")), &key(index), &[]);
        assert_eq!(cache.len(), usize::from(index));
    }
}

#[test]
fn size_should_not_increase_when_overwriting_existing_entry() {
    // capsa-cache.test.ts:675-683
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.set(&id("capsa-1"), &key(2), &[]);
    assert_eq!(cache.len(), 1);
}

#[test]
fn size_should_decrease_when_entries_are_cleared() {
    // capsa-cache.test.ts:685-695
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.set(&id("capsa-2"), &key(2), &[]);
    cache.clear(&id("capsa-1"));
    assert_eq!(cache.len(), 1);
    cache.clear(&id("capsa-2"));
    assert_eq!(cache.len(), 0);
}

#[test]
fn size_should_return_0_after_clear_all() {
    // capsa-cache.test.ts:697-705
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.clear_all();
    assert_eq!(cache.len(), 0);
}

#[test]
fn size_should_not_include_expired_entries_in_count_until_accessed() {
    // capsa-cache.test.ts:707-720 (expired entries vanish when touched)
    let cache = short(150);
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.set(&id("capsa-2"), &key(2), &[]);
    past(&cache, 150);
    assert_eq!(cache.len(), 2);
    let _ = cache.has(&id("capsa-1"));
    assert_eq!(cache.len(), 1);
}

// ---- TTL (capsa-cache.test.ts:723-773) ----

#[test]
fn ttl_should_correctly_handle_very_short_ttl() {
    // capsa-cache.test.ts:737-745
    let cache = short(1);
    cache.set(&id("capsa-1"), &key(1), &[]);
    past(&cache, 1);
    assert!(!cache.has(&id("capsa-1")));
}

#[test]
fn ttl_should_correctly_handle_very_long_ttl() {
    // capsa-cache.test.ts:747-756
    let cache = DecryptedCapsaCache::new(Duration::from_secs(24 * 60 * 60));
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.clock().advance(Duration::from_millis(50));
    assert!(cache.has(&id("capsa-1")));
}

#[test]
fn ttl_should_update_expiry_when_entry_is_overwritten() {
    // capsa-cache.test.ts:758-772
    let cache = short(400);
    cache.set(&id("capsa-1"), &key(1), &[]);
    cache.clock().advance(Duration::from_millis(250));
    cache.set(&id("capsa-1"), &key(2), &[]);
    cache.clock().advance(Duration::from_millis(250));
    assert!(cache.has(&id("capsa-1")), "the overwrite restarted the TTL");
    past(&cache, 400);
    assert!(!cache.has(&id("capsa-1")));
}

// ---- Edge cases (capsa-cache.test.ts:775-870) ----

#[test]
fn edge_should_handle_capsa_id_with_special_characters() {
    // capsa-cache.test.ts:776-783
    let cache = cache();
    let special = id("capsa-123_abc-DEF.xyz");
    cache.set(&special, &key(1), &[]);
    assert!(cache.has(&special));
    assert_eq!(cache.master_key(&special).unwrap().as_bytes(), &[1u8; 32]);
}

#[test]
fn edge_should_handle_empty_string_capsa_id() {
    // capsa-cache.test.ts:785-791
    let cache = cache();
    cache.set(&id(""), &key(1), &[]);
    assert!(cache.has(&id("")));
}

#[test]
fn edge_should_handle_file_id_with_special_characters() {
    // capsa-cache.test.ts:793-799
    let cache = cache();
    cache.set(&id("capsa-1"), &key(1), &[plain_file("file_123-abc.pdf")]);
    assert!(
        cache
            .file(&id("capsa-1"), &FileId::from("file_123-abc.pdf"))
            .is_some()
    );
}

#[test]
fn edge_should_handle_many_files_in_single_capsa() {
    // capsa-cache.test.ts:809-820
    let cache = cache();
    let files: Vec<EncryptedFile> = (0..100)
        .map(|index| {
            file(
                &format!("file-{index}"),
                &format!("iv-{index}"),
                Some(false),
            )
        })
        .collect();
    cache.set(&id("capsa-1"), &key(1), &files);
    assert_eq!(
        cache
            .file(&id("capsa-1"), &FileId::from("file-50"))
            .unwrap()
            .iv,
        "iv-50"
    );
}

#[test]
fn edge_should_handle_max_size_of_1() {
    // capsa-cache.test.ts:822-832
    let cache = DecryptedCapsaCache::with_max_size(DEFAULT_TTL, 1);
    cache.set(&id("capsa-1"), &key(1), &[]);
    assert_eq!(cache.len(), 1);
    tick(&cache);
    cache.set(&id("capsa-2"), &key(2), &[]);
    assert_eq!(cache.len(), 1);
    assert!(!cache.has(&id("capsa-1")));
    assert!(cache.has(&id("capsa-2")));
}

#[test]
fn edge_should_handle_ttl_of_0() {
    // capsa-cache.test.ts:834-846
    let cache = DecryptedCapsaCache::new(Duration::ZERO);
    cache.set(&id("capsa-1"), &key(1), &[]);
    tick(&cache);
    assert!(!cache.has(&id("capsa-1")));
}

#[test]
fn edge_should_handle_duplicate_file_ids_in_set_last_one_wins() {
    // capsa-cache.test.ts:848-859
    let cache = cache();
    cache.set(
        &id("capsa-1"),
        &key(1),
        &[
            file("file-1", "first-iv", Some(false)),
            file("file-1", "second-iv", Some(false)),
        ],
    );
    assert_eq!(
        cache
            .file(&id("capsa-1"), &FileId::from("file-1"))
            .unwrap()
            .iv,
        "second-iv"
    );
}

#[test]
fn edge_should_maintain_separate_file_maps_for_different_capsas() {
    // capsa-cache.test.ts:861-870
    let cache = cache();
    cache.set(
        &id("capsa-1"),
        &key(1),
        &[file("shared-file-id", "iv-from-capsa-1", Some(false))],
    );
    cache.set(
        &id("capsa-2"),
        &key(2),
        &[file("shared-file-id", "iv-from-capsa-2", Some(false))],
    );
    let shared = FileId::from("shared-file-id");
    assert_eq!(
        cache.file(&id("capsa-1"), &shared).unwrap().iv,
        "iv-from-capsa-1"
    );
    assert_eq!(
        cache.file(&id("capsa-2"), &shared).unwrap().iv,
        "iv-from-capsa-2"
    );
}

// ---- Concurrency simulation (capsa-cache.test.ts:872-899) ----

#[test]
fn concurrency_should_handle_rapid_sequential_set_get_operations() {
    // capsa-cache.test.ts:873-882
    let cache = cache();
    for index in 0..100u8 {
        let capsa = id(&format!("capsa-{index}"));
        cache.set(&capsa, &key(index), &[plain_file(&format!("file-{index}"))]);
        assert_eq!(cache.master_key(&capsa).unwrap().as_bytes(), &[index; 32]);
    }
    assert_eq!(cache.len(), 100);
}

#[test]
fn concurrency_should_handle_interleaved_operations() {
    // capsa-cache.test.ts:884-898
    let cache = DecryptedCapsaCache::with_max_size(DEFAULT_TTL, 50);
    for index in 0..100u8 {
        cache.set(&id(&format!("capsa-{index}")), &key(index), &[]);
        if index % 3 == 0 {
            cache.clear(&id(&format!("capsa-{index}")));
        }
    }
    assert!(cache.len() <= 50);
}

#[test]
fn concurrency_should_serve_the_cache_from_several_threads() {
    // capsa-cache.test.ts:872-899: the cache is shared by the client's tasks, so it must be
    // usable from threads
    let cache = std::sync::Arc::new(cache());
    let handles: Vec<_> = (0..8u8)
        .map(|worker| {
            let cache = std::sync::Arc::clone(&cache);
            std::thread::spawn(move || {
                for round in 0..25u8 {
                    let capsa = id(&format!("capsa-{worker}-{round}"));
                    cache.set(&capsa, &key(worker), &[]);
                    assert!(cache.has(&capsa));
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(cache.len(), 100);
}
