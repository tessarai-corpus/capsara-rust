//! In-memory cache for decrypted capsa master keys and file metadata.
//!
//! Master keys live in memory only, zeroized when an entry is replaced, evicted, expired or
//! cleared; the cache is cleared on logout, key rotation and `destroy`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::decrypt::VerifiedFile;
use crate::ids::{CapsaId, FileId};
use crate::secrets::MasterKey;
use crate::types::EncryptedFile;
use crate::util::clock::Clock;

/// Default time an entry stays usable.
pub(crate) const DEFAULT_TTL: Duration = Duration::from_secs(5 * 60);

/// Default maximum number of cached capsas.
pub(crate) const DEFAULT_MAX_SIZE: usize = 100;

struct Entry {
    master_key: MasterKey,
    files: HashMap<FileId, VerifiedFile>,
    cached_at: Instant,
    expires_at: Instant,
}

/// Caches master keys after `get_capsa` so each file download does not verify and unwrap the
/// capsa again. File metadata is cached as [`VerifiedFile`]: always taken from a capsa whose
/// signatures were verified, never from a download response.
pub(crate) struct DecryptedCapsaCache {
    entries: Mutex<HashMap<CapsaId, Entry>>,
    ttl: Duration,
    max_size: usize,
    clock: Clock,
}

impl DecryptedCapsaCache {
    /// A cache with the given TTL and the default size.
    pub(crate) fn new(ttl: Duration) -> Self {
        Self::with_max_size(ttl, DEFAULT_MAX_SIZE)
    }

    /// A cache with the given TTL and capacity.
    pub(crate) fn with_max_size(ttl: Duration, max_size: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl,
            max_size,
            clock: Clock::default(),
        }
    }

    /// The clock entries are timed by; a test moves it forward instead of sleeping.
    #[cfg(test)]
    pub(crate) const fn clock(&self) -> &Clock {
        &self.clock
    }

    fn with_entries<T>(&self, f: impl FnOnce(&mut HashMap<CapsaId, Entry>) -> T) -> T {
        match self.entries.lock() {
            Ok(mut guard) => f(&mut guard),
            Err(poisoned) => f(&mut poisoned.into_inner()),
        }
    }

    /// Stores a capsa's master key and the verified file metadata, replacing any entry for the id and
    /// evicting the oldest entry when the cache is full.
    pub(crate) fn set(&self, capsa_id: &CapsaId, master_key: &MasterKey, files: &[EncryptedFile]) {
        let now = self.clock.now();
        let entry = Entry {
            master_key: master_key.clone(),
            files: files
                .iter()
                .map(|file| (file.file_id.clone(), VerifiedFile::from(file)))
                .collect(),
            cached_at: now,
            expires_at: now.checked_add(self.ttl).unwrap_or(now),
        };
        let max_size = self.max_size;
        self.with_entries(|entries| {
            if entries.remove(capsa_id).is_none() && entries.len() >= max_size {
                let oldest = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.cached_at)
                    .map(|(id, _)| id.clone());
                if let Some(id) = oldest {
                    entries.remove(&id);
                }
            }
            entries.insert(capsa_id.clone(), entry);
        });
    }

    /// Runs `f` on a live entry, dropping it first when it has expired.
    fn with_live<T>(&self, capsa_id: &CapsaId, f: impl FnOnce(&Entry) -> T) -> Option<T> {
        self.with_entries(|entries| {
            let expired = entries
                .get(capsa_id)
                .is_some_and(|entry| self.clock.now() > entry.expires_at);
            if expired {
                entries.remove(capsa_id);
                return None;
            }
            entries.get(capsa_id).map(f)
        })
    }

    /// A copy of the master key, when the capsa is cached and not expired.
    pub(crate) fn master_key(&self, capsa_id: &CapsaId) -> Option<MasterKey> {
        self.with_live(capsa_id, |entry| entry.master_key.clone())
    }

    /// A file's metadata, when the capsa is cached, not expired, and has the file.
    pub(crate) fn file(&self, capsa_id: &CapsaId, file_id: &FileId) -> Option<VerifiedFile> {
        self.with_live(capsa_id, |entry| entry.files.get(file_id).cloned())
            .flatten()
    }

    /// Whether the capsa is cached and not expired.
    #[cfg(test)]
    pub(crate) fn has(&self, capsa_id: &CapsaId) -> bool {
        self.with_live(capsa_id, |_| ()).is_some()
    }

    /// Drops one entry, zeroizing its master key.
    pub(crate) fn clear(&self, capsa_id: &CapsaId) {
        self.with_entries(|entries| {
            entries.remove(capsa_id);
        });
    }

    /// Drops every entry, zeroizing every master key.
    pub(crate) fn clear_all(&self) {
        self.with_entries(HashMap::clear);
    }

    /// Number of entries, expired ones included until they are touched.
    pub(crate) fn len(&self) -> usize {
        self.with_entries(|entries| entries.len())
    }
}

impl core::fmt::Debug for DecryptedCapsaCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecryptedCapsaCache")
            .field("entries", &self.len())
            .field("ttl", &self.ttl)
            .field("max_size", &self.max_size)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use super::{DEFAULT_MAX_SIZE, DEFAULT_TTL, DecryptedCapsaCache};
    use crate::decrypt::VerifiedFile;
    use crate::ids::{CapsaId, FileId};
    use crate::secrets::MasterKey;
    use crate::types::EncryptedFile;

    fn key(byte: u8) -> MasterKey {
        MasterKey::from_slice(&[byte; 32]).unwrap()
    }

    fn file(id: &str, compressed: Option<bool>) -> EncryptedFile {
        serde_json::from_value(serde_json::json!({
            "fileId": id, "encryptedFilename": "ef", "filenameIV": "fiv", "filenameAuthTag": "ftag",
            "iv": "iv", "authTag": "tag", "mimetype": "text/plain", "size": 1, "hash": "h",
            "hashAlgorithm": "SHA-256", "compressed": compressed,
            "originalSize": compressed.map(|_| 9)
        }))
        .unwrap()
    }

    #[test]
    fn stores_and_returns_master_key_and_file_metadata() {
        let cache = DecryptedCapsaCache::new(DEFAULT_TTL);
        let id = CapsaId::from("capsa_1");
        cache.set(
            &id,
            &key(1),
            &[file("file_a.enc", Some(true)), file("file_b.enc", None)],
        );
        assert!(cache.has(&id));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.master_key(&id).unwrap().as_bytes(), &[1u8; 32]);
        let a = cache.file(&id, &FileId::from("file_a.enc")).unwrap();
        assert_eq!(
            a,
            VerifiedFile {
                size: 1,
                hash: "h".into(),
                iv: "iv".into(),
                auth_tag: "tag".into(),
                compressed: true,
                original_size: Some(9),
                encrypted_filename: "ef".into(),
                filename_iv: "fiv".into(),
                filename_auth_tag: "ftag".into(),
            }
        );
        assert!(
            !cache
                .file(&id, &FileId::from("file_b.enc"))
                .unwrap()
                .compressed
        );
        assert!(cache.file(&id, &FileId::from("file_missing.enc")).is_none());
        assert!(cache.master_key(&CapsaId::from("capsa_other")).is_none());
    }

    #[test]
    fn replacing_an_entry_keeps_one_and_clearing_removes_them() {
        let cache = DecryptedCapsaCache::new(DEFAULT_TTL);
        let id = CapsaId::from("capsa_1");
        cache.set(&id, &key(1), &[]);
        cache.set(&id, &key(2), &[]);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.master_key(&id).unwrap().as_bytes(), &[2u8; 32]);
        cache.clear(&id);
        assert!(!cache.has(&id));
        cache.set(&id, &key(3), &[]);
        cache.set(&CapsaId::from("capsa_2"), &key(4), &[]);
        cache.clear_all();
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn expired_entries_vanish_when_touched() {
        let cache = DecryptedCapsaCache::new(Duration::ZERO);
        let id = CapsaId::from("capsa_1");
        cache.set(&id, &key(1), &[]);
        cache.clock().advance(Duration::from_millis(1));
        assert!(cache.master_key(&id).is_none());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn the_oldest_entry_is_evicted_when_full() {
        let cache = DecryptedCapsaCache::with_max_size(DEFAULT_TTL, 2);
        cache.set(&CapsaId::from("capsa_1"), &key(1), &[]);
        cache.clock().advance(Duration::from_millis(1));
        cache.set(&CapsaId::from("capsa_2"), &key(2), &[]);
        cache.clock().advance(Duration::from_millis(1));
        cache.set(&CapsaId::from("capsa_3"), &key(3), &[]);
        assert_eq!(cache.len(), 2);
        assert!(!cache.has(&CapsaId::from("capsa_1")));
        assert!(cache.has(&CapsaId::from("capsa_2")));
        assert!(cache.has(&CapsaId::from("capsa_3")));
        assert_eq!(DEFAULT_MAX_SIZE, 100);
        assert!(format!("{cache:?}").contains("entries: 2"));
    }
}
