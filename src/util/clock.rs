//! The monotonic clock the SDK's caches read.
//!
//! A cache entry lives for a set time. Reading that time through one value lets a test move it
//! forward instead of sleeping: no test waits for an entry to expire.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// A monotonic clock. Clones share one clock.
#[derive(Debug, Clone, Default)]
pub(crate) struct Clock {
    /// Milliseconds this clock runs ahead of the system's. Always zero outside tests.
    ahead_ms: Arc<AtomicU64>,
}

impl Clock {
    /// The current instant.
    pub(crate) fn now(&self) -> Instant {
        let now = Instant::now();
        let ahead = Duration::from_millis(self.ahead_ms.load(Ordering::Relaxed));
        now.checked_add(ahead).unwrap_or(now)
    }

    /// Moves the clock forward, for every clone of it.
    #[cfg(test)]
    pub(crate) fn advance(&self, by: Duration) {
        let by_ms = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
        self.ahead_ms.fetch_add(by_ms, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Clock;

    #[test]
    fn advancing_moves_every_clone_forward_without_waiting() {
        let clock = Clock::default();
        let shared = clock.clone();
        let before = clock.now();
        shared.advance(Duration::from_secs(3600));
        assert!(clock.now().duration_since(before) >= Duration::from_secs(3600));
    }
}
