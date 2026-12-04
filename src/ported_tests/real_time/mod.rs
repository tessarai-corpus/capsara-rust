//! The only tests in this crate that wait on real time.
//!
//! Each one lets a real timeout fire against a real socket: a request that is never answered, a
//! connection that never completes, a download or an upload on which nothing moves. Those limits
//! are kept by the HTTP transport on the real clock, and what is tested is real networking, so
//! these tests cannot run on a clock a test controls. Every other test in the crate takes time
//! from a seam instead: a cache clock the test moves forward, a retry wait that is recorded and
//! not slept, an answer the test holds and releases.
//!
//! Rules for a test in this module:
//! - the limits are small (a few hundred milliseconds), so the test is short;
//! - it asserts the outcome only: the error and whether the request was retried;
//! - it never asserts that something took at least, or at most, some time. The one bound it may
//!   carry is a generous upper one, there only so a hang fails the test instead of stalling the
//!   run;
//! - it holds [`one_at_a_time`] for its whole length, so these tests do not compete with each
//!   other for the machine.

mod http;
mod upload;

/// The longest any test of this module may take: far above its limits, so only a hang reaches it.
pub(super) const HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(30);

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Held by each test of this module for its whole length.
pub(super) async fn one_at_a_time() -> tokio::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().await
}
