//! The one logger callback: silent when none is set, never able to break an SDK call.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

/// A caller-supplied sink for the messages the SDK emits: retry attempts, token refresh
/// failures, JWT issuer/audience mismatches, content skipped for a missing auth tag, and the
/// system limits fallback.
pub type LogCallback = Arc<dyn Fn(&str) + Send + Sync + 'static>;

/// The SDK's logger: wraps the caller's callback, or discards everything.
///
/// A callback that panics is caught and ignored; the SDK call carries on. With no callback the
/// SDK writes nothing to stdout or stderr.
#[derive(Clone, Default)]
pub(crate) struct Logger {
    sink: Option<LogCallback>,
}

impl Logger {
    /// A logger that discards every message.
    #[cfg(test)]
    pub(crate) const fn silent() -> Self {
        Self { sink: None }
    }

    /// A logger over the caller's callback, or silent when `None`.
    pub(crate) const fn new(sink: Option<LogCallback>) -> Self {
        Self { sink }
    }

    /// Whether messages are discarded.
    pub(crate) const fn is_silent(&self) -> bool {
        self.sink.is_none()
    }

    /// Delivers one message to the callback, if any.
    pub(crate) fn log(&self, message: &str) {
        if let Some(sink) = &self.sink {
            // The caller's logger failed; the SDK call carries on regardless.
            drop(catch_unwind(AssertUnwindSafe(|| sink(message))));
        }
    }
}

impl core::fmt::Debug for Logger {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.is_silent() {
            "Logger(silent)"
        } else {
            "Logger(callback)"
        })
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap and panics on purpose
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{LogCallback, Logger};

    #[test]
    fn silent_logger_discards_and_reports_itself_silent() {
        let logger = Logger::silent();
        assert!(logger.is_silent());
        logger.log("dropped");
        assert_eq!(format!("{logger:?}"), "Logger(silent)");
        assert!(Logger::default().is_silent());
        assert!(Logger::new(None).is_silent());
    }

    #[test]
    fn callback_receives_every_message_in_order() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let callback: LogCallback =
            Arc::new(move |message| sink.lock().unwrap().push(message.to_owned()));
        let logger = Logger::new(Some(callback));
        assert!(!logger.is_silent());
        logger.log("one");
        logger.log("two");
        assert_eq!(*seen.lock().unwrap(), ["one", "two"]);
        assert_eq!(format!("{logger:?}"), "Logger(callback)");
    }

    #[test]
    fn a_panicking_callback_does_not_break_the_caller() {
        let calls = Arc::new(Mutex::new(0u32));
        let counter = Arc::clone(&calls);
        let callback: LogCallback = Arc::new(move |_| {
            *counter.lock().unwrap() += 1;
            panic!("logger failed");
        });
        let logger = Logger::new(Some(callback));
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        logger.log("first");
        logger.log("second");
        std::panic::set_hook(previous);
        assert_eq!(*calls.lock().unwrap(), 2);
    }
}
