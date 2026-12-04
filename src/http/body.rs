//! The streamed upload body and its idle watchdog: `uploadTimeout` means socket inactivity, as
//! in the TypeScript and .NET SDKs, not a bound on the whole request.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::Instant;

use futures_core::Stream;

/// Bytes handed to the transport per poll, the same slice size the TypeScript SDK writes.
const WRITE_CHUNK: usize = 64 * 1024;

/// When the transport last took bytes from the body.
pub(crate) struct Activity {
    last: Mutex<Instant>,
}

impl Activity {
    /// Starts the clock now.
    pub(crate) fn start() -> Arc<Self> {
        Arc::new(Self {
            last: Mutex::new(Instant::now()),
        })
    }

    /// The last time bytes moved.
    pub(crate) fn last(&self) -> Instant {
        self.last
            .lock()
            .map_or_else(|poisoned| *poisoned.into_inner(), |guard| *guard)
    }

    /// Records that bytes moved now.
    pub(crate) fn touch(&self) {
        let now = Instant::now();
        match self.last.lock() {
            Ok(mut guard) => *guard = now,
            Err(poisoned) => *poisoned.into_inner() = now,
        }
    }
}

/// The multipart chunks as a stream of at most 64 KiB slices, touching [`Activity`] on each.
///
/// The chunks are shared, so a retried request streams the same bytes without copying them.
pub(crate) struct UploadStream {
    chunks: Arc<Vec<Vec<u8>>>,
    index: usize,
    offset: usize,
    activity: Arc<Activity>,
}

impl UploadStream {
    /// A stream over `chunks`, reporting progress to `activity`.
    pub(crate) const fn new(chunks: Arc<Vec<Vec<u8>>>, activity: Arc<Activity>) -> Self {
        Self {
            chunks,
            index: 0,
            offset: 0,
            activity,
        }
    }

    /// Total bytes the stream has yet to yield.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.chunks
            .iter()
            .skip(self.index)
            .enumerate()
            .fold(0usize, |total, (position, chunk)| {
                let remaining = if position == 0 {
                    chunk.len().saturating_sub(self.offset)
                } else {
                    chunk.len()
                };
                total.saturating_add(remaining)
            })
    }

    fn next_slice(&mut self) -> Option<Vec<u8>> {
        loop {
            let chunk = self.chunks.get(self.index)?;
            if self.offset >= chunk.len() {
                self.index = self.index.saturating_add(1);
                self.offset = 0;
                continue;
            }
            let end = self.offset.saturating_add(WRITE_CHUNK).min(chunk.len());
            let slice = chunk.get(self.offset..end).map(<[u8]>::to_vec);
            self.offset = end;
            if slice.is_some() {
                return slice;
            }
        }
    }
}

impl Stream for UploadStream {
    type Item = Result<Vec<u8>, Infallible>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match this.next_slice() {
            Some(slice) => {
                this.activity.touch();
                Poll::Ready(Some(Ok(slice)))
            }
            None => Poll::Ready(None),
        }
    }
}

/// The request went `idle` without any bytes moving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IdleTimedOut;

/// Runs `future` while watching `activity`: fails with [`IdleTimedOut`] when no bytes have moved
/// for `idle`, including the wait for the response after the body is sent.
pub(crate) async fn with_idle_timeout<T>(
    idle: Duration,
    activity: &Activity,
    future: impl Future<Output = T>,
) -> Result<T, IdleTimedOut> {
    let mut future = Box::pin(future);
    loop {
        let deadline = activity
            .last()
            .checked_add(idle)
            .unwrap_or_else(Instant::now);
        tokio::select! {
            output = &mut future => return Ok(output),
            () = tokio::time::sleep_until(deadline) => {
                if activity.last().checked_add(idle).is_none_or(|next| next <= Instant::now()) {
                    return Err(IdleTimedOut);
                }
            }
        }
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap, indexing and plain arithmetic
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::Poll;
    use std::time::Duration;

    use futures_core::Stream;

    use super::{Activity, IdleTimedOut, UploadStream, WRITE_CHUNK, with_idle_timeout};

    fn drain(stream: &mut UploadStream) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        loop {
            match Pin::new(&mut *stream).poll_next(&mut cx) {
                Poll::Ready(Some(Ok(slice))) => out.push(slice),
                Poll::Ready(None) | Poll::Pending => return out,
            }
        }
    }

    #[test]
    fn stream_yields_64_kib_slices_in_order_and_skips_empty_chunks() {
        let activity = Activity::start();
        let before = activity.last();
        let chunks = Arc::new(vec![
            vec![1u8; 10],
            Vec::new(),
            vec![2u8; WRITE_CHUNK + 5],
            vec![3u8; 3],
        ]);
        let mut stream = UploadStream::new(Arc::clone(&chunks), Arc::clone(&activity));
        assert_eq!(stream.len(), 10 + WRITE_CHUNK + 5 + 3);
        let slices = drain(&mut stream);
        assert_eq!(slices.len(), 4);
        assert_eq!(slices[0], vec![1u8; 10]);
        assert_eq!(slices[1].len(), WRITE_CHUNK);
        assert_eq!(slices[2], vec![2u8; 5]);
        assert_eq!(slices[3], vec![3u8; 3]);
        assert!(activity.last() >= before);
        assert_eq!(stream.len(), 0);
        let again = drain(&mut UploadStream::new(chunks, activity));
        assert_eq!(again.len(), 4, "the shared chunks stream again for a retry");
    }

    #[tokio::test(start_paused = true)]
    async fn watchdog_lets_an_active_request_finish_and_stops_an_idle_one() {
        let activity = Activity::start();
        let quick = with_idle_timeout(Duration::from_secs(5), &activity, async { 7 }).await;
        assert_eq!(quick, Ok(7));

        let stalled = with_idle_timeout(
            Duration::from_secs(5),
            &activity,
            std::future::pending::<()>(),
        )
        .await;
        assert_eq!(stalled, Err(IdleTimedOut));

        let busy = Activity::start();
        let touching = Arc::clone(&busy);
        let fut = async move {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_secs(3)).await;
                touching.touch();
            }
            "done"
        };
        let outcome = with_idle_timeout(Duration::from_secs(5), &busy, fut).await;
        assert_eq!(
            outcome,
            Ok("done"),
            "activity every 3 s keeps a 5 s idle watchdog quiet"
        );
    }
}
