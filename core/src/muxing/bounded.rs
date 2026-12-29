// Copyright 2026 Protocol Labs.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

use std::{
    collections::hash_map::Entry,
    fmt,
    io::{self, IoSlice},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use fnv::FnvHashMap;
use futures::{AsyncRead, AsyncWrite, ready};
use parking_lot::Mutex;
use pin_project::{pin_project, pinned_drop};

use crate::muxing::{StreamMuxer, StreamMuxerEvent};

/// Shared concurrency budget bounding the total number of active substreams across one or more
/// [`BoundedMuxer`] instances.
///
/// Cloning a [`StreamCredits`] handle shares the same underlying active counter and waiter set
/// across connections. Every substream opened or accepted through a [`BoundedMuxer`] holds an RAII
/// credit guard for its entire lifetime and automatically releases that credit when the
/// [`BoundedStream`] is dropped, waking any muxers waiting for capacity.
#[derive(Clone)]
pub struct StreamCredits {
    inner: Arc<CreditInner>,
}

struct CreditInner {
    max_active_streams: usize,
    state: Mutex<CreditState>,
}

struct CreditState {
    active: usize,
    next_waiter_id: u64,
    waiters: FnvHashMap<u64, Waker>,
}

impl StreamCredits {
    /// Creates a new [`StreamCredits`] pool permitting at most `max_active_streams` concurrently
    /// active substreams across all muxers sharing this handle.
    pub fn new(max_active_streams: usize) -> Self {
        Self {
            inner: Arc::new(CreditInner {
                max_active_streams,
                state: Mutex::new(CreditState {
                    active: 0,
                    next_waiter_id: 0,
                    waiters: FnvHashMap::default(),
                }),
            }),
        }
    }

    /// Returns the maximum number of concurrently active substreams permitted by this pool.
    pub fn max_active_streams(&self) -> usize {
        self.inner.max_active_streams
    }

    /// Returns the number of substream credits currently held.
    pub fn active(&self) -> usize {
        self.inner.state.lock().active
    }

    /// Returns the number of substream credits currently available.
    pub fn available(&self) -> usize {
        self.inner.max_active_streams.saturating_sub(self.active())
    }

    fn poll_acquire(
        &self,
        cx: &mut Context<'_>,
        waiter_slot: &mut Option<u64>,
    ) -> Option<StreamCredit> {
        let mut state = self.inner.state.lock();
        if state.active < self.inner.max_active_streams {
            state.active += 1;
            if let Some(id) = waiter_slot.take() {
                state.waiters.remove(&id);
            }
            return Some(StreamCredit {
                credits: self.clone(),
            });
        }

        match *waiter_slot {
            Some(id) => match state.waiters.entry(id) {
                Entry::Occupied(mut entry) => {
                    if !entry.get().will_wake(cx.waker()) {
                        *entry.get_mut() = cx.waker().clone();
                    }
                }
                Entry::Vacant(entry) => {
                    entry.insert(cx.waker().clone());
                }
            },
            None => {
                let id = state.next_waiter_id;
                state.next_waiter_id = state.next_waiter_id.wrapping_add(1);
                *waiter_slot = Some(id);
                state.waiters.insert(id, cx.waker().clone());
            }
        }

        None
    }

    fn remove_waiters(&self, inbound: Option<u64>, outbound: Option<u64>) {
        if inbound.is_none() && outbound.is_none() {
            return;
        }
        let mut state = self.inner.state.lock();
        if let Some(id) = inbound {
            state.waiters.remove(&id);
        }
        if let Some(id) = outbound {
            state.waiters.remove(&id);
        }
    }
}

impl fmt::Debug for StreamCredits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamCredits")
            .field("active", &self.active())
            .field("max_active_streams", &self.max_active_streams())
            .finish()
    }
}

struct StreamCredit {
    credits: StreamCredits,
}

impl Drop for StreamCredit {
    fn drop(&mut self) {
        let wakers: Vec<Waker> = {
            let mut state = self.credits.inner.state.lock();
            state.active = state.active.saturating_sub(1);
            if state.active < self.credits.inner.max_active_streams && !state.waiters.is_empty() {
                state.waiters.drain().map(|(_, waker)| waker).collect()
            } else {
                Vec::new()
            }
        };

        for waker in wakers {
            waker.wake();
        }
    }
}

/// A [`StreamMuxer`] wrapper that enforces a global cross-connection active-substream cap and a
/// pre-negotiation per-substream lifetime read-byte budget.
///
/// Wrapping an underlying muxer in [`BoundedMuxer`] (typically before boxing it into a
/// [`StreamMuxerBox`](crate::muxing::StreamMuxerBox)) provides defense-in-depth against two
/// classes of denial-of-service attacks:
///
/// 1. **Cross-connection substream floods**: All muxers sharing a [`StreamCredits`] pool draw from
///    a single global concurrency cap (`max_active_streams`). When the pool is saturated,
///    [`StreamMuxer::poll_inbound`] and [`StreamMuxer::poll_outbound`] apply backpressure by
///    registering the task's waker and returning [`Poll::Pending`] without polling the underlying
///    muxer. Unlike returning a muxer error—which higher layers such as `libp2p-swarm` treat as a
///    fatal connection failure—backpressure preserves healthy connections and automatically resumes
///    substream acceptance once any [`BoundedStream`] sharing the pool is dropped.
/// 2. **Pre-negotiation and per-substream read amplification**: Every substream produced by
///    [`BoundedMuxer`] is wrapped in a [`BoundedStream`] with a fixed lifetime budget of
///    `stream_read_budget` bytes. Because wrapping happens at the muxer layer before
///    `multistream-select` protocol negotiation, the budget bounds both protocol negotiation bytes
///    and application payload reads, preventing peers from inducing unbounded reads or unbounded
///    receive-window replenishment on a single substream.
///
/// [`StreamMuxer::poll`] and [`StreamMuxer::poll_close`] always delegate unconditionally to the
/// inner muxer so existing substreams, connection-level events, and graceful shutdown continue to
/// make progress even while the stream credit pool is saturated.
#[pin_project(PinnedDrop)]
pub struct BoundedMuxer<M> {
    #[pin]
    inner: M,
    credits: StreamCredits,
    stream_read_budget: usize,
    inbound_waiter: Option<u64>,
    outbound_waiter: Option<u64>,
}

impl<M> BoundedMuxer<M> {
    /// Wraps `inner` with the shared `credits` pool and a per-substream lifetime read budget of
    /// `stream_read_budget` bytes.
    pub fn new(inner: M, credits: StreamCredits, stream_read_budget: usize) -> Self {
        Self {
            inner,
            credits,
            stream_read_budget,
            inbound_waiter: None,
            outbound_waiter: None,
        }
    }

    /// Returns a reference to the shared [`StreamCredits`] pool used by this muxer.
    pub fn credits(&self) -> &StreamCredits {
        &self.credits
    }

    /// Returns the per-substream lifetime read budget in bytes.
    pub fn stream_read_budget(&self) -> usize {
        self.stream_read_budget
    }

    /// Returns a shared reference to the wrapped muxer.
    pub fn inner(&self) -> &M {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped muxer.
    pub fn inner_mut(&mut self) -> &mut M {
        &mut self.inner
    }
}

impl<M> fmt::Debug for BoundedMuxer<M>
where
    M: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedMuxer")
            .field("inner", &self.inner)
            .field("credits", &self.credits)
            .field("stream_read_budget", &self.stream_read_budget)
            .finish()
    }
}

#[pinned_drop]
impl<M> PinnedDrop for BoundedMuxer<M> {
    fn drop(self: Pin<&mut Self>) {
        let this = self.project();
        this.credits
            .remove_waiters(this.inbound_waiter.take(), this.outbound_waiter.take());
    }
}

impl<M> StreamMuxer for BoundedMuxer<M>
where
    M: StreamMuxer,
{
    type Substream = BoundedStream<M::Substream>;
    type Error = M::Error;

    fn poll_inbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.project();
        let Some(credit) = this.credits.poll_acquire(cx, this.inbound_waiter) else {
            return Poll::Pending;
        };

        let substream = ready!(this.inner.poll_inbound(cx))?;
        Poll::Ready(Ok(BoundedStream::new(
            substream,
            *this.stream_read_budget,
            credit,
        )))
    }

    fn poll_outbound(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.project();
        let Some(credit) = this.credits.poll_acquire(cx, this.outbound_waiter) else {
            return Poll::Pending;
        };

        let substream = ready!(this.inner.poll_outbound(cx))?;
        Poll::Ready(Ok(BoundedStream::new(
            substream,
            *this.stream_read_budget,
            credit,
        )))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().inner.poll_close(cx)
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        self.project().inner.poll(cx)
    }
}

/// A substream produced by [`BoundedMuxer`] that enforces a per-substream lifetime read-byte
/// budget and holds an RAII concurrency credit from [`StreamCredits`].
///
/// Each successful [`AsyncRead::poll_read`] caps the read slice to the remaining budget and
/// deducts the number of bytes actually read. Once the remaining budget reaches zero, any
/// subsequent non-empty read fails immediately with [`io::ErrorKind::InvalidData`] without polling
/// the inner substream. Zero-length reads succeed with `Ok(0)` without consuming budget.
///
/// Dropping a [`BoundedStream`] automatically releases its credit back to the [`StreamCredits`]
/// pool and wakes any muxers waiting for capacity.
#[pin_project]
pub struct BoundedStream<S> {
    #[pin]
    inner: S,
    remaining_read_budget: usize,
    _credit: StreamCredit,
}

impl<S> BoundedStream<S> {
    fn new(inner: S, stream_read_budget: usize, credit: StreamCredit) -> Self {
        Self {
            inner,
            remaining_read_budget: stream_read_budget,
            _credit: credit,
        }
    }

    /// Returns the number of bytes remaining in this substream's lifetime read budget.
    pub fn remaining_read_budget(&self) -> usize {
        self.remaining_read_budget
    }

    /// Returns a shared reference to the wrapped substream.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped substream.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S> fmt::Debug for BoundedStream<S>
where
    S: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedStream")
            .field("inner", &self.inner)
            .field("remaining_read_budget", &self.remaining_read_budget)
            .finish()
    }
}

impl<S> AsyncRead for BoundedStream<S>
where
    S: AsyncRead,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = self.project();
        if *this.remaining_read_budget == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "substream lifetime read budget exhausted",
            )));
        }

        let max_len = (*this.remaining_read_budget).min(buf.len());
        match this.inner.poll_read(cx, &mut buf[..max_len]) {
            Poll::Ready(Ok(read)) => {
                *this.remaining_read_budget = this.remaining_read_budget.saturating_sub(read);
                Poll::Ready(Ok(read))
            }
            other => other,
        }
    }
}

impl<S> AsyncWrite for BoundedStream<S>
where
    S: AsyncWrite,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write_vectored(cx, bufs)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        io::IoSliceMut,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use futures::task::{ArcWake, waker_ref};
    use multiaddr::Multiaddr;

    use super::*;
    use crate::muxing::{StreamMuxerBox, StreamMuxerExt};

    #[derive(Default)]
    struct CountingWaker {
        wakes: AtomicUsize,
    }

    impl CountingWaker {
        fn count(&self) -> usize {
            self.wakes.load(Ordering::SeqCst)
        }
    }

    impl ArcWake for CountingWaker {
        fn wake_by_ref(arc_self: &Arc<Self>) {
            arc_self.wakes.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Debug, Default)]
    struct MockSubstream {
        read_data: VecDeque<u8>,
        read_polls: usize,
        written: Vec<u8>,
        flushed: usize,
        closed: usize,
    }

    impl MockSubstream {
        fn with_read_data(bytes: &[u8]) -> Self {
            Self {
                read_data: bytes.iter().copied().collect(),
                ..Self::default()
            }
        }
    }

    impl AsyncRead for MockSubstream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.read_polls += 1;
            let count = buf.len().min(self.read_data.len());
            for slot in &mut buf[..count] {
                *slot = self.read_data.pop_front().expect("checked length");
            }
            Poll::Ready(Ok(count))
        }
    }

    impl AsyncWrite for MockSubstream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushed += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_close(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.closed += 1;
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Debug, Default)]
    struct MockMuxer {
        inbound: VecDeque<Poll<io::Result<MockSubstream>>>,
        outbound: VecDeque<Poll<io::Result<MockSubstream>>>,
        events: VecDeque<Poll<io::Result<StreamMuxerEvent>>>,
        close_result: Option<Poll<io::Result<()>>>,
        inbound_polls: usize,
        outbound_polls: usize,
        poll_calls: usize,
        close_calls: usize,
    }

    impl StreamMuxer for MockMuxer {
        type Substream = MockSubstream;
        type Error = io::Error;

        fn poll_inbound(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<Self::Substream, Self::Error>> {
            self.inbound_polls += 1;
            self.inbound.pop_front().unwrap_or(Poll::Pending)
        }

        fn poll_outbound(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<Self::Substream, Self::Error>> {
            self.outbound_polls += 1;
            self.outbound.pop_front().unwrap_or(Poll::Pending)
        }

        fn poll_close(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            self.close_calls += 1;
            self.close_result.take().unwrap_or(Poll::Ready(Ok(())))
        }

        fn poll(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
            self.poll_calls += 1;
            self.events.pop_front().unwrap_or(Poll::Pending)
        }
    }

    #[test]
    fn global_stream_credits_enforced_across_muxers_with_raii_release_and_wakeup() {
        let credits = StreamCredits::new(3);
        assert_eq!(credits.max_active_streams(), 3);
        assert_eq!(credits.active(), 0);
        assert_eq!(credits.available(), 3);

        let mut inner_a = MockMuxer::default();
        for _ in 0..3 {
            inner_a
                .outbound
                .push_back(Poll::Ready(Ok(MockSubstream::default())));
        }
        let mut inner_b = MockMuxer::default();
        for _ in 0..2 {
            inner_b
                .inbound
                .push_back(Poll::Ready(Ok(MockSubstream::default())));
        }

        let mut muxer_a = BoundedMuxer::new(inner_a, credits.clone(), 1024);
        let mut muxer_b = BoundedMuxer::new(inner_b, credits.clone(), 1024);

        let waker_a = Arc::new(CountingWaker::default());
        let waker_b = Arc::new(CountingWaker::default());
        let waker_a_ref = waker_ref(&waker_a);
        let waker_b_ref = waker_ref(&waker_b);
        let mut cx_a = Context::from_waker(&waker_a_ref);
        let mut cx_b = Context::from_waker(&waker_b_ref);

        let s1 = match muxer_a.poll_outbound_unpin(&mut cx_a) {
            Poll::Ready(Ok(stream)) => stream,
            other => panic!("expected first outbound stream, got {other:?}"),
        };
        let s2 = match muxer_a.poll_outbound_unpin(&mut cx_a) {
            Poll::Ready(Ok(stream)) => stream,
            other => panic!("expected second outbound stream, got {other:?}"),
        };
        let s3 = match muxer_b.poll_inbound_unpin(&mut cx_b) {
            Poll::Ready(Ok(stream)) => stream,
            other => panic!("expected first inbound stream, got {other:?}"),
        };

        assert_eq!(credits.active(), 3);
        assert_eq!(credits.available(), 0);

        // Pool is saturated: both muxers must apply backpressure (`Poll::Pending`) without
        // polling their underlying muxers or returning a fatal connection error.
        let inner_a_polls_before = muxer_a.inner().outbound_polls;
        let inner_b_polls_before = muxer_b.inner().inbound_polls;

        assert!(matches!(
            muxer_a.poll_outbound_unpin(&mut cx_a),
            Poll::Pending
        ));
        assert!(matches!(
            muxer_a.poll_outbound_unpin(&mut cx_a),
            Poll::Pending
        ));
        assert!(matches!(
            muxer_b.poll_inbound_unpin(&mut cx_b),
            Poll::Pending
        ));

        assert_eq!(muxer_a.inner().outbound_polls, inner_a_polls_before);
        assert_eq!(muxer_b.inner().inbound_polls, inner_b_polls_before);
        assert_eq!(
            credits.inner.state.lock().waiters.len(),
            2,
            "repeated polls from the same muxer must update its waiter slot in place"
        );
        assert_eq!(waker_a.count(), 0);
        assert_eq!(waker_b.count(), 0);

        // Dropping one stream releases its credit and wakes waiting muxers.
        drop(s1);
        assert_eq!(credits.active(), 2);
        assert_eq!(credits.available(), 1);
        assert_eq!(waker_a.count(), 1);
        assert_eq!(waker_b.count(), 1);

        // Muxer B can now accept its next inbound stream.
        let s4 = match muxer_b.poll_inbound_unpin(&mut cx_b) {
            Poll::Ready(Ok(stream)) => stream,
            other => panic!("expected second inbound stream after credit release, got {other:?}"),
        };
        assert_eq!(credits.active(), 3);
        assert_eq!(credits.available(), 0);

        // Dropping a waiting muxer cleans up its waiter registration.
        assert!(matches!(
            muxer_a.poll_outbound_unpin(&mut cx_a),
            Poll::Pending
        ));
        assert_eq!(credits.inner.state.lock().waiters.len(), 1);
        drop(muxer_a);
        assert_eq!(credits.inner.state.lock().waiters.len(), 0);

        drop(s2);
        drop(s3);
        drop(s4);
        assert_eq!(credits.active(), 0);
        assert_eq!(credits.available(), 3);
    }

    #[test]
    fn temporary_credit_released_on_inner_pending_and_error() {
        let credits = StreamCredits::new(1);
        let mut inner = MockMuxer::default();
        inner.inbound.push_back(Poll::Pending);
        inner.inbound.push_back(Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "muxer failed",
        ))));
        inner
            .outbound
            .push_back(Poll::Ready(Ok(MockSubstream::default())));

        let mut muxer = BoundedMuxer::new(inner, credits.clone(), 64);
        let waker = Arc::new(CountingWaker::default());
        let waker_ref = waker_ref(&waker);
        let mut cx = Context::from_waker(&waker_ref);

        assert!(matches!(muxer.poll_inbound_unpin(&mut cx), Poll::Pending));
        assert_eq!(credits.active(), 0);

        match muxer.poll_inbound_unpin(&mut cx) {
            Poll::Ready(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::BrokenPipe),
            other => panic!("expected inner error to propagate, got {other:?}"),
        }
        assert_eq!(credits.active(), 0);

        let stream = match muxer.poll_outbound_unpin(&mut cx) {
            Poll::Ready(Ok(stream)) => stream,
            other => panic!("expected outbound stream, got {other:?}"),
        };
        assert_eq!(credits.active(), 1);
        drop(stream);
        assert_eq!(credits.active(), 0);
    }

    #[test]
    fn zero_max_active_streams_blocks_without_panicking() {
        let credits = StreamCredits::new(0);
        let mut inner = MockMuxer::default();
        inner
            .inbound
            .push_back(Poll::Ready(Ok(MockSubstream::default())));
        inner
            .outbound
            .push_back(Poll::Ready(Ok(MockSubstream::default())));

        let mut muxer = BoundedMuxer::new(inner, credits.clone(), 128);
        let waker = Arc::new(CountingWaker::default());
        let waker_ref = waker_ref(&waker);
        let mut cx = Context::from_waker(&waker_ref);

        assert!(matches!(muxer.poll_inbound_unpin(&mut cx), Poll::Pending));
        assert!(matches!(muxer.poll_outbound_unpin(&mut cx), Poll::Pending));
        assert_eq!(credits.active(), 0);
        assert_eq!(credits.available(), 0);
        assert_eq!(muxer.inner().inbound_polls, 0);
        assert_eq!(muxer.inner().outbound_polls, 0);
    }

    #[test]
    fn per_substream_read_budget_enforced_across_multiple_reads() {
        let credits = StreamCredits::new(2);
        let payload: Vec<u8> = (0u8..25).collect();

        let mut inner = MockMuxer::default();
        inner
            .inbound
            .push_back(Poll::Ready(Ok(MockSubstream::with_read_data(&payload))));
        inner
            .inbound
            .push_back(Poll::Ready(Ok(MockSubstream::with_read_data(&payload))));

        let mut muxer = BoundedMuxer::new(inner, credits.clone(), 10);
        let waker = Arc::new(CountingWaker::default());
        let waker_ref = waker_ref(&waker);
        let mut cx = Context::from_waker(&waker_ref);

        let mut stream = match muxer.poll_inbound_unpin(&mut cx) {
            Poll::Ready(Ok(stream)) => stream,
            other => panic!("expected inbound stream, got {other:?}"),
        };
        assert_eq!(stream.remaining_read_budget(), 10);

        // First read consumes 4 bytes.
        let mut buf = [0u8; 4];
        match Pin::new(&mut stream).poll_read(&mut cx, &mut buf) {
            Poll::Ready(Ok(4)) => assert_eq!(&buf, &[0, 1, 2, 3]),
            other => panic!("expected 4 bytes, got {other:?}"),
        }
        assert_eq!(stream.remaining_read_budget(), 6);

        // Second read requests 10 bytes, but is capped to the remaining 6 bytes.
        let mut large_buf = [0u8; 10];
        match Pin::new(&mut stream).poll_read(&mut cx, &mut large_buf) {
            Poll::Ready(Ok(6)) => assert_eq!(&large_buf[..6], &[4, 5, 6, 7, 8, 9]),
            other => panic!("expected partial read capped to 6 bytes, got {other:?}"),
        }
        assert_eq!(stream.remaining_read_budget(), 0);
        assert_eq!(stream.inner().read_polls, 2);

        // Once exhausted, a non-empty read returns InvalidData without polling the inner stream.
        match Pin::new(&mut stream).poll_read(&mut cx, &mut buf) {
            Poll::Ready(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::InvalidData),
            other => panic!("expected InvalidData after budget exhaustion, got {other:?}"),
        }
        assert_eq!(stream.inner().read_polls, 2);

        // Vectored reads also strictly enforce the lifetime read budget.
        let mut stream2 = match muxer.poll_inbound_unpin(&mut cx) {
            Poll::Ready(Ok(stream)) => stream,
            other => panic!("expected second inbound stream, got {other:?}"),
        };
        let mut a = [0u8; 12];
        let mut b = [0u8; 12];
        {
            let mut slices = [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)];
            match Pin::new(&mut stream2).poll_read_vectored(&mut cx, &mut slices) {
                Poll::Ready(Ok(10)) => {}
                other => panic!("expected vectored read capped to 10 bytes, got {other:?}"),
            }
        }
        assert_eq!(&a[..10], &payload[..10]);
        assert_eq!(stream2.remaining_read_budget(), 0);
        let mut slices = [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)];
        match Pin::new(&mut stream2).poll_read_vectored(&mut cx, &mut slices) {
            Poll::Ready(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::InvalidData),
            other => panic!("expected InvalidData on exhausted vectored read, got {other:?}"),
        }
    }

    #[test]
    fn zero_length_read_async_write_passthrough_and_muxer_delegation() {
        let credits = StreamCredits::new(1);
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/1234".parse().expect("valid multiaddr");

        let mut inner = MockMuxer::default();
        inner
            .outbound
            .push_back(Poll::Ready(Ok(MockSubstream::with_read_data(b"hello"))));
        inner
            .events
            .push_back(Poll::Ready(Ok(StreamMuxerEvent::AddressChange(
                addr.clone(),
            ))));
        inner.close_result = Some(Poll::Ready(Ok(())));

        let mut muxer = BoundedMuxer::new(inner, credits.clone(), 0);
        let waker = Arc::new(CountingWaker::default());
        let waker_ref = waker_ref(&waker);
        let mut cx = Context::from_waker(&waker_ref);

        let mut stream = match muxer.poll_outbound_unpin(&mut cx) {
            Poll::Ready(Ok(stream)) => stream,
            other => panic!("expected outbound stream, got {other:?}"),
        };
        assert_eq!(credits.active(), 1);

        // Zero-length read returns Ok(0) even when remaining_read_budget == 0 without polling inner.
        match Pin::new(&mut stream).poll_read(&mut cx, &mut []) {
            Poll::Ready(Ok(0)) => {}
            other => panic!("expected Ok(0) for zero-length read, got {other:?}"),
        }
        assert_eq!(stream.inner().read_polls, 0);

        // Non-empty read with zero budget immediately fails with InvalidData.
        let mut one_byte = [0u8; 1];
        match Pin::new(&mut stream).poll_read(&mut cx, &mut one_byte) {
            Poll::Ready(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::InvalidData),
            other => panic!("expected InvalidData with zero budget, got {other:?}"),
        }
        assert_eq!(stream.inner().read_polls, 0);

        // AsyncWrite delegates transparently even when read budget is exhausted.
        match Pin::new(&mut stream).poll_write(&mut cx, b"ping") {
            Poll::Ready(Ok(4)) => {}
            other => panic!("expected write of 4 bytes, got {other:?}"),
        }
        let slices = [IoSlice::new(b"-"), IoSlice::new(b"pong")];
        match Pin::new(&mut stream).poll_write_vectored(&mut cx, &slices) {
            Poll::Ready(Ok(n)) if n > 0 => {}
            other => panic!("expected vectored write to succeed, got {other:?}"),
        }
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_close(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(stream.inner().written.starts_with(b"ping"));
        assert_eq!(stream.inner().flushed, 1);
        assert_eq!(stream.inner().closed, 1);

        // `poll` and `poll_close` delegate unconditionally even while credits are saturated.
        match muxer.poll_unpin(&mut cx) {
            Poll::Ready(Ok(StreamMuxerEvent::AddressChange(observed))) => {
                assert_eq!(observed, addr);
            }
            other => panic!("expected delegated AddressChange event, got {other:?}"),
        }
        assert!(matches!(
            muxer.poll_close_unpin(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(muxer.inner().poll_calls, 1);
        assert_eq!(muxer.inner().close_calls, 1);

        drop(stream);
        assert_eq!(credits.active(), 0);
    }

    #[test]
    fn bounded_muxer_is_compatible_with_stream_muxer_box() {
        let credits = StreamCredits::new(2);
        let mut inner = MockMuxer::default();
        inner
            .inbound
            .push_back(Poll::Ready(Ok(MockSubstream::with_read_data(b"abcdef"))));

        let mut boxed = StreamMuxerBox::new(BoundedMuxer::new(inner, credits.clone(), 4));
        let waker = Arc::new(CountingWaker::default());
        let waker_ref = waker_ref(&waker);
        let mut cx = Context::from_waker(&waker_ref);

        let mut stream = match boxed.poll_inbound_unpin(&mut cx) {
            Poll::Ready(Ok(stream)) => stream,
            other => panic!("expected boxed inbound stream, got {other:?}"),
        };
        assert_eq!(credits.active(), 1);

        let mut buf = [0u8; 6];
        match Pin::new(&mut stream).poll_read(&mut cx, &mut buf) {
            Poll::Ready(Ok(4)) => assert_eq!(&buf[..4], b"abcd"),
            other => panic!("expected 4 budgeted bytes through SubstreamBox, got {other:?}"),
        }
        match Pin::new(&mut stream).poll_read(&mut cx, &mut buf) {
            Poll::Ready(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::InvalidData),
            other => panic!("expected InvalidData through SubstreamBox, got {other:?}"),
        }

        drop(stream);
        assert_eq!(credits.active(), 0);
    }
}
