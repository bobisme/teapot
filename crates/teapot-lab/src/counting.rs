//! Counting wrapper on every connection end of the virtual network.
//!
//! [`Counted`] wraps a stream and records, in an [`EndCounters`] the test can
//! read at any time, what this end really received and sent: byte counts, the
//! bytes themselves (the first [`RECORD_LIMIT`] of each direction), and when
//! the end saw end of stream, shut down its write side, or was dropped, all in
//! virtual time. A test asserts on the counters of the *peer's* end, so "sent
//! nothing" means the peer received no byte, whatever teapot reports.
//!
//! Times come from the current task's timer driver (virtual in the lab). An end
//! dropped outside any task records that it was dropped, with no time.
//!
//! The fault wrapper ([`crate::fault::Faulty`]) sits between [`Counted`] and the
//! raw stream, so the counts are what crossed the faulty wire.
//!
//! Owner: bn-2sl.

use std::io;
use std::net::{Shutdown, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::net::tcp::TcpStreamApi;
use asupersync::types::Time;

/// How many bytes of each direction an end keeps for [`EndStats::received`]
/// and [`EndStats::sent`]. Counts go on past it; the copy stops.
pub const RECORD_LIMIT: usize = 1 << 20;

/// Virtual time now, if a task is being polled on this thread.
#[must_use]
pub fn virtual_now() -> Option<Time> {
    Cx::current()
        .and_then(|cx| cx.timer_driver())
        .map(|driver| driver.now())
}

/// What one connection end has done so far. A snapshot; see [`EndCounters`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndStats {
    /// Bytes this end read.
    pub bytes_in: u64,
    /// Bytes this end wrote.
    pub bytes_out: u64,
    /// Reads that returned at least one byte.
    pub reads: u64,
    /// Writes that took at least one byte.
    pub writes: u64,
    /// The first [`RECORD_LIMIT`] bytes read, in order.
    pub received: Vec<u8>,
    /// The first [`RECORD_LIMIT`] bytes written, in order.
    pub sent: Vec<u8>,
    /// When the first byte arrived.
    pub first_byte_at: Option<Time>,
    /// When a read first returned end of stream (the other side shut down or
    /// went away).
    pub eof_at: Option<Time>,
    /// When this end shut down its write side.
    pub shutdown_at: Option<Time>,
    /// This end was dropped.
    pub dropped: bool,
    /// When it was dropped (`None` if dropped outside a task).
    pub dropped_at: Option<Time>,
    /// The first read or write error, by kind.
    pub error: Option<io::ErrorKind>,
}

impl EndStats {
    /// True when this end has neither read nor written a byte.
    #[must_use]
    pub const fn is_silent(&self) -> bool {
        self.bytes_in == 0 && self.bytes_out == 0
    }

    /// This end has closed: shut down its write side or been dropped.
    #[must_use]
    pub const fn closed(&self) -> bool {
        self.shutdown_at.is_some() || self.dropped
    }

    /// When this end closed: the earlier of its shutdown and its drop.
    #[must_use]
    pub fn closed_at(&self) -> Option<Time> {
        match (self.shutdown_at, self.dropped_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// The live counters of one connection end, shared between the stream and
/// whoever asserts on it.
#[derive(Debug, Default)]
pub struct EndCounters {
    state: Mutex<EndStats>,
}

impl EndCounters {
    fn lock(&self) -> MutexGuard<'_, EndStats> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A copy of the counters now.
    #[must_use]
    pub fn snapshot(&self) -> EndStats {
        self.lock().clone()
    }

    /// Bytes read so far.
    #[must_use]
    pub fn bytes_in(&self) -> u64 {
        self.lock().bytes_in
    }

    /// Bytes written so far.
    #[must_use]
    pub fn bytes_out(&self) -> u64 {
        self.lock().bytes_out
    }

    fn read(&self, bytes: &[u8]) {
        let mut s = self.lock();
        if bytes.is_empty() {
            if s.eof_at.is_none() {
                s.eof_at = virtual_now().or(Some(Time::ZERO));
            }
            return;
        }
        if s.first_byte_at.is_none() {
            s.first_byte_at = virtual_now();
        }
        s.bytes_in += bytes.len() as u64;
        s.reads += 1;
        keep(&mut s.received, bytes);
    }

    fn wrote(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut s = self.lock();
        s.bytes_out += bytes.len() as u64;
        s.writes += 1;
        keep(&mut s.sent, bytes);
    }

    fn failed(&self, kind: io::ErrorKind) {
        let mut s = self.lock();
        if s.error.is_none() {
            s.error = Some(kind);
        }
    }

    fn shut_down(&self) {
        let mut s = self.lock();
        if s.shutdown_at.is_none() {
            s.shutdown_at = virtual_now().or(Some(Time::ZERO));
        }
    }

    fn dropped(&self) {
        let mut s = self.lock();
        s.dropped = true;
        s.dropped_at = virtual_now();
    }
}

fn keep(copy: &mut Vec<u8>, bytes: &[u8]) {
    let room = RECORD_LIMIT.saturating_sub(copy.len());
    copy.extend_from_slice(&bytes[..bytes.len().min(room)]);
}

/// A stream that counts what passes through it into an [`EndCounters`].
#[derive(Debug)]
pub struct Counted<S> {
    inner: S,
    counters: Arc<EndCounters>,
}

impl<S> Counted<S> {
    /// Wraps `inner`, counting into `counters`.
    pub const fn new(inner: S, counters: Arc<EndCounters>) -> Self {
        Self { inner, counters }
    }

    /// This end's counters.
    #[must_use]
    pub const fn counters(&self) -> &Arc<EndCounters> {
        &self.counters
    }

    /// The wrapped stream.
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S> Drop for Counted<S> {
    fn drop(&mut self) {
        self.counters.dropped();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        match &polled {
            // A zero-length read into a full buffer is not end of stream.
            Poll::Ready(Ok(())) if buf.filled().len() == before && buf.remaining() == 0 => {}
            Poll::Ready(Ok(())) => this.counters.read(&buf.filled()[before..]),
            Poll::Ready(Err(e)) => this.counters.failed(e.kind()),
            Poll::Pending => {}
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_write(cx, buf);
        match &polled {
            Poll::Ready(Ok(n)) => this.counters.wrote(&buf[..(*n).min(buf.len())]),
            Poll::Ready(Err(e)) => this.counters.failed(e.kind()),
            Poll::Pending => {}
        }
        polled
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_shutdown(cx);
        if matches!(polled, Poll::Ready(Ok(()))) {
            this.counters.shut_down();
        }
        polled
    }
}

impl<S: TcpStreamApi> TcpStreamApi for Counted<S> {
    fn connect<A: ToSocketAddrs + Send + 'static>(
        _addr: A,
    ) -> impl std::future::Future<Output = io::Result<Self>> + Send {
        std::future::ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a counted lab stream comes from VirtualNet, not from connect",
        )))
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.shutdown(how)?;
        if matches!(how, Shutdown::Write | Shutdown::Both) {
            self.counters.shut_down();
        }
        Ok(())
    }

    fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.inner.set_nodelay(nodelay)
    }

    fn nodelay(&self) -> io::Result<bool> {
        self.inner.nodelay()
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.inner.set_ttl(ttl)
    }

    fn ttl(&self) -> io::Result<u32> {
        self.inner.ttl()
    }
}

#[cfg(test)]
mod tests {
    use asupersync::io::{AsyncReadExt, AsyncWriteExt};
    use asupersync::net::tcp::VirtualTcpStream;
    use asupersync::time::sleep;
    use std::time::Duration;

    use super::*;
    use crate::driver::Lab;

    fn pair() -> (Counted<VirtualTcpStream>, Counted<VirtualTcpStream>) {
        let a: SocketAddr = "10.0.0.1:40000".parse().expect("addr");
        let b: SocketAddr = "192.0.2.1:80".parse().expect("addr");
        let (x, y) = VirtualTcpStream::pair(a, b);
        (
            Counted::new(x, Arc::default()),
            Counted::new(y, Arc::default()),
        )
    }

    #[test]
    fn counts_bytes_both_ways_and_records_close_times() {
        let run = Lab::new("counting").run(1, |cx| async move {
            let (mut a, mut b) = pair();
            let (ca, cb) = (Arc::clone(a.counters()), Arc::clone(b.counters()));
            a.write_all(b"hello").await.expect("write");
            let mut buf = [0_u8; 3];
            b.read_exact(&mut buf).await.expect("read");
            sleep(cx.now(), Duration::from_millis(5)).await;
            b.read_exact(&mut buf[..2]).await.expect("read");
            AsyncWriteExt::shutdown(&mut a).await.expect("shutdown");
            let mut rest = Vec::new();
            b.read_to_end(&mut rest).await.expect("eof");
            sleep(cx.now(), Duration::from_millis(5)).await;
            drop(b);
            (ca.snapshot(), cb.snapshot(), a)
        });
        let (a, b, a_stream) = run.output;
        assert_eq!((a.bytes_out, a.writes, a.bytes_in), (5, 1, 0));
        assert_eq!(a.sent, b"hello");
        assert_eq!(a.shutdown_at, Some(Time::from_nanos(5_000_000)));
        assert!(!a.dropped);
        assert_eq!((b.bytes_in, b.reads, b.bytes_out), (5, 2, 0));
        assert_eq!(b.received, b"hello");
        assert_eq!(b.first_byte_at, Some(Time::ZERO));
        assert_eq!(b.eof_at, Some(Time::from_nanos(5_000_000)));
        assert!(b.dropped);
        assert_eq!(b.dropped_at, Some(Time::from_nanos(10_000_000)));
        assert_eq!(b.closed_at(), b.dropped_at);
        // Dropped outside any task: recorded, with no time.
        let counters = Arc::clone(a_stream.counters());
        drop(a_stream);
        let a = counters.snapshot();
        assert!(a.dropped && a.dropped_at.is_none());
        assert_eq!(a.closed_at(), Some(Time::from_nanos(5_000_000)));
    }

    #[test]
    fn a_write_to_a_dropped_peer_records_the_error() {
        let run = Lab::new("counting error").run(1, |_cx| async move {
            let (mut a, b) = pair();
            drop(b);
            let result = a.write_all(b"x").await;
            (result.map_err(|e| e.kind()), a.counters().snapshot())
        });
        let (result, a) = run.output;
        assert_eq!(result, Err(io::ErrorKind::BrokenPipe));
        assert_eq!(a.error, Some(io::ErrorKind::BrokenPipe));
        assert_eq!(a.bytes_out, 0);
    }
}
