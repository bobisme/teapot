//! A stream wrapper that teapot has to write itself: asupersync 0.6.2's `VirtualTcpStream`
//! has no fault hooks (no reset, no short I/O, no byte counters), and the lab chaos
//! (`ChaosConfig::with_io_error_probability`) only acts on sources registered with the
//! `LabReactor`, which `VirtualTcpStream` never is.
//!
//! `Wire<S>` adds, per connection end:
//! - byte counters (`WireCtl::bytes_in` / `bytes_out`): what this end really received/sent;
//! - a reset flag: once set, every read and write fails with `ConnectionReset` and unread
//!   bytes are discarded (RST semantics, unlike a drop, which gives the peer a clean EOF);
//! - short reads and partial writes: each poll moves at most `1..=max` bytes, sizes drawn
//!   from a seeded SplitMix64, so the split points are arbitrary but reproducible.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default, Debug)]
pub struct WireCtl {
    pub reset: AtomicBool,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

impl WireCtl {
    pub fn bytes_in(&self) -> u64 {
        self.bytes_in.load(Ordering::Relaxed)
    }
    pub fn bytes_out(&self) -> u64 {
        self.bytes_out.load(Ordering::Relaxed)
    }
}

/// Deterministic split sizes.
#[derive(Clone, Debug)]
pub struct Chop {
    state: u64,
    max: usize,
}

impl Chop {
    pub fn new(seed: u64, max: usize) -> Self {
        Self {
            state: seed,
            max: max.max(1),
        }
    }
    fn next(&mut self) -> usize {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        1 + (z % self.max as u64) as usize
    }
}

pub struct Wire<S> {
    inner: S,
    ctl: Arc<WireCtl>,
    chop: Option<Chop>,
}

impl<S> Wire<S> {
    pub fn new(inner: S, ctl: Arc<WireCtl>, chop: Option<Chop>) -> Self {
        Self { inner, ctl, chop }
    }
    pub fn ctl(&self) -> &Arc<WireCtl> {
        &self.ctl
    }
}

fn reset_err() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "injected reset")
}

impl<S: AsyncRead + Unpin> AsyncRead for Wire<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.ctl.reset.load(Ordering::Relaxed) {
            return Poll::Ready(Err(reset_err()));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let limit = match this.chop.as_mut() {
            Some(c) => c.next().min(buf.remaining()),
            None => buf.remaining(),
        };
        let mut tmp = vec![0u8; limit];
        let mut rb = ReadBuf::new(&mut tmp);
        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                buf.put_slice(rb.filled());
                this.ctl.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Wire<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.ctl.reset.load(Ordering::Relaxed) {
            return Poll::Ready(Err(reset_err()));
        }
        let limit = match this.chop.as_mut() {
            Some(c) if !buf.is_empty() => c.next().min(buf.len()),
            _ => buf.len(),
        };
        match Pin::new(&mut this.inner).poll_write(cx, &buf[..limit]) {
            Poll::Ready(Ok(n)) => {
                this.ctl.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.ctl.reset.load(Ordering::Relaxed) {
            return Poll::Ready(Err(reset_err()));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
