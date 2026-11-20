//! What the testbed received, per connection.
//!
//! A test asserts at the origin, not from the proxy's own report (plan 14, "Pass
//! gate"): a connection is recorded the moment it is accepted, before a byte is
//! read, and its stream is wrapped in [`Counted`] so the record holds the bytes
//! that crossed the wire in each direction (ciphertext on a TLS listener). The
//! request lines the server parsed and whether the peer closed its side are
//! recorded too.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Request;

/// How many request lines a [`ConnRecord`] keeps (the count goes on past it).
pub const MAX_TARGETS: usize = 64;

/// One accepted connection, as the testbed saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnRecord {
    /// Order of acceptance across all listeners of one [`Recorder`], from 0.
    pub id: u64,
    /// The client's address.
    pub peer: SocketAddr,
    /// The listener's address.
    pub local: SocketAddr,
    /// Accepted on a TLS listener.
    pub tls: bool,
    /// Bytes read from the peer, as on the wire.
    pub bytes_in: u64,
    /// Bytes written to the peer, as on the wire.
    pub bytes_out: u64,
    /// Request heads parsed.
    pub requests: u64,
    /// `METHOD target` of the first [`MAX_TARGETS`] requests.
    pub targets: Vec<String>,
    /// The peer closed its side: a read returned end of stream or a reset, or a
    /// write found the connection gone.
    pub peer_closed: bool,
    /// The connection task has finished.
    pub ended: bool,
    /// The ALPN protocol the TLS handshake settled on (`None` for plain
    /// HTTP, a failed handshake, or no ALPN).
    pub alpn: Option<String>,
}

/// Every connection the listeners sharing it accepted. Cloning shares the log.
#[derive(Clone, Debug, Default)]
pub struct Recorder {
    conns: Arc<Mutex<Vec<Arc<Mutex<ConnRecord>>>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Recorder {
    /// An empty log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a newly accepted connection and return the handle that updates it.
    #[must_use]
    pub fn open(&self, peer: SocketAddr, local: SocketAddr, tls: bool) -> ConnHandle {
        let mut conns = lock(&self.conns);
        let record = Arc::new(Mutex::new(ConnRecord {
            id: conns.len() as u64,
            peer,
            local,
            tls,
            bytes_in: 0,
            bytes_out: 0,
            requests: 0,
            targets: Vec::new(),
            peer_closed: false,
            ended: false,
            alpn: None,
        }));
        conns.push(Arc::clone(&record));
        drop(conns);
        ConnHandle { record }
    }

    /// A snapshot of every connection so far, in order of acceptance.
    #[must_use]
    pub fn connections(&self) -> Vec<ConnRecord> {
        lock(&self.conns).iter().map(|r| lock(r).clone()).collect()
    }

    /// Number of connections accepted so far.
    #[must_use]
    pub fn connection_count(&self) -> usize {
        lock(&self.conns).len()
    }

    /// Request heads parsed so far, over all connections.
    #[must_use]
    pub fn request_count(&self) -> u64 {
        lock(&self.conns).iter().map(|r| lock(r).requests).sum()
    }

    /// Bytes received so far, over all connections.
    #[must_use]
    pub fn bytes_in(&self) -> u64 {
        lock(&self.conns).iter().map(|r| lock(r).bytes_in).sum()
    }
}

/// Updates one [`ConnRecord`].
#[derive(Clone, Debug)]
pub struct ConnHandle {
    record: Arc<Mutex<ConnRecord>>,
}

impl ConnHandle {
    pub(crate) fn request(&self, req: &Request) {
        let target = format!("{} {}", req.method, req.target);
        let mut r = lock(&self.record);
        r.requests += 1;
        if r.targets.len() < MAX_TARGETS {
            r.targets.push(target);
        }
        drop(r);
    }

    pub(crate) fn alpn(&self, protocol: Option<&[u8]>) {
        lock(&self.record).alpn = protocol.map(|p| String::from_utf8_lossy(p).into_owned());
    }

    pub(crate) fn end(&self) {
        lock(&self.record).ended = true;
    }

    fn read(&self, n: usize, eof: bool) {
        let mut r = lock(&self.record);
        r.bytes_in += n as u64;
        r.peer_closed |= eof;
    }

    fn wrote(&self, n: usize) {
        lock(&self.record).bytes_out += n as u64;
    }
}

/// A stream wrapper that counts bytes into a [`ConnRecord`] and notes when the
/// peer closes.
#[derive(Debug)]
pub struct Counted<S> {
    inner: S,
    handle: ConnHandle,
}

impl<S> Counted<S> {
    /// Wrap `inner`; its traffic goes to `handle`'s record.
    pub const fn new(inner: S, handle: ConnHandle) -> Self {
        Self { inner, handle }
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
        let asked = buf.remaining() > 0;
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        match &polled {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len() - before;
                this.handle.read(n, asked && n == 0);
            }
            Poll::Ready(Err(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::BrokenPipe
                ) =>
            {
                this.handle.read(0, true);
            }
            _ => {}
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
            Poll::Ready(Ok(n)) => this.handle.wrote(*n),
            Poll::Ready(Err(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                ) =>
            {
                this.handle.read(0, true);
            }
            _ => {}
        }
        polled
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
