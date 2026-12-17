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
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::sync::Notify;

use super::Request;

/// How many request lines a [`ConnRecord`] keeps (the count goes on past it).
pub const MAX_TARGETS: usize = 64;

/// How many bytes of a request body a [`RecordedBody`] keeps.
pub const MAX_BODY_KEPT: usize = 64 * 1024;

/// A request body, as the testbed read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedBody {
    /// SHA-256 of the whole body.
    pub sha256: [u8; 32],
    /// Length of the whole body.
    pub len: u64,
    /// The first [`MAX_BODY_KEPT`] bytes.
    pub prefix: Vec<u8>,
}

impl RecordedBody {
    /// The record of `body`.
    #[must_use]
    pub fn of(body: &[u8]) -> Self {
        use sha2::Digest as _;
        Self {
            sha256: sha2::Sha256::digest(body).into(),
            len: body.len() as u64,
            prefix: body[..body.len().min(MAX_BODY_KEPT)].to_vec(),
        }
    }
}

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
    /// The heads of the first [`MAX_TARGETS`] requests, exactly as received
    /// (bn-2phr: a test reads what a header said at the origin).
    pub heads: Vec<Vec<u8>>,
    /// The body of each request in `targets`, by position: `None` for a
    /// request whose body was not read to its end (and for every HTTP/2
    /// request: not recorded).
    pub bodies: Vec<Option<RecordedBody>>,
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
    request_gates: Arc<Mutex<Vec<Arc<RequestGateState>>>>,
}

/// A one-shot test gate for the next request whose `METHOD target` starts
/// with a chosen prefix.
///
/// The server records and signals the matching request, then awaits
/// [`RequestGate::release`] before dispatching it. This lets process tests
/// establish an in-flight request without sleeping for an endpoint's fixed
/// response delay.
#[derive(Debug)]
pub struct RequestGate {
    state: Arc<RequestGateState>,
}

#[derive(Debug)]
struct RequestGateState {
    target_prefix: String,
    entered: Mutex<bool>,
    entered_cv: Condvar,
    release: Notify,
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
            heads: Vec::new(),
            bodies: Vec::new(),
            peer_closed: false,
            ended: false,
            alpn: None,
        }));
        conns.push(Arc::clone(&record));
        drop(conns);
        ConnHandle {
            record,
            request_gates: Arc::clone(&self.request_gates),
        }
    }

    /// Holds the next request whose recorded `METHOD target` starts with
    /// `target_prefix`. Only tests that need an explicit in-flight request
    /// should install a gate.
    #[must_use]
    pub fn hold_next_request(&self, target_prefix: impl Into<String>) -> RequestGate {
        let state = Arc::new(RequestGateState {
            target_prefix: target_prefix.into(),
            entered: Mutex::new(false),
            entered_cv: Condvar::new(),
            release: Notify::new(),
        });
        lock(&self.request_gates).push(Arc::clone(&state));
        RequestGate { state }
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
    request_gates: Arc<Mutex<Vec<Arc<RequestGateState>>>>,
}

impl ConnHandle {
    /// Records a request; its position in the record's lists when it is one
    /// of the first [`MAX_TARGETS`] (the one a later [`Self::body`] fills).
    pub(crate) async fn request(&self, req: &Request) -> Option<usize> {
        let target = format!("{} {}", req.method, req.target);
        let kept = {
            let mut r = lock(&self.record);
            r.requests += 1;
            if r.targets.len() < MAX_TARGETS {
                r.targets.push(target.clone());
                r.heads.push(req.raw.clone());
                r.bodies.push(None);
                Some(r.targets.len() - 1)
            } else {
                None
            }
        };

        let gate = {
            let mut gates = lock(&self.request_gates);
            gates
                .iter()
                .position(|gate| target.starts_with(&gate.target_prefix))
                .map(|at| gates.remove(at))
        };
        if let Some(gate) = gate {
            *lock(&gate.entered) = true;
            gate.entered_cv.notify_all();
            gate.release.notified().await;
        }
        kept
    }

    /// The body of the request kept at `at` (what [`Self::request`] returned;
    /// a request past the cap has no slot and records nothing).
    pub(crate) fn body(&self, at: Option<usize>, body: Option<RecordedBody>) {
        if let Some(at) = at
            && let Some(slot) = lock(&self.record).bodies.get_mut(at)
        {
            *slot = body;
        }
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

impl RequestGate {
    /// Waits for the matching request to reach the origin. `timeout` is only
    /// a hang guard; the gate itself is an event, not a timed delay.
    #[must_use]
    pub fn wait_entered(&self, timeout: Duration) -> bool {
        let entered = lock(&self.state.entered);
        let (entered, _) = self
            .state
            .entered_cv
            .wait_timeout_while(entered, timeout, |entered| !*entered)
            .unwrap_or_else(PoisonError::into_inner);
        *entered
    }

    /// Lets the held request proceed to endpoint dispatch.
    pub fn release(&self) {
        self.state.release.notify_one();
    }
}

impl Drop for RequestGate {
    fn drop(&mut self) {
        // A failed assertion must not strand the testbed's connection task.
        self.release();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_past_the_cap_leaves_the_kept_bodies_alone() {
        let recorder = Recorder::new();
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let conn = recorder.open(addr, addr, false);
        {
            let mut r = lock(&conn.record);
            for i in 0..MAX_TARGETS {
                r.targets.push(format!("GET /{i}"));
                r.heads.push(Vec::new());
                r.bodies
                    .push(Some(RecordedBody::of(&[u8::try_from(i).expect("small")])));
            }
        }
        // Request 65 was not kept: `request` gave it no slot.
        conn.body(None, Some(RecordedBody::of(b"sixty-fifth")));
        let kept = recorder.connections().remove(0);
        assert_eq!(kept.bodies.len(), MAX_TARGETS);
        assert_eq!(
            kept.bodies[MAX_TARGETS - 1],
            Some(RecordedBody::of(&[
                u8::try_from(MAX_TARGETS - 1).expect("small")
            ]))
        );
        // A kept request fills its own slot.
        conn.body(Some(3), Some(RecordedBody::of(b"three")));
        assert_eq!(
            recorder.connections().remove(0).bodies[3],
            Some(RecordedBody::of(b"three"))
        );
    }
}
