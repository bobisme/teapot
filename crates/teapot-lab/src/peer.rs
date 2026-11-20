//! Test peers on the [`VirtualNet`]: origins and upstream proxies, each an
//! asupersync task per connection.
//!
//! A [`Peer`] is what runs for every connection the peer accepts:
//!
//! - [`Peer::handler`]: any async closure over the counted stream;
//! - [`Peer::script`]: a scripted byte exchange ([`Step`]: read so many
//!   bytes, read up to a delimiter, write, sleep in virtual time, shut down);
//! - [`Peer::http`]: a small HTTP/1 origin ([`HttpPeer`]) that parses each
//!   request in plaintext (after TLS when given a `TlsAcceptor`), records it
//!   ([`RequestRecord`]: method, target, `Host`, head and body bytes) on the
//!   connection, and answers with a fixed response;
//! - [`Peer::silent`]: accepts, reads until the other side closes, sends
//!   nothing.
//!
//! [`VirtualNet::start`] spawns one accept loop per registered peer and
//! returns [`Peers`]; [`Peers::stop`] closes every peer (new dials are then
//! refused) and waits for their connection tasks, so a scenario ends
//! quiescent. A connection task still waiting at `stop` is one whose other
//! end the test has not closed; the lab driver names it in its deadlock
//! report ("peer 192.0.2.10:80 conn 3").
//!
//! Owner: bn-2sl.

use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::runtime::TaskHandle;
use asupersync::time::sleep;
use asupersync::tls::TlsAcceptor;
use asupersync::types::Time;
use teapot_core::codec::event::Event;
use teapot_core::codec::head::{Feed, HeadParser, MessageKind};
use teapot_core::codec::limits::Limits;

use crate::driver::name_task;
use crate::vnet::{ConnId, NetListener, NetStream, VirtualNet};

/// Largest request body an [`HttpPeer`] reads; a longer one ends the
/// connection.
pub const MAX_BODY: u64 = 16 << 20;

type BoxedFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type HandlerFn = dyn Fn(Cx, PeerConn) -> BoxedFuture + Send + Sync;

/// What a peer does with each connection it accepts.
#[derive(Clone)]
pub struct Peer {
    what: &'static str,
    handler: Arc<HandlerFn>,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("kind", &self.what)
            .finish_non_exhaustive()
    }
}

impl Peer {
    /// Runs `handler` for every connection, as its own task.
    pub fn handler<F, Fut>(handler: F) -> Self
    where
        F: Fn(Cx, PeerConn) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self {
            what: "handler",
            handler: Arc::new(move |cx, conn| Box::pin(handler(cx, conn))),
        }
    }

    /// Plays `steps` on every connection, then closes it.
    pub fn script(steps: impl IntoIterator<Item = Step>) -> Self {
        let steps: Arc<[Step]> = steps.into_iter().collect();
        let mut peer = Self::handler(move |cx, conn| {
            let steps = Arc::clone(&steps);
            async move { play(&cx, conn.stream, &steps).await }
        });
        peer.what = "script";
        peer
    }

    /// An HTTP/1 origin (see [`HttpPeer`]).
    #[must_use]
    pub fn http(http: HttpPeer) -> Self {
        let http = Arc::new(http);
        let mut peer = Self::handler(move |cx, conn| {
            let http = Arc::clone(&http);
            async move { http.serve(&cx, conn).await }
        });
        peer.what = "http";
        peer
    }

    /// Accepts, reads until the other side closes, and sends nothing: a peer
    /// that has stopped answering.
    #[must_use]
    pub fn silent() -> Self {
        let mut peer = Self::script([Step::ReadToEnd]);
        peer.what = "silent";
        peer
    }
}

/// One accepted connection, as a peer handler gets it.
pub struct PeerConn {
    /// The connection's identity on the net.
    pub id: ConnId,
    /// The peer's end, counted.
    pub stream: NetStream,
    /// The opener's address.
    pub remote: SocketAddr,
    /// The peer's address.
    pub local: SocketAddr,
    net: VirtualNet,
}

impl fmt::Debug for PeerConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConn")
            .field("id", &self.id)
            .field("remote", &self.remote)
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl PeerConn {
    /// Records a request this peer parsed on the connection.
    pub fn record_request(&self, request: RequestRecord) {
        self.net.record_request(self.id, request);
    }

    /// Records the TLS server name the peer was asked for.
    pub fn record_sni(&self, sni: Option<String>) {
        self.net.record_sni(self.id, sni);
    }
}

/// One step of a scripted exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Read exactly this many bytes. End of stream first ends the script.
    Read(usize),
    /// Read until this delimiter has arrived (bytes after it stay for the
    /// next step). End of stream first ends the script.
    ReadUntil(Vec<u8>),
    /// Read until the other side closes.
    ReadToEnd,
    /// Write these bytes.
    Write(Vec<u8>),
    /// Wait this long in virtual time.
    Sleep(Duration),
    /// Shut down the write side (the other side reads end of stream).
    Shutdown,
}

impl Step {
    /// [`Step::ReadUntil`].
    pub fn read_until(delimiter: impl AsRef<[u8]>) -> Self {
        Self::ReadUntil(delimiter.as_ref().to_vec())
    }

    /// [`Step::Write`].
    pub fn write(bytes: impl AsRef<[u8]>) -> Self {
        Self::Write(bytes.as_ref().to_vec())
    }
}

/// Plays `steps` on `stream`; returns when they are done or the stream fails.
async fn play<S: AsyncRead + AsyncWrite + Unpin>(cx: &Cx, mut stream: S, steps: &[Step]) {
    let mut buffered = Vec::new();
    let mut chunk = vec![0_u8; 4096];
    for step in steps {
        let done = match step {
            Step::Read(n) => fill(&mut stream, &mut buffered, &mut chunk, |b| b.len() >= *n)
                .await
                .map(|()| drop(buffered.drain(..*n))),
            Step::ReadUntil(delimiter) => {
                let found = |b: &[u8]| find(b, delimiter);
                fill(&mut stream, &mut buffered, &mut chunk, |b| {
                    found(b).is_some()
                })
                .await
                .map(|()| {
                    if let Some(end) = found(&buffered) {
                        buffered.drain(..end);
                    }
                })
            }
            Step::ReadToEnd => {
                buffered.clear();
                drain(&mut stream, &mut chunk).await;
                Ok(())
            }
            Step::Write(bytes) => stream.write_all(bytes).await,
            Step::Sleep(d) => {
                sleep(cx.now(), *d).await;
                Ok(())
            }
            Step::Shutdown => stream.shutdown().await,
        };
        if done.is_err() {
            return;
        }
    }
}

/// The end of the first `delimiter` in `bytes`.
fn find(bytes: &[u8], delimiter: &[u8]) -> Option<usize> {
    if delimiter.is_empty() {
        return Some(0);
    }
    bytes
        .windows(delimiter.len())
        .position(|w| w == delimiter)
        .map(|at| at + delimiter.len())
}

/// Reads into `buffered` until `enough` says so; end of stream is an error.
async fn fill<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffered: &mut Vec<u8>,
    chunk: &mut [u8],
    enough: impl Fn(&[u8]) -> bool,
) -> io::Result<()> {
    while !enough(buffered) {
        let n = stream.read(chunk).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffered.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

/// Reads until end of stream or an error.
async fn drain<S: AsyncRead + Unpin>(stream: &mut S, chunk: &mut [u8]) {
    while let Ok(n) = stream.read(chunk).await {
        if n == 0 {
            break;
        }
    }
}

/// A request an HTTP peer parsed: what the peer saw, in plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRecord {
    /// The connection it came on.
    pub conn: ConnId,
    /// Its position on that connection, from 0.
    pub index: usize,
    /// Virtual time the head was complete.
    pub at: Time,
    /// The method, lossily as text.
    pub method: String,
    /// The request target, lossily as text.
    pub target: String,
    /// The `Host` header, if any (the first one).
    pub host: Option<String>,
    /// The head exactly as received.
    pub head: Vec<u8>,
    /// The body as received (`Content-Length` bodies only).
    pub body: Vec<u8>,
}

impl RequestRecord {
    /// Plaintext bytes of this request: head and body.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.head.len() + self.body.len()
    }
}

/// A small HTTP/1 origin for the virtual network.
///
/// For each request it reads the head (teapot-core's parser, default
/// limits) and a `Content-Length` body, records a [`RequestRecord`], waits
/// its think time, and writes its response. It keeps the connection open for
/// the next request until the client closes or sends `Connection: close`. A
/// chunked request body is not read: the request is recorded with an empty
/// body and the connection is closed after the response. An unusable head
/// ends the connection with no answer.
#[derive(Clone)]
pub struct HttpPeer {
    response: Vec<u8>,
    tls: Option<TlsAcceptor>,
    think: Duration,
}

impl fmt::Debug for HttpPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpPeer")
            .field("response_len", &self.response.len())
            .field("tls", &self.tls.is_some())
            .field("think", &self.think)
            .finish()
    }
}

impl Default for HttpPeer {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpPeer {
    /// Answers every request `200 OK` with the body `ok`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            response: b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec(),
            tls: None,
            think: Duration::ZERO,
        }
    }

    /// Answers every request with exactly these bytes.
    #[must_use]
    pub fn respond(mut self, response: impl AsRef<[u8]>) -> Self {
        self.response = response.as_ref().to_vec();
        self
    }

    /// Runs TLS first with `acceptor`; the server name asked for is recorded
    /// on the connection.
    #[must_use]
    pub fn tls(mut self, acceptor: TlsAcceptor) -> Self {
        self.tls = Some(acceptor);
        self
    }

    /// Waits this long in virtual time before each response.
    #[must_use]
    pub const fn think(mut self, think: Duration) -> Self {
        self.think = think;
        self
    }

    async fn serve(&self, cx: &Cx, conn: PeerConn) {
        let PeerConn {
            id, stream, net, ..
        } = conn;
        let record = |r: RequestRecord| net.record_request(id, r);
        match &self.tls {
            None => self.exchange(cx, id, stream, record).await,
            Some(acceptor) => {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                net.record_sni(id, tls.sni_hostname().map(str::to_owned));
                self.exchange(cx, id, tls, record).await;
            }
        }
    }

    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        cx: &Cx,
        id: ConnId,
        mut stream: S,
        record: impl Fn(RequestRecord),
    ) {
        let mut parser = HeadParser::new(MessageKind::Request, Limits::default());
        let mut pending = Vec::new();
        let mut chunk = vec![0_u8; 8192];
        for index in 0.. {
            let Some(head) = read_head(&mut stream, &mut parser, &mut pending, &mut chunk).await
            else {
                return;
            };
            let Some(line) = head.start.request_line() else {
                return;
            };
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            let header = |name: &[u8]| head.headers.get(name).map(<[u8]>::trim_ascii);
            let chunked = head.headers.contains(b"transfer-encoding");
            let length = header(b"content-length")
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(str::parse::<u64>);
            let length = match length {
                None => 0,
                Some(Ok(n)) if n <= MAX_BODY => n,
                Some(_) => return,
            };
            let Ok(length) = usize::try_from(length) else {
                return;
            };
            let body = if chunked {
                Vec::new()
            } else {
                if fill(&mut stream, &mut pending, &mut chunk, |b| b.len() >= length)
                    .await
                    .is_err()
                {
                    return;
                }
                pending.drain(..length).collect()
            };
            let close =
                chunked || header(b"connection").is_some_and(|v| v.eq_ignore_ascii_case(b"close"));
            record(RequestRecord {
                conn: id,
                index,
                at: cx.now(),
                method: text(line.method.as_bytes()),
                target: text(line.target.as_bytes()),
                host: header(b"host").map(text),
                head: head.raw.clone(),
                body,
            });
            if !self.think.is_zero() {
                sleep(cx.now(), self.think).await;
            }
            if stream.write_all(&self.response).await.is_err() || stream.flush().await.is_err() {
                return;
            }
            if close {
                let _ = stream.shutdown().await;
                return;
            }
        }
    }
}

/// Reads one request head; `None` on end of stream, an error, or a head
/// over the limits.
async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    parser: &mut HeadParser,
    pending: &mut Vec<u8>,
    chunk: &mut [u8],
) -> Option<Box<teapot_core::codec::head::Head>> {
    loop {
        if !pending.is_empty() {
            match parser.feed(pending) {
                Feed::NeedMore => pending.clear(),
                Feed::Done(done) => {
                    *pending = done.leftover;
                    return match done.event {
                        Event::Head(head) => Some(head),
                        _ => None,
                    };
                }
            }
        }
        match stream.read(chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
        }
    }
}

/// The running peers of a net: one accept loop task per peer.
#[derive(Debug)]
pub struct Peers {
    loops: Vec<(SocketAddr, TaskHandle<()>)>,
    listeners: Vec<Arc<NetListener>>,
}

impl VirtualNet {
    /// Starts every peer registered so far that is not running yet: one
    /// accept loop task each, spawned from `cx`, and one task per accepted
    /// connection. Connections already queued are served at once.
    ///
    /// # Errors
    ///
    /// The runtime's spawn error.
    pub fn start(&self, cx: &Cx) -> Result<Peers, asupersync::runtime::SpawnError> {
        let mut peers = Peers {
            loops: Vec::new(),
            listeners: Vec::new(),
        };
        for (addr, listener, peer) in self.take_unstarted() {
            let listener = Arc::new(NetListener::from_parts(listener, addr, self.clone()));
            let task_listener = Arc::clone(&listener);
            let net = self.clone();
            let handle = cx.spawn(move |cx| async move {
                name_task(&cx, format!("peer {addr} accept"));
                accept_loop(&cx, &task_listener, &peer, &net).await;
            })?;
            peers.loops.push((addr, handle));
            peers.listeners.push(listener);
        }
        Ok(peers)
    }
}

async fn accept_loop(cx: &Cx, listener: &NetListener, peer: &Peer, net: &VirtualNet) {
    let addr = listener.addr();
    let mut conns: Vec<TaskHandle<()>> = Vec::new();
    while let Ok((stream, remote, id)) = poll_fn(|task| listener.poll_accept_conn(task)).await {
        let Some(id) = id else {
            continue; // not opened through this net: dropped, the opener sees EOF
        };
        let conn = PeerConn {
            id,
            stream,
            remote,
            local: addr,
            net: net.clone(),
        };
        let handler = Arc::clone(&peer.handler);
        let spawned = cx.spawn(move |cx| async move {
            name_task(&cx, format!("peer {addr} {id}"));
            handler(cx, conn).await;
        });
        // A failed spawn drops the connection: the opener reads end of stream.
        if let Ok(handle) = spawned {
            conns.push(handle);
        }
    }
    for mut handle in conns {
        let _ = handle.join(cx).await;
    }
}

impl Peers {
    /// Closes every peer (accept fails, new dials are refused) and waits
    /// for its connection tasks to end.
    pub async fn stop(self, cx: &Cx) {
        for listener in &self.listeners {
            listener.close();
        }
        for (_, mut handle) in self.loops {
            let _ = handle.join(cx).await;
        }
    }

    /// The addresses of the running peers.
    #[must_use]
    pub fn addrs(&self) -> Vec<SocketAddr> {
        self.loops.iter().map(|(a, _)| *a).collect()
    }
}
