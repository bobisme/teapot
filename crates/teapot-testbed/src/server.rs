//! Serve loop, generic over the listener and stream type; loopback only.
//!
//! One connection is one asupersync task that owns a [`Conn`]: a stream plus the
//! bytes read past the last request head. Every endpoint is an `async fn` over
//! `Conn<S>` with `S: AsyncRead + AsyncWrite + Unpin`, so the same code serves a
//! loopback `TcpStream`, a TLS stream over one, and (in the lab runtime) a
//! `VirtualTcpStream`. [`serve`] is the accept loop for any
//! [`TcpListenerApi`] listener, so a lab test hands it a `VirtualTcpListener`
//! and a process test gets the real thing through [`Testbed::start`].
//!
//! Requests are read at the byte level with `httparse`. The server is lenient on
//! purpose: it only reads what an endpoint needs, and endpoints write their
//! responses as raw bytes so that they can break the rules an HTTP library would
//! enforce.
//!
//! Every connection is recorded in a [`Recorder`] (bytes in and out on the wire,
//! requests, whether the peer closed), so a test can assert at the origin what
//! reached it, for example that a refused request reached no peer.

mod loopback;
mod record;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::tcp::traits::{TcpListenerApi, TcpStreamApi};
use asupersync::runtime::TaskHandle;
use asupersync::time::sleep;
use asupersync::tls::TlsAcceptor;

pub use loopback::{Listener, Options, StartError, Testbed};
pub use record::{
    ConnHandle, ConnRecord, Counted, MAX_BODY_KEPT, MAX_TARGETS, RecordedBody, Recorder,
    RequestGate,
};

use crate::routes;

/// A byte stream the endpoints can serve: a loopback `TcpStream`, a TLS stream
/// over one, or a lab `VirtualTcpStream`, each wrapped in [`Counted`].
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> Stream for T {}

/// Largest request head the server accepts.
pub const MAX_HEAD: usize = 64 * 1024;
/// Largest request body the server buffers (`/echo`, `/expect`).
pub const MAX_BODY: usize = 1024 * 1024;
const MAX_HEADERS: usize = 100;
const READ_CHUNK: usize = 8192;

/// The largest `ClientHello` handshake body the testbed fingerprint fixture
/// inspects. Normal browser hellos are much smaller; this is a containment
/// bound, not a protocol maximum.
const MAX_CLIENT_HELLO: usize = 64 * 1024;
/// TLS 1.3 permits records somewhat larger than the 16 KiB plaintext limit.
const MAX_TLS_RECORD: usize = (1 << 14) + 2048;
/// The most extension identifiers retained from a `ClientHello`.
const MAX_CLIENT_EXTENSIONS: usize = 128;

/// Normalized, identity-free facts from the first TLS `ClientHello` on a
/// connection. The raw hello is discarded as soon as these facts are known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientHelloFacts {
    /// Extension identifiers in wire order, with GREASE values removed, and
    /// the bounded ALPN list (protocol identifiers are not client identity).
    Parsed {
        /// Extension identifiers in wire order.
        extensions: Vec<u16>,
        /// ALPN protocols in offered order.
        alpn: Vec<Vec<u8>>,
    },
    /// The hello was malformed, fragmented beyond the bound, or never became
    /// complete. A fingerprint gate treats this fail-closed.
    Malformed,
}

impl ClientHelloFacts {
    /// Normalized extension identifiers, or `None` for a malformed hello.
    #[must_use]
    pub fn extensions(&self) -> Option<&[u16]> {
        match self {
            Self::Parsed { extensions, .. } => Some(extensions),
            Self::Malformed => None,
        }
    }

    /// Offered ALPN protocols, or `None` for a malformed hello.
    #[must_use]
    pub fn alpn(&self) -> Option<&[Vec<u8>]> {
        match self {
            Self::Parsed { alpn, .. } => Some(alpn),
            Self::Malformed => None,
        }
    }

    /// The facts the testbed takes from these first bytes a client sent on
    /// a connection (its TLS records), by the same bounded parser a served
    /// connection uses. `Malformed` when they hold no complete hello. For a
    /// test that feeds a captured hello to a fixture's verdict (bn-2jf84).
    #[must_use]
    pub fn from_wire(bytes: &[u8]) -> Self {
        let mut capture = HelloCapture::new(());
        capture.observe(bytes);
        capture.facts()
    }
}

/// Capture only enough pre-TLS bytes to normalize the first `ClientHello`.
/// Processing is incremental, bounded, and raw bytes are cleared immediately
/// after success or failure.
struct HelloCapture<S> {
    inner: S,
    wire: Vec<u8>,
    wire_at: usize,
    observed: usize,
    handshake: Vec<u8>,
    handshake_len: Option<usize>,
    facts: Option<ClientHelloFacts>,
}

impl<S> HelloCapture<S> {
    const fn new(inner: S) -> Self {
        Self {
            inner,
            wire: Vec::new(),
            wire_at: 0,
            observed: 0,
            handshake: Vec::new(),
            handshake_len: None,
            facts: None,
        }
    }

    fn facts(&self) -> ClientHelloFacts {
        self.facts.clone().unwrap_or(ClientHelloFacts::Malformed)
    }

    fn fail(&mut self) {
        self.facts = Some(ClientHelloFacts::Malformed);
        self.wire.clear();
        self.wire_at = 0;
        self.handshake.clear();
    }

    fn observe(&mut self, bytes: &[u8]) {
        if self.facts.is_some() {
            return;
        }
        if self.observed.saturating_add(bytes.len()) > MAX_CLIENT_HELLO + MAX_TLS_RECORD {
            self.fail();
            return;
        }
        self.observed += bytes.len();
        if self.wire_at == self.wire.len() {
            self.wire.clear();
            self.wire_at = 0;
        } else if self.wire_at >= READ_CHUNK {
            self.wire.drain(..self.wire_at);
            self.wire_at = 0;
        }
        self.wire.extend_from_slice(bytes);

        loop {
            let remaining = &self.wire[self.wire_at..];
            if remaining.len() < 5 {
                return;
            }
            let record_len = usize::from(u16::from_be_bytes([remaining[3], remaining[4]]));
            if remaining[0] != 22 || record_len > MAX_TLS_RECORD {
                self.fail();
                return;
            }
            if remaining.len() < 5 + record_len {
                return;
            }
            if self.handshake.len().saturating_add(record_len) > MAX_CLIENT_HELLO + 4 {
                self.fail();
                return;
            }
            self.handshake
                .extend_from_slice(&remaining[5..5 + record_len]);
            self.wire_at += 5 + record_len;

            if self.handshake_len.is_none() && self.handshake.len() >= 4 {
                if self.handshake[0] != 1 {
                    self.fail();
                    return;
                }
                let len = (usize::from(self.handshake[1]) << 16)
                    | (usize::from(self.handshake[2]) << 8)
                    | usize::from(self.handshake[3]);
                if len > MAX_CLIENT_HELLO {
                    self.fail();
                    return;
                }
                self.handshake_len = Some(len);
            }
            let Some(len) = self.handshake_len else {
                continue;
            };
            if self.handshake.len() < len + 4 {
                continue;
            }
            self.facts = Some(
                parse_client_hello(&self.handshake[4..4 + len])
                    .unwrap_or(ClientHelloFacts::Malformed),
            );
            self.wire.clear();
            self.wire_at = 0;
            self.handshake.clear();
            return;
        }
    }
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = bytes.split_at_checked(n)?;
    *bytes = tail;
    Some(head)
}

fn take_u8(bytes: &mut &[u8]) -> Option<usize> {
    Some(usize::from(*take(bytes, 1)?.first()?))
}

fn take_u16(bytes: &mut &[u8]) -> Option<usize> {
    let v: [u8; 2] = take(bytes, 2)?.try_into().ok()?;
    Some(usize::from(u16::from_be_bytes(v)))
}

pub(crate) const fn is_grease(v: u16) -> bool {
    let [hi, lo] = v.to_be_bytes();
    hi == lo && (lo & 0x0f) == 0x0a
}

fn parse_alpn(mut bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let list_len = take_u16(&mut bytes)?;
    if list_len != bytes.len() || list_len > 256 {
        return None;
    }
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let len = take_u8(&mut bytes)?;
        if len == 0 || len > 32 || out.len() >= 8 {
            return None;
        }
        out.push(take(&mut bytes, len)?.to_vec());
    }
    Some(out)
}

fn parse_client_hello(mut body: &[u8]) -> Option<ClientHelloFacts> {
    take(&mut body, 2 + 32)?; // legacy version and random
    let session = take_u8(&mut body)?;
    take(&mut body, session)?;
    let ciphers = take_u16(&mut body)?;
    if ciphers == 0 || ciphers % 2 != 0 {
        return None;
    }
    take(&mut body, ciphers)?;
    let compression = take_u8(&mut body)?;
    if compression == 0 {
        return None;
    }
    take(&mut body, compression)?;
    let extensions_len = take_u16(&mut body)?;
    if extensions_len != body.len() {
        return None;
    }

    let mut extensions = Vec::new();
    let mut alpn = Vec::new();
    while !body.is_empty() {
        let typ = u16::try_from(take_u16(&mut body)?).ok()?;
        let len = take_u16(&mut body)?;
        let value = take(&mut body, len)?;
        if typ == 16 {
            alpn = parse_alpn(value)?;
        }
        if !is_grease(typ) {
            if extensions.len() >= MAX_CLIENT_EXTENSIONS {
                return None;
            }
            extensions.push(typ);
        }
    }
    Some(ClientHelloFacts::Parsed { extensions, alpn })
}

impl<S: AsyncRead + Unpin> AsyncRead for HelloCapture<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut asupersync::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(&polled, Poll::Ready(Ok(()))) {
            this.observe(&buf.filled()[before..]);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HelloCapture<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Why a connection ended early.
#[derive(Debug, thiserror::Error)]
pub enum ConnError {
    /// The transport failed.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    /// The request head is larger than [`MAX_HEAD`].
    #[error("request head larger than {MAX_HEAD} bytes")]
    HeadTooLarge,
    /// The request head is not valid HTTP/1.
    #[error("malformed request head: {0}")]
    BadHead(httparse::Error),
    /// The request body is larger than [`MAX_BODY`].
    #[error("request body larger than {MAX_BODY} bytes")]
    BodyTooLarge,
    /// The request body framing is invalid.
    #[error("malformed request body: {0}")]
    BadBody(&'static str),
}

impl From<ConnError> for io::Error {
    fn from(e: ConnError) -> Self {
        match e {
            ConnError::Io(e) => e,
            other => Self::new(io::ErrorKind::InvalidData, other),
        }
    }
}

/// What to do with the connection after an endpoint has answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Read another request.
    KeepAlive,
    /// Close the connection.
    Close,
}

impl Next {
    /// [`Next::Close`] when the client asked for it, else [`Next::KeepAlive`].
    #[must_use]
    pub fn after(req: &Request) -> Self {
        if req.wants_close() {
            Self::Close
        } else {
            Self::KeepAlive
        }
    }
}

/// How the request body is framed, from its headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    None,
    Length(usize),
    Chunked,
}

/// A parsed request head. Header names and values keep their received spelling
/// and order; `raw` is the head exactly as it arrived.
#[derive(Clone, Debug)]
pub struct Request {
    /// Request method, as received.
    pub method: String,
    /// Request target, as received (path and query, or an absolute form).
    pub target: String,
    /// Path part of the target.
    pub path: String,
    /// Query part of the target, without the `?`.
    pub query: String,
    /// HTTP minor version (0 or 1).
    pub minor: u8,
    /// Headers in order.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The head's bytes as received, request line to the empty line included.
    pub raw: Vec<u8>,
}

impl Request {
    /// Parse a head from the start of `buf`: `Ok(None)` when more bytes are needed,
    /// otherwise the request and the number of bytes it used.
    ///
    /// # Errors
    /// [`ConnError::BadHead`] when the bytes are not an HTTP/1 request head.
    pub fn parse(buf: &[u8]) -> Result<Option<(Self, usize)>, ConnError> {
        let mut storage = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut req = httparse::Request::new(&mut storage);
        match req.parse(buf) {
            Ok(httparse::Status::Complete(n)) => {
                let target = req.path.unwrap_or("/").to_owned();
                let (path, query) = target.split_once('?').map_or_else(
                    || (target.clone(), String::new()),
                    |(p, q)| (p.to_owned(), q.to_owned()),
                );
                Ok(Some((
                    Self {
                        method: req.method.unwrap_or("GET").to_owned(),
                        target,
                        path,
                        query,
                        minor: req.version.unwrap_or(1),
                        headers: req
                            .headers
                            .iter()
                            .map(|h| (h.name.to_owned(), h.value.to_vec()))
                            .collect(),
                        raw: buf[..n].to_vec(),
                    },
                    n,
                )))
            }
            Ok(httparse::Status::Partial) => Ok(None),
            Err(e) => Err(ConnError::BadHead(e)),
        }
    }

    /// First value of header `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// Whether header `name` contains `token` as a comma-separated token.
    #[must_use]
    pub fn header_has_token(&self, name: &str, token: &str) -> bool {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .any(|(_, v)| {
                String::from_utf8_lossy(v)
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case(token))
            })
    }

    /// First query parameter `key`, undecoded.
    #[must_use]
    pub fn param(&self, key: &str) -> Option<&str> {
        self.query
            .split('&')
            .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
    }

    /// Query parameter `key` as a number, or `default` when absent or unparsable.
    #[must_use]
    pub fn param_u64(&self, key: &str, default: u64) -> u64 {
        self.param(key)
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// Query parameter `key` as a duration in milliseconds, at most `max_ms`.
    #[must_use]
    pub fn param_ms(&self, key: &str, default_ms: u64, max_ms: u64) -> Duration {
        Duration::from_millis(self.param_u64(key, default_ms).min(max_ms))
    }

    /// Whether this is a `HEAD` request.
    #[must_use]
    pub fn is_head(&self) -> bool {
        self.method == "HEAD"
    }

    /// Whether the client asked for the connection to close (or is HTTP/1.0 without
    /// keep-alive).
    #[must_use]
    pub fn wants_close(&self) -> bool {
        self.header_has_token("connection", "close")
            || (self.minor == 0 && !self.header_has_token("connection", "keep-alive"))
    }

    /// The body framing: chunked wins over `Content-Length` (RFC 9112 6.3).
    fn framing(&self) -> Result<BodyFraming, ConnError> {
        if self.header_has_token("transfer-encoding", "chunked") {
            return Ok(BodyFraming::Chunked);
        }
        self.header("content-length")
            .map_or(Ok(BodyFraming::None), |v| {
                std::str::from_utf8(v)
                    .ok()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|s| s.parse::<usize>().ok())
                    .map(BodyFraming::Length)
                    .ok_or(ConnError::BadBody("bad content-length"))
            })
    }
}

/// A connection: the stream, the task context and any bytes read past the last head.
pub struct Conn<S> {
    /// Task context, for timers and cancellation.
    pub cx: Cx,
    /// The stream.
    pub io: S,
    buf: Vec<u8>,
    client_hello: Option<ClientHelloFacts>,
    /// The current request's body has not been read yet.
    body_pending: bool,
    /// The current request's body, once it has been read.
    body_seen: Option<RecordedBody>,
}

impl<S: Stream> Conn<S> {
    /// Wrap `io`.
    pub const fn new(cx: Cx, io: S) -> Self {
        Self {
            cx,
            io,
            buf: Vec::new(),
            client_hello: None,
            body_pending: false,
            body_seen: None,
        }
    }

    const fn with_client_hello(cx: Cx, io: S, client_hello: ClientHelloFacts) -> Self {
        Self {
            cx,
            io,
            buf: Vec::new(),
            client_hello: Some(client_hello),
            body_pending: false,
            body_seen: None,
        }
    }

    /// Normalized facts from this TLS connection's `ClientHello`. Plain HTTP
    /// returns `None`; raw handshake bytes and identity fields are never kept.
    #[must_use]
    pub const fn client_hello(&self) -> Option<&ClientHelloFacts> {
        self.client_hello.as_ref()
    }

    /// Read the next request head. `Ok(None)` is a clean close between requests.
    ///
    /// # Errors
    /// Fails on transport errors, an oversized head or a malformed one.
    pub async fn read_request(&mut self) -> Result<Option<Request>, ConnError> {
        loop {
            if !self.buf.is_empty() {
                if let Some((req, n)) = Request::parse(&self.buf)? {
                    self.buf.drain(..n);
                    self.body_pending = true;
                    return Ok(Some(req));
                }
                if self.buf.len() > MAX_HEAD {
                    return Err(ConnError::HeadTooLarge);
                }
            }
            if self.fill().await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(io::Error::from(io::ErrorKind::UnexpectedEof).into())
                };
            }
        }
    }

    /// Read more bytes into the buffer; 0 means end of stream.
    async fn fill(&mut self) -> io::Result<usize> {
        let mut chunk = [0u8; READ_CHUNK];
        let n = match self.io.read(&mut chunk).await {
            Ok(n) => n,
            // A peer that closes a TLS session without close_notify.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(e),
        };
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    /// Read some bytes (buffered ones first). Empty means end of stream. Used after
    /// an upgrade, when the stream is no longer HTTP.
    ///
    /// # Errors
    /// Fails on transport errors.
    pub async fn read_some(&mut self) -> io::Result<Vec<u8>> {
        if self.buf.is_empty() {
            self.fill().await?;
        }
        Ok(std::mem::take(&mut self.buf))
    }

    /// Read and discard everything until the peer closes, the transport fails or
    /// the task is cancelled. Holds no more than one read buffer.
    pub async fn wait_for_close(&mut self) {
        self.buf.clear();
        let mut chunk = [0u8; READ_CHUNK];
        while let Ok(n) = self.io.read(&mut chunk).await {
            if n == 0 {
                return;
            }
        }
    }

    /// Write `bytes` and flush, so the peer can see them now.
    ///
    /// # Errors
    /// Fails on transport errors.
    pub async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.io.write_all(bytes).await?;
        self.io.flush().await
    }

    /// Wait `d` on the runtime's timer (virtual time under the lab runtime). A
    /// cancel request ends the wait early.
    pub async fn pause(&self, d: Duration) {
        if !d.is_zero() {
            sleep(self.cx.now(), d).await;
        }
    }

    /// Read the request body (`Content-Length` or chunked), after answering
    /// `Expect: 100-continue` when `send_continue` is set. At most [`MAX_BODY`] bytes.
    ///
    /// # Errors
    /// Fails on transport errors, a bad framing or a body over the limit.
    pub async fn read_body(
        &mut self,
        req: &Request,
        send_continue: bool,
    ) -> Result<Vec<u8>, ConnError> {
        if !self.body_pending {
            return Ok(Vec::new());
        }
        let body = self.read_body_bytes(req, send_continue).await?;
        self.body_seen = Some(RecordedBody::of(&body));
        Ok(body)
    }

    async fn read_body_bytes(
        &mut self,
        req: &Request,
        send_continue: bool,
    ) -> Result<Vec<u8>, ConnError> {
        if !self.body_pending {
            return Ok(Vec::new());
        }
        self.body_pending = false;
        let framing = req.framing()?;
        if matches!(framing, BodyFraming::None | BodyFraming::Length(0)) {
            return Ok(Vec::new());
        }
        if send_continue && req.header_has_token("expect", "100-continue") {
            self.send(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }
        match framing {
            BodyFraming::Length(n) if n > MAX_BODY => Err(ConnError::BodyTooLarge),
            BodyFraming::Length(n) => {
                while self.buf.len() < n {
                    if self.fill().await? == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                    }
                }
                Ok(self.buf.drain(..n).collect())
            }
            BodyFraming::None | BodyFraming::Chunked => self.read_chunked_body().await,
        }
    }

    /// Consume a body the endpoint did not read, so the next request head starts
    /// where it should. `Expect: 100-continue` is not answered: the client either
    /// waits and sends the body anyway, or gives up and closes.
    async fn skip_body(&mut self, req: &Request) -> Result<(), ConnError> {
        if self.body_pending {
            self.read_body(req, false).await?;
        }
        Ok(())
    }

    async fn read_chunked_body(&mut self) -> Result<Vec<u8>, ConnError> {
        let mut body = Vec::new();
        loop {
            let line = self.read_line().await?;
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_text, 16)
                .map_err(|_| ConnError::BadBody("bad chunk size"))?;
            if size == 0 {
                // Trailers, up to the empty line.
                while !self.read_line().await?.is_empty() {}
                return Ok(body);
            }
            if size > MAX_BODY.saturating_sub(body.len()) {
                return Err(ConnError::BodyTooLarge);
            }
            while self.buf.len() < size + 2 {
                if self.fill().await? == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }
            }
            body.extend(self.buf.drain(..size));
            if !self.buf.starts_with(b"\r\n") {
                return Err(ConnError::BadBody("chunk not followed by CRLF"));
            }
            self.buf.drain(..2);
        }
    }

    async fn read_line(&mut self) -> Result<String, ConnError> {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..i + 2).take(i).collect();
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            if self.buf.len() > MAX_HEAD {
                return Err(ConnError::HeadTooLarge);
            }
            if self.fill().await? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
        }
    }

    /// Answer with a complete `Content-Length` response; the body is left out for
    /// `HEAD`, and a `204` carries no `Content-Length`. Adds `Connection: close`
    /// (and returns [`Next::Close`]) when the client asked for it.
    ///
    /// # Errors
    /// Fails on transport errors.
    pub async fn respond(
        &mut self,
        req: &Request,
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> io::Result<Next> {
        use std::fmt::Write as _;
        let mut head = status_line(status);
        for (n, v) in headers {
            let _ = write!(head, "{n}: {v}\r\n");
        }
        if status != 204 {
            let _ = write!(head, "Content-Length: {}\r\n", body.len());
        }
        let next = Next::after(req);
        if next == Next::Close {
            head.push_str("Connection: close\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        if !req.is_head() && status != 204 && status != 304 {
            out.extend_from_slice(body);
        }
        self.send(&out).await?;
        Ok(next)
    }
}

/// `HTTP/1.1 <status> <reason>\r\n`.
#[must_use]
pub fn status_line(status: u16) -> String {
    let reason = match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        417 => "Expectation Failed",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    };
    format!("HTTP/1.1 {status} {reason}\r\n")
}

/// Serve one connection until the client closes it, an endpoint closes it, or the
/// task is cancelled. Each request head is counted in `record`. Never panics on
/// hostile input.
pub async fn serve_connection<S: Stream>(cx: Cx, io: S, record: &ConnHandle) {
    let mut conn = Conn::new(cx, io);
    serve_requests(&mut conn, record).await;
}

async fn serve_tls_connection<S: Stream>(
    cx: Cx,
    io: S,
    record: &ConnHandle,
    client_hello: ClientHelloFacts,
    http2: bool,
) {
    // ALPN selects the request framing before any bytes are interpreted. The
    // cleartext listener remains HTTP/1 only, so an h2c preface is still
    // rejected by the ordinary HTTP/1 parser.
    if http2 {
        h2::serve(cx, io, record, &client_hello).await;
        return;
    }
    let mut conn = Conn::with_client_hello(cx, io, client_hello);
    serve_requests(&mut conn, record).await;
}

async fn serve_requests<S: Stream>(conn: &mut Conn<S>, record: &ConnHandle) {
    loop {
        if conn.cx.is_cancel_requested() {
            return;
        }
        let req = match conn.read_request().await {
            Ok(Some(req)) => req,
            Err(ConnError::BadHead(_) | ConnError::HeadTooLarge) => {
                let _ = conn
                    .send(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
            Ok(None) | Err(_) => return,
        };
        let kept = record.request(&req).await;
        conn.body_seen = None;
        match routes::dispatch(conn, &req).await {
            Ok(Next::KeepAlive) => {
                if conn.skip_body(&req).await.is_err() {
                    return;
                }
                record.body(kept, conn.body_seen.take());
            }
            Ok(Next::Close) => {
                record.body(kept, conn.body_seen.take());
                // A FIN (and over TLS a close_notify), so a body delimited by the
                // close ends cleanly rather than with a reset or a truncation.
                let _ = conn.io.shutdown().await;
                return;
            }
            Err(_) => return,
        }
    }
}

/// Accept connections on `listener` and serve each in its own task, wrapping the
/// stream in TLS first when `tls` is set. Every accepted connection is recorded in
/// `recorder` before anything is read from it.
///
/// Runs until the listener fails (a closed `VirtualTcpListener`, for one) or the
/// task is cancelled. On cancellation the connection tasks are cancelled too; in
/// both cases they are joined before this returns, so no task outlives it.
pub async fn serve<L>(cx: Cx, listener: L, tls: Option<TlsAcceptor>, recorder: Recorder)
where
    L: TcpListenerApi,
    L::Stream: Sync + 'static,
{
    let local = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let mut tasks: Vec<TaskHandle<()>> = Vec::new();
    while let Ok((stream, peer)) = listener.accept().await {
        let _ = stream.set_nodelay(true);
        let handle = recorder.open(peer, local, tls.is_some());
        let io = Counted::new(stream, handle.clone());
        let tls = tls.clone();
        let spawned = cx.spawn(move |cx| async move {
            match tls {
                Some(acceptor) => {
                    if let Ok(stream) = acceptor.accept(HelloCapture::new(io)).await {
                        let client_hello = stream.get_ref().facts();
                        let alpn = stream.alpn_protocol();
                        let http2 = alpn == Some(b"h2".as_slice());
                        handle.alpn(alpn);
                        serve_tls_connection(cx, stream, &handle, client_hello, http2).await;
                    }
                }
                None => serve_connection(cx, io, &handle).await,
            }
            handle.end();
        });
        match spawned {
            Ok(task) => tasks.push(task),
            Err(_) => break,
        }
        tasks.retain(|t| !t.is_finished());
    }
    if cx.is_cancel_requested() {
        for task in &tasks {
            task.abort();
        }
    }
    for mut task in tasks {
        let _ = task.join(&cx).await;
    }
}

/// Why an address may not be bound.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BindError {
    /// The address is not a loopback address. The testbed never listens anywhere
    /// else (spike 1 once bound `[::]` by mistake; plan 14, bn-9tg).
    #[error("{0} is not a loopback address; the testbed binds loopback only")]
    NotLoopback(IpAddr),
}

/// Check that `ip` may be bound: a loopback address, never `0.0.0.0`, `::` or a
/// LAN address.
///
/// # Errors
/// [`BindError::NotLoopback`] for any other address.
pub const fn check_bind(ip: IpAddr) -> Result<IpAddr, BindError> {
    // bn-wzw: enforced runs put the testbed on a second interface inside a lab
    // namespace. If that needs a non-loopback bind, it is one named address that
    // bone passes in, never a wildcard, and it changes this check.
    if ip.is_loopback() {
        Ok(ip)
    } else {
        Err(BindError::NotLoopback(ip))
    }
}

/// The two loopback addresses, `127.0.0.1` then `::1`.
pub const LOOPBACKS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[derive(Debug)]
    struct SeedRandom {
        calls: AtomicUsize,
        seed: u16,
    }

    impl rustls::crypto::SecureRandom for SeedRandom {
        fn fill(&self, bytes: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
            let call = self.calls.fetch_add(1, Ordering::Relaxed);
            bytes.fill(0x42);
            if call == 1 && bytes.len() == 2 {
                bytes.copy_from_slice(&self.seed.to_be_bytes());
            }
            Ok(())
        }
    }

    fn rustls_hello(seed: u16, alpn: Vec<Vec<u8>>) -> ClientHelloFacts {
        let random = Box::leak(Box::new(SeedRandom {
            calls: AtomicUsize::new(0),
            seed,
        }));
        let mut provider = rustls::crypto::ring::default_provider();
        provider.secure_random = random;
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        config.alpn_protocols = alpn;
        let name = rustls_pki_types::ServerName::try_from("localhost".to_owned()).expect("name");
        let mut client = rustls::ClientConnection::new(Arc::new(config), name).expect("client");
        let mut wire = Vec::new();
        client.write_tls(&mut wire).expect("write hello");
        let mut capture = HelloCapture::new(());
        capture.observe(&wire);
        capture.facts()
    }

    fn hello(extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext = Vec::new();
        for (kind, value) in extensions {
            ext.extend_from_slice(&kind.to_be_bytes());
            ext.extend_from_slice(&u16::try_from(value.len()).expect("small").to_be_bytes());
            ext.extend_from_slice(value);
        }
        let mut body = vec![0x03, 0x03];
        body.extend([7; 32]);
        body.push(0); // session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]); // one null compression method
        body.extend_from_slice(&u16::try_from(ext.len()).expect("small").to_be_bytes());
        body.extend(ext);
        let len = body.len();
        let mut handshake = vec![
            1,
            u8::try_from((len >> 16) & 0xff).expect("byte"),
            u8::try_from((len >> 8) & 0xff).expect("byte"),
            u8::try_from(len & 0xff).expect("byte"),
        ];
        handshake.extend(body);
        handshake
    }

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![22, 0x03, 0x01];
        out.extend_from_slice(&u16::try_from(payload.len()).expect("small").to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn client_hello_capture_handles_fragmented_records_and_discards_raw_bytes() {
        let alpn = b"\x00\x0c\x02h2\x08http/1.1";
        let hello = hello(&[
            (0x0a0a, b""),
            (0, b"\0\0"),
            (16, alpn),
            (43, b"\x02\x03\x04"),
        ]);
        let cut = 17;
        let wire = [record(&hello[..cut]), record(&hello[cut..])].concat();
        let mut capture = HelloCapture::new(());
        for chunk in wire.chunks(3) {
            capture.observe(chunk);
        }
        assert_eq!(
            capture.facts(),
            ClientHelloFacts::Parsed {
                extensions: vec![0, 16, 43],
                alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            }
        );
        assert_eq!(capture.wire, Vec::<u8>::new());
        assert_eq!(capture.handshake, Vec::<u8>::new());
    }

    #[test]
    fn malformed_and_over_bound_client_hellos_fail_closed() {
        let mut bad = HelloCapture::new(());
        bad.observe(&record(&[2, 0, 0, 0]));
        assert_eq!(bad.facts(), ClientHelloFacts::Malformed);

        let mut over = HelloCapture::new(());
        let too_large = u16::try_from(MAX_TLS_RECORD + 1).expect("fits u16");
        over.observe(&[
            22,
            3,
            1,
            too_large.to_be_bytes()[0],
            too_large.to_be_bytes()[1],
        ]);
        assert_eq!(over.facts(), ClientHelloFacts::Malformed);

        let mut bad_alpn = HelloCapture::new(());
        let wire = record(&hello(&[(16, b"\x00\x04\x00bad")]));
        bad_alpn.observe(&wire);
        assert_eq!(bad_alpn.facts(), ClientHelloFacts::Malformed);
    }

    #[test]
    fn real_rustls_client_hello_is_normalized() {
        let facts = rustls_hello(4, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(facts.extensions().is_some_and(|extensions| {
            [0, 10, 13, 16, 43, 51]
                .into_iter()
                .all(|extension| extensions.contains(&extension))
        }));
        let extensions = facts.extensions().expect("parsed");
        let position = |kind| {
            extensions
                .iter()
                .position(|value| *value == kind)
                .expect("extension")
        };
        assert!(position(0) < position(16));
        assert!(position(16) < position(43));
        assert!(position(43) < position(51));
        assert_eq!(
            facts.alpn(),
            Some([b"h2".to_vec(), b"http/1.1".to_vec()].as_slice())
        );
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test input is valid")
    }

    #[test]
    fn status_line_names_409_and_429() {
        assert_eq!(status_line(409), "HTTP/1.1 409 Conflict\r\n");
        assert_eq!(status_line(429), "HTTP/1.1 429 Too Many Requests\r\n");
    }

    #[test]
    fn only_loopback_may_be_bound() {
        for bad in ["0.0.0.0", "::", "192.0.2.1", "10.0.0.1", "::ffff:192.0.2.1"] {
            assert_eq!(
                check_bind(ip(bad)),
                Err(BindError::NotLoopback(ip(bad))),
                "{bad}"
            );
        }
        for good in ["127.0.0.1", "::1", "127.5.5.5"] {
            assert_eq!(check_bind(ip(good)), Ok(ip(good)), "{good}");
        }
    }

    #[test]
    fn request_parsing_and_params() {
        let raw = b"POST /a/b?x=1&y=&z=3&w HTTP/1.1\r\nHost: h\r\nConnection: Keep-Alive, close\r\n\r\nrest";
        let (req, n) = Request::parse(raw)
            .expect("test input is valid")
            .expect("complete");
        assert_eq!(&raw[n..], b"rest");
        assert_eq!(req.raw, &raw[..n]);
        assert_eq!(req.path, "/a/b");
        assert_eq!(req.param("x"), Some("1"));
        assert_eq!(req.param("y"), Some(""));
        assert_eq!(req.param("w"), Some(""));
        assert_eq!(req.param_u64("z", 9), 3);
        assert_eq!(req.param_u64("none", 9), 9);
        assert!(req.wants_close());
        assert!(Request::parse(b"GET / HT").expect("partial").is_none());
        assert!(Request::parse(b"\x00\x01 bad\r\n\r\n").is_err());
    }

    #[test]
    fn body_framing() {
        let parse = |head: &[u8]| Request::parse(head).expect("valid").expect("complete").0;
        let req = parse(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n");
        assert_eq!(req.framing().expect("ok"), BodyFraming::Length(5));
        let req =
            parse(b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(req.framing().expect("ok"), BodyFraming::Chunked);
        let req = parse(b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n");
        assert!(req.framing().is_err());
        let req = parse(b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(req.framing().expect("ok"), BodyFraming::None);
    }
}

// M6 (notes/m6-layout.md): ownership in each module.
pub mod h2;
