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
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::tcp::traits::{TcpListenerApi, TcpStreamApi};
use asupersync::runtime::TaskHandle;
use asupersync::time::sleep;
use asupersync::tls::TlsAcceptor;

pub use loopback::{Listener, Options, StartError, Testbed};
pub use record::{ConnHandle, ConnRecord, Counted, MAX_TARGETS, Recorder};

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
    /// The current request's body has not been read yet.
    body_pending: bool,
}

impl<S: Stream> Conn<S> {
    /// Wrap `io`.
    pub const fn new(cx: Cx, io: S) -> Self {
        Self {
            cx,
            io,
            buf: Vec::new(),
            body_pending: false,
        }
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
        record.request(&req);
        match routes::dispatch(&mut conn, &req).await {
            Ok(Next::KeepAlive) => {
                if conn.skip_body(&req).await.is_err() {
                    return;
                }
            }
            Ok(Next::Close) => {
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
                    if let Ok(stream) = acceptor.accept(io).await {
                        handle.alpn(stream.alpn_protocol());
                        serve_connection(cx, stream, &handle).await;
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
    use super::*;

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
