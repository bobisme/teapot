//! The connection handler, generic over the client stream type and the upstream dialer so
//! that spike 4 can run it unchanged over asupersync's virtual TCP in the lab runtime.
//!
//! Path: read `CONNECT host:port` -> reply 200 -> terminate TLS with a minted leaf ->
//! loop { read an HTTP/1.1 request (httparse, Content-Length bodies only) -> forward the
//! original bytes upstream over TLS -> read the response -> relay the original bytes }.

use std::future::{Future, poll_fn};
use std::io;
use std::net::IpAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::tls::{TlsAcceptor, TlsConnector, TlsStream};
use rustls::ServerConfig;

use crate::ca::{ConnResolver, Minter};
use crate::prefixed::Prefixed;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;
/// Bound on bytes a client may pipeline while we wait for upstream.
const MAX_PIPELINED: usize = 1024 * 1024;

/// How the handler reaches the upstream. Spike 4 swaps the TCP dialer for a virtual one.
pub trait Dialer: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn dial(&self, host: &str, port: u16)
    -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// Live counters. `*_open` go up on creation and down in `Drop`, so a leak shows as a
/// non-zero value once the load has stopped.
#[derive(Default)]
pub struct ProxyStats {
    pub clients_open: AtomicU64,
    pub clients_total: AtomicU64,
    pub upstreams_open: AtomicU64,
    pub upstreams_total: AtomicU64,
    pub tls_accepted: AtomicU64,
    pub requests: AtomicU64,
    pub client_gone_mid_upstream: AtomicU64,
    pub handler_cancelled: AtomicU64,
    pub errors: AtomicU64,
}

pub struct OpenGuard<'a>(&'a AtomicU64);

impl<'a> OpenGuard<'a> {
    fn new(open: &'a AtomicU64, total: &AtomicU64) -> Self {
        open.fetch_add(1, Ordering::Relaxed);
        total.fetch_add(1, Ordering::Relaxed);
        Self(open)
    }
}

impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// An upstream stream that decrements `upstreams_open` when dropped.
struct Counted<S> {
    inner: S,
    stats: Arc<ProxyStats>,
}

impl<S> Drop for Counted<S> {
    fn drop(&mut self) {
        self.stats.upstreams_open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub struct ProxyCtx<D: Dialer> {
    pub minter: Arc<Minter>,
    /// Cloned per connection so the resolver can carry the CONNECT authority.
    pub base_server_config: ServerConfig,
    pub connector: TlsConnector,
    pub dialer: D,
    pub stats: Arc<ProxyStats>,
    /// Answer for a plain `GET /__stats` sent to the proxy itself (spike instrumentation).
    pub admin: Option<Box<dyn Fn() -> String + Send + Sync>>,
}

/// Outcome of one client connection, for counting.
#[derive(Debug)]
pub enum Ended {
    Clean,
    ClientGoneMidUpstream,
    Admin,
}

pub async fn handle_client<C, D>(
    cx: &Cx,
    mut client: C,
    ctx: Arc<ProxyCtx<D>>,
) -> Result<Ended, BoxError>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    D: Dialer,
{
    let stats = &ctx.stats;
    let _client_guard = OpenGuard::new(&stats.clients_open, &stats.clients_total);

    // 1. The proxy request.
    let mut buf = Vec::with_capacity(4096);
    let head_len = match read_head(&mut client, &mut buf, is_complete_request).await? {
        Some(n) => n,
        None => return Ok(Ended::Clean),
    };
    let (method, target) = {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        req.parse(&buf[..head_len])?;
        (
            req.method.unwrap_or_default().to_string(),
            req.path.unwrap_or_default().to_string(),
        )
    };
    if method == "GET" && target == "/__stats" {
        let body = ctx.admin.as_ref().map(|f| f()).unwrap_or_default();
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(resp.as_bytes()).await?;
        client.flush().await?;
        return Ok(Ended::Admin);
    }
    if method != "CONNECT" {
        client
            .write_all(b"HTTP/1.1 501 Not Implemented\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .await?;
        return Ok(Ended::Clean);
    }
    let (host, port) = split_authority(&target).ok_or("bad CONNECT authority")?;
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    client.flush().await?;
    let leftover = buf.split_off(head_len);

    // 2. Terminate TLS with a minted leaf.
    let mut config = ctx.base_server_config.clone();
    config.cert_resolver = Arc::new(ConnResolver {
        minter: Arc::clone(&ctx.minter),
        fallback_name: host.clone(),
    });
    let acceptor = TlsAcceptor::new(config);
    let mut tls = acceptor.accept(Prefixed::new(leftover, client)).await?;
    stats.tls_accepted.fetch_add(1, Ordering::Relaxed);
    // Upstream name: the SNI the client sent, else the CONNECT host (IP targets).
    let upstream_name = tls
        .sni_hostname()
        .map(str::to_string)
        .unwrap_or_else(|| host.clone());

    // 3. Request/response loop with keep-alive.
    let mut upstream: Option<TlsStream<Counted<D::Stream>>> = None;
    let mut cbuf: Vec<u8> = Vec::with_capacity(8192);
    let mut ubuf: Vec<u8> = Vec::with_capacity(16 * 1024);
    loop {
        // Request boundary: a cancelled connection stops here at the latest.
        if cx.checkpoint().is_err() {
            stats.handler_cancelled.fetch_add(1, Ordering::Relaxed);
            return Err("cancelled".into());
        }
        let Some(req_head) = read_head(&mut tls, &mut cbuf, is_complete_request).await? else {
            break; // client closed between requests
        };
        let req = parse_request(&cbuf[..req_head])?;
        if req.chunked {
            tls.write_all(b"HTTP/1.1 501 Not Implemented\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await?;
            tls.flush().await?;
            break;
        }
        let req_total = req_head + req.content_length;
        fill_to(&mut tls, &mut cbuf, req_total).await?;
        stats.requests.fetch_add(1, Ordering::Relaxed);

        if upstream.is_none() {
            let tcp = ctx.dialer.dial(&upstream_name, port).await?;
            stats.upstreams_open.fetch_add(1, Ordering::Relaxed);
            stats.upstreams_total.fetch_add(1, Ordering::Relaxed);
            let counted = Counted {
                inner: tcp,
                stats: Arc::clone(stats),
            };
            upstream = Some(ctx.connector.connect(&upstream_name, counted).await?);
        }
        let up = upstream.as_mut().expect("just connected");
        // Forward the original bytes, untouched.
        up.write_all(&cbuf[..req_total]).await?;
        up.flush().await?;
        cbuf.drain(..req_total);

        // Wait for the response head while watching the client for EOF: if the client goes
        // away, return, which drops (closes) the upstream connection.
        ubuf.clear();
        let head = watch_client(
            &mut tls,
            &mut cbuf,
            read_head(up, &mut ubuf, is_complete_response),
        )
        .await;
        let resp_head = match head {
            Watched::Done(r) => match r? {
                Some(n) => n,
                None => return Err("upstream closed before response".into()),
            },
            Watched::ClientGone => {
                stats.client_gone_mid_upstream.fetch_add(1, Ordering::Relaxed);
                return Ok(Ended::ClientGoneMidUpstream);
            }
        };
        let resp = parse_response(&ubuf[..resp_head], req.is_head)?;
        let mut close = req.close || resp.close;
        match resp.body {
            Body::Length(n) => {
                fill_to(up, &mut ubuf, resp_head + n).await?;
                tls.write_all(&ubuf[..resp_head + n]).await?;
            }
            Body::UntilEof => {
                // Close-delimited: relay until upstream EOF, then close both.
                tls.write_all(&ubuf).await?;
                let mut chunk = vec![0u8; 16 * 1024];
                loop {
                    let n = up.read(&mut chunk).await?;
                    if n == 0 {
                        break;
                    }
                    tls.write_all(&chunk[..n]).await?;
                }
                close = true;
                upstream = None;
            }
            Body::Chunked => {
                // Spike 5: buffer the whole chunked body (framing parsed, bytes untouched) and
                // relay it, so a browser can load a real page. Not streaming; spike only.
                let end = chunked_end(up, &mut ubuf, resp_head).await?;
                tls.write_all(&ubuf[..end]).await?;
            }
        }
        tls.flush().await?;
        if close {
            break;
        }
    }
    Ok(Ended::Clean)
}

pub enum Watched<T> {
    Done(T),
    ClientGone,
}

/// Poll `fut` and, while it is pending, read the client: bytes are kept (pipelining),
/// EOF or an error means the client has gone.
async fn watch_client<C, F, T>(client: &mut C, pipelined: &mut Vec<u8>, fut: F) -> Watched<T>
where
    C: AsyncRead + Unpin,
    F: Future<Output = T>,
{
    let mut fut = pin!(fut);
    poll_fn(|task_cx| {
        if let Poll::Ready(v) = fut.as_mut().poll(task_cx) {
            return Poll::Ready(Watched::Done(v));
        }
        loop {
            if pipelined.len() >= MAX_PIPELINED {
                // Stop reading; backpressure the client until upstream answers.
                return Poll::Pending;
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut *client).poll_read(task_cx, &mut rb) {
                Poll::Ready(Ok(())) if rb.filled().is_empty() => {
                    return Poll::Ready(Watched::ClientGone);
                }
                Poll::Ready(Ok(())) => pipelined.extend_from_slice(rb.filled()),
                Poll::Ready(Err(_)) => return Poll::Ready(Watched::ClientGone),
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await
}

/// Read until `complete(buf)` returns the head length. `None` on clean EOF with no bytes.
async fn read_head<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut Vec<u8>,
    complete: fn(&[u8]) -> Result<Option<usize>, httparse::Error>,
) -> Result<Option<usize>, BoxError> {
    loop {
        if !buf.is_empty() {
            if let Some(n) = complete(buf)? {
                return Ok(Some(n));
            }
            if buf.len() > MAX_HEAD {
                return Err("head too large".into());
            }
        }
        let mut chunk = [0u8; 8192];
        let n = match s.read(&mut chunk).await {
            Ok(n) => n,
            // A TLS peer that closes the socket without close_notify between messages is
            // routine (browsers, oha); asupersync reports it as UnexpectedEof.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && buf.is_empty() => 0,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("EOF inside head".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn fill_to<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut Vec<u8>,
    want: usize,
) -> Result<(), BoxError> {
    let mut chunk = vec![0u8; 16 * 1024];
    while buf.len() < want {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err("EOF inside body".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

/// Reads a chunked body starting at `pos` in `buf` until its last chunk and trailers are in
/// the buffer, and returns the offset just past them.
async fn chunked_end<S: AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut Vec<u8>,
    mut pos: usize,
) -> Result<usize, BoxError> {
    async fn line_end<S: AsyncRead + Unpin>(
        s: &mut S,
        buf: &mut Vec<u8>,
        from: usize,
    ) -> Result<usize, BoxError> {
        loop {
            if let Some(i) = buf[from..].windows(2).position(|w| w == b"\r\n") {
                return Ok(from + i);
            }
            if buf.len() - from > MAX_HEAD {
                return Err("chunk line too long".into());
            }
            let want = buf.len() + 1;
            fill_to(s, buf, want).await?;
        }
    }
    loop {
        let e = line_end(s, buf, pos).await?;
        let line = std::str::from_utf8(&buf[pos..e])?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)?;
        pos = e + 2;
        if size == 0 {
            loop {
                let e = line_end(s, buf, pos).await?;
                let empty = e == pos;
                pos = e + 2;
                if empty {
                    return Ok(pos);
                }
            }
        }
        let want = pos + size + 2;
        fill_to(s, buf, want).await?;
        pos = want;
    }
}

fn is_complete_request(b: &[u8]) -> Result<Option<usize>, httparse::Error> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    match httparse::Request::new(&mut headers).parse(b)? {
        httparse::Status::Complete(n) => Ok(Some(n)),
        httparse::Status::Partial => Ok(None),
    }
}

fn is_complete_response(b: &[u8]) -> Result<Option<usize>, httparse::Error> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    match httparse::Response::new(&mut headers).parse(b)? {
        httparse::Status::Complete(n) => Ok(Some(n)),
        httparse::Status::Partial => Ok(None),
    }
}

struct ReqInfo {
    content_length: usize,
    chunked: bool,
    close: bool,
    is_head: bool,
}

enum Body {
    Length(usize),
    UntilEof,
    Chunked,
}

struct RespInfo {
    body: Body,
    close: bool,
}

fn header_flags(headers: &[httparse::Header<'_>]) -> Result<(Option<usize>, bool, bool), BoxError> {
    let mut cl = None;
    let mut chunked = false;
    let mut close = false;
    for h in headers {
        if h.name.eq_ignore_ascii_case("content-length") {
            let v: usize = std::str::from_utf8(h.value)?.trim().parse()?;
            if cl.is_some_and(|old| old != v) {
                return Err("conflicting content-length".into());
            }
            cl = Some(v);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = true;
        } else if h.name.eq_ignore_ascii_case("connection") {
            close |= std::str::from_utf8(h.value)
                .map(|v| v.to_ascii_lowercase().contains("close"))
                .unwrap_or(false);
        }
    }
    Ok((cl, chunked, close))
}

fn parse_request(b: &[u8]) -> Result<ReqInfo, BoxError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    req.parse(b)?;
    let (cl, chunked, close) = header_flags(req.headers)?;
    Ok(ReqInfo {
        content_length: cl.unwrap_or(0),
        chunked,
        close: close || req.version == Some(0),
        is_head: req.method == Some("HEAD"),
    })
}

fn parse_response(b: &[u8], is_head: bool) -> Result<RespInfo, BoxError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut resp = httparse::Response::new(&mut headers);
    resp.parse(b)?;
    let code = resp.code.unwrap_or(0);
    let (cl, chunked, close) = header_flags(resp.headers)?;
    let body = if is_head || code == 204 || code == 304 || (100..200).contains(&code) {
        Body::Length(0)
    } else if chunked {
        Body::Chunked
    } else if let Some(n) = cl {
        Body::Length(n)
    } else {
        Body::UntilEof
    };
    Ok(RespInfo {
        body,
        close: close || resp.version == Some(0),
    })
}

/// `host:port`, `[v6]:port`.
pub fn split_authority(a: &str) -> Option<(String, u16)> {
    if let Some(rest) = a.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((h.to_string(), p.parse().ok()?));
    }
    let (h, p) = a.rsplit_once(':')?;
    if h.is_empty() || h.parse::<IpAddr>().is_err() && h.contains(':') {
        return None;
    }
    Some((h.to_string(), p.parse().ok()?))
}
