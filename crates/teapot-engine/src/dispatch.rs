//! Connection dispatch.
//!
//! Every accepted connection becomes a [`Connection`] (the stream and its
//! [`ConnectionFacts`]) handed to a [`Handler`] with the engine's
//! collaborators in one [`ConnContext`]. Both are generic over the stream
//! type, so the lab hands in a `VirtualTcpStream` and production a
//! `TcpStream`, and the same code runs (plan 14). `listener::serve` runs each
//! call in the connection's own region.
//!
//! [`Dispatcher`] is the production handler. It reads the first bytes, within
//! the header timeout, and routes on them (plan 6.3 step 1):
//!
//! - a TLS record (`0x16`): a client speaking TLS to the proxy port without
//!   `CONNECT`. Regular proxy mode has nothing to do with it yet, so it is
//!   closed (transparent and reverse modes are later; bn-3cn handles TLS
//!   after `CONNECT`);
//! - anything else: HTTP/1.
//!
//! # The HTTP/1 stand-in
//!
//! Until the proxy loop lands (bn-2g9, `relay::http1`), HTTP/1 goes to a
//! stand-in that is just enough to exercise accept, limits, timeouts and
//! shutdown, and the two rules that make cancellation correct:
//!
//! - It reads request heads with `teapot_core::codec::head`, under the header
//!   timeout (first byte to last head byte) and, between requests, the idle
//!   keep-alive timeout, both on the `Cx` timer.
//! - It answers `501` from teapot itself, keeping the connection alive for
//!   the next request unless the client asked to close, the request has a
//!   body (the stand-in does not read bodies), or the head was unusable.
//! - A request in absolute form to an IP literal (`GET http://192.0.2.1:80/
//!   HTTP/1.1`) is forwarded: dialed through [`Dial`] (never a name), the head
//!   written as received, the response relayed until the upstream closes.
//!   While it waits for the upstream, head and every body read, it reads the
//!   client too ([`crate::stream::poll_client_gone`]): a client that leaves
//!   ends the task, which drops the upstream connection. No outside cancel is
//!   needed. No gate, pipeline, capture or framing: those are bn-2g9's.
//!
//! bn-2g9 replaces [`Dispatcher`]'s HTTP/1 arm with `relay::http1` and bn-3cn
//! adds `CONNECT`; both keep the client watch and the timeouts.
//!
//! Owner: bn-1kw.

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, PoisonError, RwLock};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use teapot_core::codec::event::Event;
use teapot_core::codec::head::{Feed, Head, HeadParser, MessageKind, TargetForm};
use teapot_core::codec::limits::Limits;
use teapot_core::flow::{ConnectionFacts, HttpVersion};
use teapot_store::budget::CaptureHandle;
use teapot_store::queue::Sender;

use crate::ca::resolver::Minter;
use crate::capture::bus::{BusConfig, EventBus};
use crate::clock::SharedClock;
use crate::obs::counters::Counters;
use crate::obs::mask;
use crate::stream::{
    ClientGone, ConnStream, Position, ReadVerdict, classify_read_error, poll_client_gone,
    read_some, write_all,
};
use crate::upstream::dial::{Dial, DialError};
use crate::upstream::resolve::Resolve;

/// The per-connection settings: timeouts and bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnSettings {
    /// From the first byte of a request head to its end; also the wait for
    /// the first byte of a new connection.
    pub header_timeout: Duration,
    /// Wait for the next request on a kept-alive connection.
    pub idle_timeout: Duration,
    /// Dial timeout and the longest silence of an upstream (the stand-in's;
    /// bn-2g9 adds the configured upstream timeouts).
    pub upstream_timeout: Duration,
    /// Bytes a client may send ahead while its request is being answered.
    pub max_pipelined: usize,
}

impl ConnSettings {
    /// Settings from the configured timeouts; the stand-in uses the idle
    /// timeout as its upstream timeout.
    #[must_use]
    pub const fn new(header_timeout: Duration, idle_timeout: Duration) -> Self {
        Self {
            header_timeout,
            idle_timeout,
            upstream_timeout: idle_timeout,
            max_pipelined: 64 * 1024,
        }
    }
}

/// The leaf minter connections use, swappable while they run.
///
/// `ca regenerate` puts a minter for the new root here (bn-1du), and every TLS
/// handshake after that mints under it. Read it once per handshake with
/// [`MinterSlot::get`] (a read lock and one `Arc` clone); a connection keeps
/// the minter it took for its whole handshake.
#[derive(Default)]
pub struct MinterSlot(RwLock<Option<Arc<Minter>>>);

impl MinterSlot {
    /// A slot holding `minter`.
    #[must_use]
    pub const fn new(minter: Arc<Minter>) -> Self {
        Self(RwLock::new(Some(minter)))
    }

    /// The current minter; `None` when the engine runs without a CA (lab
    /// tests that do not intercept).
    #[must_use]
    pub fn get(&self) -> Option<Arc<Minter>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Puts `minter` in; returns the one it replaces. Connections already
    /// in a handshake finish with the old one.
    pub fn replace(&self, minter: Arc<Minter>) -> Option<Arc<Minter>> {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(minter)
    }
}

impl std::fmt::Debug for MinterSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("MinterSlot")
            .field(&self.get().is_some())
            .finish()
    }
}

/// Everything a connection task works with, shared by all connections of a
/// listener.
///
/// Later bones add their collaborator here as a field: bn-32s the event bus,
/// bn-3e1 the gate, bn-3as the connector and pool (which use `resolver` and
/// `dialer`). Build it with [`ConnContext::new`] and set the optional parts
/// with struct update syntax (`ConnContext { capture, ..ConnContext::new(..) }`).
pub struct ConnContext<R, D> {
    /// The engine's clock (virtual in the lab).
    pub clock: SharedClock,
    /// Names to candidate addresses.
    pub resolver: Arc<R>,
    /// Checked addresses to streams.
    pub dialer: Arc<D>,
    /// The leaf minter for TLS interception (bn-3cn takes it per handshake).
    pub minter: Arc<MinterSlot>,
    /// Capture to the store: take a sender per flow with
    /// [`ConnContext::capture_sender`]. `None` in tests without a store.
    pub capture: Option<CaptureHandle>,
    /// Health counters (bn-1du).
    pub counters: Arc<Counters>,
    /// Live events for subscribers (bn-32s): each flow publishes through a
    /// `capture::FlowCapture` made with it. Counts drops in `counters`, so
    /// set both together.
    pub bus: EventBus,
    /// Timeouts and bounds.
    pub settings: ConnSettings,
}

impl<R, D> ConnContext<R, D> {
    /// A context with an empty minter slot, no capture and fresh counters.
    #[must_use]
    pub fn new(
        clock: SharedClock,
        resolver: Arc<R>,
        dialer: Arc<D>,
        settings: ConnSettings,
    ) -> Self {
        let counters = Counters::shared();
        Self {
            clock,
            resolver,
            dialer,
            minter: Arc::default(),
            capture: None,
            bus: EventBus::new(BusConfig::default(), Arc::clone(&counters)),
            counters,
            settings,
        }
    }

    /// A sender to the store writer for one new flow; take one per flow,
    /// never per connection. `None` (no store, or capture is off: budget
    /// reached, writer failed) means relay the flow uncaptured; a sender
    /// whose send fails (`Failed`) means the same for the rest of the flow.
    /// bn-3ad uses it.
    #[must_use]
    pub fn capture_sender(&self) -> Option<Sender> {
        self.capture.as_ref().and_then(CaptureHandle::sender)
    }
}

impl<R, D> std::fmt::Debug for ConnContext<R, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnContext")
            .field("settings", &self.settings)
            .field("minter", &self.minter)
            .field("capture", &self.capture.is_some())
            .finish_non_exhaustive()
    }
}

/// An accepted connection.
#[derive(Debug)]
pub struct Connection<S> {
    /// The client stream.
    pub stream: S,
    /// What is known about it: its [`teapot_core::flow::ConnectionId`],
    /// the client and listener addresses. Every flow read from it carries
    /// these.
    pub facts: ConnectionFacts,
}

/// How a connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// The client closed between requests, or the exchange finished.
    Clean,
    /// The client went away in the middle of an exchange.
    ClientGone,
    /// A timeout fired.
    Timeout(TimeoutKind),
    /// The connection's task was cancelled (shutdown): a read or write gave
    /// `Interrupted`, and the task stopped without retrying.
    Cancelled,
    /// An error ended it.
    Failed(Failure),
}

/// Which timeout fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutKind {
    /// A request head did not arrive in time.
    Header,
    /// A kept-alive connection sent no next request in time.
    Idle,
    /// The upstream did not connect or went silent.
    Upstream,
}

/// Why a connection failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Reading or writing the client failed.
    ClientIo(std::io::ErrorKind),
    /// The client broke off inside a request head.
    ClientInterrupted,
    /// The client sent something that is not usable (over a limit, TLS with
    /// no `CONNECT`, an unparsable start line).
    Unusable(&'static str),
    /// Dialing or talking to the upstream failed.
    Upstream(String),
}

/// A connection handler: what runs in a connection's region.
pub trait Handler: Send + Sync + 'static {
    /// Serves `conn` until it ends.
    fn handle<'a, S, R, D>(
        &'a self,
        cx: &'a Cx,
        conn: Connection<S>,
        ctx: &'a ConnContext<R, D>,
    ) -> impl Future<Output = Ended> + Send + 'a
    where
        S: ConnStream,
        R: Resolve + 'static,
        D: Dial;
}

/// The production handler: peek and route (see the module doc).
#[derive(Debug, Clone, Copy, Default)]
pub struct Dispatcher;

/// The first byte of a TLS handshake record.
const TLS_HANDSHAKE: u8 = 0x16;

impl Handler for Dispatcher {
    async fn handle<S, R, D>(&self, cx: &Cx, conn: Connection<S>, ctx: &ConnContext<R, D>) -> Ended
    where
        S: ConnStream,
        R: Resolve + 'static,
        D: Dial,
    {
        let Connection { mut stream, facts } = conn;
        let mut first = vec![0_u8; 4096];
        let n = match asupersync::time::timeout(
            cx.now(),
            ctx.settings.header_timeout,
            read_some(&mut stream, &mut first),
        )
        .await
        {
            Err(_) if cx.is_cancel_requested() => return Ended::Cancelled,
            Err(_) => return Ended::Timeout(TimeoutKind::Header),
            Ok(Ok(0)) => return Ended::Clean,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return read_ended(&e, Position::Boundary),
        };
        first.truncate(n);
        if first[0] == TLS_HANDSHAKE {
            tracing::debug!(connection = ?facts.id, "TLS without CONNECT; closed");
            return Ended::Failed(Failure::Unusable("tls-without-connect"));
        }
        standin_http1(cx, stream, first, ctx).await
    }
}

fn read_ended(e: &std::io::Error, at: Position) -> Ended {
    match classify_read_error(e, at) {
        ReadVerdict::Cancelled => Ended::Cancelled,
        ReadVerdict::CleanEnd => Ended::Clean,
        ReadVerdict::Interrupted => Ended::Failed(Failure::ClientInterrupted),
        ReadVerdict::Failed => Ended::Failed(Failure::ClientIo(e.kind())),
    }
}

fn write_ended(e: &std::io::Error) -> Ended {
    if crate::stream::is_cancelled(e) {
        Ended::Cancelled
    } else {
        Ended::ClientGone
    }
}

/// What reading a request head gave.
enum HeadRead {
    Head(Box<Head>),
    OverLimit,
    Ended(Ended),
}

/// Reads one request head. `pending` holds bytes already read (and, after a
/// head, the bytes read past it). Before the first byte the wait is `wait`
/// (`wait_kind` when it runs out); from the first byte the head must end
/// within the header timeout.
async fn read_head<S: ConnStream>(
    cx: &Cx,
    stream: &mut S,
    parser: &mut HeadParser,
    pending: &mut Vec<u8>,
    wait: (Duration, TimeoutKind),
    header_timeout: Duration,
) -> HeadRead {
    let idle_since = cx.now();
    let mut head_since = None;
    let mut chunk = vec![0_u8; 8192];
    loop {
        if !pending.is_empty() {
            if head_since.is_none() {
                head_since = Some(cx.now());
            }
            match parser.feed(pending) {
                Feed::NeedMore => pending.clear(),
                Feed::Done(done) => {
                    *pending = done.leftover;
                    return match done.event {
                        Event::Head(head) => HeadRead::Head(head),
                        _ => HeadRead::OverLimit,
                    };
                }
            }
        }
        let (since, limit, kind) = head_since.map_or((idle_since, wait.0, wait.1), |t| {
            (t, header_timeout, TimeoutKind::Header)
        });
        let elapsed = Duration::from_nanos(cx.now().duration_since(since));
        let Some(remaining) = limit.checked_sub(elapsed).filter(|d| !d.is_zero()) else {
            return HeadRead::Ended(Ended::Timeout(kind));
        };
        let at = if parser.is_idle() {
            Position::Boundary
        } else {
            Position::InsideMessage
        };
        match asupersync::time::timeout(cx.now(), remaining, read_some(stream, &mut chunk)).await {
            Err(_) if cx.is_cancel_requested() => return HeadRead::Ended(Ended::Cancelled),
            Err(_) => return HeadRead::Ended(Ended::Timeout(kind)),
            Ok(Ok(0)) if at == Position::Boundary => return HeadRead::Ended(Ended::Clean),
            Ok(Ok(0)) => return HeadRead::Ended(Ended::Failed(Failure::ClientInterrupted)),
            Ok(Ok(n)) => pending.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return HeadRead::Ended(read_ended(&e, at)),
        }
    }
}

/// The stand-in's own answer.
fn local_reply(status: &str, close: bool) -> Vec<u8> {
    let body = "teapot: this engine does not relay requests yet\n";
    let connection = if close { "connection: close\r\n" } else { "" };
    format!(
        "HTTP/1.1 {status}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n{connection}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The HTTP/1 stand-in (see the module doc).
pub(crate) async fn standin_http1<S, R, D>(
    cx: &Cx,
    mut stream: S,
    first: Vec<u8>,
    ctx: &ConnContext<R, D>,
) -> Ended
where
    S: ConnStream,
    R: Resolve,
    D: Dial,
{
    let settings = ctx.settings;
    let mut parser = HeadParser::new(MessageKind::Request, Limits::default());
    let mut pending = first;
    let mut wait = (settings.header_timeout, TimeoutKind::Header);
    loop {
        let head = match read_head(
            cx,
            &mut stream,
            &mut parser,
            &mut pending,
            wait,
            settings.header_timeout,
        )
        .await
        {
            HeadRead::Head(head) => head,
            HeadRead::OverLimit => {
                let _ = write_all(
                    &mut stream,
                    &local_reply("431 Request Header Fields Too Large", true),
                )
                .await;
                return Ended::Failed(Failure::Unusable("head-over-limit"));
            }
            HeadRead::Ended(Ended::Timeout(TimeoutKind::Header)) if !parser.is_idle() => {
                let _ = write_all(&mut stream, &local_reply("408 Request Timeout", true)).await;
                return Ended::Timeout(TimeoutKind::Header);
            }
            HeadRead::Ended(ended) => return ended,
        };
        wait = (settings.idle_timeout, TimeoutKind::Idle);
        let Some(line) = head.start.request_line() else {
            let _ = write_all(&mut stream, &local_reply("400 Bad Request", true)).await;
            return Ended::Failed(Failure::Unusable("bad-request-line"));
        };
        // bn-1du: what the plan allows per level (obs::mask), escaped.
        tracing::debug!(host = %mask::host(head.headers.get(b"host").unwrap_or_default()), "request");
        tracing::trace!(method = %mask::escaped(line.method.as_bytes()), path = %mask::path(line.target.as_bytes()), "request target");
        let has_body = head
            .headers
            .get(b"content-length")
            .is_some_and(|v| v.trim_ascii() != b"0")
            || head.headers.contains(b"transfer-encoding");
        let wants_close = line.version != HttpVersion::Http11
            || head
                .headers
                .get_all(b"connection")
                .any(|v| v.to_ascii_lowercase().windows(5).any(|w| w == b"close"));
        if !has_body
            && line.method.as_bytes() != b"CONNECT"
            && head.start.target_form() == Some(TargetForm::Absolute)
            && let Some(addr) = ip_literal_authority(line.target.as_bytes())
        {
            return forward(cx, &mut stream, &head.raw, addr, &mut pending, ctx).await;
        }
        let close = wants_close || has_body;
        if let Err(e) = write_all(&mut stream, &local_reply("501 Not Implemented", close)).await {
            return write_ended(&e);
        }
        if close {
            return Ended::Clean;
        }
    }
}

/// `http://<ip>[:port]/...` to a socket address; `None` for a name or any
/// other scheme. The stand-in never resolves.
fn ip_literal_authority(target: &[u8]) -> Option<SocketAddr> {
    let rest = target.strip_prefix(b"http://")?;
    let end = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = std::str::from_utf8(&rest[..end]).ok()?;
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Some(addr);
    }
    let host = authority
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(authority);
    host.parse().ok().map(|ip| SocketAddr::new(ip, 80))
}

/// What a watched wait gave.
enum Watched<T> {
    Done(T),
    Gone(ClientGone),
    TimedOut,
}

/// Waits for `fut` for at most `limit`, reading the client meanwhile.
async fn watched<S, F, T>(
    cx: &Cx,
    client: &mut S,
    pipelined: &mut Vec<u8>,
    max_pipelined: usize,
    limit: Duration,
    fut: F,
) -> Watched<T>
where
    S: ConnStream,
    F: Future<Output = T>,
{
    let mut fut = pin!(fut);
    let mut timer = pin!(asupersync::time::sleep(cx.now(), limit));
    poll_fn(|task| {
        if let Poll::Ready(v) = fut.as_mut().poll(task) {
            return Poll::Ready(Watched::Done(v));
        }
        if let Poll::Ready(gone) = poll_client_gone(client, task, pipelined, max_pipelined) {
            return Poll::Ready(Watched::Gone(gone));
        }
        timer.as_mut().poll(task).map(|()| Watched::TimedOut)
    })
    .await
}

const fn gone_ended(gone: ClientGone) -> Ended {
    match gone {
        ClientGone::Cancelled => Ended::Cancelled,
        ClientGone::Closed | ClientGone::Failed => Ended::ClientGone,
    }
}

/// The stand-in's forward: dial `addr`, write `head`, relay the response
/// until the upstream closes, watching the client throughout.
async fn forward<S, R, D>(
    cx: &Cx,
    client: &mut S,
    head: &[u8],
    addr: SocketAddr,
    pipelined: &mut Vec<u8>,
    ctx: &ConnContext<R, D>,
) -> Ended
where
    S: ConnStream,
    R: Resolve,
    D: Dial,
{
    let settings = ctx.settings;
    let limit = settings.upstream_timeout;
    let max = settings.max_pipelined;
    let dial = ctx.dialer.dial(cx, addr, limit);
    ctx.counters.dial_started();
    let mut upstream = match watched(cx, client, pipelined, max, limit, dial).await {
        Watched::Done(Ok(upstream)) => upstream,
        Watched::Done(Err(DialError::Cancelled { .. })) => return Ended::Cancelled,
        Watched::Done(Err(e)) => {
            ctx.counters.dial_failed();
            let _ = write_all(client, &local_reply("502 Bad Gateway", true)).await;
            return Ended::Failed(Failure::Upstream(e.to_string()));
        }
        Watched::Gone(gone) => return gone_ended(gone),
        Watched::TimedOut => return Ended::Timeout(TimeoutKind::Upstream),
    };
    match watched(
        cx,
        client,
        pipelined,
        max,
        limit,
        write_all(&mut upstream, head),
    )
    .await
    {
        Watched::Done(Ok(())) => {}
        Watched::Done(Err(e)) if crate::stream::is_cancelled(&e) => return Ended::Cancelled,
        Watched::Done(Err(e)) => return Ended::Failed(Failure::Upstream(e.to_string())),
        Watched::Gone(gone) => return gone_ended(gone),
        Watched::TimedOut => return Ended::Timeout(TimeoutKind::Upstream),
    }
    let mut chunk = vec![0_u8; 16 * 1024];
    loop {
        let read = read_some(&mut upstream, &mut chunk);
        let n = match watched(cx, client, pipelined, max, limit, read).await {
            Watched::Done(Ok(0)) => return Ended::Clean,
            Watched::Done(Ok(n)) => n,
            Watched::Done(Err(e)) if crate::stream::is_cancelled(&e) => return Ended::Cancelled,
            Watched::Done(Err(e)) => return Ended::Failed(Failure::Upstream(e.to_string())),
            // Returning drops `upstream`: the upstream connection closes.
            Watched::Gone(gone) => return gone_ended(gone),
            Watched::TimedOut => return Ended::Timeout(TimeoutKind::Upstream),
        };
        if let Err(e) = write_all(client, &chunk[..n]).await {
            return write_ended(&e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ip_literals_are_forwarded() {
        let sock = |s: &str| Some(s.parse::<SocketAddr>().expect("addr"));
        assert_eq!(
            ip_literal_authority(b"http://192.0.2.1:8080/x"),
            sock("192.0.2.1:8080")
        );
        assert_eq!(
            ip_literal_authority(b"http://192.0.2.1/x"),
            sock("192.0.2.1:80")
        );
        assert_eq!(ip_literal_authority(b"http://[::1]:81/"), sock("[::1]:81"));
        assert_eq!(ip_literal_authority(b"http://[::1]?q"), sock("[::1]:80"));
        assert_eq!(ip_literal_authority(b"http://example.test/"), None);
        assert_eq!(ip_literal_authority(b"https://192.0.2.1/"), None);
        assert_eq!(ip_literal_authority(b"/x"), None);
    }

    #[test]
    fn local_replies_have_the_right_length() {
        for close in [false, true] {
            let reply = String::from_utf8(local_reply("501 Not Implemented", close)).expect("utf8");
            let (head, body) = reply.split_once("\r\n\r\n").expect("head");
            assert!(head.contains(&format!("content-length: {}", body.len())));
            assert_eq!(head.contains("connection: close"), close);
        }
    }
}
