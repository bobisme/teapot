//! CONNECT handling: reply 200, peek again, TLS to interception, anything else to
//! a raw tunnel.
//!
//! A tunnel opens only from CONNECT or Upgrade, never from a parse error.
//!
//! # Entry point
//!
//! The HTTP/1 loop (bn-2g9) reads a request head; when it is a `CONNECT` it
//! hands the client stream, the request and the bytes it read past the head
//! (the codec's leftover) to [`serve`], and the connection is this module's
//! from then on. In order (plan 6.3 step 2, 9.5):
//!
//! 1. **The request.** The target must be authority-form `host:port` that
//!    `teapot_core::names` reads, the version HTTP/1.0 or 1.1, the head
//!    without framing anomalies, and no body (`Content-Length` other than 0,
//!    or any `Transfer-Encoding`): bytes after such a head could be body or
//!    tunnel, so it is refused with a `400` and no tunnel opens.
//! 2. **The gate**, before anything is answered: the request-level check
//!    (`Gate::check_request` over `extract_names` of the request) and, with a
//!    pass attached, the address check of every address the target resolves
//!    to (`Gate::check_address`); one allowed address is enough. A refusal is
//!    a `403` naming the rule; a name that does not resolve is a `502`. Both
//!    are recorded as an `error` flow, and no peer is dialled.
//! 3. **`200 Connection Established`**, with no header and no body. Then
//!    `crate::passthrough` (bn-1v0) is asked: a host in `ignore-hosts`, or
//!    one switched because its client pins (only with `proxy.auto-passthrough`
//!    on, and never while it is in scope or on a destination that lists
//!    names, bn-zir9), goes straight to step 6 with
//!    the leftover and no peek, tagged with the reason. For a switched host
//!    the `ClientHello` is read first: only the host's own server name (or
//!    none), out of scope, is relayed raw; any other hello goes to step 5
//!    with its bytes replayed, and one that cannot be read is refused
//!    (`crate::passthrough`, "A switch holds for its own server name only").
//! 4. **Peek.** The first bytes inside the tunnel (the leftover first, then
//!    reads within the header timeout) decide: a TLS handshake record
//!    (`0x16`) goes to interception; an HTTP request line (an upper-case
//!    method, a space, a target) goes to the HTTP/1 loop as `http`; anything
//!    else, or nothing within the header timeout (a protocol whose server
//!    speaks first), becomes a raw tunnel. Every byte read is replayed
//!    ([`Prefixed`]): the codec's leftover (an early `ClientHello`) and the
//!    peeked bytes reach the handshake, the loop or the tunnel unchanged.
//! 5. **Interception** (`tls::intercept`): a leaf minted for the client's
//!    server name, else the `CONNECT` host (a bare IP gets an IP SAN), ALPN
//!    `http/1.1`. Then the names are checked again with the server name in
//!    the connection facts (the `CONNECT` request's `Host` against the SNI is
//!    a `host-disagrees` conflict; on a pass destination that lists names the
//!    SNI must be listed): a refusal is a `403` to the first request inside
//!    the tunnel. The decrypted stream goes to the HTTP/1 loop
//!    ([`InnerHttp`]) with the facts marking it intercepted: scheme `https`,
//!    the `CONNECT` authority, and the negotiated version, cipher, SNI and
//!    ALPN as `client_tls`.
//! 6. **Raw tunnel** (`crate::tunnel`): the target is dialled through the
//!    connector's gate ([`TunnelDial`], a fresh connection, never pooled)
//!    and bytes are relayed both ways, recorded as a `passthrough` flow with
//!    the byte counts. The tunnel holds a gate lease for the address it
//!    connected to (bn-2iq, `gate::lease`): the window's end, a pass stop or
//!    a narrowing that removes the address, port or a name the tunnel
//!    carried (the `CONNECT` authority, the screened server name) closes it,
//!    and the flow ends `interrupted`, tagged with the reason.
//!
//! # Failed client handshakes
//!
//! Counted in the `tls.client_failures` health counter, noted per host
//! (`tls::client_failures`, read by bn-1v0), logged (kind at `info`, host at
//! `debug`) and recorded as an `error` flow for the `CONNECT` with the
//! destination `https://host:port`, the tag [`CLIENT_TLS_FAILED_TAG`] and a
//! message that says what to do ("the client rejected teapot's certificate
//! ...: install the CA with `teapot ca install`"), so a user sees that this
//! client does not trust the CA. Nothing is spawned and the task ends.
//!
//! # Without a CA
//!
//! The plan has no case for an engine without a CA: the engine creates or
//! loads one at start and refuses to start without it, so the minter slot is
//! empty only in lab tests that do not intercept. Then TLS inside a tunnel
//! is not intercepted: it is relayed as a raw tunnel through the gate, like
//! an ignored host (plan 6.3 step 3), tagged [`NO_CA_TAG`], and a warning is
//! logged. It is never closed silently and never answered with a leaf that
//! was not minted.
//!
//! # Closing
//!
//! A client that closes without `close_notify` between requests is a clean
//! end: the HTTP/1 loop reads `UnexpectedEof` at a message boundary, which
//! `stream::classify_read_error` treats as clean. A client that closes
//! inside the tunnel before sending anything ends the connection cleanly.
//!
//! # Seams
//!
//! - [`InnerHttp`] is the HTTP/1 loop's entry point, implemented by
//!   `relay::http1::Http1Loop` (bn-2g9), which also hands `CONNECT` heads
//!   here with the gate, connector and interception from `ConnContext`.
//! - [`ConnectEnv::capture`] is any `pipeline::capture::CaptureSource`: the
//!   store's `CaptureHandle` in production, `NoCapture` without a store.
//!
//! Owner: bn-3cn.

use std::fmt;
use std::future::{Future, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite};
use teapot_core::flow::{
    ConnectionFacts, Destination, FlowId, FlowState, HttpVersion, Provenance, Request, Scheme,
    TunnelSummary, WireBytes,
};
use teapot_core::names::canonical::{CanonicalName, NameError, WireHost, canonicalize_authority};
use teapot_core::names::extract::extract_names;
use teapot_store::record::{
    Annotation, AnnotationChange, FlowEnd, FlowStart, FlowUpdate, MessageHead, MessageKind, Record,
};

use crate::browser::own_traffic;
use crate::ca::mint::LeafName;
use crate::clearance::capture::ManualCapture;
use crate::clock::SharedClock;
use crate::dispatch::{ConnContext, Ended, Failure, TimeoutKind};
use crate::gate::{Gate, Permit, Refusal};
use crate::obs::counters::TlsSide;
use crate::obs::mask;
use crate::passthrough::Hold;
use crate::pipeline::capture::stall;
use crate::pipeline::capture::{CaptureSource, RecordSink};
use crate::prefixed::Prefixed;
use crate::relay::local_reply as relay_reply;
use crate::relay::loop_guard;
use crate::relay::streaming::{self, Finalize};
use crate::stream::{ConnStream, Position, ReadVerdict, classify_read_error, read_some, write_all};
use crate::tls::intercept::{FailureKind, HandshakeFailure, Interception};
use crate::tunnel::{self, TunnelEnd, TunnelReport};
use crate::upstream::connector::{ConnectError, Connector, Target, UpstreamStream};
use crate::upstream::dial::Dial;
use crate::upstream::egress::resolve_message;
use crate::upstream::resolve::Resolve;

/// The reply that opens a tunnel: nothing else, no header, no body.
pub const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// Tag on the flow of a `CONNECT` whose client broke off the TLS handshake.
pub const CLIENT_TLS_FAILED_TAG: &str = "client-tls-failed";

/// Tag on a raw tunnel (not TLS, not HTTP).
pub const RAW_TUNNEL_TAG: &str = "raw-tunnel";

/// Tag on a TLS tunnel relayed uninspected because the engine has no CA.
pub const NO_CA_TAG: &str = "not-intercepted-no-ca";

/// Refusal for an opaque tunnel on an armed browser-clearance listener.
///
/// The browser installs its private capture capability as an origin request
/// header. An opaque tunnel cannot consume that header at the proxy boundary,
/// so it must never reach a peer.
pub const CAPTURE_TUNNEL_REFUSED: &str = "browser-capture-needs-interception";

/// Longest wait for room in the store's queue before a flow is given up
/// (the store writer's default stall limit, `[writer] stall-secs`).
const CAPTURE_STALL_LIMIT: Duration = Duration::from_secs(30);

/// Longest method token the peek accepts as the start of an HTTP request.
const MAX_METHOD: usize = 20;

/// Bytes read per peek.
const PEEK_CHUNK: usize = 4096;

// ---- the target -------------------------------------------------------------

/// A `CONNECT` target: the canonical host, the port, and the bytes as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectTarget {
    /// The canonical host.
    pub host: WireHost,
    /// The port (never 0).
    pub port: u16,
    /// The target exactly as sent: `ConnectionFacts::connect_authority`.
    pub raw: WireBytes,
}

/// Why a `CONNECT` target is not usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    /// Authority-form needs a port.
    #[error("the CONNECT target has no port")]
    NoPort,
    /// The port is not a number from 1 to 65535.
    #[error("the CONNECT target's port is not a number from 1 to 65535")]
    BadPort,
    /// The host cannot be read.
    #[error("the CONNECT target's host cannot be read: {0}")]
    Host(#[from] NameError),
}

impl ConnectTarget {
    /// Reads an authority-form target (`host:port`, `[v6]:port`): hostile
    /// input.
    ///
    /// # Errors
    ///
    /// [`TargetError`].
    pub fn parse(raw: &[u8]) -> Result<Self, TargetError> {
        let port = port_of(raw)?;
        let host = canonicalize_authority(raw)?;
        Ok(Self {
            host,
            port,
            raw: WireBytes::from(raw),
        })
    }

    /// The name, when the host is not an IP literal.
    #[must_use]
    pub const fn name(&self) -> Option<&CanonicalName> {
        match &self.host {
            WireHost::Name(name) => Some(name),
            _ => None,
        }
    }

    /// The leaf name for a client that sends no SNI.
    #[must_use]
    pub fn leaf_name(&self) -> Option<LeafName> {
        LeafName::from_wire(self.host.clone()).ok()
    }

    /// Where requests inside the tunnel go, for `scheme`.
    #[must_use]
    pub fn destination(&self, scheme: Scheme) -> Destination {
        let host = match &self.host {
            WireHost::Name(name) => name.as_str().to_owned(),
            WireHost::Address(ip) => ip.to_string(),
            other => format!("{other:?}"),
        };
        Destination {
            scheme,
            host,
            port: self.port,
        }
    }

    /// The connector's target for a raw tunnel (plain TCP).
    #[must_use]
    pub fn tunnel_target(&self) -> Target {
        Target::new(Scheme::Http, self.host.clone(), self.port)
    }
}

impl fmt::Display for ConnectTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let WireHost::Address(ip @ IpAddr::V6(_)) = &self.host {
            return write!(f, "[{ip}]:{}", self.port);
        }
        let d = self.destination(Scheme::Http);
        write!(f, "{}:{}", d.host, d.port)
    }
}

/// The port of an authority-form target.
fn port_of(raw: &[u8]) -> Result<u16, TargetError> {
    let digits = if raw.first() == Some(&b'[') {
        let close = raw
            .iter()
            .position(|b| *b == b']')
            .ok_or(TargetError::NoPort)?;
        raw[close + 1..]
            .strip_prefix(b":")
            .ok_or(TargetError::NoPort)?
    } else {
        let colon = raw
            .iter()
            .rposition(|b| *b == b':')
            .ok_or(TargetError::NoPort)?;
        if raw[..colon].contains(&b':') {
            // A bare IPv6 literal: its last group is not a port.
            return Err(TargetError::NoPort);
        }
        &raw[colon + 1..]
    };
    if digits.is_empty() || digits.len() > 5 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(TargetError::BadPort);
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|d| d.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or(TargetError::BadPort)
}

// ---- the peek ---------------------------------------------------------------

/// What a tunnel carries, from its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inside {
    /// A TLS handshake record.
    Tls,
    /// An HTTP/1 request line.
    Http,
    /// Anything else.
    Other,
}

/// Decides from the first bytes; `None` while they do not decide yet.
#[must_use]
pub fn sniff(bytes: &[u8]) -> Option<Inside> {
    let first = *bytes.first()?;
    if first == 0x16 {
        return Some(Inside::Tls);
    }
    for (i, b) in bytes.iter().enumerate().take(MAX_METHOD + 1) {
        match b {
            b'A'..=b'Z' => {}
            b' ' if i > 0 => {
                return match bytes.get(i + 1) {
                    None => None,
                    Some(0x21..=0x7e) => Some(Inside::Http),
                    Some(_) => Some(Inside::Other),
                };
            }
            _ => return Some(Inside::Other),
        }
    }
    if bytes.len() > MAX_METHOD {
        Some(Inside::Other)
    } else {
        None
    }
}

// ---- the seams --------------------------------------------------------------

/// A connection inside a tunnel, as the HTTP/1 loop gets it.
#[derive(Debug, Clone)]
pub struct InnerConn {
    /// The client connection's facts with `connect_authority` set and, when
    /// intercepted, `client_tls`. Every flow read from the stream carries
    /// them; the pipeline takes the destination from them
    /// (`headers_phase::destination_of`).
    pub facts: ConnectionFacts,
    /// `https` when intercepted, `http` for plain HTTP in the tunnel.
    pub scheme: Scheme,
    /// The `CONNECT` target.
    pub target: ConnectTarget,
    /// The provenance the `CONNECT` was checked with.
    pub provenance: Provenance,
    /// bn-2nel: tags for every flow of the stream (the `tls_connect`
    /// hooks').
    pub tags: Vec<String>,
}

/// The HTTP/1 loop, entered with a stream that is already inside a tunnel
/// (decrypted, or plain). bn-2g9 implements it with `relay::http1`.
///
/// The loop owns the stream from here: it reads requests until the client
/// closes (an `UnexpectedEof` between requests is a clean end) and should
/// shut the stream down on a clean end, which sends `close_notify`.
pub trait InnerHttp: Send + Sync {
    /// Serves `stream` until it ends.
    fn serve_http1<'a, S, R, D>(
        &'a self,
        cx: &'a Cx,
        ctx: &'a ConnContext<R, D>,
        stream: S,
        conn: InnerConn,
    ) -> impl Future<Output = Ended> + Send + 'a
    where
        S: ConnStream,
        R: Resolve + 'static,
        D: Dial;
}

/// Opens the server side of a raw tunnel: a fresh connection to a target
/// the gate allowed for the `CONNECT`'s permit. The connector implements it.
pub trait TunnelDial: Send + Sync {
    /// The stream.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    /// Connects; returns the stream and the address connected to.
    fn open<'a>(
        &'a self,
        cx: &'a Cx,
        target: &'a Target,
        permit: &'a Permit,
    ) -> impl Future<Output = Result<(Self::Stream, SocketAddr), ConnectError>> + Send + 'a;
}

impl<R: Resolve, D: Dial> TunnelDial for Connector<R, D> {
    type Stream = UpstreamStream<D::Stream>;

    async fn open(
        &self,
        cx: &Cx,
        target: &Target,
        permit: &Permit,
    ) -> Result<(Self::Stream, SocketAddr), ConnectError> {
        let connected = self.connect_fresh_for(cx, target, permit).await?;
        let addr = connected.addr();
        Ok((connected.stream, addr))
    }
}

/// What [`serve`] works with besides the connection context.
pub struct ConnectEnv<'a, T, H, C> {
    /// The pass gate.
    pub gate: &'a Gate,
    /// Opens raw tunnels (the connector).
    pub tunnels: &'a T,
    /// Client-side TLS: base config, failure counts, handshake timeout.
    pub interception: &'a Interception,
    /// The HTTP/1 loop for what is inside the tunnel.
    pub inner: &'a H,
    /// Where flows of failed and tunnelled `CONNECT`s are recorded.
    pub capture: &'a C,
}

impl<T, H, C> fmt::Debug for ConnectEnv<'_, T, H, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectEnv")
            .field("interception", self.interception)
            .finish_non_exhaustive()
    }
}

/// A `CONNECT` as the HTTP/1 loop read it.
#[derive(Debug, Clone)]
pub struct ConnectRequest {
    /// The request (head only).
    pub request: Request,
    /// Bytes read past the head: the first bytes of the tunnel.
    pub leftover: Vec<u8>,
    /// The client connection's facts.
    pub facts: ConnectionFacts,
    /// Relayed (the main listener) or originated (a job's listener).
    pub provenance: Provenance,
}

/// Where a `CONNECT` went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// The request was not a usable `CONNECT`: `400`.
    BadRequest(&'static str),
    /// The gate refused: `403` with this code.
    Refused(&'static str),
    /// The target did not resolve, so it could not be checked: `502`.
    Unresolved,
    /// The client closed the tunnel before sending anything.
    Empty,
    /// TLS, intercepted; the HTTP/1 loop served it.
    Intercepted,
    /// TLS was intercepted, then the names with the server name were
    /// refused: `403` inside the tunnel, with this code.
    RefusedInside(&'static str),
    /// The client's TLS handshake failed.
    HandshakeFailed(FailureKind),
    /// Plain HTTP; the HTTP/1 loop served it.
    PlainHttp,
    /// A raw tunnel ran.
    Tunnel(TunnelReport),
    /// The raw tunnel's server could not be reached.
    TunnelFailed,
}

/// How a `CONNECT` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectOutcome {
    /// Where it went.
    pub route: Route,
    /// How the connection ended.
    pub ended: Ended,
}

const fn outcome(route: Route, ended: Ended) -> ConnectOutcome {
    ConnectOutcome { route, ended }
}

// ---- the flow of a CONNECT --------------------------------------------------

/// A capture wait of the gate's cut's own records (`pipeline::capture::
/// race`, the one capture wait): `None` when `give_up` came first.
async fn race<F: Future, G: Future<Output = ()>>(work: F, give_up: G) -> Option<F::Output> {
    crate::pipeline::capture::race(work, give_up).await.ok()
}

/// How a capture wait of a `CONNECT`'s flow ended (bn-23vf).
enum Waited<T> {
    Done(T),
    /// The wait's deadline.
    GaveUp,
    /// The browser's sandbox gate cut the gated task first.
    Cut,
}

/// bn-23vf: polls `work` for at most `wait`; with `watch_gate`, ends at
/// once when the browser's sandbox gate cuts the gated task (its refusal
/// mark set), as no I/O of this wait would. The one revocation-aware
/// capture wait (`pipeline::capture::race_cut_first` with
/// [`streaming::cut_give_up`]): the revocation is polled first, so a close
/// and room in the queue seen in the same poll are the cut, never a record
/// committed after the close.
async fn capture_wait<F: Future>(
    cx: &Cx,
    work: std::pin::Pin<&mut F>,
    wait: Duration,
    watch_gate: bool,
) -> Waited<F::Output> {
    use crate::pipeline::capture::{GiveUp, race, race_cut_first};
    let got = if watch_gate {
        race_cut_first(work, streaming::cut_give_up(cx, wait)).await
    } else {
        let deadline = asupersync::time::sleep(cx.now(), wait);
        race(work, streaming::deadline_give_up(deadline)).await
    };
    match got {
        Ok(out) => Waited::Done(out),
        Err(GiveUp::Cut) => Waited::Cut,
        Err(GiveUp::Lose | GiveUp::Skip) => Waited::GaveUp,
    }
}

/// The flow recorded for a `CONNECT` that did not become intercepted or
/// plain HTTP traffic: a refusal, a failed handshake, a raw tunnel.
///
/// bn-23vf: a wait for the store ends at once when the browser's sandbox
/// gate cuts the task; from then on the records before the flow's end skip
/// when they wait long, and the end gets the cut's own budget
/// ([`Finalize`]). A flow the cut finds not yet started is started with
/// its end, all or nothing ([`Deferred`]): never a start alone.
struct ConnectFlow<K> {
    sink: Option<K>,
    flow: Option<FlowId>,
    finalize: Option<Finalize>,
    deferred: Option<Box<Deferred>>,
    /// bn-23vf: the gate's cut was seen during a capture wait: its reason,
    /// with the cause of the generation that closed, read then. The flow's
    /// end is then the cut's ([`Self::end`]).
    cut_why: Option<String>,
}

/// bn-23vf: a flow the gate's cut found not yet started: its start, its
/// request and the tags given it since, queued with its end in one batch.
struct Deferred {
    start: FlowStart,
    request: Request,
    tags: Vec<String>,
}

impl<K: RecordSink> ConnectFlow<K> {
    async fn start(
        cx: &Cx,
        sink: Option<K>,
        request: &Request,
        facts: &ConnectionFacts,
        destination: Option<Destination>,
        provenance: Provenance,
    ) -> Self {
        Self::start_with(cx, sink, request, facts, destination, provenance, None).await
    }

    /// [`Self::start`], `finalize` the gate's cut that came first: then the
    /// flow starts with its end ([`Deferred`]).
    async fn start_with(
        cx: &Cx,
        sink: Option<K>,
        request: &Request,
        facts: &ConnectionFacts,
        destination: Option<Destination>,
        provenance: Provenance,
        finalize: Option<Finalize>,
    ) -> Self {
        let mut this = Self {
            sink: None,
            flow: None,
            finalize,
            deferred: None,
            cut_why: None,
        };
        let Some(sink) = sink else {
            return this;
        };
        let start = FlowStart {
            http_version: None,
            h2_stream: None,
            origin: teapot_core::flow::Origin::Proxy,
            provenance,
            parent: None,
            started_at: request.timing.start,
            destination,
            connection: Box::new(facts.clone()),
        };
        let started = if this.finalize.is_some() {
            Waited::Cut
        } else {
            let mut started = pin!(sink.start_flow(start.clone()));
            capture_wait(cx, started.as_mut(), CAPTURE_STALL_LIMIT, true).await
        };
        match started {
            Waited::Done(Ok(flow)) => {
                this.sink = Some(sink);
                this.flow = Some(flow);
                this.send(
                    cx,
                    Record::Head(Box::new(MessageHead::from_request(
                        flow,
                        MessageKind::Request,
                        request,
                    ))),
                )
                .await;
            }
            // The start was not queued: it goes with the flow's end.
            Waited::Cut => {
                this.cut(cx);
                this.sink = Some(sink);
                this.deferred = Some(Box::new(Deferred {
                    start,
                    request: request.clone(),
                    tags: Vec::new(),
                }));
            }
            Waited::Done(Err(_)) | Waited::GaveUp => {}
        }
        this
    }

    /// bn-23vf: the gate cut the task: the cut's budget, from the first
    /// time it is seen.
    fn cut(&mut self, cx: &Cx) -> Finalize {
        if self.cut_why.is_none() {
            let cause = crate::browser::gate::closed_cause();
            self.cut_why = Some(crate::browser::gate::cut_reason(cause.as_ref()));
        }
        *self
            .finalize
            .get_or_insert_with(|| Finalize::start(cx, CAPTURE_STALL_LIMIT))
    }

    /// A record before the flow's end.
    async fn send(&mut self, cx: &Cx, record: Record) {
        let Some(sink) = &self.sink else { return };
        let end = matches!(record, Record::FlowEnd(_));
        let got = {
            let mut send = pin!(stall::end_room(end, sink.send(record)));
            match self.finalize {
                Some(finalize) => {
                    let wait = finalize.evidence_wait(cx, CAPTURE_STALL_LIMIT);
                    capture_wait(cx, send.as_mut(), wait, false).await
                }
                None => capture_wait(cx, send.as_mut(), CAPTURE_STALL_LIMIT, true).await,
            }
        };
        match got {
            Waited::Done(Ok(())) => {}
            // bn-23vf: this record is skipped; capture stays on for the
            // flow's end.
            Waited::Cut => {
                self.cut(cx);
            }
            Waited::GaveUp if self.finalize.is_some() => {}
            // Capture stopped for this flow; the store's recovery marks it.
            Waited::Done(Err(_)) | Waited::GaveUp => self.sink = None,
        }
    }

    /// The gate's cut's last records (`last`, for the flow's ID), in one
    /// batch when the queue has room, else one after the other within the
    /// cut's budget, the flow's end first. A flow not yet started is
    /// started with them, all or nothing.
    async fn send_last(mut self, cx: &Cx, last: impl Fn(FlowId) -> Vec<Record> + Sync) {
        let finalize = self.cut(cx);
        if let Some(deferred) = self.deferred.take() {
            self.send_whole(cx, *deferred, &last).await;
            return;
        }
        let Some(flow) = self.flow else {
            return;
        };
        let mut records = last(flow);
        let Some(sink) = self.sink.take() else {
            return;
        };
        if !stall::held(records.len()) && sink.try_send_batch(&mut records) {
            return;
        }
        // The flow's end first: a tag that took the last room cannot leave
        // it unrecorded (a tag after the end is stored as any other).
        records.rotate_right(1);
        let mut give_up = pin!(asupersync::time::sleep(cx.now(), finalize.final_wait(cx)));
        for record in records {
            if !matches!(
                race(sink.send(record), give_up.as_mut()).await,
                Some(Ok(()))
            ) {
                return;
            }
        }
    }

    /// bn-23vf: a flow the cut found not yet started: its start, request,
    /// tags and `last` in one batch within the cut's budget; nothing when
    /// the batch does not get in. A sink that cannot batch a start gets
    /// them one after another, the flow's end right after its start.
    async fn send_whole(
        &mut self,
        cx: &Cx,
        deferred: Deferred,
        last: &(dyn Fn(FlowId) -> Vec<Record> + Sync),
    ) {
        let finalize = self.cut(cx);
        let Some(sink) = self.sink.take() else {
            return;
        };
        let Deferred {
            start,
            request,
            tags,
        } = deferred;
        // `head` false: the request head left out, for a store bound it
        // could never fit within (the flow's start names the target).
        let whole = |flow: FlowId, head: bool| {
            let mut records = Vec::new();
            if head {
                records.push(Record::Head(Box::new(MessageHead::from_request(
                    flow,
                    MessageKind::Request,
                    &request,
                ))));
            }
            records.extend(tags.iter().map(|tag| {
                Record::Annotate(Annotation {
                    flow,
                    change: AnnotationChange::AddTag(tag.clone()),
                })
            }));
            records.extend(last(flow));
            records
        };
        let mut give_up = pin!(asupersync::time::sleep(cx.now(), finalize.final_wait(cx)));
        let queued = poll_fn(|task| match sink.poll_start_with(&start, &whole, task) {
            Poll::Ready(queued) => Poll::Ready(Some(queued)),
            Poll::Pending => give_up.as_mut().poll(task).map(|()| None),
        })
        .await;
        if !matches!(queued, Some(None)) {
            return;
        }
        let Some(Ok(flow)) = race(sink.start_flow(start), give_up.as_mut()).await else {
            return;
        };
        let mut records = whole(flow, true);
        records.rotate_right(1);
        for record in records {
            if !matches!(
                race(sink.send(record), give_up.as_mut()).await,
                Some(Ok(()))
            ) {
                return;
            }
        }
    }

    async fn tag(&mut self, cx: &Cx, tag: &str) {
        if let Some(deferred) = &mut self.deferred {
            deferred.tags.push(tag.to_owned());
        } else if let Some(flow) = self.flow {
            let change = AnnotationChange::AddTag(tag.to_owned());
            self.send(cx, Record::Annotate(Annotation { flow, change }))
                .await;
        }
    }

    async fn update(&mut self, cx: &Cx, facts: &ConnectionFacts) {
        if let Some(flow) = self.flow {
            let update = FlowUpdate {
                connection: Some(Box::new(facts.clone())),
                ..FlowUpdate::new(flow)
            };
            self.send(cx, Record::FlowUpdate(Box::new(update))).await;
        }
    }

    /// bn-23vf: the browser's sandbox gate cut the `CONNECT`: its tag and
    /// the flow's end go together, with the cut's own budget (the gated
    /// task's drain gives it time, `browser::gate::finalizing`). `error`
    /// names the gate's cause, read when the cut was seen.
    async fn end_cut(
        mut self,
        cx: &Cx,
        clock: &SharedClock,
        state: FlowState,
        error: String,
        tunnel: Option<TunnelSummary>,
    ) {
        self.cut(cx);
        let ended_at = clock.now_utc();
        let last = |flow| {
            let tag = AnnotationChange::AddTag(crate::browser::gate::SANDBOX_UNVERIFIED.to_owned());
            vec![
                Record::Annotate(Annotation { flow, change: tag }),
                Record::FlowEnd(FlowEnd {
                    flow,
                    state,
                    ended_at,
                    error: Some(error.clone()),
                    tunnel,
                }),
            ]
        };
        self.send_last(cx, last).await;
    }

    /// The flow's end. bn-23vf: when the gate's cut was seen during one of
    /// its capture waits, the wait for the end's own room included, the end
    /// is the cut's instead ([`Self::end_cut`]), naming the ending it
    /// interrupted, and `true` comes back.
    async fn end(
        mut self,
        cx: &Cx,
        clock: &SharedClock,
        state: FlowState,
        error: Option<String>,
        tunnel: Option<TunnelSummary>,
    ) -> bool {
        // bn-23vf: a close since the last capture wait, checked again right
        // before the end commits: nothing ordinary is recorded after it.
        if self.cut_why.is_none()
            && (self.flow.is_some() || self.deferred.is_some())
            && gate_cut_seen()
        {
            self.cut(cx);
        }
        if self.cut_why.is_none() {
            if let Some(flow) = self.flow {
                let end = Record::FlowEnd(FlowEnd {
                    flow,
                    state,
                    ended_at: clock.now_utc(),
                    error: error.clone(),
                    tunnel,
                });
                // A cut while the end waits for room leaves it unqueued
                // (`send`): the cut's end below takes its place.
                self.send(cx, end).await;
            }
            if self.cut_why.is_none() {
                return false;
            }
        }
        if let Some(why) = self.cut_why.clone() {
            if let Some(deferred) = &mut self.deferred {
                deferred.tags.clear();
            }
            let up = tunnel.map_or(0, |t| t.client_to_server);
            let (state, error) = if up > 0 {
                (
                    FlowState::Interrupted,
                    format!(
                        "{why} after the tunnel took {up} bytes from the client; they may have reached the server"
                    ),
                )
            } else {
                let was = error.unwrap_or_else(|| state.to_string());
                (
                    FlowState::Error,
                    format!(
                        "{why} as the CONNECT was ending ({was}); no byte of the client's was sent"
                    ),
                )
            };
            self.end_cut(cx, clock, state, error, tunnel).await;
        }
        true
    }
}

/// bn-23vf: records a `CONNECT` the browser's sandbox gate cut before any
/// tunnel opened (admission, a resolve, an own-traffic check): its start,
/// request, tag and end (`error`: nothing reached a server) in one batch
/// within the cut's budget, or nothing. The client is not answered: its
/// connection's writes are the gate's too.
pub(crate) async fn record_cut<C: CaptureSource>(
    cx: &Cx,
    clock: &SharedClock,
    capture: &C,
    req: &ConnectRequest,
    destination: Option<Destination>,
    error: String,
) {
    record_cut_with(cx, clock, capture, req, &req.facts, destination, error).await;
}

/// [`record_cut`] with the connection's `facts` as they are now (the
/// client's TLS handshake done, say).
async fn record_cut_with<C: CaptureSource>(
    cx: &Cx,
    clock: &SharedClock,
    capture: &C,
    req: &ConnectRequest,
    facts: &ConnectionFacts,
    destination: Option<Destination>,
    error: String,
) {
    let finalize = Finalize::start(cx, CAPTURE_STALL_LIMIT);
    let flow = ConnectFlow::start_with(
        cx,
        capture.flow_sink(),
        &req.request,
        facts,
        destination,
        req.provenance,
        Some(finalize),
    )
    .await;
    flow.end_cut(cx, clock, FlowState::Error, error, None).await;
}

/// bn-23vf: the reason of a `CONNECT` the gate cut before its tunnel to
/// `target` opened. Reads the gate's cause: call it when the cut is seen,
/// before any await.
pub(crate) fn cut_before_tunnel(target: &ConnectTarget) -> String {
    let cause = crate::browser::gate::closed_cause();
    format!(
        "{} before the tunnel to {target} was opened; no byte of the client's was sent",
        crate::browser::gate::cut_reason(cause.as_ref())
    )
}

/// bn-23vf: a step after admission failed (the success reply's write, the
/// peek of the tunnel's first bytes, a `ClientHello` read, the client's TLS
/// handshake) while the browser's sandbox gate refused one of the task's
/// effects (`gate::take_refusal`, consumed here): the `CONNECT` is the
/// gate's cut, recorded as [`record_cut`] does, with the cause read now.
/// `None` for any other failure, which stays as it was.
pub(crate) async fn cut_if_refused<C: CaptureSource>(
    cx: &Cx,
    clock: &SharedClock,
    capture: &C,
    req: &ConnectRequest,
    target: &ConnectTarget,
) -> Option<ConnectOutcome> {
    if !gate_cut_seen() {
        return None;
    }
    let error = cut_before_tunnel(target);
    record_cut(cx, clock, capture, req, None, error).await;
    Some(cut_outcome())
}

/// bn-23vf: the reason of an intercepted `CONNECT` to `target` the gate cut
/// after the client's TLS handshake, before any request went on. Reads the
/// gate's cause: call it when the cut is seen, before any await.
fn cut_inside(target: &ConnectTarget) -> String {
    let cause = crate::browser::gate::closed_cause();
    format!(
        "{} after the client's TLS handshake for {target}; no byte of the client's was sent",
        crate::browser::gate::cut_reason(cause.as_ref())
    )
}

/// bn-23vf: the reason of a raw tunnel the gate cut. Reads the gate's
/// cause: call it when the cut is seen, before any await.
fn cut_tunnel(summary: &TunnelSummary) -> String {
    let cause = crate::browser::gate::closed_cause();
    let why = crate::browser::gate::cut_reason(cause.as_ref());
    match summary.client_to_server {
        0 => format!("{why} before the client sent a byte through the tunnel"),
        up => format!(
            "{why} after the tunnel took {up} bytes from the client; they may have reached the server"
        ),
    }
}

/// bn-23vf: how a `CONNECT` the gate cut before its tunnel opened ends.
pub(crate) const fn cut_outcome() -> ConnectOutcome {
    outcome(
        Route::Refused(crate::browser::gate::SANDBOX_UNVERIFIED),
        Ended::Failed(Failure::Unusable(crate::browser::gate::SANDBOX_UNVERIFIED)),
    )
}

/// How a `CONNECT` that ended before any tunnel traffic is recorded.
struct Ending<'a> {
    destination: Option<Destination>,
    tag: Option<&'a str>,
    /// A second tag: the pass-through notice (bn-1v0).
    notice: Option<&'a str>,
    state: FlowState,
    error: String,
}

/// Records a `CONNECT` that ended before any tunnel traffic: start, tag,
/// end.
///
/// bn-23vf: when the browser's sandbox gate cut the task first
/// ([`gate_cut_seen`]), the gate's cut is recorded instead, naming the
/// ending it interrupted, and `true` comes back: the connection's outcome
/// is then [`cut_outcome`].
async fn record_once<C: CaptureSource>(
    cx: &Cx,
    clock: &SharedClock,
    capture: &C,
    req: &ConnectRequest,
    ending: Ending<'_>,
) -> bool {
    if gate_cut_seen() {
        let error = cut_while_ending(&ending.error);
        record_cut_with(
            cx,
            clock,
            capture,
            req,
            &req.facts,
            ending.destination,
            error,
        )
        .await;
        return true;
    }
    let mut flow = ConnectFlow::start(
        cx,
        capture.flow_sink(),
        &req.request,
        &req.facts,
        ending.destination,
        req.provenance,
    )
    .await;
    for tag in [ending.tag, ending.notice].into_iter().flatten() {
        flow.tag(cx, tag).await;
    }
    flow.end(cx, clock, ending.state, Some(ending.error), None)
        .await
}

/// bn-23vf: whether the browser's sandbox gate cut the polling task: it
/// refused one of the task's effects (the mark is consumed), or its ticket
/// no longer allows a write (revoked, or a census that does not hold).
/// Checked before a refusal is recorded, so the gate's cut is recorded
/// instead. False outside a gated task.
pub(crate) fn gate_cut_seen() -> bool {
    let refused = crate::browser::gate::take_refusal();
    refused || !crate::browser::gate::write_allowed()
}

/// bn-23vf: the reason of a `CONNECT` the gate cut as it was ending for
/// `error` (a refusal, a failed handshake). Reads the gate's cause: call it
/// when the cut is seen, before any await.
pub(crate) fn cut_while_ending(error: &str) -> String {
    let cause = crate::browser::gate::closed_cause();
    format!(
        "{} as the CONNECT was ending ({error}); no byte of the client's was sent",
        crate::browser::gate::cut_reason(cause.as_ref())
    )
}

/// Records a target refusal before any outbound connection is attempted.
///
/// The SOCKS front end uses the same synthetic `CONNECT` flow shape as the
/// HTTP front end, so refusal summaries, provenance and pass evidence stay in
/// one format.
pub(crate) async fn record_target_refusal<C: CaptureSource>(
    cx: &Cx,
    clock: &SharedClock,
    capture: &C,
    req: &ConnectRequest,
    error: String,
) -> bool {
    record_once(cx, clock, capture, req, ending(FlowState::Error, error)).await
}

const fn ending<'a>(state: FlowState, error: String) -> Ending<'a> {
    Ending {
        destination: None,
        tag: None,
        notice: None,
        state,
        error,
    }
}

// ---- replies ------------------------------------------------------------------

/// A complete local reply that closes the connection.
#[must_use]
pub fn local_reply(status: u16, reason: &str, text: &str) -> Vec<u8> {
    let body = format!("{text}\n");
    format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/plain; charset=utf-8\r\n\
         cache-control: no-store\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn write_ended(e: &std::io::Error) -> Ended {
    if crate::stream::is_cancelled(e) {
        Ended::Cancelled
    } else {
        Ended::ClientGone
    }
}

fn read_ended(e: &std::io::Error) -> Ended {
    match classify_read_error(e, Position::Boundary) {
        ReadVerdict::Cancelled => Ended::Cancelled,
        ReadVerdict::CleanEnd => Ended::Clean,
        ReadVerdict::Interrupted => Ended::ClientGone,
        ReadVerdict::Failed => Ended::Failed(Failure::ClientIo(e.kind())),
    }
}

/// Writes `reply` and ends the connection as `ended` (or as the write
/// failure).
async fn reply_and_end<S: ConnStream>(stream: &mut S, reply: &[u8], ended: Ended) -> Ended {
    match write_all(stream, reply).await {
        Ok(()) => ended,
        Err(e) => write_ended(&e),
    }
}

// ---- the gate ---------------------------------------------------------------

/// What the gate allowed: the permit and the allowed addresses (none when
/// no pass is attached).
pub(crate) struct Admitted {
    pub(crate) permit: Permit,
    pub(crate) addrs: Vec<SocketAddr>,
}

/// Why the gate did not allow it.
pub(crate) enum Denied {
    Refused(Refusal),
    Unresolved(String),
    /// bn-23vf: the browser's sandbox gate cut the gated task while the
    /// target resolved (its refusal mark set).
    SandboxGate,
}

/// The request-level check, then (with a pass) the address check. Also
/// a job's listener's (bn-241n, `jobs::listener`).
pub(crate) async fn admit<R: Resolve, D: Dial>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    gate: &Gate,
    request: &Request,
    facts: &ConnectionFacts,
    target: &ConnectTarget,
    provenance: Provenance,
) -> Result<Admitted, Denied> {
    let permit = gate
        .check_request(&extract_names(request, facts), provenance)
        .map_err(Denied::Refused)?;
    if !gate.is_bound() {
        // With no pass every address is admitted (gate::decide), so there
        // is nothing to resolve for.
        return Ok(Admitted {
            permit,
            addrs: Vec::new(),
        });
    }
    let ips = match &target.host {
        WireHost::Address(ip) => vec![*ip],
        WireHost::Name(name) => {
            let lookup = ctx.resolver.resolve(cx, name.as_str());
            let lookup = asupersync::time::timeout(cx.now(), ctx.settings.upstream_timeout, lookup);
            // bn-23vf: no I/O of the gated task's ends the wait at a close
            // of the browser's sandbox gate.
            let Ok(looked_up) = crate::browser::gate::unless_revoked(lookup).await else {
                return Err(Denied::SandboxGate);
            };
            match looked_up {
                Ok(Ok(resolved)) => resolved.addrs,
                Ok(Err(e)) => return Err(Denied::Unresolved(resolve_message(&e))),
                Err(_) => {
                    return Err(Denied::Unresolved(format!(
                        "looking up {name} did not finish in time"
                    )));
                }
            }
        }
        _ => {
            return Err(Denied::Unresolved(
                "the target host is not a name".to_owned(),
            ));
        }
    };
    let addrs = check_addresses(gate, &permit, target, &ips)?;
    Ok(Admitted { permit, addrs })
}

/// The addresses of `ips` the gate allows for `permit`; the first refusal
/// when it allows none.
fn check_addresses(
    gate: &Gate,
    permit: &Permit,
    target: &ConnectTarget,
    ips: &[IpAddr],
) -> Result<Vec<SocketAddr>, Denied> {
    let mut allowed = Vec::new();
    let mut first_refusal = None;
    for ip in ips {
        let addr = SocketAddr::new(*ip, target.port);
        match gate.check_address(addr, Some(permit), target.name()) {
            Ok(_) => allowed.push(addr),
            Err(refusal) => {
                first_refusal.get_or_insert(refusal);
            }
        }
    }
    match (allowed.is_empty(), first_refusal) {
        (true, Some(refusal)) => Err(Denied::Refused(refusal)),
        _ => Ok(allowed),
    }
}

/// Refuses a literal target that is one of teapot's own listeners.
///
/// Named targets are resolved and checked again by the connector, whose loop
/// guard covers a name that resolves to a listener. Keeping this literal
/// check before either protocol's success reply matches HTTP `CONNECT`.
pub(crate) fn own_listener_refusal<R, D: Dial>(
    ctx: &ConnContext<R, D>,
    target: &ConnectTarget,
) -> Option<(&'static str, String)> {
    let WireHost::Address(ip) = &target.host else {
        return None;
    };
    let own = SocketAddr::new(*ip, target.port);
    ctx.listeners.contains(own).then(|| {
        (
            loop_guard::LOOP_DETECTED,
            format!(
                "{own} is teapot's own listener; a tunnel to it would loop; fix: {}",
                loop_guard::LOOP_FIX
            ),
        )
    })
}

/// The check again once the client's server name is known (module docs,
/// step 5).
fn recheck_names(
    gate: &Gate,
    req: &ConnectRequest,
    facts: &ConnectionFacts,
    target: &ConnectTarget,
    admitted: &Admitted,
) -> Result<Permit, Refusal> {
    let permit = gate.check_request(&extract_names(&req.request, facts), req.provenance)?;
    if admitted.addrs.is_empty() {
        return Ok(permit);
    }
    let ips: Vec<IpAddr> = admitted.addrs.iter().map(SocketAddr::ip).collect();
    match check_addresses(gate, &permit, target, &ips) {
        Err(Denied::Refused(refusal)) => Err(refusal),
        Ok(_) | Err(Denied::Unresolved(_) | Denied::SandboxGate) => Ok(permit),
    }
}

// ---- serve --------------------------------------------------------------------

/// Checks the request itself (module docs, step 1).
fn check_connect(request: &Request) -> Result<ConnectTarget, &'static str> {
    let line = request.line.as_ref().ok_or("no request line")?;
    if !line.method.as_bytes().eq_ignore_ascii_case(b"CONNECT") {
        return Err("not a CONNECT request");
    }
    if !matches!(line.version, HttpVersion::Http10 | HttpVersion::Http11) {
        return Err("the HTTP version is not 1.0 or 1.1");
    }
    if request.anomalies.iter().any(|a| a.kind.breaks_framing()) {
        return Err("the head's framing is ambiguous");
    }
    let has_body = request
        .headers
        .get_all(b"content-length")
        .any(|v| v.trim_ascii() != b"0")
        || request.headers.contains(b"transfer-encoding");
    if has_body {
        return Err("a CONNECT request with a body");
    }
    ConnectTarget::parse(line.target.as_bytes()).map_err(|e| match e {
        TargetError::NoPort => "the CONNECT target has no port",
        TargetError::BadPort => "the CONNECT target's port is not valid",
        TargetError::Host(_) => "the CONNECT target's host cannot be read",
    })
}

/// Steps 1 and 2 (module docs): the request and the gate, answered before
/// the `200`. `Err` is the connection's outcome after a refusal reply.
#[allow(
    clippy::too_many_lines,
    reason = "each refusal before the 200 is answered, recorded and checked for the gate's cut in order"
)]
async fn admit_connect<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    stream: &mut S,
    req: &ConnectRequest,
) -> Result<(ConnectTarget, Admitted), ConnectOutcome>
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: Sync,
    H: Sync,
    C: CaptureSource,
{
    let target = match check_connect(&req.request) {
        Ok(target) => target,
        Err(why) => {
            tracing::debug!(connection = ?req.facts.id, reason = why, "CONNECT refused as unusable");
            let reply = local_reply(400, "Bad Request", &format!("teapot: {why}"));
            let ended = reply_and_end(stream, &reply, Ended::Failed(Failure::Unusable(why))).await;
            let error = format!("unusable CONNECT request: {why}");
            if record_once(
                cx,
                &ctx.clock,
                env.capture,
                req,
                ending(FlowState::Malformed, error),
            )
            .await
            {
                return Err(cut_outcome());
            }
            return Err(outcome(Route::BadRequest(why), ended));
        }
    };
    tracing::debug!(connection = ?req.facts.id, target = %mask::host(target.raw.as_bytes()), "CONNECT");

    // bn-241n: on a job's listener the job decides the target before the
    // `200`, any dial or the client's TLS (`jobs::listener`).
    if let Some(job) = &ctx.job {
        return job
            .decide_connect(cx, ctx, env.gate, stream, req, target)
            .await;
    }

    // bn-1jg: a tunnel to teapot's own listener would loop; refused like a
    // request to it (`relay::loop_guard`), before anything is answered. A
    // name that resolves to it is caught by the connector when dialled.
    if let Some((code, message)) = own_listener_refusal(ctx, &target) {
        let line = format!("refused ({code}); {message}");
        let reply = relay_reply::to_bytes(&relay_reply::refused(code, &message));
        let ended = reply_and_end(stream, &reply, Ended::Clean).await;
        if record_once(
            cx,
            &ctx.clock,
            env.capture,
            req,
            ending(FlowState::Error, line),
        )
        .await
        {
            return Err(cut_outcome());
        }
        return Err(outcome(Route::Refused(code), ended));
    }

    // bn-2bfz: on a `teapot browser` session's listener, a host only the
    // browser itself calls is answered here, before anything is resolved or
    // dialled, unless the pass lists it.
    if let Some(refused) = refuse_own_call(cx, ctx, env, stream, req, &target).await {
        return Err(refused);
    }

    let admitted = match admit(
        cx,
        ctx,
        env.gate,
        &req.request,
        &req.facts,
        &target,
        req.provenance,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(Denied::Refused(refusal)) => {
            let line = refusal.line();
            tracing::info!(connection = ?req.facts.id, code = refusal.code(), "CONNECT refused by the gate");
            let reply = local_reply(403, "Forbidden", &format!("teapot: {line}"));
            let ended = reply_and_end(stream, &reply, Ended::Clean).await;
            if record_once(
                cx,
                &ctx.clock,
                env.capture,
                req,
                ending(FlowState::Error, line),
            )
            .await
            {
                return Err(cut_outcome());
            }
            return Err(outcome(Route::Refused(refusal.code()), ended));
        }
        Err(Denied::Unresolved(message)) => {
            let reply = local_reply(502, "Bad Gateway", &format!("teapot: {message}"));
            let ended = reply_and_end(stream, &reply, Ended::Clean).await;
            if record_once(
                cx,
                &ctx.clock,
                env.capture,
                req,
                ending(FlowState::Error, message),
            )
            .await
            {
                return Err(cut_outcome());
            }
            return Err(outcome(Route::Unresolved, ended));
        }
        Err(Denied::SandboxGate) => {
            let error = cut_before_tunnel(&target);
            record_cut(cx, &ctx.clock, env.capture, req, None, error).await;
            return Err(cut_outcome());
        }
    };

    Ok((target, admitted))
}

/// On a `teapot browser` session's listener: a `CONNECT` to a host only the
/// browser itself calls (`browser::own_traffic`) is refused with `403`,
/// recorded tagged `browser-own`, and nothing is resolved or dialled. `None`
/// on any other listener, for any other host, and for a host the pass lists.
async fn refuse_own_call<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    stream: &mut S,
    req: &ConnectRequest,
    target: &ConnectTarget,
) -> Option<ConnectOutcome>
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: Sync,
    H: Sync,
    C: CaptureSource,
{
    let own = ctx.own_traffic.as_ref()?;
    let name = target.name()?;
    let entry = own_traffic::host_entry(name.as_str())?;
    // bn-23vf: its resolve ends at a close of the browser's sandbox gate.
    let Ok(refused) =
        crate::browser::gate::unless_revoked(own_traffic::refuse(cx, ctx, own, entry, name)).await
    else {
        let error = cut_before_tunnel(target);
        record_cut(cx, &ctx.clock, env.capture, req, None, error).await;
        return Some(cut_outcome());
    };
    let message = refused?;
    let code = own_traffic::BROWSER_OWN_TRAFFIC;
    let reply = relay_reply::to_bytes(&relay_reply::refused(code, &message));
    let scheme = if target.port == 443 {
        Scheme::Https
    } else {
        Scheme::Http
    };
    let ending = Ending {
        destination: Some(target.destination(scheme)),
        tag: Some(own_traffic::BROWSER_OWN_TAG),
        notice: None,
        state: FlowState::Error,
        error: format!("refused ({code}); {message}"),
    };
    let ended = reply_and_end(stream, &reply, Ended::Clean).await;
    if record_once(cx, &ctx.clock, env.capture, req, ending).await {
        return Some(cut_outcome());
    }
    Some(outcome(Route::Refused(code), ended))
}

/// A tunnel teapot would not read, refused where no request inside could
/// vouch for it; `None` lets it open.
///
/// - bn-241n: a job's listener opens none: the job judges every request,
///   and a raw tunnel has none.
/// - bn-1hox: a `teapot browser` session's listener opens one only to a page
///   host or a declared target (`browser::own_traffic`). Otherwise the
///   `CONNECT` is recorded refused, tagged `browser-own` and
///   `browser-own-unknown`, the client's side (already answered `200`) is
///   closed, and nothing is dialled.
async fn refuse_blind_tunnel<W, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    req: &ConnectRequest,
    target: &ConnectTarget,
    client: &mut W,
) -> Option<ConnectOutcome>
where
    W: AsyncWrite + Unpin,
    R: Resolve + 'static,
    D: Dial,
    T: Sync,
    H: Sync,
    C: CaptureSource,
{
    if let Some(job) = &ctx.job {
        return Some(job.refuse_raw_tunnel(cx, ctx, req, target).await);
    }
    let own = ctx.own_traffic.as_ref()?;
    // bn-23vf: its resolve ends at a close of the browser's sandbox gate.
    let Ok(judged) = crate::browser::gate::unless_revoked(own_traffic::judge_blind_tunnel(
        cx,
        ctx,
        own,
        &target.host,
    ))
    .await
    else {
        let error = cut_before_tunnel(target);
        let destination = Some(target.destination(Scheme::Https));
        record_cut(cx, &ctx.clock, env.capture, req, destination, error).await;
        return Some(cut_outcome());
    };
    let message = judged?;
    let code = own_traffic::BROWSER_OWN_TRAFFIC;
    let ending = Ending {
        destination: Some(target.destination(Scheme::Https)),
        tag: Some(own_traffic::BROWSER_OWN_TAG),
        notice: Some(own_traffic::BROWSER_OWN_UNKNOWN_TAG),
        state: FlowState::Error,
        error: format!("refused ({code}); {message}"),
    };
    if record_once(cx, &ctx.clock, env.capture, req, ending).await {
        return Some(cut_outcome());
    }
    let _ = poll_fn(|task| std::pin::Pin::new(&mut *client).poll_shutdown(task)).await;
    Some(outcome(Route::Refused(code), Ended::Clean))
}

// M6 (notes/m6-layout.md): shared checked tunnel and intercepted protocol handoff.
// bn-rii2: `serve_target` enters after parsing a SOCKS target, sharing CONNECT admission and forwarding.
// bn-ksw5: Keep post-handshake ALPN handoff shared with the SOCKS path.
/// Serves a `CONNECT` (module docs) on `stream`, until the connection ends.
pub async fn serve<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    mut stream: S,
    req: ConnectRequest,
) -> ConnectOutcome
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: TunnelDial,
    H: InnerHttp,
    C: CaptureSource,
{
    let Some(admission) = ctx.intercept.queue().begin_flow() else {
        return outcome(Route::Empty, Ended::Cancelled);
    };
    let (target, admitted) = match admit_connect(cx, ctx, env, &mut stream, &req).await {
        Ok(admitted) => admitted,
        Err(outcome) => return outcome,
    };

    if let Err(e) = write_all(&mut stream, ESTABLISHED).await {
        if let Some(cut) = cut_if_refused(cx, &ctx.clock, env.capture, &req, &target).await {
            return cut;
        }
        return outcome(Route::Empty, write_ended(&e));
    }
    serve_target(cx, ctx, env, stream, req, target, admitted, admission).await
}

/// Continues a checked target after the front-end protocol has sent its
/// success reply.
///
/// This is the single CONNECT relay seam shared by HTTP and SOCKS5. The
/// caller must obtain `admitted` from [`admit`] and must not answer success
/// before that admission. From here interception, pass-through choice,
/// second-resolution containment, leases, deadlines and tunnel accounting
/// are exactly the HTTP CONNECT path.
#[allow(
    clippy::too_many_arguments,
    reason = "the shared HTTP/SOCKS handoff carries the already-checked target and its shutdown admission guard"
)]
#[allow(
    clippy::too_many_lines,
    reason = "the pass-through choice, the peek and the handoff of one checked tunnel are one ordered step"
)]
pub(crate) async fn serve_target<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    mut stream: S,
    req: ConnectRequest,
    target: ConnectTarget,
    mut admitted: Admitted,
    admission: crate::intercept::queue::FlowGuard,
) -> ConnectOutcome
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: TunnelDial,
    H: InnerHttp,
    C: CaptureSource,
{
    let mut tunnel_facts = ConnectionFacts {
        connect_authority: Some(target.raw.clone()),
        ..req.facts.clone()
    };

    // bn-1v0: a host that is never intercepted is relayed as it is, before
    // the peek (`crate::passthrough`).
    let hold = hold(env.gate, &admitted, &target.host);
    if let Some(reason) =
        env.interception
            .passthrough()
            .choose(&target.host, hold, ctx.clock.now_utc())
    {
        let mut first = req.leftover.clone();
        if reason == crate::passthrough::Reason::PinnedClient {
            // bn-zir9: an automatic switch holds for the switched host's own
            // TLS identity only. The ClientHello is read first, every time;
            // any other server name is intercepted, never relayed raw.
            match pinned_hello(cx, ctx, env, &req, &target, &admitted, &mut stream).await {
                PinnedHello::Relay {
                    bytes,
                    permit,
                    server_name,
                } => {
                    first = bytes;
                    admitted.permit = permit;
                    tunnel_facts.client_tls = Some(hello_facts(server_name));
                }
                PinnedHello::Intercept(bytes) => {
                    let parts = Parts {
                        env,
                        req: &req,
                        target,
                        admitted,
                        facts: tunnel_facts,
                        admission,
                    };
                    return intercept_unswitched(cx, ctx, parts, Prefixed::new(bytes, stream))
                        .await;
                }
                PinnedHello::Refused(outcome) => return outcome,
            }
        } else if hold.restricted {
            // On a destination that lists names the tunnel is not opened
            // blind: the ClientHello's server name is checked first.
            match screen_hello(cx, ctx, env, &req, &target, &admitted, &mut stream).await {
                Ok((bytes, permit)) => {
                    first = bytes;
                    admitted.permit = permit;
                }
                Err(outcome) => return outcome,
            }
        }
        let stream = Prefixed::new(first, stream);
        let parts = Parts {
            env,
            req: &req,
            target,
            admitted,
            facts: tunnel_facts,
            admission,
        };
        return raw_tunnel(cx, ctx, parts, stream, Some(reason.tag()), true).await;
    }

    let (first, inside) = match peek(
        cx,
        ctx.settings.header_timeout,
        &mut stream,
        req.leftover.clone(),
    )
    .await
    {
        Ok(peeked) => peeked,
        Err(ended) => {
            let cut = cut_if_refused(cx, &ctx.clock, env.capture, &req, &target).await;
            return cut.unwrap_or_else(|| outcome(Route::Empty, ended));
        }
    };
    let stream = Prefixed::new(first, stream);
    let parts = Parts {
        env,
        req: &req,
        target,
        admitted,
        facts: tunnel_facts,
        admission,
    };
    match inside {
        Inside::Tls => {
            if let Some(minter) = ctx.minter.get() {
                return intercept(cx, ctx, parts, stream, &minter).await;
            }
            tracing::warn!(connection = ?req.facts.id, "no CA: TLS inside CONNECT is tunnelled, not intercepted");
            raw_tunnel(cx, ctx, parts, stream, Some(NO_CA_TAG), false).await
        }
        Inside::Http => {
            drop(parts.admission);
            let conn = InnerConn {
                facts: parts.facts,
                scheme: Scheme::Http,
                target: parts.target,
                provenance: req.provenance,
                tags: Vec::new(),
            };
            let ended = env.inner.serve_http1(cx, ctx, stream, conn).await;
            outcome(Route::PlainHttp, ended)
        }
        Inside::Other => raw_tunnel(cx, ctx, parts, stream, None, false).await,
    }
}

/// Refusal code: a switched host's tunnel named another server and there is
/// no CA to intercept it, so it is closed (bn-zir9).
pub const PINNED_SNI_NOT_PASSED: &str = "pinned-client-sni-not-passed";

/// A tunnel to a switched host whose `ClientHello` may not be relayed raw:
/// intercepted as any tunnel, or closed when there is no CA (bn-zir9).
async fn intercept_unswitched<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    parts: Parts<'_, '_, T, H, C>,
    stream: Prefixed<S>,
) -> ConnectOutcome
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: TunnelDial,
    H: InnerHttp,
    C: CaptureSource,
{
    if let Some(minter) = ctx.minter.get() {
        return intercept(cx, ctx, parts, stream, &minter).await;
    }
    refuse_tunnel(
        cx,
        ctx,
        parts.env,
        parts.req,
        &parts.target,
        PINNED_SNI_NOT_PASSED,
        "the ClientHello names another server than the host teapot passes through, and teapot \
         has no CA to intercept it; nothing was sent"
            .to_owned(),
        Ended::Clean,
    )
    .await
}

/// The client's TLS facts known from a `ClientHello` alone: its server name.
const fn hello_facts(server_name: Option<String>) -> teapot_core::flow::TlsFacts {
    teapot_core::flow::TlsFacts {
        version: String::new(),
        cipher: String::new(),
        sni: server_name,
        alpn: None,
    }
}

/// Records a pass-through tunnel refused before anything was dialled, and
/// its outcome.
#[allow(
    clippy::too_many_arguments,
    reason = "the connection's context, its target and the refusal"
)]
async fn refuse_tunnel<R: Resolve, D: Dial, T: Sync, H: Sync, C: CaptureSource>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    req: &ConnectRequest,
    target: &ConnectTarget,
    code: &'static str,
    error: String,
    ended: Ended,
) -> ConnectOutcome {
    let req = ConnectRequest {
        facts: ConnectionFacts {
            connect_authority: Some(target.raw.clone()),
            ..req.facts.clone()
        },
        ..req.clone()
    };
    tracing::info!(connection = ?req.facts.id, code, "pass-through tunnel refused");
    let ending = Ending {
        destination: None,
        tag: Some(crate::passthrough::PASSTHROUGH_REFUSED_TAG),
        notice: None,
        state: FlowState::Error,
        error,
    };
    if record_once(cx, &ctx.clock, env.capture, &req, ending).await {
        return cut_outcome();
    }
    outcome(Route::RefusedInside(code), ended)
}

/// What the `ClientHello` of a `CONNECT` to a switched host decides.
enum PinnedHello {
    /// The hello names the switched host (or no name), out of scope, and
    /// the names pass the gate: relay raw, these bytes first, under this
    /// permit.
    Relay {
        bytes: Vec<u8>,
        permit: Permit,
        server_name: Option<String>,
    },
    /// Any other server name: intercept, these bytes first.
    Intercept(Vec<u8>),
    /// No readable hello: refused and recorded.
    Refused(ConnectOutcome),
}

/// bn-zir9: reads the `ClientHello` of a `CONNECT` to a host switched to
/// pass-through and decides whether this tunnel may be relayed raw. Only a
/// hello whose server name is absent or is the switched host itself
/// (canonical), that host out of scope, and whose names pass the gate's
/// recheck ([`recheck_names`]) is relayed. Anything else is intercepted: an
/// in-scope name, or a disagreeing one that the interception path then
/// refuses with its own conflict check. A hello that cannot be read is
/// refused; it is never relayed. The pass-through finding records what was
/// seen.
async fn pinned_hello<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    req: &ConnectRequest,
    target: &ConnectTarget,
    admitted: &Admitted,
    stream: &mut S,
) -> PinnedHello
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: Sync,
    H: Sync,
    C: CaptureSource,
{
    use crate::passthrough::read_hello;
    use teapot_core::names::canonical::canonicalize_server_name;

    let hello = match read_hello(
        cx,
        ctx.settings.header_timeout,
        stream,
        req.leftover.clone(),
    )
    .await
    {
        Ok(hello) => hello,
        Err(e) => {
            if let Some(cut) = cut_if_refused(cx, &ctx.clock, env.capture, req, target).await {
                return PinnedHello::Refused(cut);
            }
            let ended = if e == crate::passthrough::HelloError::Cancelled {
                Ended::Cancelled
            } else {
                Ended::Failed(Failure::Unusable(e.code()))
            };
            return PinnedHello::Refused(
                refuse_tunnel(cx, ctx, env, req, target, e.code(), e.to_string(), ended).await,
            );
        }
    };
    let named = hello
        .server_name
        .as_deref()
        .map(|name| canonicalize_server_name(name.as_bytes()));
    let same_host = match &named {
        None => true,
        Some(Ok(host)) => *host == target.host,
        Some(Err(_)) => false,
    };
    let scope = env.gate.scope().current();
    let in_scope = scope.covers_host(&target.host)
        || matches!(&named, Some(Ok(host)) if scope.covers_host(host));
    let checked = ConnectionFacts {
        connect_authority: Some(target.raw.clone()),
        client_tls: Some(hello_facts(hello.server_name.clone())),
        ..req.facts.clone()
    };
    let permit = if same_host && !in_scope {
        recheck_names(env.gate, req, &checked, target, admitted).ok()
    } else {
        None
    };
    // bn-23vf: the browser's sandbox gate cut the task between the hello's
    // read and here: its cut, with the hello's facts, not a pass-through
    // or a refusal of the hello (`intercept_unswitched`).
    if permit.is_none() && gate_cut_seen() {
        let error = cut_before_tunnel(target);
        record_cut_with(cx, &ctx.clock, env.capture, req, &checked, None, error).await;
        return PinnedHello::Refused(cut_outcome());
    }
    let relayed = permit.is_some();
    env.interception.passthrough().note_hello(
        &target.host,
        hello.server_name.as_deref(),
        relayed,
        ctx.clock.now_utc(),
    );
    if let Some(permit) = permit {
        return PinnedHello::Relay {
            bytes: hello.bytes,
            permit,
            server_name: hello.server_name,
        };
    }
    tracing::warn!(
        connection = ?req.facts.id,
        "the ClientHello of a tunnel to a host teapot passes through names another server, an \
         in-scope one, or one the gate refuses; intercepted, not passed through"
    );
    PinnedHello::Intercept(hello.bytes)
}

/// bn-1v0: reads the `ClientHello` of a pass-through tunnel on a destination
/// that lists names, without terminating TLS, and checks its server name
/// with the gate as interception does (module docs, step 5). `Ok` is every
/// byte read, to be replayed to the server unchanged, and the permit with
/// the server name among its names (bn-2iq: the tunnel's lease is held to
/// it); `Err` is the outcome after a refusal (recorded; nothing is
/// dialled).
async fn screen_hello<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    req: &ConnectRequest,
    target: &ConnectTarget,
    admitted: &Admitted,
    stream: &mut S,
) -> Result<(Vec<u8>, Permit), ConnectOutcome>
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: Sync,
    H: Sync,
    C: CaptureSource,
{
    use crate::passthrough::read_hello;

    let facts = ConnectionFacts {
        connect_authority: Some(target.raw.clone()),
        ..req.facts.clone()
    };
    let refused = |code: &'static str, error: String, ended: Ended| {
        refuse_tunnel(cx, ctx, env, req, target, code, error, ended)
    };
    let hello = match read_hello(
        cx,
        ctx.settings.header_timeout,
        stream,
        req.leftover.clone(),
    )
    .await
    {
        Ok(hello) => hello,
        Err(e) => {
            if let Some(cut) = cut_if_refused(cx, &ctx.clock, env.capture, req, target).await {
                return Err(cut);
            }
            let ended = if e == crate::passthrough::HelloError::Cancelled {
                Ended::Cancelled
            } else {
                Ended::Failed(Failure::Unusable(e.code()))
            };
            return Err(refused(e.code(), e.to_string(), ended).await);
        }
    };
    let checked = ConnectionFacts {
        client_tls: Some(hello_facts(hello.server_name.clone())),
        ..facts
    };
    match recheck_names(env.gate, req, &checked, target, admitted) {
        Ok(permit) => Ok((hello.bytes, permit)),
        // bn-23vf: the browser's sandbox gate cut the task between the
        // hello's read and here: its cut, with the hello's facts, not the
        // names' refusal.
        Err(_) if gate_cut_seen() => {
            let error = cut_before_tunnel(target);
            record_cut_with(cx, &ctx.clock, env.capture, req, &checked, None, error).await;
            Err(cut_outcome())
        }
        Err(refusal) => {
            let req = ConnectRequest {
                facts: checked,
                ..req.clone()
            };
            let (code, line) = (refusal.code(), refusal.line());
            Err(refuse_tunnel(cx, ctx, env, &req, target, code, line, Ended::Clean).await)
        }
    }
}

/// What keeps `host` from an automatic switch to pass-through
/// (`crate::passthrough::Hold`): some admitted address is on a pass
/// destination that lists names, or the scope in force covers the host
/// (`Scope::covers_host`, the gate's own scope snapshot).
fn hold(gate: &Gate, admitted: &Admitted, host: &WireHost) -> Hold {
    Hold {
        restricted: admitted.addrs.iter().any(|a| gate.names_restricted(*a)),
        in_scope: gate.scope().current().covers_host(host),
    }
}

/// Reads the tunnel's first bytes until [`sniff`] decides (module docs,
/// step 4). `Err` is how the connection ended instead.
async fn peek<S: ConnStream>(
    cx: &Cx,
    limit: Duration,
    stream: &mut S,
    mut first: Vec<u8>,
) -> Result<(Vec<u8>, Inside), Ended> {
    let since = cx.now();
    let mut chunk = vec![0_u8; PEEK_CHUNK];
    loop {
        if let Some(inside) = sniff(&first) {
            return Ok((first, inside));
        }
        let elapsed = Duration::from_nanos(cx.now().duration_since(since));
        let Some(remaining) = limit.checked_sub(elapsed).filter(|d| !d.is_zero()) else {
            // Nothing decisive in time: perhaps a server-speaks-first
            // protocol. Tunnel it, with whatever arrived.
            return Ok((first, Inside::Other));
        };
        match asupersync::time::timeout(cx.now(), remaining, read_some(stream, &mut chunk)).await {
            Err(_) if cx.is_cancel_requested() => return Err(Ended::Cancelled),
            Ok(Ok(0)) if first.is_empty() => return Err(Ended::Clean),
            Err(_) | Ok(Ok(0)) => return Ok((first, Inside::Other)),
            Ok(Ok(n)) => first.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return Err(read_ended(&e)),
        }
    }
}

/// What the tunnel steps share.
struct Parts<'a, 'e, T, H, C> {
    env: &'a ConnectEnv<'e, T, H, C>,
    req: &'a ConnectRequest,
    target: ConnectTarget,
    admitted: Admitted,
    facts: ConnectionFacts,
    admission: crate::intercept::queue::FlowGuard,
}

/// Interception (module docs, step 5).
async fn intercept<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    parts: Parts<'_, '_, T, H, C>,
    stream: Prefixed<S>,
    minter: &std::sync::Arc<crate::ca::resolver::Minter>,
) -> ConnectOutcome
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: TunnelDial,
    H: InnerHttp,
    C: CaptureSource,
{
    let Parts {
        env,
        req,
        target,
        admitted,
        mut facts,
        admission,
    } = parts;
    let accepted = env
        .interception
        .accept(cx, stream, minter, target.leaf_name())
        .await;
    let done = match accepted {
        Ok(done) => done,
        Err(failure) => {
            if let Some(cut) = cut_if_refused(cx, &ctx.clock, env.capture, req, &target).await {
                return cut;
            }
            let hold = hold(env.gate, &admitted, &target.host);
            return handshake_failed(cx, ctx, env, req, &target, &failure, hold).await;
        }
    };
    ctx.counters.tls_handshake(TlsSide::Client, true);
    // bn-1v0: a client trusts the CA, so other hosts' rejections mean pinning.
    env.interception.passthrough().note_success(&target.host);
    let http2 = env
        .interception
        .http2()
        .filter(|_| done.stream.alpn_protocol() == Some(crate::tls::intercept::HTTP_2));
    facts.client_tls = Some(done.facts.clone());
    let mut tls = done.stream;
    if let Err(refusal) = recheck_names(env.gate, req, &facts, &target, &admitted) {
        let line = refusal.line();
        tracing::info!(connection = ?req.facts.id, code = refusal.code(), "intercepted CONNECT refused by the gate");
        let ended = if http2.is_some() {
            Ended::Failed(Failure::Unusable("intercepted-connect-refused"))
        } else {
            refuse_first_request(cx, ctx.settings.header_timeout, &mut tls, &line).await
        };
        // bn-23vf: the gate cut the task (the 403's write or the request's
        // read refused, or the ticket revoked before any I/O): the
        // `CONNECT` is the gate's cut, not the names' refusal.
        if gate_cut_seen() {
            let error = cut_inside(&target);
            let destination = Some(target.destination(Scheme::Https));
            record_cut_with(cx, &ctx.clock, env.capture, req, &facts, destination, error).await;
            return cut_outcome();
        }
        let flow = ConnectFlow::start(
            cx,
            env.capture.flow_sink(),
            &req.request,
            &facts,
            Some(target.destination(Scheme::Https)),
            req.provenance,
        )
        .await;
        if flow
            .end(cx, &ctx.clock, FlowState::Error, Some(line), None)
            .await
        {
            return cut_outcome();
        }
        return outcome(Route::RefusedInside(refusal.code()), ended);
    }
    // bn-2nel: `tls_connect` (tags only; the connection is already decided).
    // bn-23vf: the hook's wait ends at a close of the browser's sandbox
    // gate: the `CONNECT` is recorded as the gate's cut, and ends.
    let Ok(tags) = crate::browser::gate::unless_revoked(ctx.lua.tls_connect(
        cx,
        &req.request,
        target.destination(Scheme::Https),
        &facts,
    ))
    .await
    else {
        let error = cut_inside(&target);
        let destination = Some(target.destination(Scheme::Https));
        record_cut_with(cx, &ctx.clock, env.capture, req, &facts, destination, error).await;
        return cut_outcome();
    };
    let conn = InnerConn {
        facts,
        scheme: Scheme::Https,
        target,
        provenance: req.provenance,
        tags,
    };
    drop(admission);
    let ended = if let Some(limits) = http2 {
        let role = ctx.tunnel_role(conn.provenance);
        Box::pin(crate::relay::h2::serve(
            cx, ctx, tls, conn.facts, role, conn.tags, limits,
        ))
        .await
    } else {
        env.inner.serve_http1(cx, ctx, tls, conn).await
    };
    outcome(Route::Intercepted, ended)
}

/// A failed client handshake: counted, logged, recorded (module docs).
async fn handshake_failed<R: Resolve, D: Dial, T: Sync, H: Sync, C: CaptureSource>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    env: &ConnectEnv<'_, T, H, C>,
    req: &ConnectRequest,
    target: &ConnectTarget,
    failure: &HandshakeFailure,
    hold: Hold,
) -> ConnectOutcome {
    let kind = failure.kind;
    if kind == FailureKind::Cancelled {
        return outcome(Route::HandshakeFailed(kind), Ended::Cancelled);
    }
    ctx.counters.tls_handshake(TlsSide::Client, false);
    tracing::info!(connection = ?req.facts.id, kind = kind.code(), "client TLS handshake failed");
    tracing::debug!(
        connection = ?req.facts.id,
        kind = kind.code(),
        host = %mask::host(failure.name.as_ref().map_or_else(String::new, ToString::to_string).as_bytes()),
        "client TLS handshake failed for host"
    );
    let facts = ConnectionFacts {
        connect_authority: Some(target.raw.clone()),
        ..req.facts.clone()
    };
    let req = ConnectRequest {
        facts,
        ..req.clone()
    };
    // bn-1v0: a client that keeps rejecting the certificate switches its
    // host to pass-through, or gets the command (`crate::passthrough`).
    let counts = target
        .leaf_name()
        .and_then(|name| env.interception.failures().get(&name));
    let notice = env.interception.passthrough().after_failure(
        &target.host,
        kind,
        counts,
        hold,
        ctx.clock.now_utc(),
    );
    let mut error = failure.to_string();
    if let Some(notice) = &notice {
        error = format!("{error}; {}", notice.message);
    }
    let ending = Ending {
        destination: Some(target.destination(Scheme::Https)),
        tag: Some(CLIENT_TLS_FAILED_TAG),
        notice: notice.as_ref().map(|n| n.tag),
        state: FlowState::Error,
        error,
    };
    if record_once(cx, &ctx.clock, env.capture, &req, ending).await {
        return cut_outcome();
    }
    let ended = match kind {
        FailureKind::TimedOut => Ended::Timeout(TimeoutKind::Header),
        FailureKind::Closed => Ended::ClientGone,
        _ => Ended::Failed(Failure::Unusable(kind.code())),
    };
    outcome(Route::HandshakeFailed(kind), ended)
}

/// Reads the first request head inside the tunnel (within the header
/// timeout), answers it with a `403` carrying `line`, and closes.
async fn refuse_first_request<S>(cx: &Cx, limit: Duration, stream: &mut S, line: &str) -> Ended
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    use teapot_core::codec::head::{Feed, HeadParser, MessageKind as HeadKind};
    use teapot_core::codec::limits::Limits;

    let mut parser = HeadParser::new(HeadKind::Request, Limits::default());
    let mut chunk = vec![0_u8; 8192];
    let read_head = async {
        loop {
            match read_some(stream, &mut chunk).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    if matches!(parser.feed(&chunk[..n]), Feed::Done(_)) {
                        return true;
                    }
                }
            }
        }
    };
    let got = asupersync::time::timeout(cx.now(), limit, read_head).await;
    if cx.is_cancel_requested() {
        return Ended::Cancelled;
    }
    if !matches!(got, Ok(true)) {
        return Ended::Failed(Failure::Unusable("refused-inside-tunnel"));
    }
    let reply = local_reply(403, "Forbidden", &format!("teapot: {line}"));
    if let Err(e) = write_all(stream, &reply).await {
        return write_ended(&e);
    }
    let _ = poll_fn(|task| std::pin::Pin::new(&mut *stream).poll_shutdown(task)).await;
    Ended::Clean
}

/// A raw tunnel (module docs, step 6).
#[allow(
    clippy::too_many_lines,
    reason = "opening, relaying and recording one checked tunnel is a single ordered lifecycle"
)]
async fn raw_tunnel<S, R, D, T, H, C>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    parts: Parts<'_, '_, T, H, C>,
    mut client: Prefixed<S>,
    tag: Option<&str>,
    end_tag: bool,
) -> ConnectOutcome
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
    T: TunnelDial,
    H: InnerHttp,
    C: CaptureSource,
{
    let Parts {
        env,
        req,
        target,
        admitted,
        mut facts,
        admission,
    } = parts;
    if let Some(refused) = refuse_blind_tunnel(cx, ctx, env, req, &target, &mut client).await {
        return refused;
    }
    if ctx
        .clearance_capture
        .as_ref()
        .is_some_and(ManualCapture::is_armed)
    {
        let message =
            "the armed browser clearance listener refuses opaque tunnels; nothing was sent";
        let ending = Ending {
            destination: Some(target.destination(Scheme::Https)),
            tag: Some(crate::passthrough::PASSTHROUGH_REFUSED_TAG),
            notice: None,
            state: FlowState::Error,
            error: format!("refused ({CAPTURE_TUNNEL_REFUSED}); {message}"),
        };
        if record_once(cx, &ctx.clock, env.capture, req, ending).await {
            return cut_outcome();
        }
        let _ = poll_fn(|task| std::pin::Pin::new(&mut client).poll_shutdown(task)).await;
        return outcome(Route::Refused(CAPTURE_TUNNEL_REFUSED), Ended::Clean);
    }
    // bn-1n7ys: a tunnel holds no ticket either.
    if let Some(refused) = ctx
        .stop
        .as_ref()
        .and_then(crate::stop::StopController::shutdown_refusal)
    {
        let reason = refused.reason;
        let ending = Ending {
            destination: Some(target.destination(Scheme::Https)),
            tag: Some(reason.tag()),
            notice: None,
            state: FlowState::Error,
            error: format!("refused ({reason}); {refused}"),
        };
        if record_once(cx, &ctx.clock, env.capture, req, ending).await {
            return cut_outcome();
        }
        let _ = poll_fn(|task| std::pin::Pin::new(&mut client).poll_shutdown(task)).await;
        return outcome(Route::Refused(reason.as_str()), Ended::Clean);
    }
    let mut flow = ConnectFlow::start(
        cx,
        env.capture.flow_sink(),
        &req.request,
        &facts,
        None,
        req.provenance,
    )
    .await;
    flow.tag(cx, tag.unwrap_or(RAW_TUNNEL_TAG)).await;
    let upstream = target.tunnel_target();
    let open = asupersync::time::timeout(
        cx.now(),
        ctx.settings.upstream_timeout,
        env.tunnels.open(cx, &upstream, &admitted.permit),
    );
    // bn-23vf: the open (a resolve, the connector's admission and dial)
    // ends at a close of the browser's sandbox gate, as no I/O of the gated
    // task's would; so does an open the gate refused.
    let opened = crate::browser::gate::unless_revoked(open).await;
    let opened = match opened {
        Ok(Ok(Err(_))) | Err(_) if crate::browser::gate::take_refusal() => None,
        Ok(opened) => Some(opened),
        Err(_) => None,
    };
    let Some(opened) = opened else {
        let error = cut_before_tunnel(&target);
        flow.end_cut(cx, &ctx.clock, FlowState::Error, error, None)
            .await;
        return cut_outcome();
    };
    let (mut server, addr) = match opened {
        Ok(Ok(opened)) => opened,
        Ok(Err(e)) => {
            let message = format!("the tunnel to {target} could not be opened: {e}");
            tracing::debug!(connection = ?req.facts.id, error = %mask::display(&e), "raw tunnel not opened");
            flow.end(cx, &ctx.clock, FlowState::Error, Some(message), None)
                .await;
            return outcome(
                Route::TunnelFailed,
                Ended::Failed(Failure::Upstream(e.to_string())),
            );
        }
        Err(_) if cx.is_cancel_requested() => {
            flow.end(
                cx,
                &ctx.clock,
                FlowState::Error,
                Some("cancelled".to_owned()),
                None,
            )
            .await;
            return outcome(Route::TunnelFailed, Ended::Cancelled);
        }
        Err(_) => {
            let message = format!("the tunnel to {target} did not open in time");
            flow.end(cx, &ctx.clock, FlowState::Error, Some(message), None)
                .await;
            return outcome(Route::TunnelFailed, Ended::Timeout(TimeoutKind::Upstream));
        }
    };
    drop(admission);
    facts.server_addr = Some(addr);
    // bn-2iq: the tunnel ends when the pass no longer allows it.
    let lease = env.gate.lease(addr, Some(&admitted.permit), target.name());
    flow.update(cx, &facts).await;
    let idle = ctx.settings.idle_timeout;
    let report = tunnel::relay(cx, &mut client, &mut server, idle, &lease).await;
    if report.end == TunnelEnd::SandboxGate {
        // bn-23vf: the gate's cut: its tag and the flow's end together,
        // with a budget of their own; the reason names the gate's cause,
        // read now.
        let error = cut_tunnel(&report.summary);
        flow.end_cut(
            cx,
            &ctx.clock,
            FlowState::Interrupted,
            error,
            Some(report.summary),
        )
        .await;
        return outcome(Route::Tunnel(report), Ended::Clean);
    }
    if let TunnelEnd::Revoked(reason) = report.end {
        flow.tag(cx, reason.tag()).await;
    } else if end_tag {
        // bn-1v0: a pass-through flow says how its tunnel ended.
        flow.tag(cx, crate::passthrough::end_tag(report.end)).await;
    }
    let (state, error, ended) = match report.end {
        TunnelEnd::Closed => (FlowState::Passthrough, None, Ended::Clean),
        TunnelEnd::IdleTimeout => (
            FlowState::Passthrough,
            None,
            Ended::Timeout(TimeoutKind::Idle),
        ),
        TunnelEnd::ClientFailed(kind) => (
            FlowState::Interrupted,
            Some(format!("the client side of the tunnel failed: {kind}")),
            Ended::ClientGone,
        ),
        TunnelEnd::ServerFailed(kind) => (
            FlowState::Interrupted,
            Some(format!("the server side of the tunnel failed: {kind}")),
            Ended::Failed(Failure::Upstream(kind.to_string())),
        ),
        TunnelEnd::Cancelled => (
            FlowState::Interrupted,
            Some("cancelled".to_owned()),
            Ended::Cancelled,
        ),
        TunnelEnd::Revoked(_) => (
            FlowState::Interrupted,
            lease.revocation().map(|r| r.message()),
            Ended::Clean,
        ),
        TunnelEnd::SandboxGate => unreachable!("ended above"),
    };
    flow.end(cx, &ctx.clock, state, error, Some(report.summary))
        .await;
    outcome(Route::Tunnel(report), ended)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_need_a_host_and_a_port() {
        let t = ConnectTarget::parse(b"Example.TEST:443").expect("target");
        assert_eq!(t.port, 443);
        assert_eq!(t.to_string(), "example.test:443");
        let t = ConnectTarget::parse(b"[::1]:8443").expect("v6");
        assert_eq!(t.to_string(), "[::1]:8443");
        assert!(t.name().is_none());
        let t = ConnectTarget::parse(b"192.0.2.10:443").expect("v4");
        assert_eq!(
            t.leaf_name(),
            Some(LeafName::Ip("192.0.2.10".parse().expect("ip")))
        );
        for (raw, want) in [
            (&b"example.test"[..], TargetError::NoPort),
            (b"::1", TargetError::NoPort),
            (b"[::1]", TargetError::NoPort),
            (b"example.test:", TargetError::BadPort),
            (b"example.test:0", TargetError::BadPort),
            (b"example.test:65536", TargetError::BadPort),
            (b"example.test:+443", TargetError::BadPort),
        ] {
            assert_eq!(ConnectTarget::parse(raw), Err(want), "{raw:?}");
        }
        assert!(matches!(
            ConnectTarget::parse(b"exa mple.test:443"),
            Err(TargetError::Host(_))
        ));
    }

    #[test]
    fn the_peek_tells_tls_http_and_the_rest_apart() {
        assert_eq!(sniff(b""), None);
        assert_eq!(sniff(&[0x16, 0x03, 0x01]), Some(Inside::Tls));
        assert_eq!(sniff(b"GET / HTTP/1.1\r\n"), Some(Inside::Http));
        assert_eq!(sniff(b"OPTIONS * HTTP/1.1\r\n"), Some(Inside::Http));
        assert_eq!(sniff(b"GE"), None);
        assert_eq!(sniff(b"GET "), None);
        assert_eq!(sniff(b"SSH-2.0-OpenSSH_9.6\r\n"), Some(Inside::Other));
        assert_eq!(sniff(b"get / HTTP/1.1"), Some(Inside::Other));
        assert_eq!(sniff(b" GET /"), Some(Inside::Other));
        assert_eq!(sniff(b"GET \x01"), Some(Inside::Other));
        assert_eq!(sniff(&[b'A'; 21]), Some(Inside::Other));
        assert_eq!(sniff(&[b'A'; 20]), None);
    }

    #[test]
    fn local_replies_close_and_have_the_right_length() {
        let reply = String::from_utf8(local_reply(403, "Forbidden", "no")).expect("utf8");
        let (head, body) = reply.split_once("\r\n\r\n").expect("head");
        assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(head.contains(&format!("content-length: {}", body.len())));
        assert!(head.contains("connection: close"));
    }
}
