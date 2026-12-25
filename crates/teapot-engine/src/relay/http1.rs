//! The request and response loop, `Expect: 100-continue`, pipelining in order.
//!
//! [`serve_http1`] serves one client stream: plain HTTP/1 from the dispatcher,
//! or (bn-3cn) the decrypted stream of an intercepted `CONNECT`. It owns the
//! two sockets and the two `MessageReader`s and performs what the pipeline's
//! sans-I/O [`Exchange`] asks for, one exchange per request, in order:
//!
//! 1. Wait for the first byte of a request: the header timeout for the
//!    connection's first request, the idle keep-alive timeout after that.
//!    End of stream here is a clean end.
//! 2. Feed client events to the exchange while it wants the request (head
//!    within the header timeout from its first byte, then the body with the
//!    idle timeout on every read). A `CONNECT` head goes to the tunnel seam
//!    instead (bn-3cn).
//! 3. On [`Action::Dial`]: the gate's request-level check on the final
//!    request ([`Gate::permit_for`], every wire name), then
//!    [`Connector::connect_for`] with that permit, so the address check (and
//!    the loop guard in front of it) sees every name; the pool gives back an
//!    idle connection only for an address just admitted. The client is
//!    watched throughout.
//! 4. Write what the exchange writes upstream; read the response (head
//!    within the upstream response timeout from the last write, then the
//!    upstream idle timeout on every read), watching the client; write what
//!    the exchange writes to the client. A streamed request body and the
//!    response are read together, so an interim `100` (or an early final
//!    answer) reaches the client before the body is read. Every upstream
//!    write also reads the upstream (`upload`, bn-22q): a server that
//!    answers early and stops reading is seen at once, not at the idle
//!    timeout; after a final answer the rest of the request is not sent,
//!    the upstream is closed, and the client connection closes in stages
//!    (RFC 9112 9.6, `upload::linger`).
//! 5. On [`Action::Finish`]: the upstream goes back to the pool only when the
//!    exchange says so and nothing was read past the response; the client
//!    connection reads the next request only when the exchange says so.
//!    Pipelined requests wait in the client's pending bytes (bounded,
//!    [`ConnSettings::max_pipelined`]) and run strictly one after another:
//!    the next exchange starts after the last one finished, so responses
//!    never interleave.
//!
//! # Failures
//!
//! - A client that goes away (end of stream, an error, a write that fails)
//!   ends the exchange ([`Input::ClientGone`]); returning drops the upstream
//!   stream, which closes the upstream connection.
//! - A timeout becomes [`Input::Abort`] with a `504` (upstream) or `408`
//!   (client) from [`super::local_reply`], written only when the client has
//!   received nothing yet.
//! - An upstream that closes or resets: the reader's `close` reports a
//!   cut-short head or body; nothing at all is [`Input::UpstreamClosed`],
//!   except on a pooled connection that had answered nothing, where the
//!   request is sent once more on a fresh connection when
//!   `upstream::pool::may_retry_on_fresh` allows it (the fresh connection is
//!   admitted again).
//! - Cancellation (`Interrupted` from any read or write: shutdown) ends at
//!   once; the flow's end is recorded if the store takes it without waiting.
//!
//! Nothing is spawned: the client watch, the timers and both sides are polled
//! in the connection's own task (`super::client_watch`), so with
//! `RegionMode::Shared` there is no task to cancel when the connection ends.
//!
//! # Bodies
//!
//! Bodies follow `super::streaming` (bn-25s): every read is at most one
//! piece (`[proxy] stream-piece-bytes`) and is written on, and captured,
//! before the next read, so a slow peer slows the other side and a
//! connection holds at most about one piece per side. The body limits and
//! stages come from `ConnContext::streaming`; a `text/event-stream` response
//! body is held to its own idle timeout instead of the upstream one.
//!
//! # Capture
//!
//! Each flow gets its own `FlowCapture` (the recorder plus the event bus,
//! bn-32s) with a sender from `ConnContext::capture_sender`;
//! every capture action is recorded before the next action is performed,
//! bounded by the capture give-up timer (`RelayTimeouts::capture_give_up`).
//! The capture publishes each record's transition on the bus after it. A
//! body piece whose wait gives up is dropped with the rest of that body,
//! which is recorded as truncated; the flow stays captured
//! (`streaming::BodyCapture`).
//!
//! The request as sent (`request_sent`) is recorded as far as it was
//! written upstream, not as far as the exchange asked (bn-1mko, `sent`): a
//! head or a body piece an early answer, a failure or a timeout cut is
//! recorded cut, and the body's end says the length written. Over upstream
//! TLS, written means on the socket as of the last completed flush; when
//! TLS may have sent more past a cut, the record is a lower bound and the
//! flow says so (bn-ude1, `sent::LOWER_BOUND_TAG`).
//!
//! Owner: bn-2g9.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::AsyncWriteExt as _;
use asupersync::types::Time;
use teapot_core::codec::event::Event;
use teapot_core::codec::head::Head;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step as ReadStep};
use teapot_core::codec::serialize::NextHop;
use teapot_core::flow::{
    ConnectionFacts, Destination, FlowState, Headers, HttpVersion, Provenance, Scheme, Timing,
    WireBytes,
};
use teapot_core::names::canonical::{WireHost, canonicalize_server_name};
use teapot_store::budget::CaptureHandle;
use teapot_store::queue::Sender;
use teapot_store::record::MessageKind;

use super::client_watch::{Watch, Watched, watched};
use super::h2_upstream as upstream_h2;
use super::local_reply;
use super::loop_guard::{LoopGuard, OwnListeners};
use super::streaming::{self, BodyCapture};
use super::timeouts::{remaining, secs};
use crate::browser::own_traffic;
use crate::ca::resolver::Minter;
use crate::capture::flow::FlowCapture;
use crate::clock::SharedClock;
use crate::connect::{self, ConnectEnv, ConnectRequest, InnerConn, InnerHttp};
use crate::dispatch::{ConnContext, ConnSettings, Ended, Failure, TimeoutKind};
use crate::gate::start::Start;
use crate::gate::{Gate, Lease, Permit, Revoked};
use crate::h2::upstream as h2_wire;
use crate::obs::counters::{FlowOutcome, OpenGuard};
use crate::obs::mask;
use crate::pipeline::capture::CaptureEvent;
use crate::pipeline::capture::CaptureSource;
use crate::pipeline::capture::Recorded;
use crate::pipeline::driver::{
    Action, After, ConnectFailure, DialRequest, Exchange, ExchangeParts, Finish, Input, Upstream,
    Want,
};
use crate::pipeline::gate::{GateQuery, Refusal as PipelineRefusal, RequestGate};
use crate::pipeline::provenance::{FlowProvenance, ListenerRole};
use crate::replay::outcome::BackendRefusal;
use crate::setup_page;
use crate::stream::{
    ClientGone, ConnStream, Position, ReadVerdict, classify_read_error, is_cancelled, read_some,
    write_all,
};
use crate::tls::client_config::UpstreamTls;
use crate::tls::verify::InsecurePolicy;
use crate::upstream::backend::{BackendChoice, Purpose, Route};
use crate::upstream::connector::RefusalReason;
use crate::upstream::connector::{
    ConnectError, ConnectErrorKind, Connected, Connector, ConnectorParts, ConnectorSettings,
    RequestHead, Target, TlsRecord,
};
use crate::upstream::connector::{H2Connected, Negotiated};
use crate::upstream::dial::Dial;
use crate::upstream::gate_hook::Admit;
use crate::upstream::pool::{RetryCheck, is_idempotent, may_retry_on_fresh};
use crate::upstream::resolve::Resolve;
use crate::websocket::{self, WsEnd};

mod sent;
mod upload;
pub(crate) use upload::BUFFERED_STEP;

/// Why a request has no upstream plan.
enum NoPlan {
    /// The request cannot travel upstream as asked.
    Upstream(String),
    /// bn-inr9: the request carries a clearance whose ALPN offer this
    /// listener cannot make.
    Clearance(crate::clearance::ApplyError),
}

/// Most request bytes kept for a retry on a fresh connection; a longer
/// request is not retried.
const RETRY_KEEP: usize = 64 * 1024;

/// What the proxy loop knows about the client connection it serves.
#[derive(Debug, Clone)]
pub struct ConnInfo {
    /// The connection's facts; every flow read from it carries them. bn-3cn
    /// sets `connect_authority` and `client_tls` for an intercepted stream.
    pub facts: ConnectionFacts,
    /// Which listener the client came in on: decides relayed or originated.
    pub role: ListenerRole,
    /// Bytes already read from the stream (the dispatcher's peek, or what
    /// the `CONNECT` reader read past the TLS handshake), in order.
    pub first: Vec<u8>,
    /// The stream is already inside a `CONNECT` tunnel: a `CONNECT` in it
    /// is refused, not tunnelled again.
    pub inside_tunnel: bool,
}

/// The proxy loop as `connect`'s [`InnerHttp`]: serves the stream inside an
/// intercepted (or plain) tunnel.
#[derive(Debug, Clone, Copy, Default)]
pub struct Http1Loop;

impl InnerHttp for Http1Loop {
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
        D: Dial,
    {
        let info = ConnInfo {
            facts: conn.facts,
            role: ctx.tunnel_role(conn.provenance),
            first: Vec::new(),
            inside_tunnel: true,
        };
        // bn-2nel: the `tls_connect` hooks' tags, for every flow of the stream.
        let tags = conn.tags;
        async move {
            // Boxed: this loop runs inside `connect::serve`'s future.
            match Box::pin(serve_requests(cx, ctx, stream, info, tags)).await {
                Served::Ended(ended) => ended,
                // `inside_tunnel` answers a `CONNECT` itself; never here.
                Served::Connect(_) => Ended::Failed(Failure::Unusable("connect-inside-tunnel")),
            }
        }
    }
}

/// The store as `connect`'s capture source.
struct CtxCapture<'a>(Option<&'a CaptureHandle>);

impl CaptureSource for CtxCapture<'_> {
    type Sink = Sender;

    fn flow_sink(&self) -> Option<Sender> {
        self.0.and_then(CaptureHandle::sender)
    }
}

/// What the proxy loop dials with: the gate, teapot's own listeners (for the
/// loop guard), upstream TLS and the connector's bounds.
#[derive(Debug, Clone)]
pub struct RelayParts {
    /// The gate.
    pub gate: Arc<Gate>,
    /// The listeners a request must not reach (`super::loop_guard`).
    pub listeners: Vec<std::net::SocketAddr>,
    /// Upstream TLS; `None` refuses `https` targets.
    pub tls: Option<UpstreamTls>,
    /// `enforced` and the pool bounds; the timeouts come from
    /// [`ConnSettings::upstream_timeout`].
    pub connector: ConnectorSettings,
    /// Where a failed upstream certificate verification is let through
    /// (`proxy start --insecure`, bn-6vy); strict by default.
    pub insecure: InsecurePolicy,
    /// A live set shared with other connectors (bn-3uzz): when set, it is
    /// guarded instead of a copy of [`RelayParts::listeners`], so a listener
    /// that joins later is guarded by every connector built from it.
    pub shared: Option<OwnListeners>,
    /// bn-24i0: the upstream proxy every connection of the connector goes
    /// through (upstream mode, `crate::upstream::proxy`); `None` dials
    /// directly.
    pub upstream: Option<crate::upstream::proxy::UpstreamProxy>,
    /// Per-host transport choices shared with replay.
    pub backends: Arc<BackendChoice>,
    /// Engine-lifetime browser-profile backend, when compiled in.
    #[cfg(feature = "impersonate")]
    pub impersonate: Option<Arc<crate::upstream::impersonate::ImpersonateBackend>>,
}

impl RelayParts {
    /// Parts with no TLS and default connector bounds.
    #[must_use]
    pub fn new(gate: Arc<Gate>, listeners: Vec<std::net::SocketAddr>) -> Self {
        Self {
            gate,
            listeners,
            tls: None,
            connector: ConnectorSettings::default(),
            insecure: InsecurePolicy::strict(),
            shared: None,
            upstream: None,
            backends: Arc::default(),
            #[cfg(feature = "impersonate")]
            impersonate: None,
        }
    }

    /// The set this connector guards: the shared one, else a fresh one.
    fn set(&self) -> OwnListeners {
        self.shared
            .clone()
            .unwrap_or_else(|| OwnListeners::new(self.listeners.clone()))
    }

    /// The connector: admits through the loop guard and the gate, connects
    /// within `settings.upstream_timeout` (one attempt at most the default
    /// attempt bound).
    #[must_use]
    pub fn connector<R: Resolve, D: Dial>(
        self,
        clock: &SharedClock,
        resolver: &Arc<R>,
        dialer: &Arc<D>,
        settings: &ConnSettings,
    ) -> Connector<R, D> {
        let listeners = self.set();
        self.connector_guarding(listeners, clock, resolver, dialer, settings)
    }

    /// [`RelayParts::connector`] guarding the shared set `listeners`
    /// instead of a fixed copy of [`RelayParts::listeners`].
    fn connector_guarding<R: Resolve, D: Dial>(
        self,
        listeners: OwnListeners,
        clock: &SharedClock,
        resolver: &Arc<R>,
        dialer: &Arc<D>,
        settings: &ConnSettings,
    ) -> Connector<R, D> {
        let admit: Arc<dyn Admit> = Arc::new(LoopGuard::new(
            Arc::clone(&self.gate) as Arc<dyn Admit>,
            listeners,
        ));
        let overall = settings.upstream_timeout;
        let connector = Connector::new(ConnectorParts {
            resolver: Arc::clone(resolver),
            dialer: Arc::clone(dialer),
            admit,
            tls: self.tls,
            insecure: self.insecure,
            clock: clock.clone(),
            settings: ConnectorSettings {
                overall_timeout: overall,
                attempt_timeout: self.connector.attempt_timeout.min(overall),
                ..self.connector
            },
        })
        .with_proxy(self.upstream)
        .with_backend_choice(self.backends);
        #[cfg(feature = "impersonate")]
        let connector = match self.impersonate {
            Some(backend) => connector.with_alternate_backend(backend),
            None => connector,
        };
        connector
    }
}

impl<R: Resolve + 'static, D: Dial> ConnContext<R, D> {
    /// The context with `parts`' gate and a connector built from them.
    #[must_use]
    pub fn with_relay(self, parts: RelayParts) -> Self {
        let gate = Arc::clone(&parts.gate);
        // bn-2bfz: one set for the guard and the context, so a listener
        // that joins later is guarded by both.
        let listeners = parts.set();
        let connector = parts.connector_guarding(
            listeners.clone(),
            &self.clock,
            &self.resolver,
            &self.dialer,
            &self.settings,
        );
        Self {
            gate,
            connector: Arc::new(connector),
            listeners,
            ..self
        }
    }
}

/// Serves HTTP/1 on `client` until the connection ends (module docs). The
/// entry point for the dispatcher and for bn-3cn's intercepted streams.
pub async fn serve_http1<S, R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    client: S,
    info: ConnInfo,
) -> Ended
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
{
    match serve_requests(cx, ctx, client, info, Vec::new()).await {
        Served::Ended(ended) => ended,
        Served::Connect(c) => {
            let ConnectHead {
                client,
                head,
                leftover,
                facts,
                role,
            } = *c;
            // Boxed: `connect::serve` with the inner loop is a large future,
            // kept off the connection task's stack.
            Box::pin(hand_off(cx, ctx, client, *head, leftover, facts, role)).await
        }
    }
}

/// Runs one HTTP/2 stream through the same exchange, gate, and upstream relay.
pub(super) async fn serve_h2_stream<R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    facts: ConnectionFacts,
    role: ListenerRole,
    tags: Vec<String>,
    stream: super::h2::StreamClient,
    h2: super::h2::StreamExchange,
) -> Ended
where
    R: Resolve + 'static,
    D: Dial,
{
    let mut conn = Http1 {
        cx,
        ctx,
        client: stream,
        facts,
        role,
        reader: MessageReader::requests(Limits::default()),
        pending: Vec::new(),
        client_ended: false,
        inside_tunnel: true,
        shut: false,
        tags,
        h2: Some(h2),
    };
    match conn.exchange().await {
        Next::End(ended) => ended,
        Next::Again => Ended::Clean,
        Next::Connect(_) => unreachable!("HTTP/2 requests cannot enter the HTTP/1 tunnel"),
    }
}

/// How [`serve_requests`] ended.
enum Served<S> {
    Ended(Ended),
    Connect(Box<ConnectHead<S>>),
}

/// A `CONNECT` read on the main stream, with the stream to hand off.
struct ConnectHead<S> {
    client: S,
    head: Box<Head>,
    leftover: Vec<u8>,
    facts: ConnectionFacts,
    role: ListenerRole,
}

/// The request loop without the `CONNECT` hand-off. The tunnel's inner loop
/// enters here: calling [`serve_http1`] from inside `connect::serve` would
/// instantiate it for ever-deeper stream types. `tags` go on every flow
/// read (bn-2nel: an intercepted `CONNECT`'s `tls_connect` tags).
async fn serve_requests<S, R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    client: S,
    info: ConnInfo,
    tags: Vec<String>,
) -> Served<S>
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
{
    let mut conn = Http1 {
        cx,
        ctx,
        client,
        facts: info.facts,
        role: info.role,
        reader: MessageReader::requests(Limits::default()),
        pending: info.first,
        client_ended: false,
        inside_tunnel: info.inside_tunnel,
        shut: false,
        tags,
        h2: None,
    };
    match conn.run().await {
        RunEnd::Ended(Ended::Clean) if conn.shut => Served::Ended(Ended::Clean),
        RunEnd::Ended(Ended::Clean) => {
            // A clean end shuts the stream down (`close_notify` inside TLS).
            let limit = ctx.settings.idle_timeout;
            let _ = asupersync::time::timeout(cx.now(), limit, conn.client.shutdown()).await;
            Served::Ended(Ended::Clean)
        }
        RunEnd::Ended(ended) => Served::Ended(ended),
        RunEnd::Connect(head) => {
            let Http1 {
                client,
                facts,
                role,
                pending,
                ..
            } = conn;
            Served::Connect(Box::new(ConnectHead {
                client,
                head,
                leftover: pending,
                facts,
                role,
            }))
        }
    }
}

/// A `CONNECT` head: the connection is `connect::serve`'s from here, with
/// the bytes read past the head.
async fn hand_off<S, R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    client: S,
    head: Head,
    leftover: Vec<u8>,
    facts: ConnectionFacts,
    role: ListenerRole,
) -> Ended
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
{
    let capture = CtxCapture(ctx.capture.as_ref());
    let env = ConnectEnv {
        gate: &ctx.gate,
        tunnels: &*ctx.connector,
        interception: &ctx.interception,
        inner: &Http1Loop,
        capture: &capture,
    };
    let request = head.into_request(Timing::starting(ctx.clock.now_utc()));
    let provenance = match role {
        ListenerRole::Main => Provenance::Relayed,
        ListenerRole::Job(_) | ListenerRole::Unknown => Provenance::Originated,
    };
    let outcome = connect::serve(
        cx,
        ctx,
        &env,
        client,
        ConnectRequest {
            request,
            leftover,
            facts,
            provenance,
        },
    )
    .await;
    tracing::debug!(route = ?outcome.route, "connect ended");
    outcome.ended
}

/// How the request loop ended.
enum RunEnd {
    Ended(Ended),
    /// A `CONNECT` head, to hand off.
    Connect(Box<Head>),
}

/// What ended an exchange early, for the counters and the connection's end.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cause {
    None,
    ClientGone,
    TimedOut(TimeoutKind),
    Refused,
    Upstream(String),
    Cancelled,
}

/// bn-2f35r: tag of a flow whose response teapot ended because its client read
/// too slowly while others waited for the same connection to the server.
const SLOW_CLIENT_TAG: &str = "h2-slow-client";
/// Tag of a flow whose client did not get every informational response (1xx) of the
/// server, because it read too slowly (bn-2fg17).
const INTERIM_DROPPED_TAG: &str = "h2-1xx-dropped";

/// After an exchange.
enum Next {
    Again,
    End(Ended),
    Connect(Box<Head>),
}

/// One input, or the end of the exchange without one.
enum Got {
    Input(Input),
    /// Shutdown: a read or write gave `Interrupted`.
    Cancelled,
    /// The header timeout ran out inside a head.
    HeadTimeout,
    /// A `CONNECT` head (bn-3cn's).
    Connect(Box<Head>),
    /// teapot answers itself: the setup page (bn-ra2).
    Setup(Box<setup_page::Answer>),
}

/// The upstream side of one exchange.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one upstream connection, each read in one place"
)]
struct Leg<St> {
    conn: Connected<St>,
    reader: MessageReader,
    pending: Vec<u8>,
    /// The upstream ended its stream, or a read or write on it failed.
    eof: bool,
    /// A read or write failed: never reuse.
    broken: bool,
    /// A read failed (a reset): the end of stream is not the end of an
    /// until-close body (`streaming::upstream_closed`).
    read_failed: bool,
    /// Any response byte arrived.
    got_bytes: bool,
    /// bn-2iq: ends the exchange (and a `101` relay) when the pass no longer
    /// allows this connection (`gate::lease`).
    lease: Lease,
    _open: OpenGuard,
}

impl<St> Leg<St> {
    const fn reusable(&self) -> bool {
        !self.eof
            && !self.broken
            && self.pending.is_empty()
            && self.reader.is_paused()
            && self.reader.read_ahead_len() == 0
    }
}

/// [`Flight::unstarted`].
struct Unstarted {
    permit: Permit,
    start: Start,
}

/// One exchange in flight.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one exchange, each read in one place"
)]
struct Flight<St> {
    ex: Exchange,
    recorder: FlowCapture<Sender>,
    leg: Option<Leg<St>>,
    h2_leg: Option<upstream_h2::Leg>,
    h2_plan: Option<upstream_h2::Plan>,
    unit: Option<crate::allocator::Units>,
    /// bn-1wv04: a request on its HTTP/1 connection with no byte out yet
    /// ([`Http1::send`]).
    unstarted: Option<Unstarted>,
    /// bn-16w2u: why the backend refused the request, for a job's client.
    backend_refusal: Option<&'static str>,
    /// bn-16w2u: why the backend refused the body as it was written; the
    /// job lists it when the exchange ends.
    body_refusal: Option<RefusalReason>,
    /// bn-16w2u: the route the request was opened for: an override may
    /// change before its body is refused.
    route: Option<Route>,
    dial: Option<DialRequest>,
    clearance: Option<crate::clearance::EmissionAuthorization>,
    clearance_lease: Option<crate::clearance::EmissionLease>,
    /// Capability-authenticated request before any relay stage mutation.
    solve_browser_request: Option<crate::clearance::jobs::AuthenticBrowserRequest>,
    target: Option<Target>,
    permit: Option<Permit>,
    method: Vec<u8>,
    finish: Option<Finish>,
    head_seen: bool,
    head_since: Time,
    resp_since: Time,
    resp_head_seen: bool,
    /// The final response is `text/event-stream`.
    event_stream: bool,
    bodies: BodyCapture,
    written: Vec<u8>,
    written_total: u64,
    /// The upstream transport may have emitted more than the recorded wire prefix.
    wire_unknown: bool,
    /// An alternate transport authenticated a peer response head for this
    /// exact transaction, proving dispatch without inventing byte counts.
    authenticated_dispatch: bool,
    /// [`crate::replay::WIRE_UNKNOWN_TAG`] was already recorded for this flow.
    wire_unknown_tagged: bool,
    /// bn-23vf: tags recorded with the flow's end, in one batch: the
    /// sandbox gate's cut.
    final_tags: Vec<String>,
    /// bn-23vf: after the sandbox gate's cut, the one budget of the cut's
    /// records ([`streaming::Finalize`]).
    finalize: Option<streaming::Finalize>,
    body_consumed: u64,
    retried: bool,
    client_failed: bool,
    cause: Cause,
    /// bn-22q: request bytes not written yet because the upstream answered
    /// while they were being written; at most the piece being written (no
    /// request event is read while this holds bytes). Written once the
    /// answer was looked at, dropped when it was a final response.
    unsent: Vec<u8>,
    /// bn-g4f: an edited relayed request is originated work (`crate::stop`):
    /// its ticket, checked before every upstream write.
    ticket: Option<Arc<crate::stop::Ticket>>,
    /// A final response arrived while the request body was still being
    /// streamed: the client connection closes with a lingering close.
    upload_cut: bool,
    /// bn-1mko: the request body bytes written upstream, so the request as
    /// sent records exactly those (`sent`).
    sent: sent::SentBody,
    /// Manual clearance capture is considered once, only after the complete
    /// request head crossed the real transport flush boundary.
    clearance_capture_checked: bool,
    /// bn-1he: the message held in the intercept queue, waiting.
    held: Option<(
        crate::intercept::queue::Waiter,
        crate::intercept::queue::Hold,
    )>,
    /// bn-39op: the Lua hook call to send, waiting for its reply.
    hook: Option<crate::lua::stage::HookSend>,
    /// bn-241n: on a job's listener, the job's admission of this request,
    /// settled when the exchange is over.
    job: Option<crate::jobs::listener::JobSend>,
}

struct Http1<'a, S, R, D: Dial> {
    cx: &'a Cx,
    ctx: &'a ConnContext<R, D>,
    client: S,
    facts: ConnectionFacts,
    role: ListenerRole,
    reader: MessageReader,
    /// Client bytes read and not yet fed to `reader`, in order.
    pending: Vec<u8>,
    /// The client ended its stream (or a read failed).
    client_ended: bool,
    /// Already inside a `CONNECT` tunnel.
    inside_tunnel: bool,
    /// The client stream was already shut down (a lingering close).
    shut: bool,
    /// bn-2nel: tags for every flow of the connection (`serve_requests`).
    tags: Vec<String>,
    h2: Option<super::h2::StreamExchange>,
}

impl<S, R, D> Http1<'_, S, R, D>
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
{
    const fn settings(&self) -> ConnSettings {
        self.ctx.settings
    }

    async fn run(&mut self) -> RunEnd {
        let mut wait = (self.settings().header_timeout, TimeoutKind::Header);
        loop {
            if self.pending.is_empty() {
                if self.client_ended {
                    return RunEnd::Ended(Ended::Clean);
                }
                if let Err(ended) = self.first_byte(wait).await {
                    return RunEnd::Ended(ended);
                }
            }
            match self.exchange().await {
                Next::Again => wait = (self.settings().idle_timeout, TimeoutKind::Idle),
                Next::End(ended) => return RunEnd::Ended(ended),
                Next::Connect(head) => return RunEnd::Connect(head),
            }
        }
    }

    /// Waits for the first byte of the next request.
    async fn first_byte(&mut self, (limit, kind): (Duration, TimeoutKind)) -> Result<(), Ended> {
        let mut chunk = vec![0_u8; self.ctx.streaming.piece];
        let read = read_some(&mut self.client, &mut chunk);
        match asupersync::time::timeout(self.cx.now(), limit, read).await {
            Err(_) if self.cx.is_cancel_requested() => Err(Ended::Cancelled),
            Err(_) => Err(Ended::Timeout(kind)),
            Ok(Ok(0)) => Err(Ended::Clean),
            Ok(Ok(n)) => {
                self.pending.extend_from_slice(&chunk[..n]);
                Ok(())
            }
            Ok(Err(e)) => Err(read_ended(&e, Position::Boundary)),
        }
    }

    // ----- one exchange ----------------------------------------------------

    #[allow(
        clippy::too_many_lines,
        reason = "one exchange keeps every protocol state field explicit through pipeline completion"
    )]
    async fn exchange(&mut self) -> Next {
        let ctx = self.ctx;
        let Some(flow) = ctx.intercept.queue().begin_flow() else {
            return Next::End(Ended::Cancelled);
        };
        let now = self.cx.now();
        let parts = ExchangeParts {
            clock: ctx.clock.clone(),
            facts: self.facts.clone(),
            provenance: ctx.job.as_ref().map_or_else(
                || FlowProvenance::from_listener(self.role),
                |job| job.provenance(),
            ),
            stages: ctx.streaming.stages.clone(),
            // bn-241n: on a job's listener the job refuses (and lists) at the dial.
            gate: ctx.job.as_ref().map_or_else(
                || {
                    Arc::new(crate::gate::pipeline::RelayGate(Arc::clone(&ctx.gate)))
                        as Arc<dyn RequestGate>
                },
                |_| crate::jobs::listener::deferring_gate(&ctx.gate),
            ),
            limits: ctx.streaming.limits,
            next_hop: NextHop::Origin,
            client_cookies: ctx.job.as_ref().and_then(|job| job.client_cookies()),
            started_at: ctx.clock.now_utc(),
        };
        let mut fl = Flight {
            // bn-arg6: a reverse listener routes every request to its target.
            ex: Exchange::new(parts)
                .with_reverse(ctx.reverse.clone())
                .with_h2_stream(self.h2.as_ref().map(super::h2::StreamExchange::id)),
            recorder: FlowCapture::new(
                ctx.capture_sender(),
                Arc::clone(&ctx.capture_counters),
                &ctx.bus,
            ),
            leg: None,
            h2_leg: None,
            h2_plan: None,
            unit: None,
            unstarted: None,
            backend_refusal: None,
            body_refusal: None,
            route: None,
            dial: None,
            clearance: None,
            clearance_lease: None,
            solve_browser_request: None,
            target: None,
            permit: None,
            method: Vec::new(),
            finish: None,
            head_seen: false,
            head_since: now,
            resp_since: now,
            resp_head_seen: false,
            event_stream: false,
            bodies: BodyCapture::default(),
            written: Vec::new(),
            written_total: 0,
            wire_unknown: false,
            authenticated_dispatch: false,
            wire_unknown_tagged: false,
            final_tags: Vec::new(),
            finalize: None,
            body_consumed: 0,
            retried: false,
            client_failed: false,
            cause: Cause::None,
            unsent: Vec::new(),
            ticket: None,
            upload_cut: false,
            sent: sent::SentBody::default(),
            clearance_capture_checked: false,
            held: None,
            hook: None,
            job: None,
        };
        loop {
            // bn-23vf: only a refusal during this step counts below.
            let _ = crate::browser::gate::take_refusal();
            let got = match fl.ex.wants() {
                Want::Nothing => break,
                Want::Request => self.request_input(&mut fl).await,
                Want::Connection => {
                    // bn-23vf: admission, resolving and the dial may wait on
                    // anything (a job's admission, the allocator, a
                    // resolver, the connector) and read nothing: a close of
                    // the browser's sandbox gate ends the whole wait, up to
                    // an HTTP/2 open, which reports its own cut.
                    let committed = AtomicBool::new(false);
                    let connect = self.connect_input(&mut fl, &committed);
                    crate::browser::gate::unless_revoked_until(&committed, connect)
                        .await
                        .unwrap_or_else(|_| gate_closed_before_connecting())
                }
                Want::Response if fl.ticket.is_none() => self.response_input(&mut fl, false).await,
                Want::RequestOrResponse if fl.ticket.is_none() => {
                    self.response_input(&mut fl, true).await
                }
                // bn-27oj: every wait of originated work is cut by a stop.
                // Boxed: the cut wait would otherwise grow this future.
                Want::Response => Box::pin(self.cut_response(&mut fl, false)).await,
                Want::RequestOrResponse => Box::pin(self.cut_response(&mut fl, true)).await,
                Want::Decision => self.decision_input(&mut fl).await,
                // bn-39op: at most the hook deadline; nothing blocks a worker.
                Want::HookReply => Box::pin(Self::hook_input(self.cx, &mut fl)).await,
            };
            let input = match got {
                Got::Input(input) => self.gate_cut_if_refused(&mut fl, input),
                Got::Cancelled => return self.cancelled(&mut fl).await,
                Got::HeadTimeout => return self.head_timeout().await,
                Got::Setup(answer) => return self.setup_reply(&answer).await,
                Got::Connect(head) if !self.inside_tunnel => return Next::Connect(head),
                Got::Connect(_) => return self.connect_inside_tunnel().await,
            };
            // bn-1mko: a write that settled (its rest written or dropped)
            // lets the events held for it be recorded, before the input
            // that settled it.
            if fl.unsent.is_empty() && fl.sent.holds() && fl.sent.ready() {
                Self::record_sent(self.cx, self.ctx.relay.capture_give_up, &mut fl).await;
            }
            let receive_credit = match &input {
                Input::Request(Event::BodyChunk(data)) => data.len(),
                _ => 0,
            };
            let mut actions = fl.ex.handle(input);
            loop {
                match self.perform(&mut fl, actions).await {
                    Err(()) => return self.cancelled(&mut fl).await,
                    Ok(Some(follow)) if fl.ex.wants() != Want::Nothing => {
                        let follow = self.gate_cut_if_refused(&mut fl, follow);
                        actions = fl.ex.handle(follow);
                    }
                    Ok(_) => break,
                }
            }
            if let Some(h2) = &self.h2 {
                h2.release(receive_credit);
            }
        }
        self.finished(fl, flow).await
    }

    /// The exchange is over: count it, settle both connections.
    async fn finished(
        &mut self,
        mut fl: Flight<D::Stream>,
        flow: crate::intercept::queue::FlowGuard,
    ) -> Next {
        let finish = fl.finish.unwrap_or(Finish {
            state: FlowState::Error,
            client: After::Close,
            upstream: After::Close,
        });
        let had_upstream = fl.leg.is_some() || fl.h2_leg.is_some() || fl.retried;
        self.ctx
            .counters
            .flow(outcome(&fl.cause, finish.state, had_upstream));
        // bn-2iph: an answer read on a job's listener goes to the job's
        // blocked-host count, with the classify stage's own verdict.
        if let (Some(send), Some(request), Some(_)) = (
            fl.job.as_ref(),
            fl.ex.sent_request(),
            fl.ex.received_response(),
        ) {
            let _ = send.answered(request, fl.ex.challenge());
        }
        // bn-241n: the job's request was sent once it started.
        if let Some(send) = fl.job.take() {
            let sent = had_upstream && fl.unstarted.as_ref().is_none_or(|u| u.start.counted());
            // bn-16w2u: refused once its body was read: the job's refusal,
            // as one at the dial is.
            let refusal = fl
                .body_refusal
                .take()
                .or_else(|| fl.ex.backend_refusal().map(RefusalReason::from))
                .zip(fl.route.take())
                .and_then(|(reason, route)| {
                    BackendRefusal::of(&ConnectErrorKind::BackendRefused { reason, route })
                });
            if let Some(refusal) = &refusal {
                send.record_backend_refusal(&fl.method, refusal);
            }
            match refusal {
                Some(refusal) if !sent => send.refused(refusal.code),
                _ => send.settle(sent, matches!(fl.cause, Cause::Upstream(_))),
            }
        }
        tracing::debug!(
            connection = ?self.facts.id,
            flow = ?fl.recorder.flow(),
            state = ?finish.state,
            "exchange finished"
        );
        let leg = fl.leg.take();
        if self.h2.is_none()
            && finish.client == After::Tunnel
            && let Some(leg) = leg
        {
            drop(flow);
            return Next::End(self.tunnel(leg, &mut fl).await);
        }
        if let Some(leg) = leg
            && finish.upstream == After::Reuse
            && leg.reusable()
        {
            self.ctx.connector.release(leg.conn);
        }
        if self.h2.is_none()
            && finish.client == After::Reuse
            && fl.cause == Cause::None
            && !fl.client_failed
            && self.reader.resume()
        {
            return Next::Again;
        }
        if self.h2.is_none()
            && fl.upload_cut
            && fl.cause == Cause::None
            && !fl.client_failed
            && !self.client_ended
        {
            // bn-22q: the client may still be sending the body the server
            // did not want; close in stages (RFC 9112 9.6). The upstream is
            // already closed.
            self.pending.clear();
            let (idle, piece) = (self.settings().idle_timeout, self.ctx.streaming.piece);
            upload::linger(self.cx, &mut self.client, idle, piece).await;
            self.shut = true;
        }
        Next::End(ended_for(&fl.cause, finish.state))
    }

    // ----- the request side -------------------------------------------------

    async fn request_input(&mut self, fl: &mut Flight<D::Stream>) -> Got {
        let mut chunk = vec![0_u8; self.ctx.streaming.piece];
        loop {
            if let Some(got) = self.feed_request(fl) {
                return got;
            }
            if self.client_ended {
                return self.client_closed(fl);
            }
            let limit = if fl.head_seen {
                Some(self.settings().idle_timeout)
            } else {
                remaining(self.cx, fl.head_since, self.settings().header_timeout)
            };
            let Some(limit) = limit else {
                return Got::HeadTimeout;
            };
            let read = read_some(&mut self.client, &mut chunk);
            match asupersync::time::timeout(self.cx.now(), limit, read).await {
                Err(_) if self.cx.is_cancel_requested() => return Got::Cancelled,
                Err(_) if !fl.head_seen => return Got::HeadTimeout,
                Err(_) => {
                    return Got::Input(body_timeout(fl, limit));
                }
                Ok(Ok(0)) => self.client_ended = true,
                Ok(Ok(n)) => self.pending.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) if is_cancelled(&e) => return Got::Cancelled,
                Ok(Err(_)) => self.client_ended = true,
            }
        }
    }

    /// The client ended its stream inside a request: what the reader makes
    /// of the cut, and the client counts as gone.
    fn client_closed(&mut self, fl: &mut Flight<D::Stream>) -> Got {
        fl.cause = Cause::ClientGone;
        let Some(mut event) = self.reader.close() else {
            return Got::Input(Input::ClientGone);
        };
        if !fl.head_seen
            && let Some(capture) = &self.ctx.clearance_capture
        {
            capture.authorize_event(&self.facts, &mut event, self.ctx.clock.monotonic());
        }
        if !fl.head_seen
            && let Some(job) = &self.ctx.job
        {
            let _ = job.authorize_solve_event(&self.facts, &mut event);
        }
        Got::Input(Input::Request(event))
    }

    /// The next request event from the bytes already read, if any.
    fn feed_request(&mut self, fl: &mut Flight<D::Stream>) -> Option<Got> {
        if let Some(h2) = &mut self.h2 {
            self.pending.clear();
            let mut event = h2.request_event()?;
            if let Some(capture) = &self.ctx.clearance_capture {
                capture.authorize_event(&self.facts, &mut event, self.ctx.clock.monotonic());
            }
            if let Some(job) = &self.ctx.job {
                retain_authenticated_request(
                    &mut fl.solve_browser_request,
                    job.authorize_solve_event(&self.facts, &mut event),
                );
            }
            fl.head_seen = true;
            if let Event::BodyChunk(data) = &event {
                fl.body_consumed += data.len() as u64;
            }
            return Some(Got::Input(Input::Request(event)));
        }

        match self.reader.feed(&self.pending) {
            ReadStep::Event {
                mut event,
                consumed,
                ..
            } => {
                self.pending.drain(..consumed);
                if !fl.head_seen {
                    if let Some(capture) = &self.ctx.clearance_capture {
                        capture.authorize_event(
                            &self.facts,
                            &mut event,
                            self.ctx.clock.monotonic(),
                        );
                    }
                    if let Some(job) = &self.ctx.job {
                        fl.solve_browser_request =
                            job.authorize_solve_event(&self.facts, &mut event);
                    }
                    fl.head_seen = true;
                    if let Event::Head(head) = event {
                        log_request(&head);
                        // bn-ra2: the reserved setup name is answered here,
                        // before the gate, any dial or any lookup.
                        if let Some(answer) = self.setup_answer(&head) {
                            return Some(Got::Setup(Box::new(answer)));
                        }
                        // bn-arg6: on a reverse listener a `CONNECT` goes
                        // to the exchange, which refuses it.
                        if is_connect(&head) && self.ctx.reverse.is_none() {
                            return Some(Got::Connect(head));
                        }
                        return Some(Got::Input(Input::Request(Event::Head(head))));
                    }
                }
                if let Event::BodyChunk(data) = &event {
                    fl.body_consumed += data.len() as u64;
                }
                Some(Got::Input(Input::Request(event)))
            }
            ReadStep::NeedMore => {
                self.pending.clear();
                None
            }
            // The exchange wants more of a request the reader has finished:
            // a bug; fail closed.
            ReadStep::Paused { .. } | ReadStep::Stopped { .. } => Some(Got::Input(Input::Abort {
                reason: "the request reader stopped before the exchange did".to_owned(),
                reply: None,
            })),
        }
    }

    // ----- the dial ------------------------------------------------------------

    #[allow(
        clippy::too_many_lines,
        reason = "connection admission, clearance injection and dial outcomes are one state-machine step"
    )]
    async fn connect_input(&mut self, fl: &mut Flight<D::Stream>, committed: &AtomicBool) -> Got {
        let ctx = self.ctx;
        let Some(dial) = fl.dial.take() else {
            return Got::Input(Input::ConnectFailed(ConnectFailure::Failed(
                "no connection was asked for".to_owned(),
            )));
        };
        fl.clearance.clone_from(&dial.clearance);
        // bn-241n: on a job's listener the job decides first
        // (`jobs::listener`): own traffic, scope and pass, budgets, the unit.
        if let Some(job) = ctx.job.clone() {
            return Box::pin(self.connect_job(fl, dial, &job, committed)).await;
        }
        // bn-2bfz, bn-1hox: on a `teapot browser` session's listener a
        // request is relayed as browsing only with evidence that a page the
        // person uses asked for it (`browser::own_traffic`); the browser's
        // own calls, known or not, are answered here: nothing is resolved
        // (unless the pass must be asked) or dialled.
        if let Some(own) = ctx.own_traffic.as_ref()
            && let Some(request) = fl.ex.working_request()
            && let Some(refused) =
                own_traffic::judge_request(self.cx, ctx, own, &dial.destination.host, request).await
        {
            fl.cause = Cause::Refused;
            let mut refusal =
                PipelineRefusal::new(own_traffic::BROWSER_OWN_TRAFFIC, refused.message)
                    .with_tag(own_traffic::BROWSER_OWN_TAG);
            if refused.unknown {
                refusal = refusal.with_tag(own_traffic::BROWSER_OWN_UNKNOWN_TAG);
            }
            return Got::Input(Input::ConnectFailed(ConnectFailure::Refused(refusal)));
        }
        // The gate's request-level check on the final request: every wire
        // name goes to the address check through the permit (bn-3e1).
        let permit = {
            let Some(request) = fl.ex.working_request() else {
                return Got::Input(Input::ConnectFailed(ConnectFailure::Failed(
                    "no request to connect for".to_owned(),
                )));
            };
            // bn-arg6: a reverse request is judged without the client
            // side's names (`modes::reverse`).
            let facts = if ctx.reverse.is_some() {
                crate::modes::reverse::ReverseRoute::judged_facts(&self.facts)
            } else {
                std::borrow::Cow::Borrowed(&self.facts)
            };
            let query = GateQuery {
                request,
                destination: &dial.destination,
                provenance: fl.ex.provenance(),
                facts: &facts,
            };
            let plan = match self.h2_plan(fl, request, dial.destination.scheme) {
                Ok(plan) => plan,
                Err(no_plan) => return Self::no_plan(fl, no_plan),
            };
            let permit = plan.as_ref().map_or_else(
                || ctx.gate.permit_for(&query),
                |plan| ctx.gate.permit_h2(&query, plan.authority().as_bytes()),
            );
            fl.h2_plan = plan;
            match permit {
                Ok(permit) => permit,
                Err(refusal) => {
                    fl.cause = Cause::Refused;
                    return Got::Input(Input::Abort {
                        reason: refusal.line(),
                        reply: Some(local_reply::refusal(&refusal)),
                    });
                }
            }
        };
        // bn-g4f: an edited relayed request is teapot's act (plan 6.5).
        if let Some(refused) = Self::originate(self.cx, ctx, fl).await {
            return refused;
        }
        let Some(target) = target_of(&dial.destination) else {
            fl.cause = Cause::Upstream("unsupported destination host".to_owned());
            return Got::Input(Input::ConnectFailed(ConnectFailure::Failed(
                "the destination host cannot be connected to".to_owned(),
            )));
        };
        fl.method.clone_from(&dial.method);
        // bn-2umc: never held; counted on a held timing lane of its host.
        if let Some(lanes) = &ctx.lanes {
            lanes.relayed(&dial.destination.host);
        }
        let got = self.open(fl, &target, &permit, true, committed).await;
        fl.target = Some(target);
        fl.permit = Some(permit);
        got
    }

    /// bn-1wv04: the gate refused the request again after a wait, before
    /// anything was sent for it. On a job's listener this is the job's
    /// refusal, as one at the dial is ([`Self::connect_job`]).
    /// One the job counts sent already (a retry) stays its sent one.
    fn withdrawn(fl: &mut Flight<D::Stream>, refusal: &crate::gate::Refusal) -> Input {
        fl.cause = Cause::Refused;
        let reply = gate_reply(refusal, fl.job.is_some());
        if !fl.retried
            && fl.unstarted.as_ref().is_none_or(|u| !u.start.counted())
            && let Some(send) = fl.job.take()
        {
            send.refused(refusal.code());
        }
        Input::Abort {
            reason: refusal.line(),
            reply: Some(reply),
        }
    }

    fn h2_plan(
        &self,
        fl: &Flight<D::Stream>,
        request: &teapot_core::flow::Request,
        scheme: Scheme,
    ) -> Result<Option<upstream_h2::Plan>, NoPlan> {
        let forwarding = fl.ex.upstream_forwarding(request);
        // bn-inr9: a request that carries a clearance makes the ALPN offer
        // the clearance was earned with, whatever this listener would offer
        // otherwise. When it cannot, it is refused before any dial: a hello
        // the site does not expect would burn the clearance.
        if let Some(clearance) = &fl.clearance {
            let earned = clearance.alpn();
            // bn-2xtfq: the impersonation backend makes its own offer (`h2`
            // first where the Host field is the TLS name) on the HTTP/1
            // path; `clearance_guard` checks it before a byte is sent.
            if !earned.offers_h2()
                || clearance.egress().backend()
                    != teapot_core::flow::connection::UpstreamBackend::Native
            {
                return Ok(None);
            }
            let unavailable = |reason| {
                NoPlan::Clearance(crate::clearance::ApplyError::AlpnUnavailable { earned, reason })
            };
            if scheme != Scheme::Https {
                return Err(unavailable("a plain HTTP request has no ALPN offer"));
            }
            if self.ctx.interception.http2().is_none() {
                return Err(unavailable(
                    "proxy.http2 is off, so this listener offers http/1.1 only",
                ));
            }
            if forwarding.persistence == teapot_core::codec::serialize::Persistence::Upgrade {
                return Err(unavailable("an upgrade request is sent with http/1.1 only"));
            }
            return upstream_h2::Plan::new(
                request,
                forwarding,
                scheme,
                fl.ex.upstream_buffers_body(),
            )
            .map(Some)
            .map_err(|_| unavailable("this request has no HTTP/2 form"));
        }
        // bn-2w8r: a site binds a clearance to the TLS hello that earned it,
        // and the hello includes the ALPN offer. A job's sends (the retry
        // after the solve among them) offer HTTP/1.1 only, so the browser
        // on a solve listener earns its clearance under that offer too.
        let earns_clearance = self
            .ctx
            .job
            .as_ref()
            .is_some_and(|job| job.earns_clearance());
        if scheme != Scheme::Https
            || self.ctx.interception.http2().is_none()
            || earns_clearance
            || forwarding.persistence == teapot_core::codec::serialize::Persistence::Upgrade
        {
            return Ok(None);
        }
        match upstream_h2::Plan::new(request, forwarding, scheme, fl.ex.upstream_buffers_body()) {
            Ok(plan) => Ok(Some(plan)),
            // An HTTP/1 request without an HTTP/2 representation may still
            // travel on the ordinary HTTP/1 path (for example 1.0 without Host).
            Err(_) if self.h2.is_none() => Ok(None),
            Err(reason) => Err(NoPlan::Upstream(reason)),
        }
    }

    /// The input for a request [`Self::h2_plan`] could not plan.
    fn no_plan(fl: &mut Flight<D::Stream>, no_plan: NoPlan) -> Got {
        match no_plan {
            NoPlan::Upstream(reason) => {
                fl.cause = Cause::Upstream(reason.clone());
                Got::Input(Input::ConnectFailed(ConnectFailure::Failed(reason)))
            }
            NoPlan::Clearance(error) => {
                fl.cause = Cause::Refused;
                Got::Input(Input::ConnectFailed(ConnectFailure::Refused(
                    PipelineRefusal::new(error.code(), error.to_string()),
                )))
            }
        }
    }

    /// bn-241n: the dial on a job's listener. The job decides first
    /// (`jobs::listener::decide_request`: the browser's own traffic, the
    /// job's end, scope and pass on the final request with every address
    /// checked, `admit()`, the unit); a refusal is the job's fixed `403`,
    /// and nothing is resolved for it past the pass check or dialled.
    #[allow(
        clippy::too_many_lines,
        reason = "job policy admission and the resulting upstream leg share one transition"
    )]
    async fn connect_job(
        &mut self,
        fl: &mut Flight<D::Stream>,
        dial: DialRequest,
        job: &crate::jobs::listener::JobTraffic,
        committed: &AtomicBool,
    ) -> Got {
        let ctx = self.ctx;
        // bn-wef0: every flow of the job's listener carries the job id
        // (`flows.job`), the refused ones included.
        let id = crate::pipeline::capture::CaptureEvent::Job(job.job().id().0);
        let _ = fl.recorder.record(id, std::future::ready(())).await;
        for tag in job.solve_tags() {
            let tag = crate::pipeline::capture::CaptureEvent::Tag(tag);
            let _ = fl.recorder.record(tag, std::future::ready(())).await;
        }
        // bn-inr9: a request whose clearance offer this listener cannot
        // make is the job's refusal, decided on the job's path: refused once
        // the job has ended, otherwise listed in its result and counted
        // toward `[jobs] max-refused`.
        let mut unsendable = None;
        if let Some(request) = fl.ex.working_request() {
            match self.h2_plan(fl, request, dial.destination.scheme) {
                Ok(plan) => fl.h2_plan = plan,
                Err(NoPlan::Clearance(error)) => unsendable = Some(error),
                Err(no_plan) => return Self::no_plan(fl, no_plan),
            }
        }
        let decided = {
            let Some(request) = fl.ex.working_request() else {
                return Got::Input(Input::ConnectFailed(ConnectFailure::Failed(
                    "no request to connect for".to_owned(),
                )));
            };
            let query = GateQuery {
                request,
                destination: &dial.destination,
                provenance: fl.ex.provenance(),
                facts: &self.facts,
            };
            match unsendable {
                Some(error) => Err(job.refuse_unsendable(
                    &query,
                    error.code(),
                    format!("refused ({}); {error}", error.code()),
                )),
                None => {
                    job.decide_request_for_wire(
                        self.cx,
                        ctx,
                        &query,
                        fl.h2_plan.as_ref().map(|plan| plan.authority().as_bytes()),
                        fl.ex.dial_request_body(),
                    )
                    .await
                }
            }
        };
        let go = match decided {
            Ok(go) => go,
            Err(refused) => {
                fl.cause = Cause::Refused;
                if let Some(tag) = refused.tag() {
                    let tag = crate::pipeline::capture::CaptureEvent::Tag(tag.to_owned());
                    let _ = fl.recorder.record(tag, std::future::ready(())).await;
                }
                return Got::Input(Input::Abort {
                    reason: refused.line(),
                    reply: Some(refused.reply()),
                });
            }
        };
        let (permit, ticket, send) = go.into_parts();
        fl.ticket = ticket.map(Arc::new);
        fl.job = Some(send);
        let Some(target) = target_of(&dial.destination) else {
            fl.cause = Cause::Upstream("unsupported destination host".to_owned());
            return Got::Input(Input::ConnectFailed(ConnectFailure::Failed(
                "the destination host cannot be connected to".to_owned(),
            )));
        };
        fl.method.clone_from(&dial.method);
        let got = self.open(fl, &target, &permit, true, committed).await;
        // bn-1u4m: the unit is used once the request starts (over HTTP/2 it
        // has; over HTTP/1 see [`Self::start`]); a refusal at the dial (the
        // connector's address check) is the job's refusal: listed, its unit
        // given back.
        if fl.leg.is_some() || fl.h2_leg.is_some() {
            if fl.h2_leg.is_some()
                && let Some(send) = fl.job.as_mut()
            {
                send.connected();
            }
            // bn-y140: an admitted request with its connection is the job's
            // own, sent as the session the listener is bound to (from the
            // binding, never the request's cookies). Refused rows (own
            // traffic, scope, pass, a refusal at the dial) never get here.
            if let Some(name) = job.session() {
                let session = crate::pipeline::capture::CaptureEvent::Session(name.to_owned());
                let _ = fl.recorder.record(session, std::future::ready(())).await;
            }
        } else if let Got::Input(Input::ConnectFailed(ConnectFailure::Refused(refusal))) = &got
            && let Some(send) = fl.job.take()
        {
            send.refused(&refusal.code);
            // The listener's own fixed `403`, as for every refusal it makes
            // (the code in `X-Teapot-Refused`, no request text). A backend
            // refusal says why (bn-16w2u).
            let reply = fl.backend_refusal.take().map_or_else(
                || crate::jobs::listener::dial_refusal_reply(&refusal.code),
                |reason| crate::jobs::listener::backend_refusal_reply(&refusal.code, reason),
            );
            fl.cause = Cause::Refused;
            fl.target = Some(target);
            fl.permit = Some(permit);
            return Got::Input(Input::Abort {
                reason: refusal.to_string(),
                reply: Some(reply),
            });
        }
        fl.target = Some(target);
        fl.permit = Some(permit);
        got
    }

    /// bn-g4f: a relayed request a stage edited (a rule, the intercept
    /// editor) is originated work (plan 6.5, decided 2026-11-19). It is
    /// admitted under the stop path (`crate::stop`, refused while a pass
    /// stop is latched), and when its destination changed
    /// (`FlowProvenance::spends_unit`) it draws one unit from the allocator
    /// before anything is dialled; a content edit draws none. The scope and
    /// pass checks were made by the gate just before. `Some` is the refusal
    /// to deliver.
    async fn originate(
        cx: &Cx,
        ctx: &ConnContext<R, D>,
        fl: &mut Flight<D::Stream>,
    ) -> Option<Got> {
        let provenance = fl.ex.provenance();
        if provenance.entered() != Provenance::Relayed || provenance.is_relayed() {
            return None;
        }
        let spends = provenance.spends_unit();
        let refuse = |fl: &mut Flight<D::Stream>, code: &str, message: String| {
            fl.cause = Cause::Refused;
            Some(Got::Input(Input::ConnectFailed(ConnectFailure::Refused(
                PipelineRefusal::new(code, message),
            ))))
        };
        if fl.ticket.is_none()
            && let Some(stop) = &ctx.stop
        {
            // bn-1he: an intercept edit is labelled as such; one ticket either way.
            let work = if fl.ex.intercept_edited() {
                crate::stop::Work::new(
                    crate::stop::WorkKind::InterceptResume,
                    "an intercepted request resumed with edits",
                )
            } else {
                crate::stop::Work::new(
                    crate::stop::WorkKind::Rule,
                    "a relayed request a stage edited",
                )
            };
            match stop.admit(work) {
                Ok(ticket) => fl.ticket = Some(Arc::new(ticket)),
                Err(refused) => {
                    let message = format!("{refused}; fix: {}", refused.fix_text());
                    return refuse(fl, refused.reason.as_str(), message);
                }
            }
        }
        if !spends {
            return None;
        }
        let draw = crate::allocator::Draw::origin(crate::allocator::Origin::Relayed {
            destination_changed: true,
        });
        let used = match ctx.allocator.reserve(cx, draw).await {
            // Used when the request starts ([`Self::start`]); a refusal
            // before that gives it back (bn-1wv04).
            Ok(units) if units.left() > 0 => {
                fl.unit = Some(units);
                Ok(())
            }
            Ok(_) => Err(crate::allocator::AllocError::Exhausted),
            Err(e) => Err(e),
        };
        match used {
            Ok(()) => None,
            Err(e) => {
                use teapot_api::registry::Failure as _;
                let message = e
                    .fix()
                    .map_or_else(|| e.to_string(), |fix| format!("{e}; fix: {fix}"));
                refuse(fl, e.reason(), message)
            }
        }
    }

    /// Opens (or takes from the pool, with `pooled`) a connection for the
    /// exchange, watching the client.
    #[allow(
        clippy::too_many_lines,
        reason = "keeps the connection watch, failure classification and attachment together"
    )]
    async fn open(
        &mut self,
        fl: &mut Flight<D::Stream>,
        target: &Target,
        permit: &Permit,
        pooled: bool,
        committed: &AtomicBool,
    ) -> Got {
        let ctx = self.ctx;
        // bn-1n7ys: a relayed request holds no ticket, so the shutdown's
        // cutoff is asked about here, for every connection of an exchange.
        if let Some(refused) = ctx
            .stop
            .as_ref()
            .and_then(crate::stop::StopController::shutdown_refusal)
        {
            fl.cause = Cause::Refused;
            let message = format!("{refused}; fix: {}", refused.fix_text());
            return Got::Input(Input::ConnectFailed(ConnectFailure::Refused(
                PipelineRefusal::new(refused.reason.as_str(), message),
            )));
        }
        // bn-inr9: the plan is consumed by the first dial. A request that
        // carries a clearance earned with `h2` needs it on every dial (a
        // fresh retry included), so it is built again from the clearance:
        // without it the dial would offer HTTP/1.1 only.
        let mut plan = fl.h2_plan.take();
        if plan.is_none()
            && fl
                .clearance
                .as_ref()
                .is_some_and(|clearance| clearance.alpn().offers_h2())
            && let Some(request) = fl.ex.working_request()
        {
            match self.h2_plan(fl, request, target.scheme) {
                Ok(rebuilt) => plan = rebuilt,
                Err(no_plan) => return Self::no_plan(fl, no_plan),
            }
        }
        let connector: &Connector<R, D> = &ctx.connector;
        let watch = Watch {
            client: &mut self.client,
            pending: &mut self.pending,
            max_pending: ctx.settings.max_pipelined,
            wake_on_data: false,
            ended: self.client_ended,
        };
        let Some(request) = fl.ex.working_request() else {
            return Got::Input(Input::ConnectFailed(ConnectFailure::Failed(
                "no request to connect for".to_owned(),
            )));
        };
        let purpose = if pooled {
            Purpose::Http
        } else {
            Purpose::Retry
        };
        let head = RequestHead::Relay(request, fl.ex.upstream_forwarding(request));
        let expected_backend = fl
            .clearance
            .as_ref()
            .map(|clearance| clearance.egress().backend());
        let connect = async {
            if let Some(plan) = &plan {
                connector
                    .negotiate_h2(
                        self.cx,
                        target,
                        permit,
                        head,
                        plan.authority(),
                        expected_backend,
                    )
                    .await
            } else {
                connector
                    .connect_request(
                        self.cx,
                        target,
                        permit,
                        head,
                        purpose,
                        pooled,
                        expected_backend,
                        None,
                    )
                    .await
                    .map(Negotiated::Http1)
            }
        };
        // bn-27oj: a stop cuts the dial of an edited request.
        let ticket = fl.ticket.clone();
        let watched_connect = Box::pin(watched(self.cx, watch, None, connect));
        let outcome = match &ticket {
            Some(ticket) => match ticket.cut(self.cx, watched_connect).await {
                Ok(outcome) => outcome,
                Err(stopped) => return self.stopped(fl, &stopped).await,
            },
            None => watched_connect.await,
        };
        match outcome {
            Watched::Done(Ok(Negotiated::Http2(conn))) => {
                let plan = plan.expect("only a planned connection offers HTTP/2");
                // bn-23vf: from here a cut is the HTTP/2 open's own.
                committed.store(true, Ordering::SeqCst);
                Box::pin(self.attach_h2(fl, target, permit, conn, plan)).await
            }
            Watched::Done(Ok(Negotiated::Http1(conn))) => {
                fl.unstarted = Some(Unstarted {
                    permit: permit.clone(),
                    start: Start::default(),
                });
                if !conn.record.reused {
                    ctx.counters.dial_started();
                }
                let lease = ctx
                    .gate
                    .lease(conn.addr(), Some(permit), host_name(&target.host));
                fl.route = conn.route().cloned();
                fl.ex.set_upstream_backend(conn.backend());
                fl.ex.set_upstream_impersonation(
                    conn.record.impersonate_profile.clone(),
                    conn.record.negotiated_alpn.clone(),
                );
                let upstream = Upstream {
                    server_addr: conn.addr(),
                    server_tls: conn.record.tls.as_ref().and_then(TlsRecord::server_tls),
                    // With a pass attached, an admission with no
                    // destination is off-pass (gate::decide, "Relay").
                    off_pass: conn.record.destination.is_none() && ctx.gate.is_bound(),
                };
                fl.leg = Some(Leg {
                    conn,
                    reader: MessageReader::responses(&fl.method, Limits::default()),
                    pending: Vec::new(),
                    eof: false,
                    broken: false,
                    read_failed: false,
                    got_bytes: false,
                    lease,
                    _open: ctx.counters.upstream_opened(),
                });
                fl.resp_since = self.cx.now();
                Got::Input(Input::Connected(upstream))
            }
            // bn-16w2u: a job lists what the backend refused.
            Watched::Done(Err(e)) if let Some(refusal) = BackendRefusal::of(&e.kind) => {
                fl.cause = Cause::Refused;
                if let Some(send) = &fl.job {
                    send.record_backend_refusal(&fl.method, &refusal);
                }
                fl.backend_refusal = Some(refusal.client);
                Got::Input(Input::ConnectFailed(ConnectFailure::Refused(
                    PipelineRefusal::new(refusal.code, e.to_string()),
                )))
            }
            Watched::Done(Err(e)) => match e.kind {
                ConnectErrorKind::Cancelled => Got::Cancelled,
                // bn-24i0: a refused upstream proxy address is a refusal too.
                ConnectErrorKind::Refused { .. } | ConnectErrorKind::ProxyRefused { .. } => {
                    fl.cause = Cause::Refused;
                    Got::Input(Input::ConnectFailed(ConnectFailure::Refused(
                        reported_connect_refusal(&e),
                    )))
                }
                // bn-1wv04: as the pipeline's gate refuses it.
                ConnectErrorKind::OutOfScope(refusal) => Got::Input(Self::withdrawn(fl, &refusal)),
                ConnectErrorKind::TimedOut { .. } => {
                    ctx.counters.dial_started();
                    ctx.counters.dial_failed();
                    // bn-3rvui: a failed dial counts toward the target's
                    // stop in the job.
                    if let Some(send) = fl.job.as_mut() {
                        send.dial_failed();
                    }
                    fl.cause = Cause::TimedOut(TimeoutKind::Upstream);
                    Got::Input(abort(&e.to_string(), 504, "Gateway Timeout"))
                }
                _ => {
                    ctx.counters.dial_started();
                    ctx.counters.dial_failed();
                    if let Some(send) = fl.job.as_mut() {
                        send.dial_failed();
                    }
                    let text = e.to_string();
                    fl.cause = Cause::Upstream(text.clone());
                    Got::Input(Input::ConnectFailed(ConnectFailure::Failed(text)))
                }
            },
            Watched::Gone(ClientGone::Cancelled) => Got::Cancelled,
            Watched::Gone(_) => {
                fl.cause = Cause::ClientGone;
                Got::Input(Input::ClientGone)
            }
            Watched::ClientData | Watched::TimedOut => Got::Input(Input::Abort {
                reason: "the connect wait ended without an answer".to_owned(),
                reply: None,
            }),
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "admission, connection facts and stream attachment are one transition"
    )]
    async fn attach_h2(
        &mut self,
        fl: &mut Flight<D::Stream>,
        target: &Target,
        permit: &Permit,
        conn: H2Connected,
        plan: upstream_h2::Plan,
    ) -> Got {
        let ctx = self.ctx;
        let Some(address) = conn.record.connected else {
            return Got::Input(Input::ConnectFailed(ConnectFailure::Failed(
                "HTTP/2 connection has no checked address".to_owned(),
            )));
        };
        let gate = ctx.gate.clone();
        let request = fl
            .ex
            .working_request()
            .expect("prepared stream request")
            .clone();
        let provenance = fl.ex.provenance().clone();
        let job_owned = fl.job.is_some();
        let charge_required = job_owned || provenance.spends_unit();
        let units = match &mut fl.job {
            Some(job) => job.take_stream_unit(),
            None => fl.unit.take(),
        };
        let destination = fl
            .ex
            .destination()
            .expect("prepared stream destination")
            .clone();
        let facts = if ctx.reverse.is_some() {
            crate::modes::reverse::ReverseRoute::judged_facts(&self.facts).into_owned()
        } else {
            self.facts.clone()
        };
        let admission = h2_wire::StreamAdmission {
            permit: permit.clone(),
            ticket: fl.ticket.clone(),
            unit: units,
            charge_required,
            recheck: Some(Box::new(move |authority| {
                let query = GateQuery {
                    request: &request,
                    destination: &destination,
                    provenance: &provenance,
                    facts: &facts,
                };
                if job_owned {
                    gate.permit_checked_for_wire(&query, Some(authority.as_bytes()))
                } else {
                    gate.permit_h2(&query, authority.as_bytes())
                }
            })),
            clearance: fl.clearance.clone(),
        };
        let sent_headers = plan.fields.capture_headers();
        let sent_target = WireBytes::from(plan.fields.path().as_bytes());
        let request = h2_wire::Request {
            headers: plan.fields,
            body: asupersync::bytes::Bytes::new(),
            trailers: Headers::default(),
            streaming: plan.upload,
        };
        let watch = Watch {
            client: &mut self.client,
            pending: &mut self.pending,
            max_pending: ctx.settings.max_pipelined,
            wake_on_data: false,
            ended: self.client_ended,
        };
        let lease = Arc::new(
            ctx.gate
                .lease(address, Some(permit), host_name(&target.host)),
        );
        let control = h2_wire::RelayOpen::new(lease.clone());
        let opening = upstream_h2::open_watched(
            self.cx,
            watch,
            &lease,
            &control,
            ctx.connector.open_h2(
                self.cx,
                &conn,
                request,
                admission,
                ctx.relay.upstream_response,
                Some(control.clone()),
            ),
        );
        let mut stream = match Box::pin(opening).await {
            Ok(stream) => stream,
            Err(h2_wire::Failure::OpenTimeout) => {
                return Got::Input(self.upstream_timeout(fl));
            }
            Err(h2_wire::Failure::Stopped(stop)) => {
                return self.stopped(fl, &stop).await;
            }
            Err(h2_wire::Failure::Revoked(revoked)) => return self.revoked(fl, &revoked).await,
            // bn-23vf: the gate cut the HTTP/2 connection before the stream
            // opened.
            Err(h2_wire::Failure::SandboxGate) => {
                return Got::Input(self.sandbox_gate_cut(fl));
            }
            Err(h2_wire::Failure::ClientGone(ClientGone::Cancelled)) => return Got::Cancelled,
            Err(h2_wire::Failure::ClientGone(_)) => {
                fl.cause = Cause::ClientGone;
                return Got::Input(Input::ClientGone);
            }
            Err(h2_wire::Failure::Gate(refusal)) => {
                return Got::Input(Self::withdrawn(fl, &refusal));
            }
            Err(h2_wire::Failure::Refused { code, message }) => {
                fl.cause = Cause::Refused;
                return Got::Input(Input::ConnectFailed(ConnectFailure::Refused(
                    PipelineRefusal::new(&code, message),
                )));
            }
            Err(error) => {
                fl.cause = Cause::Upstream(error.to_string());
                return Got::Input(Input::ConnectFailed(ConnectFailure::Failed(
                    error.to_string(),
                )));
            }
        };
        fl.ex.use_h2_upstream();
        fl.ex
            .set_upstream_backend(teapot_core::flow::connection::UpstreamBackend::Native);
        let wire = stream.sent();
        fl.written_total = wire.wire_bytes;
        fl.wire_unknown = wire.open_evidence == h2_wire::OpenEvidence::PossibleEmission;
        let interrupted = stream.take_open_failure();
        let tag = CaptureEvent::Tag(format!("upstream-h2-stream:{}", stream.id()));
        let upstream = Upstream {
            server_addr: address,
            server_tls: conn.record.tls.as_ref().and_then(TlsRecord::server_tls),
            off_pass: conn.record.destination.is_none() && ctx.gate.is_bound(),
        };
        if !conn.record.reused {
            ctx.counters.dial_started();
        }
        fl.h2_leg = Some(upstream_h2::Leg {
            stream,
            lease,
            buffered_end: plan.buffered_end,
            sent_headers,
            sent_target,
            captured_body: 0,
            upload_ended: !plan.upload,
            events: std::collections::VecDeque::new(),
            _open: ctx.counters.upstream_opened(),
        });
        Self::capture(self.cx, ctx.relay.capture_give_up, fl, tag).await;
        // bn-23vf: the gate cut the HTTP/2 connection as the stream opened.
        if matches!(interrupted, Some(h2_wire::Failure::SandboxGate)) {
            return Got::Input(self.sandbox_gate_cut(fl));
        }
        if let Some(failure) = interrupted {
            let tag = match &failure {
                h2_wire::Failure::Revoked(revoked) => Some(revoked.reason.tag()),
                h2_wire::Failure::Stopped(stopped) => Some(stopped.reason.tag()),
                _ => None,
            };
            if let Some(tag) = tag {
                Self::capture(
                    self.cx,
                    ctx.relay.capture_give_up,
                    fl,
                    CaptureEvent::Tag(tag.to_owned()),
                )
                .await;
            }
            Self::capture(
                self.cx,
                ctx.relay.capture_give_up,
                fl,
                CaptureEvent::Tag(crate::replay::OUTCOME_UNKNOWN_TAG.to_owned()),
            )
            .await;
            let reason = format!(
                "{failure}. The HTTP/2 request may have been emitted (physical byte count unknown)"
            );
            fl.cause = Cause::Upstream(reason.clone());
            return Got::Input(Input::H2OpenInterrupted {
                upstream: Box::new(upstream),
                reason,
            });
        }
        fl.resp_since = self.cx.now();
        Got::Input(Input::Connected(upstream))
    }

    // ----- the response side ---------------------------------------------------

    /// The next response event (or, with `both`, request event, whichever
    /// comes first).
    #[allow(
        clippy::too_many_lines,
        reason = "one select over both sides; split, the timer choice scatters"
    )]
    async fn response_input(&mut self, fl: &mut Flight<D::Stream>, both: bool) -> Got {
        if fl.h2_leg.is_some() {
            return Box::pin(self.response_h2_input(fl, both)).await;
        }
        let mut chunk = vec![0_u8; self.ctx.streaming.piece];
        loop {
            // bn-22q: while request bytes wait unsent, no more of the request
            // is read (one piece at most in flight).
            if both && fl.unsent.is_empty() {
                if let Some(got) = self.feed_request(fl) {
                    return got;
                }
                if self.client_ended {
                    return self.client_closed(fl);
                }
            }
            let Some(leg) = fl.leg.as_mut() else {
                return Got::Input(Input::UpstreamClosed);
            };
            if leg.eof {
                // Nothing more can be written.
                fl.unsent = Vec::new();
            }
            match leg.reader.feed(&leg.pending) {
                ReadStep::Event {
                    event, consumed, ..
                } => {
                    leg.pending.drain(..consumed);
                    if let Event::Head(head) = &event
                        && head
                            .start
                            .status_line()
                            .is_none_or(|l| !(100..200).contains(&l.status) || l.status == 101)
                    {
                        fl.resp_head_seen = true;
                        fl.event_stream = streaming::is_event_stream(head);
                        #[cfg(feature = "impersonate")]
                        if leg
                            .conn
                            .stream
                            .transaction_evidence()
                            .is_some_and(teapot_impersonate::TransactionEvidence::response_head)
                        {
                            fl.authenticated_dispatch = true;
                            // The private transport has authenticated a real
                            // response head, so the credential-bearing
                            // dispatch interval is over. Its synthesized
                            // request has no physical byte count for
                            // SentBody::head_complete, but a peer-controlled
                            // response body must not retain the global
                            // clearance/backend mutation lease.
                            fl.clearance_lease = None;
                        }
                        // bn-2xtfq: the protocol the impersonated request
                        // went over (TLS only: plain HTTP has no ALPN).
                        #[cfg(feature = "impersonate")]
                        if leg.conn.alpn_offer().is_some()
                            && let Some(alpn) = leg.conn.stream.negotiated_alpn()
                        {
                            fl.ex.record_upstream_alpn(alpn);
                        }
                        // bn-22q: a final answer before the request was all
                        // sent: the rest is not sent, the upstream not reused.
                        if !fl.unsent.is_empty() {
                            fl.unsent = Vec::new();
                            leg.broken = true;
                        }
                        fl.upload_cut |= both;
                        if both {
                            // A final response cut the upload; no request
                            // byte can be emitted after this point.
                            fl.clearance_lease = None;
                        }
                    }
                    return Got::Input(Input::Response(event));
                }
                ReadStep::NeedMore => leg.pending.clear(),
                ReadStep::Paused { .. } | ReadStep::Stopped { .. } => {
                    return Got::Input(Input::Abort {
                        reason: "the response reader stopped before the exchange did".to_owned(),
                        reply: None,
                    });
                }
            }
            if leg.eof {
                if let Some(event) = leg.reader.close() {
                    let event = streaming::upstream_closed(event, leg.read_failed);
                    return Got::Input(Input::Response(event));
                }
                if !both && let Some(got) = self.retry(fl).await {
                    return got;
                }
                // bn-1jg: a retry that went out leaves a fresh leg to read.
                // Otherwise the server closed without answering, also while
                // a streamed upload was being written (its closed reader is
                // never fed again).
                if fl.leg.as_ref().is_some_and(|leg| leg.eof) {
                    return Got::Input(Input::UpstreamClosed);
                }
                continue;
            }
            if !fl.unsent.is_empty() {
                // The answer so far was interim (or not a whole head yet):
                // write the rest of the piece, still reading the upstream.
                let bytes = std::mem::take(&mut fl.unsent);
                match self.send(fl, &bytes).await {
                    Ok(None) => {
                        // The response timer counts from the last write.
                        fl.resp_since = self.cx.now();
                        continue;
                    }
                    Ok(Some(input)) => return Got::Input(input),
                    Err(()) => return Got::Cancelled,
                }
            }
            let timeouts = self.ctx.relay;
            // bn-ykgl9: the server waits for nothing while teapot holds the
            // body back, so only the client's silence counts.
            let limit = if leg.conn.stream.is_uploading() {
                None
            } else if fl.resp_head_seen {
                streaming::response_body_wait(
                    &self.ctx.streaming,
                    timeouts.upstream_idle,
                    fl.event_stream,
                )
            } else {
                match remaining(self.cx, fl.resp_since, timeouts.upstream_response) {
                    Some(left) => Some(left),
                    None => return Got::Input(self.upstream_timeout(fl)),
                }
            };
            let client_idle = self.settings().idle_timeout;
            let (limit, upstream_timer) = if both && limit.is_none_or(|l| client_idle < l) {
                (Some(client_idle), false)
            } else {
                (limit, true)
            };
            // bn-175c: a response held for its body prefix waits at most the
            // prefix wait, then goes on with what it has.
            let prefix_left = fl.ex.prefix_wait_left();
            let (limit, prefix_timer) = match prefix_left {
                Some(left) if limit.is_none_or(|l| left < l) => (Some(left), true),
                _ => (limit, false),
            };
            let watch = Watch {
                client: &mut self.client,
                pending: &mut self.pending,
                max_pending: self.ctx.settings.max_pipelined,
                wake_on_data: both,
                ended: self.client_ended,
            };
            // bn-4ouw: only a refusal during this read counts below. A
            // plain read is never refused, but a TLS read may flush pending
            // TLS output (a KeyUpdate answer) through the gated stream.
            let _ = crate::browser::gate::take_refusal();
            let read = leg
                .lease
                .cut(self.cx, read_some(&mut leg.conn.stream, &mut chunk));
            let got = watched(self.cx, watch, limit, read).await;
            // bn-1ek8s: a stop or a revocation that landed during this read's
            // poll cancelled the alternate transport under it: the cut ended
            // the read, not the server (see `send`).
            if matches!(&got, Watched::Done(Ok(Err(error))) if !is_cancelled(error)) {
                let revoked = leg.lease.revocation();
                if let Some(stopped) = fl.ticket.as_ref().and_then(|t| t.interruption()) {
                    return self.stopped(fl, &stopped).await;
                }
                if let Some(revoked) = revoked {
                    return self.revoked(fl, &revoked).await;
                }
            }
            match got {
                Watched::Done(Err(revoked)) => return self.revoked(fl, &revoked).await,
                Watched::Done(Ok(Ok(0))) => leg.eof = true,
                Watched::Done(Ok(Ok(n))) => {
                    leg.got_bytes = true;
                    leg.pending.extend_from_slice(&chunk[..n]);
                }
                Watched::Done(Ok(Err(e))) if is_cancelled(&e) => return Got::Cancelled,
                // bn-4ouw: the gate refused the write this read needed.
                Watched::Done(Ok(Err(_))) if crate::browser::gate::take_refusal() => {
                    return Got::Input(self.sandbox_gate_cut(fl));
                }
                Watched::Done(Ok(Err(_))) => {
                    leg.eof = true;
                    leg.broken = true;
                    leg.read_failed = true;
                }
                Watched::ClientData => {}
                Watched::Gone(ClientGone::Cancelled) => return Got::Cancelled,
                Watched::Gone(_) if both => self.client_ended = true,
                Watched::Gone(_) => {
                    fl.cause = Cause::ClientGone;
                    return Got::Input(Input::ClientGone);
                }
                Watched::TimedOut if prefix_timer => return Got::Input(Input::PrefixDeadline),
                Watched::TimedOut if upstream_timer => {
                    return Got::Input(self.upstream_timeout(fl));
                }
                Watched::TimedOut => {
                    return Got::Input(body_timeout(fl, client_idle));
                }
            }
        }
    }

    async fn response_h2_input(&mut self, fl: &mut Flight<D::Stream>, both: bool) -> Got {
        loop {
            if let Some(event) = fl.h2_leg.as_mut().and_then(|leg| leg.events.pop_front()) {
                Self::note_h2_response(fl, &event, both);
                return Got::Input(Input::Response(event));
            }
            if both {
                if let Some(got) = self.feed_request(fl) {
                    return got;
                }
                if self.client_ended {
                    return self.client_closed(fl);
                }
            }
            let timeouts = self.ctx.relay;
            let upstream_limit = if fl.resp_head_seen {
                streaming::response_body_wait(
                    &self.ctx.streaming,
                    timeouts.upstream_idle,
                    fl.event_stream,
                )
            } else if let Some(left) = remaining(self.cx, fl.resp_since, timeouts.upstream_response)
            {
                Some(left)
            } else {
                return Got::Input(self.upstream_timeout(fl));
            };
            let client_idle = self.settings().idle_timeout;
            let client_timer = both && upstream_limit.is_none_or(|limit| client_idle < limit);
            let limit = if client_timer {
                Some(client_idle)
            } else {
                upstream_limit
            };
            let prefix = fl
                .ex
                .prefix_wait_left()
                .filter(|prefix| limit.is_none_or(|limit| *prefix < limit));
            let watch = Watch {
                client: &mut self.client,
                pending: &mut self.pending,
                max_pending: self.ctx.settings.max_pipelined,
                wake_on_data: both,
                ended: self.client_ended,
            };
            let Some(leg) = fl.h2_leg.as_mut() else {
                return Got::Input(Input::UpstreamClosed);
            };
            let read = leg.lease.cut(self.cx, leg.stream.next(self.cx));
            match watched(self.cx, watch, prefix.or(limit), read).await {
                Watched::Done(Ok(event)) => {
                    if let Err(error) = event.enqueue(&mut leg.events) {
                        return Got::Input(self.h2_failure(fl, error).await);
                    }
                }
                Watched::Done(Err(revoked)) => return self.revoked(fl, &revoked).await,
                Watched::ClientData => {}
                Watched::Gone(ClientGone::Cancelled) => return Got::Cancelled,
                Watched::Gone(_) if both => self.client_ended = true,
                Watched::Gone(_) => {
                    fl.cause = Cause::ClientGone;
                    return Got::Input(Input::ClientGone);
                }
                Watched::TimedOut if prefix.is_some() => return Got::Input(Input::PrefixDeadline),
                Watched::TimedOut if client_timer => {
                    fl.cause = Cause::TimedOut(TimeoutKind::Idle);
                    return Got::Input(abort(
                        "the client sent no request body bytes",
                        408,
                        "Request Timeout",
                    ));
                }
                Watched::TimedOut => return Got::Input(self.upstream_timeout(fl)),
            }
        }
    }

    fn note_h2_response(fl: &mut Flight<D::Stream>, event: &Event, uploading: bool) {
        if let Event::Head(head) = event
            && head
                .start
                .status_line()
                .is_some_and(|line| line.status >= 200)
        {
            fl.resp_head_seen = true;
            fl.event_stream = streaming::is_event_stream(head);
            fl.upload_cut |= uploading;
        }
    }

    async fn h2_failure(&mut self, fl: &mut Flight<D::Stream>, failure: h2_wire::Failure) -> Input {
        let (reason, tag) = match failure {
            // bn-23vf: the gate refused the connection's I/O.
            h2_wire::Failure::SandboxGate => return self.sandbox_gate_cut(fl),
            h2_wire::Failure::SlowClient => {
                return Self::gave_way(self.cx, self.ctx.relay.capture_give_up, fl).await;
            }
            error @ h2_wire::Failure::Unprocessed { .. } => {
                (error.to_string(), Some("h2-unprocessed"))
            }
            h2_wire::Failure::Stopped(stop) => {
                return match self.stopped(fl, &stop).await {
                    Got::Input(input) => input,
                    _ => Input::Abort {
                        reason: stop.error(),
                        reply: None,
                    },
                };
            }
            error @ h2_wire::Failure::HeadersTooLarge { .. } => (error.to_string(), None),
            error => (error.to_string(), Some("outcome-unknown")),
        };
        if let Some(tag) = tag {
            Self::capture(
                self.cx,
                self.ctx.relay.capture_give_up,
                fl,
                CaptureEvent::Tag(tag.to_owned()),
            )
            .await;
        }
        fl.cause = Cause::Upstream(reason.clone());
        abort(&reason, 502, "Bad Gateway")
    }

    /// bn-2f35r: this response had to give way to others on its connection to
    /// the server, because its client read too slowly.
    async fn gave_way(cx: &Cx, give_up: Duration, fl: &mut Flight<D::Stream>) -> Input {
        Self::capture(
            cx,
            give_up,
            fl,
            CaptureEvent::Tag(SLOW_CLIENT_TAG.to_owned()),
        )
        .await;
        fl.cause = Cause::TimedOut(TimeoutKind::Idle);
        abort(
            &h2_wire::Failure::SlowClient.to_string(),
            502,
            "Bad Gateway",
        )
    }

    async fn send_h2(
        &mut self,
        fl: &mut Flight<D::Stream>,
        body: Vec<u8>,
        trailers: Option<Headers>,
    ) -> Result<Option<Input>, ()> {
        let Some(leg) = fl.h2_leg.as_mut() else {
            return Ok(None);
        };
        if leg.upload_ended || body.is_empty() && trailers.is_none() {
            return Ok(None);
        }
        let end = trailers.is_some();
        let trailers = match trailers
            .as_ref()
            .map(|trailers| {
                let request = fl.ex.working_request().expect("prepared stream request");
                teapot_core::http2_translate::http1_trailers(&request.headers, trailers)
            })
            .transpose()
        {
            Ok(fields) => fields,
            Err(error) => {
                return Ok(Some(
                    self.h2_failure(fl, h2_wire::Failure::Invalid(error)).await,
                ));
            }
        };
        let watch = Watch {
            client: &mut self.client,
            pending: &mut self.pending,
            max_pending: self.ctx.settings.max_pipelined,
            wake_on_data: false,
            ended: self.client_ended,
        };
        let write = leg.lease.cut(
            self.cx,
            upstream_h2::Leg::upload(&mut leg.stream, &mut leg.events, self.cx, body, trailers),
        );
        let outcome = watched(self.cx, watch, Some(self.ctx.relay.upstream_idle), write).await;
        fl.written_total = leg.stream.sent().wire_bytes;
        match outcome {
            Watched::Done(Ok(upstream_h2::UploadResult::Sent(Ok(())))) => {
                leg.upload_ended = end;
                Ok(None)
            }
            Watched::Done(Ok(upstream_h2::UploadResult::Peer(event))) => {
                fl.upload_cut |= !leg.stream.sent().body_done;
                leg.upload_ended = true;
                if let Err(error) = event.enqueue(&mut leg.events) {
                    return Ok(Some(self.h2_failure(fl, error).await));
                }
                let event = leg.events.pop_front();
                if let Some(event) = &event {
                    Self::note_h2_response(fl, event, false);
                }
                Ok(event.map(Input::Response))
            }
            Watched::Done(Ok(upstream_h2::UploadResult::Sent(Err(error)))) => {
                Ok(Some(self.h2_failure(fl, error).await))
            }
            Watched::Done(Err(revoked)) => match self.revoked(fl, &revoked).await {
                Got::Input(input) => Ok(Some(input)),
                _ => Err(()),
            },
            Watched::Gone(ClientGone::Cancelled) => Err(()),
            Watched::Gone(_) => Ok(Some(Input::ClientGone)),
            Watched::TimedOut | Watched::ClientData => Ok(Some(self.upstream_timeout(fl))),
        }
    }

    fn upstream_timeout(&self, fl: &mut Flight<D::Stream>) -> Input {
        fl.cause = Cause::TimedOut(TimeoutKind::Upstream);
        let now = self.cx.now();
        let starved = fl.h2_leg.as_ref().and_then(|leg| leg.stream.starved(now));
        let text = if let Some(starved) = starved.filter(|_| fl.resp_head_seen) {
            // bn-2f35r: the server could not send, so do not blame it for that.
            format!("the response got no more data in time: {starved}")
        } else if fl.resp_head_seen && fl.event_stream {
            format!(
                "the event stream sent nothing for {} s",
                secs(self.ctx.streaming.event_stream_idle.unwrap_or_default())
            )
        } else if fl.resp_head_seen {
            format!(
                "the server sent nothing for {} s in the middle of the response",
                secs(self.ctx.relay.upstream_idle)
            )
        } else {
            format!(
                "the server sent no response head within {} s",
                secs(self.ctx.relay.upstream_response)
            )
        };
        abort(&text, 504, "Gateway Timeout")
    }

    /// A pooled connection that closed without answering: send the request
    /// once more on a fresh connection, when that is safe. `None` when no
    /// retry was made (the caller reports the close), or when it was made
    /// and the request went out on the fresh connection (the caller reads
    /// it).
    async fn retry(&mut self, fl: &mut Flight<D::Stream>) -> Option<Got> {
        let leg = fl.leg.as_ref()?;
        let check = RetryCheck {
            reused: leg.conn.record.reused,
            bytes_written: fl.written_total,
            idempotent: is_idempotent(&fl.method),
            body_consumed: fl.body_consumed,
        };
        let complete = fl.written_total == fl.written.len() as u64;
        if fl.retried || leg.got_bytes || !complete || !may_retry_on_fresh(check) {
            return None;
        }
        let (target, permit) = (fl.target.clone()?, fl.permit.clone()?);
        fl.retried = true;
        // Opening a replacement connection is not request emission. Release
        // and acquire a fresh exact-record lease before its first byte.
        fl.clearance_lease = None;
        fl.leg = None;
        tracing::debug!(connection = ?self.facts.id, "pooled connection closed unanswered; retrying on a fresh one");
        // bn-4ouw: only a refusal of this connect counts below.
        let _ = crate::browser::gate::take_refusal();
        let committed = AtomicBool::new(false);
        let open = self.open(fl, &target, &permit, false, &committed);
        // A cut sets the refusal mark: the gate's cut, below.
        let opened = crate::browser::gate::unless_revoked_until(&committed, open)
            .await
            .unwrap_or_else(|_| gate_closed_before_connecting());
        match opened {
            Got::Input(Input::Connected(_)) => {}
            // bn-4ouw: the browser's sandbox gate refused the fresh
            // connection: teapot's own cut, not the server's.
            Got::Input(Input::ConnectFailed(_) | Input::Abort { .. })
                if crate::browser::gate::take_refusal() =>
            {
                return Some(Got::Input(self.sandbox_gate_cut(fl)));
            }
            // The first connect already told the exchange it is connected:
            // a failed retry is the upstream closing without an answer.
            Got::Input(Input::ConnectFailed(_) | Input::Abort { .. }) => {
                fl.leg = None;
                return Some(Got::Input(Input::UpstreamClosed));
            }
            other => return Some(other),
        }
        let bytes = std::mem::take(&mut fl.written);
        fl.sent.resend();
        let written = self.write_upstream(fl, &bytes).await;
        fl.written = bytes;
        match written {
            Ok(None) => None,
            Ok(Some(input)) => Some(Got::Input(input)),
            Err(()) => Some(Got::Cancelled),
        }
    }

    // ----- performing actions --------------------------------------------------

    /// Performs `actions` in order. `Ok(Some(input))` is an input to deliver
    /// next (the client went away, a write timed out); `Err` is
    /// cancellation.
    #[allow(
        clippy::too_many_lines,
        reason = "the existing ordered action dispatch includes both upstream protocols"
    )]
    async fn perform(
        &mut self,
        fl: &mut Flight<D::Stream>,
        actions: Vec<Action>,
    ) -> Result<Option<Input>, ()> {
        let mut follow = None;
        // bn-2avz: a job's flight cancelled while writing to its client
        // still records the events that follow (its flow's end), so the
        // flow is never left `live`; nothing more is written.
        let mut cut = false;
        for action in actions {
            match action {
                Action::Capture(event) => self.capture_event(fl, event).await,
                Action::Dial(dial) => fl.dial = Some(*dial),
                Action::WriteUpstream { bytes, body } => {
                    if let Some(leg) = &fl.h2_leg {
                        let trailers = leg.buffered_end.clone();
                        if follow.is_none() {
                            follow =
                                Box::pin(self.send_h2(fl, bytes[body].to_vec(), trailers)).await?;
                        }
                        fl.resp_since = self.cx.now();
                        continue;
                    }
                    #[cfg(feature = "impersonate")]
                    let defer_exact_accounting = fl
                        .leg
                        .as_ref()
                        .is_some_and(|leg| leg.conn.stream.is_impersonate());
                    #[cfg(not(feature = "impersonate"))]
                    let defer_exact_accounting = false;
                    // bn-g4f: originated bytes only while no stop reached them.
                    if let Some(ticket) = &fl.ticket {
                        if let Err(stopped) = ticket.check() {
                            if follow.is_none() {
                                if stopped.sent_before_stop > 0 {
                                    fl.ex.note_originated_written();
                                }
                                follow = Some(Input::Abort {
                                    reason: stopped.error(),
                                    reply: Some(local_reply::refused(
                                        stopped.reason.as_str(),
                                        &stopped.error(),
                                    )),
                                });
                            }
                            continue;
                        }
                        if !defer_exact_accounting {
                            ticket.sent(bytes.len() as u64);
                        }
                    }
                    fl.sent.queued(bytes.len(), &body);
                    if !defer_exact_accounting {
                        fl.written_total += bytes.len() as u64;
                    }
                    if fl.written.len() + bytes.len() <= RETRY_KEEP {
                        fl.written.extend_from_slice(&bytes);
                    }
                    if follow.is_none() {
                        follow = self.write_upstream(fl, &bytes).await?;
                    }
                    fl.resp_since = self.cx.now();
                }
                Action::FinishUpstreamH2(trailers) => {
                    if follow.is_none() {
                        follow = Box::pin(self.send_h2(
                            fl,
                            Vec::new(),
                            Some(trailers.unwrap_or_default()),
                        ))
                        .await?;
                    }
                    fl.resp_since = self.cx.now();
                }
                Action::WriteClient(bytes) => {
                    if fl.client_failed {
                        continue;
                    }
                    let limit = self.settings().idle_timeout;
                    let now = self.cx.now();
                    let leg = fl.h2_leg.as_ref();
                    let write = unless_gave_way(leg, self.write_client(&bytes));
                    let write = match asupersync::time::timeout(now, limit, write).await {
                        Ok(None) => {
                            fl.client_failed = true;
                            follow = Some(
                                Self::gave_way(self.cx, self.ctx.relay.capture_give_up, fl).await,
                            );
                            continue;
                        }
                        Ok(Some(write)) => Ok(write),
                        Err(elapsed) => Err(elapsed),
                    };
                    match write {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) if is_cancelled(&e) => cancelled_write(fl, &mut cut)?,
                        // bn-23vf: the gate refused the write to the
                        // browser (its task drains after a close).
                        Ok(Err(_)) if crate::browser::gate::take_refusal() => {
                            fl.client_failed = true;
                            follow = Some(self.sandbox_gate_cut(fl));
                        }
                        Ok(Err(_)) => {
                            fl.client_failed = true;
                            fl.cause = Cause::ClientGone;
                            follow = Some(Input::ClientGone);
                        }
                        Err(_) if self.cx.is_cancel_requested() => cancelled_write(fl, &mut cut)?,
                        Err(_) => {
                            fl.client_failed = true;
                            fl.cause = Cause::TimedOut(TimeoutKind::Idle);
                            follow = Some(Input::Abort {
                                reason: format!("the client read nothing for {} s", secs(limit)),
                                reply: None,
                            });
                        }
                    }
                }
                Action::Hold(held) => {
                    // bn-1he: into the intercept queue; `decision_input` waits.
                    let held = *held;
                    // A server left waiting may close; never pool it after.
                    if held.snapshot.direction == crate::intercept::queue::Direction::Response
                        && let Some(leg) = fl.leg.as_mut()
                    {
                        leg.broken = true;
                    }
                    let flow = fl
                        .recorder
                        .flow()
                        .and_then(crate::capture::bus::FlowRef::stored);
                    let waiter = held.hold.queue().hold(flow, &held.hold.rule, held.snapshot);
                    fl.held = Some((waiter, held.hold));
                }
                Action::CallHook(mut send) => {
                    // bn-39op: the hook sees the flow's store id once known.
                    if let Some(id) = fl
                        .recorder
                        .flow()
                        .and_then(crate::capture::bus::FlowRef::stored)
                    {
                        send.set_flow_id(id);
                    }
                    fl.hook = Some(*send);
                }
                Action::Finish(finish) => fl.finish = Some(finish),
            }
        }
        if capture_dispatch_witness(
            fl.sent.head_complete(),
            fl.unsent.is_empty(),
            fl.h2_leg
                .as_ref()
                .is_some_and(|leg| leg.stream.sent().head_done),
            fl.authenticated_dispatch,
        ) {
            self.capture_clearance_after_dispatch(fl).await;
            // The credential-bearing head has reached the socket. A streamed
            // body and the response lifetime must not retain the mutation
            // lease; neither contains clearance credentials.
            fl.clearance_lease = None;
        }
        if cut {
            return Err(());
        }
        Ok(follow)
    }

    #[allow(
        clippy::needless_pass_by_ref_mut,
        reason = "the async helper must keep the connection loop exclusively borrowed so its future remains Send without requiring S: Sync"
    )]
    async fn capture_clearance_after_dispatch(&mut self, fl: &mut Flight<D::Stream>) {
        if fl.clearance_capture_checked {
            return;
        }
        fl.clearance_capture_checked = true;
        // bn-inr9: the ALPN offer of the connection that carried this
        // request is part of what a fingerprinting site binds its clearance
        // to. An HTTP/2 leg offered `h2`; an HTTP/1 leg says what it offered.
        // Without TLS there is no offer and nothing to earn.
        let alpn = if fl.h2_leg.is_some() {
            Some(crate::clearance::AlpnOffer::H2Http1)
        } else {
            fl.leg.as_ref().and_then(|leg| leg.conn.alpn_offer())
        };
        let Some(alpn) = alpn else {
            return;
        };
        if let (Some(job), Some(destination)) = (&self.ctx.job, fl.ex.destination()) {
            match job.observe_solve_request(
                destination,
                fl.solve_browser_request.as_ref(),
                self.ctx.clock.now_utc(),
                alpn,
            ) {
                Ok(Some(solved)) => {
                    tracing::info!(host = solved.host, "stored job browser clearance");
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(host = destination.host.as_str(), %error, "job browser clearance was not stored");
                }
            }
        }
        let observed = {
            let Some(capture) = &self.ctx.clearance_capture else {
                return;
            };
            let Some(session) =
                crate::clearance::capture::CaptureSession::for_operator(&self.facts)
            else {
                return;
            };
            let Some(destination) = fl.ex.destination() else {
                return;
            };
            let Some(request) = fl.ex.working_request() else {
                return;
            };
            capture.observe_request(
                destination,
                fl.ex.provenance(),
                request,
                &session,
                self.ctx.clock.monotonic(),
                self.ctx.clock.now_utc(),
                alpn,
            )
        };
        match observed {
            Ok(Some(notice)) => {
                let line = notice.line();
                tracing::info!(host = notice.host(), command = %format!("teapot clearances drop {}", teapot_api::shell::word(notice.host())), "stored browser clearance");
                Self::capture(
                    self.cx,
                    self.ctx.relay.capture_give_up,
                    fl,
                    CaptureEvent::Note(line),
                )
                .await;
            }
            Ok(None) => {}
            Err(error) => {
                let host = fl.ex.destination().map_or("unknown", |d| d.host.as_str());
                tracing::warn!(error = %error, host, "browser clearance was not stored");
            }
        }
    }

    async fn write_client(&mut self, bytes: &[u8]) -> io::Result<()> {
        if let Some(h2) = &mut self.h2 {
            h2.write_response(bytes).await
        } else {
            write_all(&mut self.client, bytes).await
        }
    }

    /// bn-39op: sends the Lua hook call the exchange asked for and waits for
    /// its reply, at most the hook deadline (`crate::lua::call`): a full
    /// queue, a timeout or a stopped thread come back as replies too, and
    /// the flow goes on unedited.
    async fn hook_input(cx: &Cx, fl: &mut Flight<D::Stream>) -> Got {
        let Some(send) = fl.hook.take() else {
            return Got::Input(Input::Abort {
                reason: "the exchange waits for a hook reply it never asked for".to_owned(),
                reply: None,
            });
        };
        // bn-23vf: a close of the browser's sandbox gate ends the wait (no
        // I/O would): the gate's cut, its refusal marked here.
        let Ok(reply) = crate::browser::gate::unless_revoked(send.call(cx)).await else {
            return Got::Input(Input::Abort {
                reason: "the browser's sandbox gate closed during a Lua hook".to_owned(),
                reply: None,
            });
        };
        if cx.is_cancel_requested() {
            return Got::Cancelled;
        }
        Got::Input(Input::HookReply(Box::new(reply)))
    }

    /// bn-1he: waits for the intercept queue's decision on the held message,
    /// watching the client (a client that leaves takes the flow out of the
    /// queue) and the rules' timeout.
    async fn decision_input(&mut self, fl: &mut Flight<D::Stream>) -> Got {
        use crate::intercept::queue::{Decided, Decision, Release};
        use teapot_store::config::intercept::OnTimeout;
        let Some((mut waiter, hold)) = fl.held.take() else {
            return Got::Input(Input::Abort {
                reason: "the exchange waits for an intercept decision it never asked for"
                    .to_owned(),
                reply: None,
            });
        };
        let watch = Watch {
            client: &mut self.client,
            pending: &mut self.pending,
            max_pending: self.ctx.settings.max_pipelined,
            wake_on_data: false,
            ended: self.client_ended,
        };
        // bn-23vf: a close of the browser's sandbox gate ends the wait even
        // when the watch reads nothing (its buffer full, or the client's
        // side ended): the gate's cut, its refusal marked here.
        let wait = crate::browser::gate::unless_revoked(waiter.wait());
        let got = match watched(self.cx, watch, hold.timeout, wait).await {
            Watched::Done(Ok(decision)) => Watched::Done(decision),
            Watched::Done(Err(_)) => {
                drop(waiter.give_up(Release::SandboxGate));
                return Got::Input(Input::Abort {
                    reason: "the browser's sandbox gate closed during an intercept pause"
                        .to_owned(),
                    reply: None,
                });
            }
            Watched::TimedOut => Watched::TimedOut,
            Watched::Gone(gone) => Watched::Gone(gone),
            Watched::ClientData => Watched::ClientData,
        };
        let decided = |decision, timed_out| {
            Got::Input(Input::Decision(Box::new(Decided {
                decision,
                timed_out,
            })))
        };
        match got {
            Watched::Done(decision) => decided(decision, false),
            Watched::TimedOut => {
                if let Some(decision) = waiter.give_up(Release::TimedOut) {
                    return decided(decision, false);
                }
                let decision = match hold.on_timeout {
                    OnTimeout::Forward => Decision::Forward,
                    OnTimeout::Drop => Decision::Drop,
                };
                decided(decision, true)
            }
            Watched::Gone(ClientGone::Cancelled) => {
                drop(waiter.give_up(Release::Ended));
                Got::Cancelled
            }
            Watched::Gone(_) => {
                // bn-23vf: a read the gate refused is its cut, not the
                // browser leaving.
                let why = if crate::browser::gate::write_allowed() {
                    Release::ClientGone
                } else {
                    Release::SandboxGate
                };
                drop(waiter.give_up(why));
                self.client_ended = true;
                fl.cause = Cause::ClientGone;
                Got::Input(Input::ClientGone)
            }
            // `wake_on_data` is off.
            Watched::ClientData => {
                fl.held = Some((waiter, hold));
                Got::Input(Input::Abort {
                    reason: "the intercept wait woke for client data".to_owned(),
                    reply: None,
                })
            }
        }
    }

    /// Writes `bytes` upstream, watching the client and the upstream
    /// ([`Self::send`]). Behind bytes still unsent, or an answer not looked
    /// at yet, `bytes` waits in [`Flight::unsent`] (the caller's batch, one
    /// piece at most).
    async fn write_upstream(
        &mut self,
        fl: &mut Flight<D::Stream>,
        bytes: &[u8],
    ) -> Result<Option<Input>, ()> {
        let Some(leg) = fl.leg.as_ref() else {
            return Ok(None);
        };
        if leg.eof {
            return Ok(None);
        }
        if !fl.unsent.is_empty() || !leg.pending.is_empty() {
            fl.unsent.extend_from_slice(bytes);
            return Ok(None);
        }
        self.send(fl, bytes).await
    }

    /// bn-inr9: the guard every relayed HTTP/1 write passes before its
    /// bytes reach the upstream ([`Self::send`] is the one write seam). A
    /// request that carries a clearance holds the exact-record lease, taken
    /// for this leg's connection, and the leg's hello made the ALPN offer the
    /// clearance was earned with. `Some` is the refusal; nothing is written.
    fn clearance_guard(fl: &mut Flight<D::Stream>) -> Option<Input> {
        let earned = fl.clearance.as_ref()?.alpn();
        if fl.clearance_lease.is_none()
            && let Some(leg) = fl.leg.as_mut()
        {
            // bn-2xtfq: an impersonated hello not yet sent makes the
            // http/1.1-only offer of a clearance earned under it.
            leg.conn.fit_offer(Some(earned));
        }
        let clearance = fl.clearance.as_ref()?;
        let wire = fl.leg.as_ref().and_then(|leg| leg.conn.alpn_offer());
        let checked = match &fl.clearance_lease {
            Some(lease) => lease.revalidate_on(wire),
            None => clearance
                .acquire(wire)
                .map(|lease| fl.clearance_lease = Some(lease)),
        };
        let error = checked.err()?;
        fl.cause = Cause::Refused;
        Some(Input::Abort {
            reason: error.to_string(),
            reply: Some(local_reply::refused(error.code(), &error.to_string())),
        })
    }

    /// bn-ykgl9: `bytes` of a request the client is still sending, on a
    /// transport that sends it whole: held, with nothing sent and no unit
    /// used. `None` hands the request over: the caller writes `bytes`, as on
    /// any other connection.
    #[cfg(feature = "impersonate")]
    async fn collect(
        &mut self,
        fl: &mut Flight<D::Stream>,
        bytes: &[u8],
    ) -> Option<Result<Option<Input>, ()>> {
        use crate::upstream::impersonate::Upload;
        let leg = fl.leg.as_mut()?;
        if !leg.conn.stream.is_uploading() {
            return None;
        }
        leg.conn
            .stream
            .bind_transaction_controls(fl.ticket.as_deref(), &leg.lease);
        let taken = leg.conn.stream.collect(bytes)?;
        if matches!(taken, Upload::Refused(_) | Upload::Cut) {
            leg.eof = true;
            leg.broken = true;
        }
        match taken {
            Upload::More => Some(Ok(None)),
            Upload::Whole => None,
            Upload::Refused(reason) => {
                fl.cause = Cause::Refused;
                let input = body_refused(&reason, fl.job.is_some());
                fl.body_refusal = Some(reason);
                Some(Ok(Some(input)))
            }
            Upload::Cut => {
                let revoked = leg.lease.revocation();
                let scope = leg.conn.stream.scope_refusal();
                let got = if let Some(stopped) = fl.ticket.as_ref().and_then(|t| t.interruption()) {
                    self.stopped(fl, &stopped).await
                } else if let Some(revoked) = revoked {
                    self.revoked(fl, &revoked).await
                } else if let Some(refusal) = scope {
                    Got::Input(Self::withdrawn(fl, &refusal))
                } else {
                    // The end of the job or of the client's connection,
                    // which ends this task too.
                    Got::Cancelled
                };
                Some(match got {
                    Got::Input(input) => Ok(Some(input)),
                    _ => Err(()),
                })
            }
        }
    }

    /// Writes `bytes` upstream, watching the client, and reading the
    /// upstream at the same time (`upload`, bn-22q): when an answer byte
    /// comes first, the write stops, the byte goes to the response reader's
    /// pending bytes and the unwritten rest to [`Flight::unsent`]. A failed
    /// write or read marks the connection broken (the response side then
    /// sees its end), and the rest is dropped. The timer is the upstream
    /// idle timeout. `Ok(Some(input))` is an input to deliver next; `Err` is
    /// cancellation.
    #[allow(
        clippy::too_many_lines,
        reason = "wire upload, peer watch and exact clearance refusal share one state transition"
    )]
    async fn send(
        &mut self,
        fl: &mut Flight<D::Stream>,
        bytes: &[u8],
    ) -> Result<Option<Input>, ()> {
        if let Some(refused) = Self::clearance_guard(fl) {
            return Ok(Some(refused));
        }
        #[cfg(feature = "impersonate")]
        if let Some(done) = self.collect(fl, bytes).await {
            // Held back, not sent: a change need not wait for this request,
            // and the next piece checks the clearance again.
            fl.clearance_lease = None;
            return done;
        }
        // bn-4ouw: only a refusal of this write (or of its binding to the
        // gate, below) counts as the gate's cut.
        let _ = crate::browser::gate::take_refusal();
        #[cfg(feature = "impersonate")]
        let clearance_expires = fl
            .clearance_lease
            .as_ref()
            .and_then(crate::clearance::EmissionLease::expires_at);
        let Some(leg) = fl.leg.as_mut() else {
            return Ok(None);
        };
        #[cfg(feature = "impersonate")]
        let defer_exact_accounting = leg.conn.stream.is_impersonate();
        #[cfg(feature = "impersonate")]
        if defer_exact_accounting {
            leg.conn
                .stream
                .bind_transaction_controls(fl.ticket.as_deref(), &leg.lease);
        }
        #[cfg(feature = "impersonate")]
        if let Some(expires_at) = clearance_expires
            && let Err(error) = leg
                .conn
                .stream
                .limit_transaction_until(expires_at, &self.ctx.clock)
        {
            let reason = error.to_string();
            fl.cause = Cause::Upstream(reason.clone());
            return Ok(Some(Input::Abort {
                reason,
                reply: None,
            }));
        }
        let watch = Watch {
            client: &mut self.client,
            pending: &mut self.pending,
            max_pending: self.ctx.settings.max_pipelined,
            wake_on_data: false,
            ended: self.client_ended,
        };
        let limit = self.ctx.relay.upstream_idle;
        #[cfg(feature = "impersonate")]
        leg.conn.stream.yield_to_change(fl.clearance_lease.as_mut());
        // bn-26unk: an alternate transport's flush lasts until the response
        // head, and it bounds each phase itself.
        #[cfg(feature = "impersonate")]
        let limit = leg
            .conn
            .stream
            .limit_response(
                self.ctx.relay.upstream_response,
                crate::upstream::impersonate::RESPONSE_SETTING,
            )
            .unwrap_or(limit);
        let mut chunk = vec![0_u8; self.ctx.streaming.piece];
        let mut progress = upload::Progress::default();
        let read = leg.pending.is_empty();
        // bn-ude1: TLS takes plaintext before it reaches the socket.
        let buffered_step = leg.conn.stream.buffered_step();
        let cx = self.cx;
        // bn-1wv04: until a byte is out, each write decides the scope, and
        // the first uses the unit (`crate::gate::start`). The `impersonate`
        // transport decides the scope itself, when its worker starts.
        let native = leg.conn.backend() == teapot_core::flow::connection::UpstreamBackend::Native;
        let mut begun = Start::begun();
        let (start, permit) = match &mut fl.unstarted {
            Some(u) => (&mut u.start, native.then_some(&u.permit)),
            None => (&mut begun, None),
        };
        let (unit, job) = (&mut fl.unit, &mut fl.job);
        let mut stream = start.on(&mut leg.conn.stream, permit, || {
            if let Some(mut unit) = unit.take() {
                // [`Self::originate`] refuses a reservation with none left.
                let _ = unit.use_one();
            }
            if let Some(send) = job.as_mut() {
                send.connected();
            }
        });
        let write = leg.lease.cut(
            cx,
            upload::write_or_read(
                &mut stream,
                bytes,
                &mut progress,
                &mut chunk,
                read,
                buffered_step,
            ),
        );
        // bn-3e5: an originated write that blocks (the server's window is
        // full) is a wait on the peer, so a stop cuts it too.
        let ticket = fl.ticket.clone();
        let cut_ticket = ticket.clone();
        let write = async move {
            match &cut_ticket {
                Some(ticket) => ticket.cut(cx, write).await,
                None => Ok(write.await),
            }
        };
        let got = watched(cx, watch, Some(limit), write).await;
        if let Some(refusal) = fl.unstarted.as_mut().and_then(|u| u.start.refused()) {
            // Nothing was written: an untouched connection can be used again.
            if let Some(leg) = fl.leg.take()
                && fl.unstarted.as_ref().is_some_and(|u| !u.start.counted())
            {
                self.ctx.connector.release(leg.conn);
            }
            return Ok(Some(Self::withdrawn(fl, &refusal)));
        }
        // bn-1ek8s: a stop or a revocation that landed during the write's
        // poll also cancels an alternate transport, whose own error then
        // came first. The cut is published before that error can be seen, so
        // it is found here and named, not the transport's failure.
        let failed = matches!(
            &got,
            Watched::Done(Ok(Ok(
                upload::Sent::Written(Err(error)) | upload::Sent::Answer(Err(error))
            ))) if !is_cancelled(error)
        );
        let got = if !failed {
            got
        } else if let Some(stopped) = ticket.as_ref().and_then(|t| t.interruption()) {
            Watched::Done(Err(stopped))
        } else if let Some(revoked) = leg.lease.revocation() {
            Watched::Done(Ok(Err(revoked)))
        } else if let Some(gone) = crate::upstream::cut_group::CutGroup::current_cut() {
            // bn-20hlw: the client's connection ended, which cancelled this
            // request before it started: said here, not waited for on the
            // client, which may not be read any more.
            Watched::Gone(gone)
        } else if ticket.as_ref().is_some_and(|t| t.withdrawn()) {
            // The same for the job's end, which cancels this task next.
            Watched::Gone(ClientGone::Cancelled)
        } else {
            // bn-1wv04: a scope change withdrew it before it started.
            #[cfg(feature = "impersonate")]
            if let Some(refusal) = leg.conn.stream.scope_refusal() {
                leg.broken = true;
                leg.eof = true;
                fl.cause = Cause::Refused;
                return Ok(Some(Input::Abort {
                    reason: refusal.line(),
                    reply: Some(gate_reply(&refusal, fl.job.is_some())),
                }));
            }
            got
        };
        // bn-26unk: only when the transport's own error is what ended it.
        #[cfg(feature = "impersonate")]
        let timed_out = matches!(
            &got,
            Watched::Done(Ok(Ok(
                upload::Sent::Written(Err(_)) | upload::Sent::Answer(Err(_))
            )))
        )
        .then(|| leg.conn.stream.timed_out())
        .flatten();
        #[cfg(feature = "impersonate")]
        {
            let cut = matches!(
                &got,
                Watched::Done(Err(_) | Ok(Err(_)))
                    | Watched::ClientData
                    | Watched::Gone(_)
                    | Watched::TimedOut
            );
            let evidence = if cut {
                leg.conn.stream.cancel_transaction()
            } else {
                leg.conn.stream.transaction_evidence()
            };
            if defer_exact_accounting {
                // The synthetic checked head is not the byte sequence wreq
                // serialized. Once the synchronized worker wins dispatch,
                // preserve action evidence without inventing an exact byte
                // count or raw request representation.
                let unconnected =
                    matches!(timed_out, Some((teapot_impersonate::Phase::Connect, _)));
                if !unconnected
                    && evidence
                        .is_some_and(teapot_impersonate::TransactionEvidence::may_have_emitted)
                {
                    fl.wire_unknown = true;
                    fl.ex.note_originated_written();
                }
                progress = upload::Progress::default();
            }
        }
        if fl.unstarted.as_ref().is_some_and(|u| u.start.started()) {
            fl.unstarted = None;
        }
        fl.sent.wrote(progress.written, progress.flushed);
        #[cfg(feature = "impersonate")]
        if let Some((_, why)) = timed_out {
            leg.eof = true;
            leg.broken = true;
            fl.cause = Cause::TimedOut(TimeoutKind::Upstream);
            return Ok(Some(abort(&why, 504, "Gateway Timeout")));
        }
        let rest = bytes.get(progress.written..).unwrap_or_default();
        let got = match got {
            Watched::Done(Err(stopped)) => {
                return match self.stopped(fl, &stopped).await {
                    Got::Input(input) => Ok(Some(input)),
                    _ => Err(()),
                };
            }
            Watched::Done(Ok(done)) => Watched::Done(done),
            Watched::ClientData => Watched::ClientData,
            Watched::Gone(gone) => Watched::Gone(gone),
            Watched::TimedOut => Watched::TimedOut,
        };
        match got {
            Watched::Done(Err(revoked)) => match self.revoked(fl, &revoked).await {
                Got::Input(input) => Ok(Some(input)),
                _ => Err(()),
            },
            Watched::Done(Ok(upload::Sent::Written(Ok(())))) => Ok(None),
            Watched::Done(Ok(upload::Sent::Written(Err(e)) | upload::Sent::Answer(Err(e))))
                if is_cancelled(&e) =>
            {
                Err(())
            }
            // bn-4ouw: teapot's own browser sandbox gate refused a write,
            // a flush or (over TLS) a write a read needed (the browser is
            // ending, or a renderer is not verified): not the server
            // closing, and never retried. The refusing site says so
            // (`gate::take_refusal`); an ordinary failure stays one even
            // when a close came at the same time.
            Watched::Done(Ok(upload::Sent::Written(Err(_)) | upload::Sent::Answer(Err(_))))
                if crate::browser::gate::take_refusal() =>
            {
                Ok(Some(self.sandbox_gate_cut(fl)))
            }
            Watched::Done(Ok(upload::Sent::Written(Err(_)))) => {
                leg.eof = true;
                leg.broken = true;
                Ok(None)
            }
            Watched::Done(Ok(upload::Sent::Answer(Err(_)))) => {
                leg.eof = true;
                leg.broken = true;
                leg.read_failed = true;
                Ok(None)
            }
            Watched::Done(Ok(upload::Sent::Answer(Ok(0)))) => {
                // The server ended its stream unanswered: what was not
                // written is not sent (the response side sees the end).
                leg.eof = true;
                Ok(None)
            }
            Watched::Done(Ok(upload::Sent::Answer(Ok(n)))) => {
                leg.got_bytes = true;
                leg.pending.extend_from_slice(&chunk[..n]);
                fl.unsent = rest.to_vec();
                Ok(None)
            }
            Watched::ClientData => {
                // Not asked for (`wake_on_data` is off); keep the order.
                fl.unsent = rest.to_vec();
                Ok(None)
            }
            Watched::Gone(ClientGone::Cancelled) => Err(()),
            // bn-23vf: the gate refused the read of the browser (its task
            // drains after a close).
            Watched::Gone(_) if crate::browser::gate::take_refusal() => {
                Ok(Some(self.sandbox_gate_cut(fl)))
            }
            Watched::Gone(_) => {
                fl.cause = Cause::ClientGone;
                Ok(Some(Input::ClientGone))
            }
            Watched::TimedOut => {
                fl.cause = Cause::TimedOut(TimeoutKind::Upstream);
                let text = format!("the server took no request byte for {} s", secs(limit));
                Ok(Some(abort(&text, 504, "Gateway Timeout")))
            }
        }
    }

    /// bn-4ouw: the browser's sandbox gate refused a write or a connect of
    /// this exchange (`browser::gate::take_refusal`; the browser is ending,
    /// or a renderer is not verified). The flow says so,
    /// tagged [`SANDBOX_UNVERIFIED`](crate::browser::gate::SANDBOX_UNVERIFIED),
    /// and is not retried. When the upstream stream took request bytes,
    /// they may have reached the server: the flow ends `interrupted`, not
    /// `error`, and its reason says how many. Nothing goes to the client:
    /// its writes are gated too.
    fn sandbox_gate_cut(&self, fl: &mut Flight<D::Stream>) -> Input {
        tracing::info!(connection = ?self.facts.id, "exchange cut by the browser sandbox gate");
        let (_, reason) = Self::gate_cut_flight(self.cx, self.ctx.relay.capture_give_up, fl);
        Input::Abort {
            reason,
            reply: None,
        }
    }

    /// bn-23vf: the gate's cut of the flight ([`Self::sandbox_gate_cut`]),
    /// whenever it is seen, the wait for the flow's end's room included
    /// ([`Self::record_one`]): no retry, the tag for the flow's end, the
    /// cut's budget, and its reason (`true`: request bytes may have
    /// reached the server).
    fn gate_cut_flight(cx: &Cx, give_up: Duration, fl: &mut Flight<D::Stream>) -> (bool, String) {
        use crate::browser::gate::SANDBOX_UNVERIFIED;
        // bn-23vf: why the gate closed (bn-gwd3), read before any await:
        // the ticket's own generation's cause.
        let cause = crate::browser::gate::closed_cause();
        if let Some(leg) = fl.leg.as_mut() {
            leg.broken = true;
            leg.eof = true;
        }
        fl.retried = true;
        // bn-23vf: the tag goes with the flow's end, in one batch, and the
        // cut's records share one budget the drain cannot use up.
        if !fl.final_tags.iter().any(|t| t == SANDBOX_UNVERIFIED) {
            fl.final_tags.push(SANDBOX_UNVERIFIED.to_owned());
        }
        if fl.finalize.is_none() {
            fl.finalize = Some(streaming::Finalize::start(cx, give_up));
        }
        // bn-23vf: over an upstream HTTP/2 stream, what its frames carried.
        let taken = fl
            .h2_leg
            .as_ref()
            .map_or_else(|| fl.sent.taken(), |leg| leg.stream.sent().wire_bytes);
        let (may_have_reached, reason) = gate_cut_reason(
            taken,
            fl.sent.taken_before_retry(),
            fl.wire_unknown,
            cause.as_ref(),
        );
        if may_have_reached {
            fl.ex.note_originated_written();
        }
        fl.cause = Cause::Upstream(reason.clone());
        (may_have_reached, reason)
    }

    /// bn-23vf: a step of the exchange that failed (the client counted
    /// gone, a connect failed, an abort) while the browser's sandbox gate
    /// refused one of this task's effects in it (`gate::take_refusal`: a
    /// read or write of the browser's connection, a connect; the task
    /// drains after a close, `browser::gate::Gated`) is the gate's cut.
    /// Anything else, and a failure no refusal came with, is kept.
    fn gate_cut_if_refused(&self, fl: &mut Flight<D::Stream>, input: Input) -> Input {
        let failed = fl.cause == Cause::ClientGone
            || matches!(
                input,
                Input::ClientGone
                    | Input::ConnectFailed(_)
                    | Input::UpstreamClosed
                    | Input::Abort { .. }
            );
        if failed && crate::browser::gate::take_refusal() {
            self.sandbox_gate_cut(fl)
        } else {
            input
        }
    }

    /// bn-2iq: the gate revoked the upstream connection's lease. The flow is
    /// tagged with the reason and the exchange aborted. Before physical
    /// dispatch this is a refusal (`403` when no client response began).
    /// After HTTP/2 or alternate dispatch, it is an unknown outcome and the client
    /// connection closes without a false refusal response.
    #[allow(
        clippy::needless_pass_by_ref_mut,
        reason = "`&self` held across the await would need the client stream to be `Sync`"
    )]
    async fn revoked(&mut self, fl: &mut Flight<D::Stream>, revoked: &Revoked) -> Got {
        tracing::info!(connection = ?self.facts.id, reason = revoked.reason.tag(), "exchange ended by the pass gate");
        if let Some(leg) = fl.leg.as_mut() {
            leg.broken = true;
            leg.eof = true;
        }
        // bn-2avz: a job listener's request that went upstream was sent: its
        // flow ends `interrupted`, told from a request refused after.
        let emitted_h2 = fl.h2_leg.is_some();
        if emitted_h2 || (fl.job.is_some() && (fl.written_total > 0 || fl.wire_unknown)) {
            fl.ex.note_originated_written();
        }
        let tag = CaptureEvent::Tag(revoked.reason.tag().to_owned());
        Self::capture(self.cx, self.ctx.relay.capture_give_up, fl, tag).await;
        if fl.wire_unknown || emitted_h2 {
            Self::capture(
                self.cx,
                self.ctx.relay.capture_give_up,
                fl,
                CaptureEvent::Tag(crate::replay::OUTCOME_UNKNOWN_TAG.to_owned()),
            )
            .await;
            let evidence = crate::replay::physical_emission_description(
                "the request",
                fl.written_total,
                !fl.wire_unknown,
            );
            let reason = format!("{} after {evidence}", revoked.message());
            fl.cause = Cause::Upstream(reason.clone());
            Got::Input(Input::Abort {
                reason,
                reply: None,
            })
        } else {
            fl.cause = Cause::Refused;
            Got::Input(Input::Abort {
                reason: revoked.message(),
                reply: Some(local_reply::refusal(&revoked.refusal)),
            })
        }
    }

    /// Records a capture event of the exchange; bn-2nel: sends `flow_error`
    /// for an error end, and puts the connection's `tls_connect` tags on the
    /// flow after its start.
    async fn capture_event(&mut self, fl: &mut Flight<D::Stream>, mut event: CaptureEvent) {
        if let Some(h2) = &mut self.h2 {
            if let CaptureEvent::End(end) = &event {
                h2.finish(end.state).await;
            }
            if !h2.update_capture(&mut event) {
                return;
            }
        }
        // bn-2m4t: only this context's main-listener observer can receive the
        // marker. A permit proves the challenged exchange was admitted, and
        // the provenance check inside `note_challenge` refuses edited flows.
        if matches!(&event, CaptureEvent::Tag(tag) if tag == teapot_core::challenge::CHALLENGE_TAG)
            && fl.permit.is_some()
            && let (Some(destination), Some(challenge)) = (fl.ex.destination(), fl.ex.challenge())
        {
            if let Some(job) = &self.ctx.job {
                job.note_solve_challenge(destination, challenge, fl.solve_browser_request.as_ref());
            }
            if let Some(capture) = &self.ctx.clearance_capture
                && let Some(session) =
                    crate::clearance::capture::CaptureSession::for_operator(&self.facts)
            {
                capture.note_challenge(
                    destination,
                    fl.ex.provenance(),
                    challenge,
                    &session,
                    self.ctx.clock.monotonic(),
                );
            }
        }
        let (cx, ctx, facts, tags) = (self.cx, self.ctx, &self.facts, self.tags.as_slice());
        let id = fl
            .recorder
            .flow()
            .and_then(crate::capture::bus::FlowRef::stored);
        ctx.lua.exchange_ended(&fl.ex, &event, id, facts);
        let start = matches!(event, CaptureEvent::Start(_));
        Self::capture(cx, ctx.relay.capture_give_up, fl, event).await;
        for tag in tags.iter().filter(|_| start) {
            let tag = CaptureEvent::Tag(tag.clone());
            Self::capture(cx, ctx.relay.capture_give_up, fl, tag).await;
        }
    }

    /// Records one capture event, waiting at most the give-up time for room.
    async fn capture(cx: &Cx, give_up: Duration, fl: &mut Flight<D::Stream>, event: CaptureEvent) {
        if let CaptureEvent::End(end) = &event
            && fl.cause == Cause::None
            && end
                .error
                .as_deref()
                .is_some_and(|e| e.starts_with("refused ("))
        {
            fl.cause = Cause::Refused;
        }
        if fl.wire_unknown && !fl.wire_unknown_tagged {
            fl.wire_unknown_tagged = true;
            Self::record_settled(
                cx,
                give_up,
                fl,
                CaptureEvent::Tag(crate::replay::WIRE_UNKNOWN_TAG.to_owned()),
            )
            .await;
        }
        if fl.h2_leg.is_some() {
            Self::record_settled(cx, give_up, fl, event).await;
            return;
        }
        // bn-1mko: the request as sent holds what was written. While the
        // write in progress waits on the answer, its events wait too, and
        // (bn-ude1) so does a head not wholly on the socket, which a retry
        // may still send; the flow's end settles them (nothing more is
        // written after it).
        let settled = fl.unsent.is_empty() && fl.sent.ready();
        if fl.sent.holds() && (settled || matches!(event, CaptureEvent::End(_))) {
            Self::record_sent(cx, give_up, fl).await;
        }
        if (sent::SentBody::applies(&event) && !fl.unsent.is_empty()) || fl.sent.must_wait(&event) {
            fl.sent.hold(event);
            return;
        }
        Self::record_settled(cx, give_up, fl, event).await;
    }

    /// Records the `request_sent` events held for a write, as far as it went
    /// (`sent`).
    async fn record_sent(cx: &Cx, give_up: Duration, fl: &mut Flight<D::Stream>) {
        for event in fl.sent.take_held() {
            Self::record_settled(cx, give_up, fl, event).await;
        }
    }

    /// Records `event` as far as it was sent, after the tags settling it
    /// called for (`sent`).
    async fn record_settled(
        cx: &Cx,
        give_up: Duration,
        fl: &mut Flight<D::Stream>,
        mut event: CaptureEvent,
    ) {
        if let Some(leg) = &mut fl.h2_leg {
            let wire = leg.stream.sent();
            match &mut event {
                CaptureEvent::RequestHead(MessageKind::RequestSent, request) => {
                    request.raw_head = WireBytes(wire.raw_head);
                    if !wire.head_done {
                        request.timing.headers_done = None;
                    }
                    if let Some(line) = &mut request.line {
                        line.version = HttpVersion::from_bytes(b"HTTP/2");
                        line.target.clone_from(&leg.sent_target);
                    }
                    request.headers.clone_from(&leg.sent_headers);
                }
                CaptureEvent::Chunk(MessageKind::RequestSent, data) => {
                    data.truncate(wire.body_bytes.saturating_sub(leg.captured_body));
                    leg.captured_body += data.len();
                }
                CaptureEvent::Body(body) if body.kind == MessageKind::RequestSent => {
                    body.trailers = wire.trailers;
                    let observed = wire.body_bytes as u64;
                    if body
                        .observed_len
                        .is_some_and(|expected| expected > observed)
                        || !wire.body_done
                    {
                        body.observed_len = Some(observed);
                        body.completeness = teapot_core::flow::Completeness::Interrupted;
                        if !wire.body_done {
                            body.trailers = None;
                        }
                        if let teapot_store::record::BodyContent::Bytes(bytes) = &mut body.content {
                            bytes.truncate(wire.body_bytes);
                        }
                    }
                }
                _ => {}
            }
            Self::record_one(cx, give_up, fl, event).await;
            return;
        }
        let event = fl.sent.settle(event);
        for event in fl.sent.take_tags().into_iter().chain(event) {
            Self::record_one(cx, give_up, fl, event).await;
        }
    }

    /// Records one settled event, waiting at most `give_up` for room
    /// (bn-23vf: [`streaming::capture_give_up`]). After the sandbox gate's
    /// cut, the flow's end goes with its final tags under the cut's budget
    /// ([`Flight::finalize`]). bn-23vf: an ordinary end the gate's cut finds
    /// before it is queued (the gate closed, or it cut the wait for the
    /// end's room: [`streaming::cut_give_up`]) is not recorded: the cut's
    /// end takes its place ([`Self::gate_cut_flight`]), naming the ending.
    async fn record_one(
        cx: &Cx,
        give_up: Duration,
        fl: &mut Flight<D::Stream>,
        mut event: CaptureEvent,
    ) {
        let end = matches!(event, CaptureEvent::End(_));
        let leg = fl.h2_leg.as_ref().filter(|_| end);
        if leg.is_some_and(|leg| leg.stream.take_interim_dropped()) {
            let tag = INTERIM_DROPPED_TAG.to_owned();
            if fl.finalize.is_some() {
                fl.final_tags.push(tag);
            } else {
                let wait = streaming::capture_give_up(cx, give_up, None);
                let tag = CaptureEvent::Tag(tag);
                let _ = fl.bodies.record(&mut fl.recorder, tag, wait).await;
            }
        }
        if end && fl.finalize.is_none() {
            let cut = !crate::browser::gate::write_allowed() || {
                let wait = streaming::cut_give_up(cx, give_up);
                fl.bodies
                    .record(&mut fl.recorder, event.clone(), wait)
                    .await
                    == Recorded::Cut
            };
            if !cut {
                return;
            }
            let (reached, reason) = Self::gate_cut_flight(cx, give_up, fl);
            if let CaptureEvent::End(end) = &mut event {
                let was = end
                    .error
                    .take()
                    .map_or_else(|| end.state.to_string(), |e| format!("{}: {e}", end.state));
                end.state = if reached {
                    FlowState::Interrupted
                } else {
                    FlowState::Error
                };
                end.error = Some(format!("{reason}, as the exchange was ending ({was})"));
            }
        }
        match fl.finalize {
            Some(finalize) if end => {
                let tags = std::mem::take(&mut fl.final_tags)
                    .into_iter()
                    .map(CaptureEvent::Tag)
                    .collect();
                let give_up = asupersync::time::sleep(cx.now(), finalize.final_wait(cx));
                let _ = fl.recorder.record_final(tags, event, give_up).await;
            }
            Some(finalize) => {
                let wait = finalize.evidence_wait(cx, give_up);
                let give_up = streaming::capture_give_up(cx, wait, Some(&finalize));
                let _ = fl.bodies.record(&mut fl.recorder, event, give_up).await;
            }
            None => {
                let give_up = streaming::capture_give_up(cx, give_up, None);
                let _ = fl.bodies.record(&mut fl.recorder, event, give_up).await;
            }
        }
    }

    // ----- early ends --------------------------------------------------------

    /// bn-27oj: [`Self::response_input`] of a ticketed flight, cut when a
    /// stop reaches the ticket.
    async fn cut_response(&mut self, fl: &mut Flight<D::Stream>, both: bool) -> Got {
        let Some(ticket) = fl.ticket.clone() else {
            return self.response_input(fl, both).await;
        };
        match ticket.cut(self.cx, self.response_input(fl, both)).await {
            Ok(got) => got,
            Err(stopped) => self.stopped(fl, &stopped).await,
        }
    }

    /// bn-27oj: a stop cut an originated flight's wait on the peer: the
    /// connection is dropped and the flow is tagged with the stop's reason.
    /// A cut after alternate dispatch won is an unknown outcome, not a
    /// zero-byte refusal. Nothing is retried.
    #[allow(
        clippy::needless_pass_by_ref_mut,
        reason = "`&self` held across the await would need the client stream to be `Sync`"
    )]
    async fn stopped(
        &mut self,
        fl: &mut Flight<D::Stream>,
        stopped: &crate::stop::Interruption,
    ) -> Got {
        tracing::info!(connection = ?self.facts.id, reason = stopped.reason.as_str(), "originated exchange cut by a stop");
        if let Some(leg) = fl.leg.as_mut() {
            leg.broken = true;
            leg.eof = true;
        }
        fl.retried = true;
        // bn-2avz: a job listener's request that went upstream was sent,
        // whatever the ticket's own count says.
        if stopped.sent_before_stop > 0
            || (fl.job.is_some() && (fl.written_total > 0 || fl.wire_unknown))
        {
            fl.ex.note_originated_written();
        }
        let tag = CaptureEvent::Tag(stopped.reason.tag().to_owned());
        Self::capture(self.cx, self.ctx.relay.capture_give_up, fl, tag).await;
        if fl.wire_unknown {
            Self::capture(
                self.cx,
                self.ctx.relay.capture_give_up,
                fl,
                CaptureEvent::Tag(crate::replay::OUTCOME_UNKNOWN_TAG.to_owned()),
            )
            .await;
            let reason = format!(
                "stopped ({}) after the alternate transport may have emitted the request; the physical byte count is unknown; not retried: {}",
                stopped.reason, stopped.message
            );
            fl.cause = Cause::Upstream(reason.clone());
            Got::Input(Input::Abort {
                reason,
                reply: None,
            })
        } else {
            fl.cause = Cause::Refused;
            Got::Input(Input::Abort {
                reason: stopped.error(),
                reply: Some(local_reply::refused(
                    stopped.reason.as_str(),
                    &stopped.error(),
                )),
            })
        }
    }

    /// Shutdown: end the flow if the store takes it at once, and stop.
    #[allow(
        clippy::needless_pass_by_ref_mut,
        reason = "`&self` held across the await would need the client stream to be `Sync`"
    )]
    async fn cancelled(&mut self, fl: &mut Flight<D::Stream>) -> Next {
        fl.cause = Cause::Cancelled;
        if fl.head_seen {
            self.ctx.counters.flow(FlowOutcome::Cancelled);
        }
        let mut reason = None;
        let mut stop_tag = None;
        let job_flight = fl.job.is_some();
        // bn-2avz: a job's request cut by the job's end (its region is
        // cancelled: a stop, a revocation, the window, a budget, the job
        // completing). It was counted sent when it had its connection
        // (`JobSend::connected`); its flow ends `interrupted` once bytes went
        // upstream, with the stop's words as a ticket cut gives them, so the
        // result tells it from a request refused after the stop.
        if let Some(send) = fl.job.take() {
            #[cfg(feature = "impersonate")]
            let impersonate = fl
                .leg
                .as_ref()
                .is_some_and(|leg| leg.conn.stream.is_impersonate());
            #[cfg(not(feature = "impersonate"))]
            let impersonate = false;
            // bn-ykgl9: as in [`Self::finished`]: a connection on which
            // nothing started (a body still coming in) sent nothing.
            let sent = (fl.leg.is_some() || fl.h2_leg.is_some() || fl.retried)
                && fl.unstarted.as_ref().is_none_or(|u| u.start.counted());
            let written = fl.h2_leg.is_some()
                || (!impersonate && (sent || fl.retried))
                || (impersonate && fl.wire_unknown);
            let stop = fl.ticket.as_ref().and_then(|t| t.interruption());
            reason = Some(if fl.wire_unknown {
                stop.as_ref().map_or_else(
                    || {
                        "the job ended after the alternate transport may have emitted the request; the physical byte count is unknown"
                            .to_owned()
                    },
                    |stopped| {
                        format!(
                            "stopped ({}) after the alternate transport may have emitted the request; the physical byte count is unknown; not retried: {}",
                            stopped.reason, stopped.message
                        )
                    },
                )
            } else {
                stop.as_ref().map_or_else(
                    || "the job ended with the request in flight".to_owned(),
                    crate::stop::Interruption::error,
                )
            });
            stop_tag = stop
                .as_ref()
                .map(|stopped| CaptureEvent::Tag(stopped.reason.tag().to_owned()));
            if written {
                fl.ex.note_originated_written();
            }
            // Job admission is committed at connection time, but the flow's
            // exact originated-written state waits for real wire evidence.
            send.settle(sent, false);
        }
        let actions = fl.ex.handle(Input::Abort {
            reason: reason
                .unwrap_or_else(|| "the connection was cancelled (teapot is stopping)".to_owned()),
            reply: None,
        });
        let held = fl.sent.take_held().into_iter();
        let events = actions.into_iter().filter_map(|action| match action {
            Action::Capture(event) => Some(event),
            _ => None,
        });
        let mut evidence_events = Vec::new();
        if fl.wire_unknown {
            if !fl.wire_unknown_tagged {
                fl.wire_unknown_tagged = true;
                evidence_events.push(CaptureEvent::Tag(
                    crate::replay::WIRE_UNKNOWN_TAG.to_owned(),
                ));
            }
            evidence_events.push(CaptureEvent::Tag(
                crate::replay::OUTCOME_UNKNOWN_TAG.to_owned(),
            ));
        }
        let give_up = self.ctx.relay.capture_give_up;
        for event in held.chain(stop_tag).chain(evidence_events).chain(events) {
            if job_flight {
                // bn-2avz: the job's flow must end (never `live`): the
                // store gets the bounded wait of every other event.
                Self::record_settled(self.cx, give_up, fl, event).await;
                continue;
            }
            let event = fl.sent.settle(event);
            for event in fl.sent.take_tags().into_iter().chain(event) {
                let _ = fl.recorder.record(event, std::future::ready(())).await;
            }
        }
        Next::End(Ended::Cancelled)
    }

    /// The header timeout ran out inside a head: `408`, no flow (the head
    /// never ended, so no request can be assigned).
    async fn head_timeout(&mut self) -> Next {
        let header = self.settings().header_timeout;
        let reply = local_reply::for_status(
            408,
            "Request Timeout",
            &format!(
                "the request head did not end within {} s of its first byte",
                secs(header)
            ),
        );
        let bytes = local_reply::to_bytes(&reply);
        let write = write_all(&mut self.client, &bytes);
        let _ = asupersync::time::timeout(self.cx.now(), header, write).await;
        Next::End(Ended::Timeout(TimeoutKind::Header))
    }

    /// A `CONNECT` inside a tunnel: refused (`400`), connection closed; a
    /// tunnel never opens inside another.
    async fn connect_inside_tunnel(&mut self) -> Next {
        let reply = local_reply::reply(
            400,
            "Bad Request",
            &local_reply::Problem {
                code: "connect-inside-tunnel",
                message: "a CONNECT arrived inside a CONNECT tunnel",
                fix: Some("send CONNECT to the proxy itself, not through a tunnel"),
            },
        );
        let bytes = local_reply::to_bytes(&reply);
        let limit = self.settings().idle_timeout;
        let write = write_all(&mut self.client, &bytes);
        let _ = asupersync::time::timeout(self.cx.now(), limit, write).await;
        Next::End(Ended::Clean)
    }

    /// bn-ra2: the setup page's answer for `head`, if it is about the
    /// reserved name. A `CONNECT` inside a tunnel keeps its own refusal.
    fn setup_answer(&self, head: &Head) -> Option<setup_page::Answer> {
        // bn-arg6: off in reverse mode, where it would shadow the target
        // (plan 6.3): the request goes to the target like any other.
        if (self.inside_tunnel && is_connect(head)) || self.ctx.reverse.is_some() {
            return None;
        }
        let minter = self.ctx.minter.get();
        let env = setup_page::PageEnv {
            served_here: self.role == ListenerRole::Main
                && !self.inside_tunnel
                && self.facts.client_tls.is_none()
                && self.facts.connect_authority.is_none(),
            ca: minter.as_deref().map(Minter::authority),
        };
        setup_page::answer(head, &env)
    }

    /// bn-ra2: writes the setup page's answer and ends the connection. Not
    /// captured; counted as a local reply (`setup_page` module docs).
    async fn setup_reply(&mut self, answer: &setup_page::Answer) -> Next {
        self.ctx.counters.flow(FlowOutcome::LocalReply);
        tracing::debug!(status = answer.status(), "setup page");
        let bytes = answer.to_bytes();
        let limit = self.settings().idle_timeout;
        let write = write_all(&mut self.client, &bytes);
        match asupersync::time::timeout(self.cx.now(), limit, write).await {
            Err(_) if self.cx.is_cancel_requested() => Next::End(Ended::Cancelled),
            _ => Next::End(Ended::Clean),
        }
    }

    /// After a `101`: the WebSocket relay (`crate::websocket`), which records
    /// each message of a valid WebSocket handshake and applies Lua/operator
    /// message decisions; any other `101` is relayed raw and tagged.
    async fn tunnel(&mut self, mut leg: Leg<D::Stream>, fl: &mut Flight<D::Stream>) -> Ended {
        let mut to_server = self.reader.take_read_ahead();
        to_server.append(&mut self.pending);
        let mut to_client = leg.reader.take_read_ahead();
        to_client.append(&mut leg.pending);
        let switch = match (fl.ex.sent_request(), fl.ex.received_response()) {
            (Some(request), Some(response)) => {
                websocket::handshake::check(&request.headers, &response.headers)
            }
            _ => websocket::handshake::Switch::OtherProtocol,
        };
        // bn-2nel/bn-2f58: both message stages see the same upgrade facts;
        // Lua runs first in websocket::relay, then operator interception.
        let upgrade = match (fl.ex.sent_request(), fl.ex.received_response()) {
            (Some(request), Some(response)) => Some(crate::lua::events::Upgrade {
                id: fl
                    .recorder
                    .flow()
                    .and_then(crate::capture::bus::FlowRef::stored),
                request,
                response,
                destination: fl.ex.destination(),
                facts: &self.facts,
                tags: fl.ex.tags(),
                provenance: fl.ex.provenance().policy(),
            }),
            _ => None,
        };
        let hooks = upgrade
            .as_ref()
            .map(|upgrade| self.ctx.lua.websocket(upgrade));
        let intercept = upgrade.as_ref().map(|upgrade| {
            crate::websocket::intercept::WebSocketIntercept::new(
                self.ctx.intercept.clone(),
                upgrade,
                leg.lease.guard(),
            )
        });
        let injection = match (&switch, upgrade.as_ref()) {
            (websocket::handshake::Switch::WebSocket { .. }, Some(upgrade)) => upgrade
                .id
                .zip(upgrade.destination)
                .map(|(flow, destination)| {
                    self.ctx
                        .websocket_inject
                        .register(crate::websocket::inject::ConnectionSpec {
                            flow,
                            request: upgrade.request.clone(),
                            destination: destination.clone(),
                            facts: upgrade.facts.clone(),
                            gate: Arc::clone(&self.ctx.gate),
                            lease: leg.lease.guard(),
                            allocator: self.ctx.allocator.clone(),
                            capture: self.ctx.capture.clone(),
                            clock: self.ctx.clock.clone(),
                            simulated_evidence_scheduler: self.ctx.simulated_evidence_scheduler,
                            stop: self.ctx.stop.clone(),
                            job: self.ctx.job.as_ref().map(|job| job.job().clone()),
                        })
                }),
            _ => None,
        };
        let report = Box::pin(websocket::relay(
            self.cx,
            &mut self.client,
            &mut leg.conn.stream,
            websocket::Early {
                to_server,
                to_client,
            },
            switch,
            self.ctx.websocket,
            websocket::WsCapture {
                recorder: &mut fl.recorder,
                clock: self.ctx.clock.clone(),
                give_up: self.ctx.relay.capture_give_up,
                scope: self.ctx.intercept.scope().clone(),
                hooks,
                intercept,
                injection,
            },
            &leg.lease,
        ))
        .await;
        tracing::debug!(
            connection = ?self.facts.id,
            ?switch,
            end = ?report.end,
            messages = report.messages,
            up = report.summary.client_to_server,
            down = report.summary.server_to_client,
            "upgraded connection ended"
        );
        ended_for_upgrade(report.end)
    }
}

/// bn-23vf: a connect the browser's sandbox gate cut before it committed
/// (its refusal mark is set: the exchange makes it the gate's cut).
fn gate_closed_before_connecting() -> Got {
    Got::Input(Input::ConnectFailed(ConnectFailure::Failed(
        "the browser's sandbox gate closed before the connection was made".to_owned(),
    )))
}

/// How the connection ends after its upgraded relay ended with `end`.
fn ended_for_upgrade(end: WsEnd) -> Ended {
    match end {
        // bn-2iq: a revoked lease closes on purpose; the flow carries the
        // reason tag. bn-23vf: so does the browser's sandbox gate (tagged).
        WsEnd::Closed
        | WsEnd::Revoked(_)
        | WsEnd::OriginatedStopped(_)
        | WsEnd::SandboxGate
        | WsEnd::Unreadable => Ended::Clean,
        WsEnd::ClientFailed(_) => Ended::ClientGone,
        WsEnd::ServerFailed(kind) => Ended::Failed(Failure::Upstream(format!(
            "the upgraded connection to the server failed: {kind}"
        ))),
        WsEnd::IdleTimeout => Ended::Timeout(TimeoutKind::Idle),
        WsEnd::Cancelled => Ended::Cancelled,
    }
}

/// Whether this exact transaction has trustworthy evidence that its
/// credential-bearing request reached an upstream peer.
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "the pure predicate names the three independent transport evidence forms tested below"
)]
const fn capture_dispatch_witness(
    h1_head_complete: bool,
    h1_unsent_empty: bool,
    h2_head_done: bool,
    authenticated_dispatch: bool,
) -> bool {
    h1_head_complete && h1_unsent_empty || h2_head_done || authenticated_dispatch
}

fn retain_authenticated_request<T>(slot: &mut Option<T>, candidate: Option<T>) {
    if let Some(candidate) = candidate {
        *slot = Some(candidate);
    }
}

/// The name a target was resolved from; `None` for an IP literal.
const fn host_name(host: &WireHost) -> Option<&teapot_core::names::canonical::CanonicalName> {
    match host {
        WireHost::Name(name) => Some(name),
        _ => None,
    }
}

/// The reply to a request the gate refused: a job's listener has its own.
fn gate_reply(refusal: &crate::gate::Refusal, job: bool) -> crate::pipeline::stage::LocalReply {
    if job {
        crate::jobs::listener::dial_refusal_reply(refusal.code())
    } else {
        local_reply::refusal(refusal)
    }
}

/// bn-16w2u: the backend refused the request's body as it was written.
#[cfg(feature = "impersonate")]
fn body_refused(reason: &RefusalReason, job: bool) -> Input {
    use crate::replay::outcome::BACKEND_REFUSED;
    let text = format!("the impersonate backend refused the request: {reason}; nothing was sent");
    let reply = if job {
        crate::jobs::listener::backend_refusal_reply(BACKEND_REFUSED, reason.client())
    } else {
        local_reply::refused(BACKEND_REFUSED, &text)
    };
    Input::Abort {
        reason: text,
        reply: Some(reply),
    }
}

/// The client sent no byte of the request body for `limit`.
fn body_timeout<St>(fl: &mut Flight<St>, limit: Duration) -> Input {
    fl.cause = Cause::TimedOut(TimeoutKind::Idle);
    let mut text = format!(
        "the client sent no byte of the request body for {} s",
        secs(limit)
    );
    // bn-ykgl9: the body was held back whole.
    if fl
        .leg
        .as_ref()
        .is_some_and(|leg| leg.conn.stream.is_uploading())
    {
        text.push_str("; nothing was sent");
    }
    Input::Abort {
        reason: format!("{text} (`idle-timeout-secs`)"),
        reply: Some(local_reply::body_timeout(&text, fl.job.is_some())),
    }
}

/// `write` to the client, or `None` when the response it belongs to had to
/// give way first (bn-2f35r).
async fn unless_gave_way<T>(
    leg: Option<&upstream_h2::Leg>,
    write: impl Future<Output = T>,
) -> Option<T> {
    let Some(leg) = leg else {
        return Some(write.await);
    };
    let (mut write, mut gave_way) = (std::pin::pin!(write), std::pin::pin!(leg.stream.gave_way()));
    std::future::poll_fn(|task| {
        if let Poll::Ready(done) = write.as_mut().poll(task) {
            return Poll::Ready(Some(done));
        }
        gave_way.as_mut().poll(task).map(|()| None)
    })
    .await
}

/// `Input::Abort` with a local reply of `status`.
fn abort(text: &str, status: u16, reason: &str) -> Input {
    Input::Abort {
        reason: text.to_owned(),
        reply: Some(local_reply::for_status(status, reason, text)),
    }
}

fn reported_connect_refusal(error: &ConnectError) -> PipelineRefusal {
    error.record.reported_refusal().map_or_else(
        || PipelineRefusal::new("refused", error.to_string()),
        |(code, message)| PipelineRefusal::new(code, message),
    )
}

/// The request in the log, as `obs::mask` allows per level (bn-1du).
fn log_request(head: &Head) {
    tracing::debug!(host = %mask::host(head.headers.get(b"host").unwrap_or_default()), "request");
    if let Some(line) = head.start.request_line() {
        tracing::trace!(
            method = %mask::escaped(line.method.as_bytes()),
            path = %mask::path(line.target.as_bytes()),
            "request target"
        );
    }
}

fn is_connect(head: &Head) -> bool {
    head.start
        .request_line()
        .is_some_and(|l| l.method.as_bytes().eq_ignore_ascii_case(b"CONNECT"))
}

/// The connector's target for a destination.
fn target_of(destination: &Destination) -> Option<Target> {
    let host = match destination.host.parse::<IpAddr>() {
        Ok(ip) => WireHost::Address(ip),
        Err(_) => canonicalize_server_name(destination.host.as_bytes()).ok()?,
    };
    Some(Target::new(destination.scheme, host, destination.port))
}

fn read_ended(e: &io::Error, at: Position) -> Ended {
    match classify_read_error(e, at) {
        ReadVerdict::Cancelled => Ended::Cancelled,
        ReadVerdict::CleanEnd => Ended::Clean,
        ReadVerdict::Interrupted => Ended::Failed(Failure::ClientInterrupted),
        ReadVerdict::Failed => Ended::Failed(Failure::ClientIo(e.kind())),
    }
}

/// How the connection ends after an exchange that closes it.
fn ended_for(cause: &Cause, state: FlowState) -> Ended {
    match cause {
        Cause::ClientGone => Ended::ClientGone,
        Cause::TimedOut(kind) => Ended::Timeout(*kind),
        Cause::Cancelled => Ended::Cancelled,
        Cause::Upstream(text) => Ended::Failed(Failure::Upstream(text.clone())),
        Cause::Refused | Cause::None => match state {
            FlowState::Malformed => Ended::Failed(Failure::Unusable("malformed")),
            _ => Ended::Clean,
        },
    }
}

/// A client write cancelled (the connection's region is cancelled): the
/// exchange stops (`Err`), except a job's flight (bn-2avz), which writes
/// nothing more but still records the events after the write (its flow's
/// end) before it stops (`cut`).
const fn cancelled_write<S>(fl: &mut Flight<S>, cut: &mut bool) -> Result<(), ()> {
    if fl.job.is_none() {
        return Err(());
    }
    fl.client_failed = true;
    *cut = true;
    Ok(())
}

/// The flow-outcome counter for an exchange.
const fn outcome(cause: &Cause, state: FlowState, had_upstream: bool) -> FlowOutcome {
    match cause {
        Cause::ClientGone => FlowOutcome::ClientGone,
        Cause::TimedOut(_) => FlowOutcome::TimedOut,
        Cause::Refused => FlowOutcome::Refused,
        Cause::Upstream(_) => FlowOutcome::UpstreamFailed,
        Cause::Cancelled => FlowOutcome::Cancelled,
        Cause::None => match (state, had_upstream) {
            (FlowState::Complete, true) => FlowOutcome::Completed,
            (FlowState::Interrupted | FlowState::Malformed | FlowState::Error, true) => {
                FlowOutcome::UpstreamFailed
            }
            _ => FlowOutcome::LocalReply,
        },
    }
}

/// bn-4ouw: whether a request the browser sandbox gate cut may have reached
/// the server, and the flow's reason. `taken`: request bytes the current
/// attempt's stream took; `before_retry`: what an earlier attempt took,
/// before a retry on a fresh connection; `wire_unknown`: an alternate
/// transport may have emitted it.
/// `cause`: why the gate closed (bn-23vf); a planned close (the browser
/// ending) is not called a sandbox failure.
fn gate_cut_reason(
    taken: u64,
    before_retry: u64,
    wire_unknown: bool,
    cause: Option<&crate::browser::gate::CloseCause>,
) -> (bool, String) {
    let why = crate::browser::gate::cut_reason(cause);
    let earlier = if before_retry > 0 {
        format!(
            "; an earlier attempt, before a retry on a fresh connection, took {before_retry} bytes of the request, and they may have reached the server"
        )
    } else {
        String::new()
    };
    if taken > 0 {
        (
            true,
            format!(
                "{why} after the upstream connection took {taken} bytes of the request; they may have reached the server{earlier}"
            ),
        )
    } else if before_retry > 0 {
        (
            true,
            format!("{why} before the retry wrote a byte of the request{earlier}"),
        )
    } else if wire_unknown {
        (
            true,
            format!("{why}; the alternate transport may have emitted the request"),
        )
    } else {
        (
            false,
            format!("{why} before any byte of the request was written"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-4ouw (review cr-1ydzxk): a gate cut after a retry counts what the
    /// earlier attempt took, with or without bytes of the retry.
    #[test]
    fn a_gate_cut_counts_what_an_earlier_attempt_took() {
        let (reached, reason) = gate_cut_reason(0, 0, false, None);
        assert!(!reached, "{reason}");
        assert!(reason.contains("before any byte of the request was written"));
        // A zero-byte cut after a successful retry connect.
        let (reached, reason) = gate_cut_reason(0, 41, false, None);
        assert!(reached, "{reason}");
        assert!(reason.contains("before the retry wrote a byte"), "{reason}");
        assert!(reason.contains("earlier attempt"), "{reason}");
        assert!(reason.contains("41 bytes"), "{reason}");
        // A partial retry cut.
        let (reached, reason) = gate_cut_reason(7, 41, false, None);
        assert!(reached, "{reason}");
        assert!(reason.contains("took 7 bytes"), "{reason}");
        assert!(reason.contains("earlier attempt"), "{reason}");
        assert!(reason.contains("41 bytes"), "{reason}");
        // No retry: no earlier attempt named.
        let (reached, reason) = gate_cut_reason(7, 0, false, None);
        assert!(reached, "{reason}");
        assert!(!reason.contains("earlier attempt"), "{reason}");
        let (reached, reason) = gate_cut_reason(0, 0, true, None);
        assert!(reached, "{reason}");
        // bn-23vf: the cause, when the close named one.
        let (_, reason) =
            gate_cut_reason(0, 0, false, Some(&crate::browser::gate::CloseCause::Ended));
        assert!(reason.contains("the browser is ending"), "{reason}");
        assert!(
            !reason.contains(crate::browser::gate::SANDBOX_UNVERIFIED),
            "{reason}"
        );
        let census = crate::browser::gate::CloseCause::Census("pid 7 not verified".to_owned());
        let (_, reason) = gate_cut_reason(0, 0, false, Some(&census));
        assert!(
            reason.contains("browser-sandbox-unverified: a census"),
            "{reason}"
        );
        assert!(reason.contains("pid 7 not verified"), "{reason}");
    }

    #[test]
    fn relay_reports_demo_backend_refusal_ahead_of_earlier_candidate_refusal() {
        let error = crate::upstream::connector::mixed_demo_refusal_for_test();
        let refusal = reported_connect_refusal(&error);
        assert_eq!(refusal.code, crate::demo_containment::REFUSAL_CODE);
        assert_eq!(
            refusal.message,
            "alternate backend refused by demo containment"
        );
    }

    #[test]
    fn clearance_capture_requires_complete_h2_head_or_authenticated_alternate_evidence() {
        assert!(capture_dispatch_witness(false, false, true, false));
        assert!(capture_dispatch_witness(false, false, false, true));
        assert!(!capture_dispatch_witness(false, false, false, false));
        assert!(!capture_dispatch_witness(true, false, false, false));
    }

    #[test]
    fn h2_body_events_do_not_erase_the_authenticated_request_head() {
        let mut request = None;
        retain_authenticated_request(&mut request, Some(7_u8));
        retain_authenticated_request(&mut request, None);
        assert_eq!(request, Some(7));
    }
}
