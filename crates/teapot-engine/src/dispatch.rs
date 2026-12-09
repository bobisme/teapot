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
//! A reverse listener (`ConnContext::reverse`, bn-arg6) hands the bytes to
//! `crate::modes::reverse::serve` instead, which intercepts TLS with a leaf
//! for the target and serves plain HTTP plain.
//!
//! HTTP/1 goes to the proxy loop, [`crate::relay::http1::serve_http1`]
//! (bn-2g9), with the bytes already read; bn-3cn takes `CONNECT` from there.
//!
//! Owner: bn-1kw.

use std::future::Future;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use asupersync::Cx;
use teapot_core::flow::ConnectionFacts;
use teapot_store::budget::CaptureHandle;
use teapot_store::queue::Sender;

use crate::ca::resolver::Minter;
use crate::capture::bus::{BusConfig, EventBus};
use crate::clock::SharedClock;
use crate::gate::{Gate, GateSettings};
use crate::obs::counters::Counters;
use crate::pipeline::capture::CaptureCounters;
use crate::pipeline::provenance::ListenerRole;
use crate::prefixed::Prefixed;
use crate::relay::http1::{ConnInfo, RelayParts, serve_http1};
use crate::relay::timeouts::RelayTimeouts;
use crate::stream::{ConnStream, Position, ReadVerdict, classify_read_error, read_some};
use crate::tls::intercept::Interception;
use crate::upstream::connector::Connector;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The per-connection settings: timeouts and bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnSettings {
    /// From the first byte of a request head to its end; also the wait for
    /// the first byte of a new connection.
    pub header_timeout: Duration,
    /// Wait for the next request on a kept-alive connection.
    pub idle_timeout: Duration,
    /// Bound on connecting upstream (`[proxy] upstream-connect-timeout-secs`;
    /// the connector's overall timeout). The response timeouts are in
    /// [`RelayTimeouts`].
    pub upstream_timeout: Duration,
    /// Bytes a client may send ahead while its request is being answered.
    pub max_pipelined: usize,
}

impl ConnSettings {
    /// Settings from the configured timeouts; the connect timeout is the
    /// idle timeout until set.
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

impl MinterSlot {
    /// Tests (bn-23vf): takes the minter out; the engine runs without a CA
    /// from then on.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn take(&self) -> Option<Arc<Minter>> {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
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
pub struct ConnContext<R, D: Dial> {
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
    /// Hold virtual time while the real writer runs in deterministic lab tests.
    pub simulated_evidence_scheduler: bool,
    /// Browser-clearance observer. The production main listener holds the
    /// unarmed shared instance; an explicitly opened built-in browser
    /// listener replaces it with a private, short-lived armed wrapper. Job
    /// listeners never inherit it.
    pub clearance_capture: Option<crate::clearance::capture::ManualCapture>,
    /// Health counters (bn-1du).
    pub counters: Arc<Counters>,
    /// Live events for subscribers (bn-32s): each flow publishes through a
    /// `capture::FlowCapture` made with it. Counts drops in `counters`, so
    /// set both together.
    pub bus: EventBus,
    /// Timeouts and bounds.
    pub settings: ConnSettings,
    /// The pass gate (bn-3e1): the pipeline's request check and the
    /// connector's address check.
    pub gate: Arc<Gate>,
    /// Upstream connections and the pool (bn-3as), admitting through the
    /// loop guard and `gate`.
    pub connector: Arc<Connector<R, D>>,
    /// The proxy loop's upstream response timeouts (bn-2g9).
    pub relay: RelayTimeouts,
    /// Flows relayed without (full) capture, shared by every recorder.
    pub capture_counters: Arc<CaptureCounters>,
    /// Client-side TLS for intercepted `CONNECT`s (bn-3cn): the base config,
    /// failure counts, handshake timeout.
    pub interception: Arc<Interception>,
    /// WebSocket relay bounds: per-message capture cap, idle timeout
    /// (bn-qap).
    pub websocket: crate::websocket::WsLimits,
    /// Live WebSocket injection lanes, keyed by the upgrade flow id
    /// (bn-cad7). Shared by every listener of the engine.
    pub websocket_inject: crate::websocket::inject::Registry,
    // bn-2f58: live WebSocket intercept rules and queue. Kept beside the
    // WebSocket limits rather than hidden in the type-erased HTTP stages.
    /// WebSocket interception handle used when an upgrade becomes a valid
    /// WebSocket relay.
    pub intercept: crate::intercept::Intercept,
    /// Body limits, piece size, event-stream idle timeout and stages of the
    /// proxy loop (bn-25s, `relay::streaming`).
    pub streaming: crate::relay::streaming::StreamSettings,
    /// teapot's own listeners (`relay::loop_guard`), set by
    /// [`ConnContext::with_relay`] and shared with the connector's guard: a
    /// `CONNECT` to one is refused before `200` (bn-1jg), as the connector
    /// refuses a dial to one. Listeners opened later (the browser's, bn-2bfz)
    /// join the same set.
    pub listeners: crate::relay::loop_guard::OwnListeners,
    /// Set only on a `teapot browser` session's own listener (bn-2bfz,
    /// bn-1hox, `browser::own_traffic`): its page hosts and refusal count;
    /// there a request is relayed only with evidence that a page asked for
    /// it, and the browser's own calls are refused. `None` on the main
    /// listener and on a job's.
    pub own_traffic: Option<Arc<crate::browser::own_traffic::OwnTraffic>>,
    /// bn-g4f: the request allocator: a relayed request a stage sent to a
    /// new destination draws one unit here (`relay::http1`). Off (meters
    /// nothing) by default.
    pub allocator: crate::allocator::Allocator,
    /// bn-g4f: the stop path: a relayed request a stage edited is admitted
    /// here as originated work. `None` admits everything (tests).
    pub stop: Option<crate::stop::StopController>,
    /// bn-2nel: the Lua hooks that are not pipeline stages
    /// (`websocket_message`, `tls_connect`, `flow_error`); off by default.
    pub lua: crate::lua::events::LuaEvents,
    /// bn-arg6: set only on the main listener in reverse mode
    /// (`crate::modes::reverse`): every request goes to its target. `None`
    /// (regular) by default and on every sibling listener.
    pub reverse: Option<Arc<crate::modes::reverse::ReverseRoute>>,
    /// bn-rii2: whether the main listener auto-detects SOCKS5 or accepts only
    /// SOCKS5. Sibling browser and job listeners set this to [`SocksDispatch::Off`].
    pub socks: SocksDispatch,
    /// bn-241n: set only on a job's own listener (`jobs::listener`): every
    /// request there is that job's originated traffic, decided by the job
    /// first. `None` on every other listener.
    pub job: Option<Arc<crate::jobs::listener::JobTraffic>>,
    /// bn-2umc: the jobs' limiter, told of each relayed request the relay
    /// lets through, so a held timing lane of its host counts it
    /// (`jobs::lanes`, [`crate::jobs::Lanes::relayed`]). Relayed traffic is
    /// never held. `None` (nothing counted) by default.
    pub lanes: Option<crate::jobs::Lanes>,
    /// bn-3a3c: set only on a browser's listener (a `teapot browser`
    /// session's, a browser crawl's job listener, a clearance solve's): a
    /// connection accepted while the gate is closed is closed at once, and
    /// a close ends every live connection and refuses their upstream writes
    /// (`browser::gate`). `None` everywhere else.
    pub sandbox_gate: Option<crate::browser::sandbox::SandboxGate>,
}

impl<R: Resolve + 'static, D: Dial> ConnContext<R, D> {
    /// A context with an empty minter slot, no capture, fresh counters, an
    /// unbound gate and a connector without TLS or listeners to guard
    /// ([`ConnContext::with_relay`] sets them).
    #[must_use]
    pub fn new(
        clock: SharedClock,
        resolver: Arc<R>,
        dialer: Arc<D>,
        settings: ConnSettings,
    ) -> Self {
        let counters = Counters::shared();
        let gate = Arc::new(Gate::unbound(GateSettings::default(), clock.clone()));
        let bus = EventBus::new(BusConfig::default(), Arc::clone(&counters));
        let intercept = crate::intercept::Intercept::load(
            &teapot_store::config::intercept::Intercept::default(),
            gate.scope().clone(),
            clock.clone(),
            Some(bus.clone()),
        );
        let connector = RelayParts::new(Arc::clone(&gate), Vec::new())
            .connector(&clock, &resolver, &dialer, &settings);
        Self {
            clock,
            resolver,
            dialer,
            minter: Arc::default(),
            capture: None,
            simulated_evidence_scheduler: false,
            clearance_capture: None,
            bus,
            counters,
            settings,
            gate,
            connector: Arc::new(connector),
            relay: RelayTimeouts::default(),
            capture_counters: Arc::default(),
            interception: Arc::default(),
            websocket: crate::websocket::WsLimits::default(),
            websocket_inject: crate::websocket::inject::Registry::default(),
            // bn-2f58: off by default because the rule list is empty.
            intercept,
            streaming: crate::relay::streaming::StreamSettings::default(),
            listeners: crate::relay::loop_guard::OwnListeners::default(),
            own_traffic: None,
            allocator: crate::allocator::Allocator::off(),
            stop: None,
            lua: crate::lua::events::LuaEvents::off(),
            reverse: None,
            socks: SocksDispatch::Auto,
            job: None,
            lanes: None,
            sandbox_gate: None,
        }
    }

    /// A context for another listener of the same engine: the same clock,
    /// resolver, dialer, minter, capture, counters, bus, gate, connector
    /// (and pool), interception and own-listener set, with `own_traffic`
    /// (bn-2bfz: a browser session's listener).
    #[must_use]
    pub fn sibling(
        &self,
        own_traffic: Option<Arc<crate::browser::own_traffic::OwnTraffic>>,
    ) -> Self {
        Self {
            clock: self.clock.clone(),
            resolver: Arc::clone(&self.resolver),
            dialer: Arc::clone(&self.dialer),
            minter: Arc::clone(&self.minter),
            capture: self.capture.clone(),
            simulated_evidence_scheduler: self.simulated_evidence_scheduler,
            // bn-2m4t: a generic sibling cannot inherit manual capture. The
            // built-in browser listener explicitly installs an armed wrapper
            // after constructing this sibling.
            clearance_capture: None,
            counters: Arc::clone(&self.counters),
            bus: self.bus.clone(),
            settings: self.settings,
            gate: Arc::clone(&self.gate),
            connector: Arc::clone(&self.connector),
            relay: self.relay,
            capture_counters: Arc::clone(&self.capture_counters),
            interception: Arc::clone(&self.interception),
            websocket: self.websocket,
            websocket_inject: self.websocket_inject.clone(),
            // bn-2f58: clones share the live rule slot and bounded queue.
            intercept: self.intercept.clone(),
            streaming: self.streaming.clone(),
            listeners: self.listeners.clone(),
            own_traffic,
            allocator: self.allocator.clone(),
            stop: self.stop.clone(),
            lua: self.lua.clone(),
            // bn-arg6: reverse mode is the main listener's only.
            reverse: None,
            // bn-rii2: SOCKS is the main listener's only.
            socks: SocksDispatch::Off,
            job: None,
            // bn-2umc: a browser session's traffic is relayed too.
            lanes: self.lanes.clone(),
            // bn-3a3c: each browser listener sets its own.
            sandbox_gate: None,
        }
    }

    /// The role of a client of this context's listener: a job's when it is
    /// a job's listener (bn-241n), else the main listener's.
    #[must_use]
    pub fn role(&self) -> ListenerRole {
        self.job
            .as_ref()
            .map_or(ListenerRole::Main, |job| job.role())
    }

    pub(crate) fn tunnel_role(&self, provenance: teapot_core::flow::Provenance) -> ListenerRole {
        use teapot_core::flow::Provenance;
        match provenance {
            Provenance::Relayed => ListenerRole::Main,
            Provenance::Originated | Provenance::Clearance | Provenance::ClearanceSent => {
                if self.job.is_some() {
                    self.role()
                } else {
                    ListenerRole::Unknown
                }
            }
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

impl<R, D: Dial> std::fmt::Debug for ConnContext<R, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnContext")
            .field("settings", &self.settings)
            .field("minter", &self.minter)
            .field("capture", &self.capture.is_some())
            .field("clearance_capture", &self.clearance_capture.is_some())
            .field("relay", &self.relay)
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

/// How the main listener selects SOCKS5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksDispatch {
    /// Do not interpret a binary greeting as SOCKS (sibling listeners and
    /// modes with their own routing).
    Off,
    /// A first byte `0x05` selects SOCKS; TLS and HTTP keep their routes.
    Auto,
    /// The explicit `socks5` listener mode accepts only SOCKS5.
    Only,
}

impl SocksDispatch {
    /// The main listener's SOCKS entry point for its startup settings.
    #[must_use]
    pub const fn for_listener(mode: &teapot_core::mode::Mode, socks: bool) -> Self {
        match mode {
            teapot_core::mode::Mode::Regular if socks => Self::Auto,
            teapot_core::mode::Mode::Socks5 => Self::Only,
            _ => Self::Off,
        }
    }

    /// URL for clients that send domain names for the proxy to resolve.
    #[must_use]
    pub fn url(self, listener: std::net::SocketAddr) -> Option<String> {
        (self != Self::Off).then(|| format!("socks5h://{listener}"))
    }
}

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
        // M6 (notes/m6-layout.md): dispatch the preserved listener peek bytes.
        // bn-rii2: Dispatch a supported SOCKS greeting only on the eligible listener.
        // bn-ksw5: Keep cleartext HTTP/2 prior knowledge outside the negotiated TLS path.
        // bn-arg6: a reverse listener serves TLS and plain HTTP itself.
        if let Some(route) = &ctx.reverse {
            return crate::modes::reverse::serve(cx, ctx, route, stream, facts, first).await;
        }
        if matches!(ctx.socks, SocksDispatch::Only)
            || matches!(ctx.socks, SocksDispatch::Auto) && first[0] == teapot_core::socks5::VERSION
        {
            return crate::socks::serve(cx, ctx, Prefixed::new(first, stream), facts).await;
        }
        if first[0] == TLS_HANDSHAKE {
            tracing::debug!(connection = ?facts.id, "TLS without CONNECT; closed");
            return Ended::Failed(Failure::Unusable("tls-without-connect"));
        }
        let info = ConnInfo {
            facts,
            role: ctx.role(),
            first,
            inside_tunnel: false,
        };
        serve_http1(cx, ctx, stream, info).await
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
