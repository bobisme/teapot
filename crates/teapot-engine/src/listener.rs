//! Listener: bind, accept, cap, and the region each connection runs in.
//!
//! # Binding ([`bind`])
//!
//! Loopback by default. A non-loopback address is used only when
//! `config.toml` names it, and [`Exposure`] makes the start-up summary say so.
//! With no port configured the listener takes 8080, or the next free port up
//! to 8099, and [`Bound::port_moved`] says which was taken; a configured port
//! that is taken stops start-up. The backlog is set explicitly through
//! `TcpSocket::listen` (`TcpListener::bind` uses the std default of 128, which
//! overflowed at 500 connections in spike 1).
//!
//! # Accepting ([`serve`])
//!
//! Generic over the listener (`TcpListenerApi`), so the lab's
//! `VirtualTcpListener` runs the same loop. The loop:
//!
//! - gives every connection a [`ConnectionId`] and its [`ConnectionFacts`];
//! - caps connections at [`ServeConfig::max_connections`]: one over the cap is
//!   answered `503` and closed, so the backlog never fills behind a full
//!   engine;
//! - runs every connection as a task of one region for all connections
//!   ([`RegionMode::Shared`]), so shutdown cancels them all at once. A region
//!   per connection ([`RegionMode::PerConnection`]) was the planned default
//!   (plan 5.4) but cost 54 % of new-connection throughput, against a 5 %
//!   budget (`notes/m1-region-overhead.md`); it stays selectable and tested;
//!   - a connection ends its own upstream work without a region: the
//!     stand-in (and bn-2g9 after it) watches the client and drops the
//!     upstream stream when it leaves. A connection that spawns tasks of its
//!     own must cancel them when it ends until per-connection regions come
//!     back;
//! - survives per-connection errors and running out of descriptors (`EMFILE`):
//!   it backs off on the runtime's timer, never spins;
//! - ends on `Interrupted` (its task was cancelled) or when `shutdown`
//!   completes; then it drops the listener (stop accepting), cancels the
//!   connections' region and waits up to [`ServeConfig::shutdown_grace`].
//!
//! Owner: bn-1kw.

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::cx::{ChildRegionCloseOutcome, ChildRegionSpec};
use asupersync::net::tcp::{TcpListenerApi, TcpStreamApi as _};
use asupersync::net::{TcpListener, TcpSocket};
use asupersync::types::CancelReason;
use serde::Serialize;
use teapot_core::flow::{ConnectionFacts, ConnectionId};
use teapot_store::config::proxy::{DEFAULT_PORT, DEFAULT_PORT_TRIES, PortChoice};

use crate::browser::gate::{GateChecked, SANDBOX_UNVERIFIED, SandboxGate, Ticket, gated};
use crate::dispatch::{ConnContext, Connection, Ended, Failure, Handler};
use crate::stream::{ConnStream, write_all};
use crate::upstream::cut_group::{CutGroup, GroupEnd};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// How far the listen address reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Exposure {
    /// `127.0.0.0/8` or `::1`: this machine only.
    Loopback,
    /// One non-loopback address: reachable by whoever can reach it.
    NonLoopback,
    /// `0.0.0.0` or `::`: every interface.
    AllInterfaces,
}

impl Exposure {
    /// The exposure of `address`, read from its canonical form: an
    /// IPv4-mapped IPv6 address is its IPv4 address (`::ffff:127.0.0.1` is
    /// loopback, `::ffff:0.0.0.0` every interface).
    #[must_use]
    pub const fn of(address: IpAddr) -> Self {
        let address = address.to_canonical();
        if address.is_loopback() {
            Self::Loopback
        } else if address.is_unspecified() {
            Self::AllInterfaces
        } else {
            Self::NonLoopback
        }
    }

    /// The start-up warning for this exposure, if any.
    #[must_use]
    pub fn warning(self, addr: SocketAddr) -> Option<String> {
        match self {
            Self::Loopback => None,
            Self::NonLoopback => Some(format!(
                "WARNING: the proxy listens on {addr}, which is not loopback; anyone who can reach \
                 that address can use this proxy (set by [proxy] address in config.toml)"
            )),
            Self::AllInterfaces => Some(format!(
                "WARNING: the proxy listens on {addr}, every network interface; anyone who can \
                 reach this machine can use this proxy (set by [proxy] address in config.toml)"
            )),
        }
    }
}

/// What to bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenSpec {
    /// Address.
    pub address: IpAddr,
    /// Port.
    pub port: PortChoice,
    /// Listen backlog.
    pub backlog: u32,
}

/// A bound listener.
#[derive(Debug)]
pub struct Bound {
    /// The listener, ready to serve.
    pub listener: TcpListener,
    /// The address it listens on (the real port when `0` was asked).
    pub addr: SocketAddr,
    /// Set when no port was configured and [`DEFAULT_PORT`] was taken: the
    /// port that was wanted.
    pub port_moved: Option<u16>,
    /// How far it reaches.
    pub exposure: Exposure,
    /// The backlog it was listened with.
    pub backlog: u32,
}

/// The listener could not be bound.
#[derive(Debug, thiserror::Error)]
pub enum ListenError {
    /// The configured port is taken.
    #[error(
        "cannot listen on {addr}: the address is in use; stop what uses it or set another \
         [proxy] port in config.toml"
    )]
    InUse {
        /// The address.
        addr: SocketAddr,
    },
    /// No port was configured and every default port was taken.
    #[error(
        "cannot listen on {address}: ports {first} to {last} are all in use; set [proxy] port in \
         config.toml"
    )]
    NoFreePort {
        /// The address.
        address: IpAddr,
        /// The first port tried.
        first: u16,
        /// The last port tried.
        last: u16,
    },
    /// Any other bind or listen failure.
    #[error("cannot listen on {addr}: {source}")]
    Io {
        /// The address.
        addr: SocketAddr,
        /// The error.
        #[source]
        source: io::Error,
    },
}

/// Binds the proxy listener (see the module doc).
///
/// Synchronous: the listener registers with the reactor when first polled.
///
/// # Errors
///
/// [`ListenError`].
pub fn bind(spec: ListenSpec) -> Result<Bound, ListenError> {
    let exposure = Exposure::of(spec.address);
    match spec.port {
        PortChoice::Exact(port) => {
            let addr = SocketAddr::new(spec.address, port);
            let listener = listen_on(addr, spec.backlog)?;
            finish(listener, addr, None, exposure, spec.backlog)
        }
        PortChoice::Default => {
            let last = DEFAULT_PORT.saturating_add(DEFAULT_PORT_TRIES - 1);
            for port in DEFAULT_PORT..=last {
                let addr = SocketAddr::new(spec.address, port);
                match listen_on(addr, spec.backlog) {
                    Ok(listener) => {
                        let moved = (port != DEFAULT_PORT).then_some(DEFAULT_PORT);
                        return finish(listener, addr, moved, exposure, spec.backlog);
                    }
                    Err(ListenError::InUse { .. }) => {}
                    Err(other) => return Err(other),
                }
            }
            Err(ListenError::NoFreePort {
                address: spec.address,
                first: DEFAULT_PORT,
                last,
            })
        }
    }
}

fn finish(
    listener: TcpListener,
    wanted: SocketAddr,
    port_moved: Option<u16>,
    exposure: Exposure,
    backlog: u32,
) -> Result<Bound, ListenError> {
    let addr = listener.local_addr().map_err(|source| ListenError::Io {
        addr: wanted,
        source,
    })?;
    Ok(Bound {
        listener,
        addr,
        port_moved,
        exposure,
        backlog,
    })
}

fn listen_on(addr: SocketAddr, backlog: u32) -> Result<TcpListener, ListenError> {
    let io_err = |source: io::Error| {
        if source.kind() == io::ErrorKind::AddrInUse {
            ListenError::InUse { addr }
        } else {
            ListenError::Io { addr, source }
        }
    };
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(io_err)?;
    // SO_REUSEADDR lets a restarted engine bind past its old connections in
    // TIME_WAIT; on Linux it never lets two sockets listen on one port.
    socket.set_reuseaddr(true).map_err(io_err)?;
    socket.bind(addr).map_err(io_err)?;
    socket.listen(backlog).map_err(io_err)
}

/// How connections are put into regions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegionMode {
    /// A region per connection, opened in the connection's task. Costs 54 %
    /// of new-connection throughput on asupersync 0.6.2
    /// (`notes/m1-region-overhead.md`), so not the default.
    PerConnection,
    /// Every connection a task of the one region for all connections: the
    /// engine's mode, the plan's fallback when a region per connection costs
    /// over 5 %.
    Shared,
}

/// Limits of [`serve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeConfig {
    /// Connections served at once.
    pub max_connections: usize,
    /// Time connections get to stop once shutdown begins.
    pub shutdown_grace: Duration,
    /// Region layout.
    pub regions: RegionMode,
}

/// Connections over the cap that may be waiting for their `503` at once;
/// past this they are closed with no answer.
const MAX_REFUSING: usize = 64;
/// How long a refusal may take to write.
const REFUSAL_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
/// The answer to a connection over the cap.
const BUSY_REPLY: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: text/plain\r\n\
content-length: 48\r\nconnection: close\r\nretry-after: 1\r\n\r\n\
teapot: too many connections; try again shortly\n";
/// First back-off after an accept error; doubles up to [`ACCEPT_BACKOFF_MAX`].
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(10);
/// Longest back-off after repeated accept errors.
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Live counters of one listener. `*_total` only rise; `active` and
/// `refusing` rise and fall. Read with [`ListenerStats::snapshot`].
#[derive(Debug, Default)]
pub struct ListenerStats {
    accepted: AtomicU64,
    active: AtomicUsize,
    refusing: AtomicUsize,
    over_cap: AtomicU64,
    accept_errors: AtomicU64,
    region_failures: AtomicU64,
    ended_clean: AtomicU64,
    ended_client_gone: AtomicU64,
    ended_timeout: AtomicU64,
    ended_cancelled: AtomicU64,
    ended_error: AtomicU64,
    next_id: AtomicU64,
}

/// A copy of [`ListenerStats`] at one moment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct StatsSnapshot {
    /// Connections accepted, the refused ones included.
    pub accepted: u64,
    /// Connections being served now.
    pub active: usize,
    /// Connections answered `503` for being over the cap.
    pub over_cap: u64,
    /// Accept calls that failed (`EMFILE` and the like).
    pub accept_errors: u64,
    /// Connections dropped because their region could not be opened.
    pub region_failures: u64,
    /// Ended cleanly (the client closed between requests, or the exchange
    /// finished).
    pub ended_clean: u64,
    /// Ended because the client went away mid-exchange.
    pub ended_client_gone: u64,
    /// Ended by a header, idle or upstream timeout.
    pub ended_timeout: u64,
    /// Ended by cancellation (shutdown), seen as `Interrupted`.
    pub ended_cancelled: u64,
    /// Ended by an I/O or protocol error.
    pub ended_error: u64,
}

impl StatsSnapshot {
    /// Connections that have ended, however.
    #[must_use]
    pub const fn ended(&self) -> u64 {
        self.ended_clean
            + self.ended_client_gone
            + self.ended_timeout
            + self.ended_cancelled
            + self.ended_error
    }
}

impl ListenerStats {
    /// A copy of the counters.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        StatsSnapshot {
            accepted: l(&self.accepted),
            active: self.active.load(Ordering::Relaxed),
            over_cap: l(&self.over_cap),
            accept_errors: l(&self.accept_errors),
            region_failures: l(&self.region_failures),
            ended_clean: l(&self.ended_clean),
            ended_client_gone: l(&self.ended_client_gone),
            ended_timeout: l(&self.ended_timeout),
            ended_cancelled: l(&self.ended_cancelled),
            ended_error: l(&self.ended_error),
        }
    }

    fn record(&self, id: ConnectionId, ended: &Ended) {
        // bn-1du: `Ended` may quote an upstream error, so it is escaped.
        tracing::debug!(connection = %id, ended = %crate::obs::mask::debug(ended), "connection ended");
        let counter = match ended {
            Ended::Clean => &self.ended_clean,
            Ended::ClientGone => &self.ended_client_gone,
            Ended::Timeout(_) => &self.ended_timeout,
            Ended::Cancelled => &self.ended_cancelled,
            Ended::Failed(_) => &self.ended_error,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn next_id(&self) -> ConnectionId {
        ConnectionId(self.next_id.fetch_add(1, Ordering::Relaxed) + 1)
    }
}

/// One of the connection places; given back on drop, so a connection task
/// that ends any way (panic and cancellation included) frees its place.
struct Slot(Arc<ListenerStats>, SlotKind);

#[derive(Clone, Copy)]
enum SlotKind {
    Active,
    Refusing,
}

impl Slot {
    fn take(stats: &Arc<ListenerStats>, kind: SlotKind, max: usize) -> Option<Self> {
        let counter = match kind {
            SlotKind::Active => &stats.active,
            SlotKind::Refusing => &stats.refusing,
        };
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        Some(Self(Arc::clone(stats), kind))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let counter = match self.1 {
            SlotKind::Active => &self.0.active,
            SlotKind::Refusing => &self.0.refusing,
        };
        counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How [`serve`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeReport {
    /// Why the accept loop stopped.
    pub stopped: Stopped,
    /// Whether every connection had stopped within the grace period.
    pub quiescent: bool,
    /// Connection tasks still running when the grace period ran out.
    pub stragglers: usize,
}

/// Why the accept loop stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// `shutdown` completed.
    Shutdown,
    /// The task running [`serve`] was cancelled.
    Cancelled,
    /// The listener was closed under it.
    ListenerClosed,
}

/// The accept loop could not start.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The region for connections could not be opened.
    #[error("cannot open the connection region: {0}")]
    Region(String),
}

/// Accepts connections until `shutdown` completes or the task is cancelled
/// (see the module doc), then stops them within the grace period.
///
/// # Errors
///
/// [`ServeError::Region`] when the connections' region cannot be opened.
#[allow(clippy::too_many_lines)] // one loop; splitting it scatters the shutdown order
pub async fn serve<L, H, R, D, F>(
    cx: &Cx,
    listener: L,
    handler: Arc<H>,
    ctx: Arc<ConnContext<R, D>>,
    config: ServeConfig,
    stats: Arc<ListenerStats>,
    shutdown: F,
) -> Result<ServeReport, ServeError>
where
    L: TcpListenerApi + Sync,
    L::Stream: ConnStream,
    H: Handler,
    R: Resolve + 'static,
    D: Dial,
    F: Future<Output = ()> + Send,
{
    serve_with_drain(
        cx,
        listener,
        handler,
        ctx,
        config,
        stats,
        shutdown,
        std::future::ready(()),
    )
    .await
}

/// Stop accepting as soon as `shutdown` completes, then run `drain` before
/// cancelling the existing connections.
///
/// bn-do73m: however the listener ends (`shutdown`, a failed socket, its
/// task cancelled, this future dropped), no request of its connections that
/// has not started is sent any more, decided before the first connection is
/// cut: the host's turn that one frees goes to no other of them. Requests of
/// other listeners are not affected.
///
/// # Errors
///
/// Returns a listener, child-region, accept, or connection-drain failure as
/// [`ServeError`].
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn serve_with_drain<L, H, R, D, F, G>(
    cx: &Cx,
    listener: L,
    handler: Arc<H>,
    ctx: Arc<ConnContext<R, D>>,
    config: ServeConfig,
    stats: Arc<ListenerStats>,
    shutdown: F,
    drain: G,
) -> Result<ServeReport, ServeError>
where
    L: TcpListenerApi + Sync,
    L::Stream: ConnStream,
    H: Handler,
    R: Resolve + 'static,
    D: Dial,
    F: Future<Output = ()> + Send,
    G: Future<Output = ()> + Send,
{
    // Inside the group the engine's shutdown ends, if there is one.
    let together = match &ctx.stop {
        Some(stop) => stop.relayed().within(async { CutGroup::nested() }).await,
        None => CutGroup::nested(),
    };
    let serving = Box::pin(serve_together(
        cx, listener, handler, ctx, config, stats, shutdown, drain, &together,
    ));
    together.run(cx, serving).await
}

/// [`serve_with_drain`], its connections' requests in `together`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn serve_together<L, H, R, D, F, G>(
    cx: &Cx,
    listener: L,
    handler: Arc<H>,
    ctx: Arc<ConnContext<R, D>>,
    config: ServeConfig,
    stats: Arc<ListenerStats>,
    shutdown: F,
    drain: G,
    together: &CutGroup,
) -> Result<ServeReport, ServeError>
where
    L: TcpListenerApi + Sync,
    L::Stream: ConnStream,
    H: Handler,
    R: Resolve + 'static,
    D: Dial,
    F: Future<Output = ()> + Send,
    G: Future<Output = ()> + Send,
{
    let conns = cx
        .open_child_region(ChildRegionSpec::inherit())
        .await
        .map_err(|e| ServeError::Region(e.to_string()))?;
    let listener_addr = listener.local_addr().ok();
    let mut shutdown = pin!(shutdown);
    let mut backoff = ACCEPT_BACKOFF_MIN;
    let stopped = loop {
        let accepted = poll_fn(|task| {
            if shutdown.as_mut().poll(task).is_ready() {
                return Poll::Ready(None);
            }
            listener.poll_accept(task).map(Some)
        })
        .await;
        let (stream, peer) = match accepted {
            None => break Stopped::Shutdown,
            Some(Ok(accepted)) => {
                backoff = ACCEPT_BACKOFF_MIN;
                accepted
            }
            Some(Err(e)) if e.kind() == io::ErrorKind::Interrupted => break Stopped::Cancelled,
            Some(Err(e)) if is_listener_closed(&e) => break Stopped::ListenerClosed,
            Some(Err(e)) => {
                // EMFILE, ENFILE, ENOBUFS, ECONNABORTED: wait, then try again.
                // The connection that failed is lost; the loop is not.
                stats.accept_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, backoff_ms = backoff.as_millis(), "accept failed");
                let mut wait = pin!(asupersync::time::sleep(cx.now(), backoff));
                let shut = poll_fn(|task| {
                    if shutdown.as_mut().poll(task).is_ready() {
                        return Poll::Ready(true);
                    }
                    wait.as_mut().poll(task).map(|()| false)
                })
                .await;
                if shut {
                    break Stopped::Shutdown;
                }
                if cx.is_cancel_requested() {
                    break Stopped::Cancelled;
                }
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                continue;
            }
        };
        stats.accepted.fetch_add(1, Ordering::Relaxed);
        // bn-3a3c: a browser listener's connection takes its sandbox-gate
        // ticket here, as it is accepted and before its task exists. One
        // accepted while the gate is closed is closed now; a later open
        // never revives it (`browser::gate`).
        let ticket = match ctx.sandbox_gate.as_ref().map(SandboxGate::ticket) {
            None => None,
            Some(Some(ticket)) => Some(ticket),
            Some(None) => {
                tracing::info!(client = %peer, "browser sandbox not verified; connection closed unread");
                drop(stream);
                continue;
            }
        };
        // bn-191: a response goes out in more than one write (head, body);
        // with Nagle on, the later write waits for the client's delayed ACK
        // (40 ms on Linux) on every keep-alive request, which held the proxy
        // near 25 requests a second per connection. Failing to set it only
        // costs latency, so it is not an error.
        let _ = stream.set_nodelay(true);
        let id = stats.next_id();
        let facts = ConnectionFacts {
            id: Some(id),
            client_addr: Some(peer),
            listener_addr,
            ..ConnectionFacts::default()
        };
        let Some(slot) = Slot::take(&stats, SlotKind::Active, config.max_connections) else {
            stats.over_cap.fetch_add(1, Ordering::Relaxed);
            refuse_busy(conns.cx(), &stats, stream);
            continue;
        };
        let conn = Connection { stream, facts };
        let handler = Arc::clone(&handler);
        let ctx = Arc::clone(&ctx);
        let task_stats = Arc::clone(&stats);
        let together = together.clone();
        let spawned = match config.regions {
            RegionMode::Shared => conns.cx().spawn(move |ccx| async move {
                let _slot = slot;
                let served = Box::pin(handle_gated(&*handler, &ccx, conn, &ctx, ticket));
                let ended = together.within(served).await;
                task_stats.record(id, &ended);
            }),
            RegionMode::PerConnection => {
                let region_stats = Arc::clone(&stats);
                // The region is opened in the connection's own task, so the
                // accept loop never waits on region set-up (opening it inline
                // cost 64 % of new-connection throughput, in the task 54 %).
                conns.cx().spawn(move |ocx| async move {
                    let _slot = slot;
                    let region = match ocx.open_child_region(ChildRegionSpec::inherit()).await {
                        Ok(region) => region,
                        Err(e) => {
                            // Dropping `conn` closes the client connection.
                            region_stats.region_failures.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(connection = %id, error = %e, "cannot open a connection region");
                            return;
                        }
                    };
                    let served =
                        Box::pin(handle_gated(&*handler, region.cx(), conn, &ctx, ticket));
                    let ended = together.within(served).await;
                    task_stats.record(id, &ended);
                    // Dropping the region closes it: any task the connection
                    // started in it is cancelled with it.
                    drop(region);
                })
            }
        };
        if let Err(e) = spawned {
            // The runtime is shutting down.
            tracing::warn!(connection = %id, error = ?e, "cannot spawn a connection task");
            break Stopped::Cancelled;
        }
    };
    // Stop accepting first: a client connecting from now on is refused by the
    // kernel instead of waiting in a backlog nobody reads.
    drop(listener);
    if stopped == Stopped::Shutdown {
        drain.await;
    }
    together.end(GroupEnd::TaskOver);
    let _ = conns.cancel(CancelReason::user("proxy listener shut down"));
    let (quiescent, stragglers) = match conns.close_within(config.shutdown_grace).await {
        Ok(report) => (
            report.outcome == ChildRegionCloseOutcome::Quiescent,
            report.stragglers.len(),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "closing the connection region failed");
            (false, 0)
        }
    };
    Ok(ServeReport {
        stopped,
        quiescent,
        stragglers,
    })
}

/// Runs `handler` on `conn`; with a sandbox-gate `ticket`, only while it is
/// valid: a close ends the connection, both sides, at once (its flows end
/// as the gate's cut first, bn-23vf), and every
/// write back to the client asks the gate first (`browser::gate`).
async fn handle_gated<H, S, R, D>(
    handler: &H,
    cx: &Cx,
    conn: Connection<S>,
    ctx: &ConnContext<R, D>,
    ticket: Option<Ticket>,
) -> Ended
where
    H: Handler,
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
{
    match ticket {
        None => handler.handle(cx, conn, ctx).await,
        Some(ticket) => {
            // Every byte back to the browser asks the gate first, as every
            // upstream byte does (th-ipnd1r).
            let Connection { stream, facts } = conn;
            let conn = Connection {
                stream: GateChecked(stream),
                facts,
            };
            gated(Some(ticket), handler.handle(cx, conn, ctx))
                .await
                .unwrap_or(Ended::Failed(Failure::Unusable(SANDBOX_UNVERIFIED)))
        }
    }
}

/// Errors after which the listener will never accept again: the lab's
/// `VirtualTcpListener::close` gives `NotConnected`, a closed descriptor
/// `EBADF` / `EINVAL`.
fn is_listener_closed(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotConnected | io::ErrorKind::InvalidInput
    ) || e.raw_os_error() == Some(9)
}

/// Answers a connection over the cap with `503` from a short task of its own,
/// so the accept loop never waits on a client. Past [`MAX_REFUSING`] such
/// tasks the connection is closed without an answer.
fn refuse_busy<S: ConnStream>(conns: &Cx, stats: &Arc<ListenerStats>, mut stream: S) {
    let Some(slot) = Slot::take(stats, SlotKind::Refusing, MAX_REFUSING) else {
        return;
    };
    let _ = conns.spawn(move |rcx| async move {
        let _slot = slot;
        let _ = asupersync::time::timeout(
            rcx.now(),
            REFUSAL_WRITE_TIMEOUT,
            write_all(&mut stream, BUSY_REPLY),
        )
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposure_follows_the_address() {
        let addr = |s: &str| s.parse::<IpAddr>().expect("addr");
        assert_eq!(Exposure::of(addr("127.0.0.1")), Exposure::Loopback);
        assert_eq!(Exposure::of(addr("127.1.2.3")), Exposure::Loopback);
        assert_eq!(Exposure::of(addr("::1")), Exposure::Loopback);
        assert_eq!(Exposure::of(addr("192.0.2.1")), Exposure::NonLoopback);
        assert_eq!(Exposure::of(addr("0.0.0.0")), Exposure::AllInterfaces);
        assert_eq!(Exposure::of(addr("::")), Exposure::AllInterfaces);
        let sock: SocketAddr = "192.0.2.1:8080".parse().expect("sock");
        assert!(Exposure::Loopback.warning(sock).is_none());
        let warning = Exposure::NonLoopback.warning(sock).expect("warned");
        assert!(warning.starts_with("WARNING"), "{warning}");
        assert!(warning.contains("192.0.2.1:8080"), "{warning}");
    }

    #[test]
    fn busy_reply_length_is_right() {
        let text = std::str::from_utf8(BUSY_REPLY).expect("ascii");
        let (head, body) = text.split_once("\r\n\r\n").expect("head");
        assert!(
            head.contains(&format!("content-length: {}", body.len())),
            "{text}"
        );
    }

    #[test]
    fn an_exact_port_that_is_taken_is_refused_and_a_default_one_moves() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = taken.local_addr().expect("addr").port();
        let err = bind(ListenSpec {
            address: "127.0.0.1".parse().expect("addr"),
            port: PortChoice::Exact(port),
            backlog: 1024,
        })
        .expect_err("in use");
        assert!(matches!(err, ListenError::InUse { .. }), "{err}");
        assert!(err.to_string().contains("in use"), "{err}");

        let bound = bind(ListenSpec {
            address: "127.0.0.1".parse().expect("addr"),
            port: PortChoice::Exact(0),
            backlog: 1024,
        })
        .expect("ephemeral");
        assert_ne!(bound.addr.port(), 0);
        assert_eq!(bound.exposure, Exposure::Loopback);
        assert_eq!(bound.port_moved, None);
    }
}
