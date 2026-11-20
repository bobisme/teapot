//! `VirtualNet`: an in-memory network keyed by `SocketAddr`, for whole-engine
//! tests that must prove where bytes went and where they did not.
//!
//! A test registers what lives at each address:
//!
//! - a **peer** ([`VirtualNet::peer`]): an origin or upstream proxy, run by
//!   [`crate::peer`] as asupersync tasks (a handler closure, a scripted byte
//!   exchange, or a small HTTP/1 origin, optionally over TLS);
//! - an **engine listener** ([`VirtualNet::listen`]): a [`NetListener`] that
//!   the engine's real `listener::serve` accepts from; test clients connect to
//!   it with [`VirtualNet::client`]. An engine dial to that address reaches
//!   the engine itself (a request aimed at teapot's own listener);
//! - a **blackhole** ([`VirtualNet::blackhole`]): a connect never completes, and
//!   the dial times out at its own timeout in virtual time;
//! - an **unreachable** address ([`VirtualNet::unreachable`]): the connect fails
//!   at once with `EHOSTUNREACH` (or `ENETUNREACH`), which is what playpen
//!   produces for a blocked connect.
//!
//! Any other address refuses the connection (`ECONNREFUSED`), as does a peer
//! that has been stopped or whose accept queue is full.
//!
//! `VirtualNet` implements the engine's [`Dial`]. Every dial is logged in a
//! global ledger ([`VirtualNet::dials`]) with its address, virtual start and
//! end time and outcome, **including dials to addresses nothing listens on**,
//! so "a refused request reached no peer" covers "attempted no connection".
//! Every connection gets a stable [`ConnId`] and records the dialled address;
//! both of its ends are [`Counted`], so each peer counts, per connection and in
//! total, the bytes it received and sent and when each side closed. Assertions
//! read the peer's counters, never teapot's own report:
//! [`VirtualNet::assert_untouched`], [`VirtualNet::assert_no_peer_reached`],
//! [`PeerHandle::connections`].
//!
//! The dial takes a `SocketAddr` only, so the name used for SNI and `Host` is
//! recorded where the peer sees it: the HTTP peer logs each request's `Host`
//! and the TLS server name ([`RequestRecord`], [`ConnInfo::sni`]).
//!
//! Faults attach per address and per connection ([`VirtualNet::fault`],
//! [`VirtualNet::fault_peer`], [`VirtualNet::fault_dialer`]), on either end
//! ([`End`]): the accepting end (a peer or the engine's listener) or the
//! opening end (the engine's dialled side, or a test client). Every end is a
//! [`Faulty`] under its [`Counted`], so the counters hold the bytes that really
//! crossed the faulty wire. See [`crate::fault`].
//!
//! Everything is deterministic under the lab driver: no wall clock, no real
//! socket, no thread; maps are `BTreeMap`s; ids and local ports come from one
//! counter.
//!
//! Owner: bn-2sl. The fault hooks are bn-23b's.

use std::collections::BTreeMap;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::net::tcp::{
    TcpListenerApi, VirtualConnectionInjector, VirtualTcpListener, VirtualTcpStream,
};
use asupersync::types::Time;
use teapot_engine::upstream::dial::{Dial, DialError};

use crate::counting::{Counted, EndCounters, EndStats, virtual_now};
use crate::fault::{FaultHandle, FaultPlan, Faulty, Link};
use crate::peer::{Peer, RequestRecord};

/// The stream a lab dial or a lab accept gives: a faultable virtual TCP end, counted.
///
/// The fault plan is a pass-through unless the test attached one. The counters
/// sit above the faults, so they hold what really crossed.
pub type NetStream = Counted<Faulty<VirtualTcpStream>>;

/// Connections that may wait in a peer's or listener's accept queue; one more
/// is refused.
pub const BACKLOG: usize = 128;

/// The address engine dials come from (IPv4); IPv6 dials come from
/// [`ENGINE_IPV6`].
pub const ENGINE_IPV4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// The address IPv6 engine dials come from.
pub const ENGINE_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);

/// A connection's identity, stable for the run: 1 for the first connection
/// made on the net, 2 for the next, and so on, whoever made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnId(pub u64);

impl fmt::Display for ConnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conn {}", self.0)
    }
}

/// Who opened a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Initiator {
    /// The engine, through [`Dial`].
    Engine,
    /// A test client, through [`VirtualNet::client`].
    Client,
}

/// How a dial ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialOutcome {
    /// Still waiting (a blackhole within its timeout).
    Pending,
    /// Connected; the connection's id.
    Connected(ConnId),
    /// `ECONNREFUSED`: nothing listens there.
    Refused,
    /// Failed at once with this kind (`HostUnreachable`, `NetworkUnreachable`).
    Unreachable(io::ErrorKind),
    /// No answer within the dial's timeout.
    TimedOut,
    /// The dialing task was cancelled during the wait.
    Cancelled,
    /// The dialer stopped waiting (dropped the dial) before it ended.
    Abandoned,
}

/// One engine dial, as the ledger saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialRecord {
    /// Position in the ledger, from 0.
    pub seq: usize,
    /// The address dialled.
    pub addr: SocketAddr,
    /// Virtual time the dial started.
    pub at: Time,
    /// Virtual time it ended (`None` while pending).
    pub settled_at: Option<Time>,
    /// The timeout the dialer asked for.
    pub timeout: Duration,
    /// How it ended.
    pub outcome: DialOutcome,
}

/// One connection, as the net saw it: a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnInfo {
    /// Its identity.
    pub id: ConnId,
    /// Who opened it.
    pub initiator: Initiator,
    /// The address dialled (the peer's or the listener's).
    pub addr: SocketAddr,
    /// The opener's address (from the net's counter, so deterministic).
    pub local: SocketAddr,
    /// Virtual time it was opened.
    pub opened_at: Time,
    /// Virtual time the far side accepted it (`None`: still queued).
    pub accepted_at: Option<Time>,
    /// The opener's end: the engine's for an engine dial, the client's for a
    /// client connection.
    pub near: EndStats,
    /// The accepting end: the peer's, or the engine listener's.
    pub far: EndStats,
    /// Requests an HTTP peer parsed on it, in order.
    pub requests: Vec<RequestRecord>,
    /// The TLS server name the peer was asked for, if it ran TLS.
    pub sni: Option<String>,
}

/// Which end of a connection a fault plan applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The opener's end: the engine's side of an engine dial, or a test
    /// client's side.
    Near,
    /// The accepting end: a peer's, or the engine listener's.
    Far,
}

impl End {
    const fn side(self) -> usize {
        match self {
            Self::Near => 0,
            Self::Far => 1,
        }
    }
}

/// Which connections to an address a fault rule covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnSel {
    /// Every connection opened after the rule is added.
    All,
    /// The nth connection to the address, counting from 0 in the order they
    /// were opened (engine dials and test clients both count).
    Nth(usize),
    /// The connection with this id.
    Id(ConnId),
}

#[derive(Debug)]
struct FaultRule {
    addr: SocketAddr,
    end: End,
    sel: ConnSel,
    plan: FaultPlan,
}

/// A connection to an address that does not accept one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{addr} does not accept connections ({outcome:?})")]
pub struct ConnectError {
    /// The address.
    pub addr: SocketAddr,
    /// What a dial there would give.
    pub outcome: DialOutcome,
}

#[derive(Debug)]
enum Kind {
    Peer(Peer),
    Listener,
    Blackhole,
    Unreachable(io::ErrorKind),
}

struct Dest {
    kind: Kind,
    /// Accept queue; `None` for blackholes and unreachable addresses, and for
    /// a peer whose listener has not been taken by `start` yet.
    injector: Option<VirtualConnectionInjector>,
    /// The listener of a peer, until `start` takes it.
    listener: Option<VirtualTcpListener>,
    open: bool,
    queued: usize,
}

#[derive(Debug)]
struct Conn {
    id: ConnId,
    initiator: Initiator,
    addr: SocketAddr,
    local: SocketAddr,
    opened_at: Time,
    accepted_at: Option<Time>,
    near: Arc<EndCounters>,
    far: Arc<EndCounters>,
    /// What the two ends share: resets.
    link: Arc<Link>,
    /// The accepting end's plan, until the accept takes it.
    far_plan: FaultPlan,
    requests: Vec<RequestRecord>,
    sni: Option<String>,
}

/// The accepting end of a connection, as `accept` needs it.
pub(crate) struct FarEnd {
    pub(crate) id: Option<ConnId>,
    pub(crate) counters: Arc<EndCounters>,
    pub(crate) plan: FaultPlan,
    pub(crate) link: Arc<Link>,
}

impl Conn {
    fn info(&self) -> ConnInfo {
        ConnInfo {
            id: self.id,
            initiator: self.initiator,
            addr: self.addr,
            local: self.local,
            opened_at: self.opened_at,
            accepted_at: self.accepted_at,
            near: self.near.snapshot(),
            far: self.far.snapshot(),
            requests: self.requests.clone(),
            sni: self.sni.clone(),
        }
    }
}

#[derive(Default)]
struct State {
    dests: BTreeMap<SocketAddr, Dest>,
    dials: Vec<DialRecord>,
    conns: Vec<Conn>,
    /// (dialled address, opener address) to connection, for accept.
    by_remote: BTreeMap<(SocketAddr, SocketAddr), ConnId>,
    /// Fault rules, in the order they were added; the first match wins.
    faults: Vec<FaultRule>,
}

/// What a connect attempt found at the address.
#[allow(clippy::large_enum_variant)] // short-lived: matched at once, never stored
enum Found {
    Connected(ConnId, NetStream),
    Blackhole,
    Failed(DialOutcome),
}

impl State {
    /// The plan of the first rule that covers this end of this connection.
    fn plan_for(&self, addr: SocketAddr, end: End, nth: usize, id: ConnId) -> FaultPlan {
        self.faults
            .iter()
            .find(|r| {
                r.addr == addr
                    && r.end == end
                    && match r.sel {
                        ConnSel::All => true,
                        ConnSel::Nth(n) => n == nth,
                        ConnSel::Id(i) => i == id,
                    }
            })
            .map_or_else(FaultPlan::default, |r| r.plan.clone())
    }

    fn register(&mut self, addr: SocketAddr, dest: Dest) {
        assert!(
            !self.dests.contains_key(&addr),
            "VirtualNet: {addr} is registered twice"
        );
        self.dests.insert(addr, dest);
    }

    /// Opens a connection to `addr` if something accepts there.
    fn open(&mut self, addr: SocketAddr, initiator: Initiator, now: Time) -> Found {
        let Some(dest) = self.dests.get_mut(&addr) else {
            return Found::Failed(DialOutcome::Refused);
        };
        let injector = match &dest.kind {
            Kind::Blackhole => return Found::Blackhole,
            Kind::Unreachable(kind) => return Found::Failed(DialOutcome::Unreachable(*kind)),
            Kind::Peer(_) | Kind::Listener => match &dest.injector {
                Some(injector) if dest.open && dest.queued < BACKLOG => injector.clone(),
                _ => return Found::Failed(DialOutcome::Refused),
            },
        };
        dest.queued += 1;
        let id = ConnId(self.conns.len() as u64 + 1);
        let local = local_addr(initiator, addr, id);
        let (near_stream, far_stream) = VirtualTcpStream::pair(local, addr);
        let nth = self.conns.iter().filter(|c| c.addr == addr).count();
        let near_plan = self.plan_for(addr, End::Near, nth, id);
        let far_plan = self.plan_for(addr, End::Far, nth, id);
        let link = Link::new();
        let near_stream =
            Faulty::linked(near_stream, &near_plan, Arc::clone(&link), End::Near.side());
        let near = Arc::new(EndCounters::default());
        self.conns.push(Conn {
            id,
            initiator,
            addr,
            local,
            opened_at: now,
            accepted_at: None,
            near: Arc::clone(&near),
            far: Arc::default(),
            link,
            far_plan,
            requests: Vec::new(),
            sni: None,
        });
        self.by_remote.insert((addr, local), id);
        injector.inject(far_stream, local);
        Found::Connected(id, Counted::new(near_stream, near))
    }

    fn conn_mut(&mut self, id: ConnId) -> Option<&mut Conn> {
        let index = usize::try_from(id.0).ok()?.checked_sub(1)?;
        self.conns.get_mut(index)
    }

    /// The far end of a connection just accepted at `addr` from `remote`.
    fn accepted(&mut self, addr: SocketAddr, remote: SocketAddr) -> FarEnd {
        if let Some(dest) = self.dests.get_mut(&addr) {
            dest.queued = dest.queued.saturating_sub(1);
        }
        let unknown = || FarEnd {
            id: None,
            counters: Arc::default(),
            plan: FaultPlan::default(),
            link: Link::new(),
        };
        let Some(id) = self.by_remote.get(&(addr, remote)).copied() else {
            return unknown();
        };
        let now = virtual_now();
        match self.conn_mut(id) {
            Some(conn) => {
                conn.accepted_at = now.or(Some(conn.opened_at));
                FarEnd {
                    id: Some(id),
                    counters: Arc::clone(&conn.far),
                    plan: std::mem::take(&mut conn.far_plan),
                    link: Arc::clone(&conn.link),
                }
            }
            None => unknown(),
        }
    }

    fn settle(&mut self, seq: usize, outcome: DialOutcome, at: Option<Time>) {
        if let Some(record) = self.dials.get_mut(seq)
            && record.outcome == DialOutcome::Pending
        {
            record.outcome = outcome;
            record.settled_at = at.or(Some(record.at));
        }
    }
}

/// Opener addresses: one port per connection id, from a fixed range, so a
/// connection's address never depends on the schedule's luck. Ports repeat
/// after 50,000 connections, which no lab scenario reaches.
fn local_addr(initiator: Initiator, to: SocketAddr, id: ConnId) -> SocketAddr {
    let ip = match (initiator, to.ip()) {
        (Initiator::Engine, IpAddr::V4(_)) => IpAddr::V4(ENGINE_IPV4),
        (Initiator::Engine, IpAddr::V6(_)) => IpAddr::V6(ENGINE_IPV6),
        (Initiator::Client, IpAddr::V4(_)) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        (Initiator::Client, IpAddr::V6(_)) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    let port = 10_000 + u16::try_from(id.0 % 50_000).unwrap_or(0);
    SocketAddr::new(ip, port)
}

/// The virtual network. Clones share it: give one to the engine as its
/// dialer and keep one to assert on.
#[derive(Clone, Default)]
pub struct VirtualNet {
    state: Arc<Mutex<State>>,
}

impl fmt::Debug for VirtualNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        f.debug_struct("VirtualNet")
            .field("addresses", &state.dests.keys().collect::<Vec<_>>())
            .field("dials", &state.dials.len())
            .field("connections", &state.conns.len())
            .finish()
    }
}

impl VirtualNet {
    /// An empty network: every address refuses.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts `peer` at `addr`. Its connections are served once
    /// [`VirtualNet::start`] runs; until then they wait in its accept queue
    /// (counted as attempts, not as accepted).
    ///
    /// # Panics
    ///
    /// If `addr` is already registered: a test bug.
    #[allow(clippy::must_use_candidate)] // registering is the point; the handle is optional
    pub fn peer(&self, addr: SocketAddr, peer: Peer) -> PeerHandle {
        let listener = VirtualTcpListener::new(addr);
        self.lock().register(
            addr,
            Dest {
                kind: Kind::Peer(peer),
                injector: Some(listener.injector()),
                listener: Some(listener),
                open: true,
                queued: 0,
            },
        );
        self.handle(addr)
    }

    /// Makes `addr` a blackhole: a dial waits for its whole timeout, then
    /// fails `TimedOut`.
    ///
    /// # Panics
    ///
    /// If `addr` is already registered.
    pub fn blackhole(&self, addr: SocketAddr) {
        self.unaccepting(addr, Kind::Blackhole);
    }

    /// Makes `addr` unreachable: a dial fails at once with `HostUnreachable`
    /// (`EHOSTUNREACH`, what playpen's firewall gives a blocked connect).
    ///
    /// # Panics
    ///
    /// If `addr` is already registered.
    pub fn unreachable(&self, addr: SocketAddr) {
        self.unreachable_with(addr, io::ErrorKind::HostUnreachable);
    }

    /// Like [`Self::unreachable`] with another error kind, for example
    /// `NetworkUnreachable` (`ENETUNREACH`).
    ///
    /// # Panics
    ///
    /// If `addr` is already registered.
    pub fn unreachable_with(&self, addr: SocketAddr, kind: io::ErrorKind) {
        self.unaccepting(addr, Kind::Unreachable(kind));
    }

    fn unaccepting(&self, addr: SocketAddr, kind: Kind) {
        self.lock().register(
            addr,
            Dest {
                kind,
                injector: None,
                listener: None,
                open: false,
                queued: 0,
            },
        );
    }

    /// An engine listener at `addr`, for `listener::serve`. Test clients
    /// connect to it with [`Self::client`]; engine dials to `addr` reach it
    /// too. Dropping or closing it makes `addr` refuse.
    ///
    /// # Panics
    ///
    /// If `addr` is already registered.
    #[must_use]
    pub fn listen(&self, addr: SocketAddr) -> NetListener {
        let inner = VirtualTcpListener::new(addr);
        self.lock().register(
            addr,
            Dest {
                kind: Kind::Listener,
                injector: Some(inner.injector()),
                listener: None,
                open: true,
                queued: 0,
            },
        );
        NetListener {
            inner,
            addr,
            net: self.clone(),
        }
    }

    /// A test client's connection to `addr` (an engine listener, or a peer to
    /// test it directly). Not an engine dial: not in [`Self::dials`], but in
    /// [`Self::connections`] with [`Initiator::Client`].
    ///
    /// # Errors
    ///
    /// [`ConnectError`] when nothing accepts at `addr`. A client does not
    /// wait on a blackhole: that is reported at once as `TimedOut`.
    pub fn client(&self, addr: SocketAddr) -> Result<NetStream, ConnectError> {
        let now = virtual_now().unwrap_or(Time::ZERO);
        let found = self.lock().open(addr, Initiator::Client, now);
        match found {
            Found::Connected(_, stream) => Ok(stream),
            Found::Blackhole => Err(ConnectError {
                addr,
                outcome: DialOutcome::TimedOut,
            }),
            Found::Failed(outcome) => Err(ConnectError { addr, outcome }),
        }
    }

    /// Attaches `plan` to one end of the connections to `addr` that `sel`
    /// covers. A rule applies to connections opened after it is added (a
    /// connection already open keeps what it had); the first matching rule
    /// wins.
    pub fn fault(&self, addr: SocketAddr, end: End, sel: ConnSel, plan: FaultPlan) {
        self.lock().faults.push(FaultRule {
            addr,
            end,
            sel,
            plan,
        });
    }

    /// [`Self::fault`] on the accepting end of every connection to `addr`:
    /// what a peer's (an origin's) end does.
    pub fn fault_peer(&self, addr: SocketAddr, plan: FaultPlan) {
        self.fault(addr, End::Far, ConnSel::All, plan);
    }

    /// [`Self::fault`] on the opening end of every connection to `addr`: the
    /// engine's dialled side of its dials to an origin, or a test client's
    /// side of connections to the engine listener.
    pub fn fault_dialer(&self, addr: SocketAddr, plan: FaultPlan) {
        self.fault(addr, End::Near, ConnSel::All, plan);
    }

    /// A control handle for one end of an open connection, to reset it at a
    /// moment of the test's choosing. `None` for an unknown id.
    #[must_use]
    pub fn fault_handle(&self, id: ConnId, end: End) -> Option<FaultHandle> {
        self.lock()
            .conn_mut(id)
            .map(|c| FaultHandle::new(Arc::clone(&c.link), end.side()))
    }

    /// The handle for whatever is at `addr` (also for an address with
    /// nothing registered, whose handle shows its refused attempts).
    #[must_use]
    pub fn handle(&self, addr: SocketAddr) -> PeerHandle {
        PeerHandle {
            net: self.clone(),
            addr,
        }
    }

    /// Every engine dial so far, in the order they started.
    #[must_use]
    pub fn dials(&self) -> Vec<DialRecord> {
        self.lock().dials.clone()
    }

    /// The engine dials to `addr`.
    #[must_use]
    pub fn dials_to(&self, addr: SocketAddr) -> Vec<DialRecord> {
        self.lock()
            .dials
            .iter()
            .filter(|d| d.addr == addr)
            .cloned()
            .collect()
    }

    /// Every connection so far, engine dials and test clients, by id.
    #[must_use]
    pub fn connections(&self) -> Vec<ConnInfo> {
        self.lock().conns.iter().map(Conn::info).collect()
    }

    /// One connection.
    #[must_use]
    pub fn connection(&self, id: ConnId) -> Option<ConnInfo> {
        self.lock().conn_mut(id).map(|c| c.info())
    }

    /// The addresses of every registered peer, in address order.
    #[must_use]
    pub fn peer_addrs(&self) -> Vec<SocketAddr> {
        self.lock()
            .dests
            .iter()
            .filter(|(_, d)| matches!(d.kind, Kind::Peer(_)))
            .map(|(a, _)| *a)
            .collect()
    }

    /// Asserts that nothing reached `addr`: no engine dial was even
    /// attempted, no connection was opened, and (for a peer) it received and
    /// sent no byte.
    ///
    /// # Panics
    ///
    /// When it was touched, with the ledger entries that touched it.
    #[track_caller]
    pub fn assert_untouched(&self, addr: SocketAddr) {
        let dials = self.dials_to(addr);
        let conns: Vec<ConnInfo> = self
            .connections()
            .into_iter()
            .filter(|c| c.addr == addr)
            .collect();
        assert!(
            dials.is_empty() && conns.is_empty(),
            "{addr} was touched: dials {dials:?}; connections {conns:?}"
        );
    }

    /// Asserts that the engine attempted no connection at all.
    ///
    /// # Panics
    ///
    /// When it did, with the ledger.
    #[track_caller]
    pub fn assert_no_dials(&self) {
        let dials = self.dials();
        assert!(dials.is_empty(), "the engine dialled: {dials:?}");
    }

    /// Asserts that no peer was reached: the engine attempted no connection
    /// anywhere, and every peer has no connection and counts zero bytes.
    ///
    /// # Panics
    ///
    /// When a dial or a peer byte is found.
    #[track_caller]
    pub fn assert_no_peer_reached(&self) {
        self.assert_no_dials();
        for addr in self.peer_addrs() {
            let peer = self.handle(addr);
            assert!(
                peer.connections().is_empty()
                    && peer.bytes_received() == 0
                    && peer.bytes_sent() == 0,
                "peer {addr} was reached: {:?}",
                peer.connections()
            );
        }
    }

    // --- used by `peer` ---

    /// Takes the listener and behaviour of every peer not started yet.
    pub(crate) fn take_unstarted(&self) -> Vec<(SocketAddr, VirtualTcpListener, Peer)> {
        let mut out = Vec::new();
        for (addr, dest) in &mut self.lock().dests {
            if let (Kind::Peer(peer), Some(listener)) = (&dest.kind, dest.listener.take()) {
                out.push((*addr, listener, peer.clone()));
            }
        }
        out
    }

    /// Marks `addr` closed: later dials there are refused.
    pub(crate) fn close(&self, addr: SocketAddr) {
        if let Some(dest) = self.lock().dests.get_mut(&addr) {
            dest.open = false;
        }
    }

    pub(crate) fn accepted(&self, addr: SocketAddr, remote: SocketAddr) -> FarEnd {
        self.lock().accepted(addr, remote)
    }

    pub(crate) fn record_request(&self, id: ConnId, request: RequestRecord) {
        if let Some(conn) = self.lock().conn_mut(id) {
            conn.requests.push(request);
        }
    }

    pub(crate) fn record_sni(&self, id: ConnId, sni: Option<String>) {
        if let Some(conn) = self.lock().conn_mut(id) {
            conn.sni = sni;
        }
    }

    /// Starts a dial: logs it, and connects if something accepts.
    fn begin(&self, addr: SocketAddr, at: Time, timeout: Duration) -> (usize, Found) {
        let mut state = self.lock();
        let seq = state.dials.len();
        state.dials.push(DialRecord {
            seq,
            addr,
            at,
            settled_at: None,
            timeout,
            outcome: DialOutcome::Pending,
        });
        let found = state.open(addr, Initiator::Engine, at);
        match &found {
            Found::Connected(id, _) => state.settle(seq, DialOutcome::Connected(*id), Some(at)),
            Found::Failed(outcome) => state.settle(seq, *outcome, Some(at)),
            Found::Blackhole => {}
        }
        drop(state);
        (seq, found)
    }

    fn settle(&self, seq: usize, outcome: DialOutcome, at: Option<Time>) {
        self.lock().settle(seq, outcome, at);
    }
}

/// Marks a pending dial abandoned if its future is dropped before it ends.
struct PendingDial<'a> {
    net: &'a VirtualNet,
    seq: usize,
}

impl Drop for PendingDial<'_> {
    fn drop(&mut self) {
        self.net
            .settle(self.seq, DialOutcome::Abandoned, virtual_now());
    }
}

/// Waits out a blackhole: `TimedOut` at the timeout, `Cancelled` as soon as
/// the task is cancelled.
async fn blackhole_wait(cx: &Cx, timeout: Duration) -> DialOutcome {
    let mut timer = pin!(asupersync::time::sleep(cx.now(), timeout));
    poll_fn(|task| {
        if cx.is_cancel_requested() {
            return Poll::Ready(DialOutcome::Cancelled);
        }
        timer.as_mut().poll(task).map(|()| DialOutcome::TimedOut)
    })
    .await
}

impl Dial for VirtualNet {
    type Stream = NetStream;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<NetStream, DialError> {
        let (seq, found) = self.begin(addr, cx.now(), timeout);
        match found {
            Found::Connected(_, stream) => Ok(stream),
            Found::Failed(DialOutcome::Unreachable(kind)) => Err(DialError::from_io(
                addr,
                io::Error::new(kind, "virtual network: unreachable"),
            )),
            Found::Failed(_) => Err(DialError::Refused { addr }),
            Found::Blackhole => {
                let guard = PendingDial { net: self, seq };
                let outcome = blackhole_wait(cx, timeout).await;
                self.settle(seq, outcome, Some(cx.now()));
                drop(guard);
                if outcome == DialOutcome::Cancelled {
                    Err(DialError::Cancelled { addr })
                } else {
                    Err(DialError::TimedOut { addr, timeout })
                }
            }
        }
    }
}

/// What lives at one address, seen from the test: the attempts made to it,
/// its connections and their counts. Reads only the net's own records and
/// the peer end's counters.
#[derive(Debug, Clone)]
pub struct PeerHandle {
    net: VirtualNet,
    addr: SocketAddr,
}

impl PeerHandle {
    /// The address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Engine dials to this address, whatever their outcome.
    #[must_use]
    pub fn attempts(&self) -> usize {
        self.net.dials_to(self.addr).len()
    }

    /// Connections to this address, by id.
    #[must_use]
    pub fn connections(&self) -> Vec<ConnInfo> {
        self.net
            .connections()
            .into_iter()
            .filter(|c| c.addr == self.addr)
            .collect()
    }

    /// Connections the peer has accepted (taken from its queue).
    #[must_use]
    pub fn accepted(&self) -> usize {
        self.connections()
            .iter()
            .filter(|c| c.accepted_at.is_some())
            .count()
    }

    /// Bytes the peer received, over all its connections.
    #[must_use]
    pub fn bytes_received(&self) -> u64 {
        self.connections().iter().map(|c| c.far.bytes_in).sum()
    }

    /// Bytes the peer sent, over all its connections.
    #[must_use]
    pub fn bytes_sent(&self) -> u64 {
        self.connections().iter().map(|c| c.far.bytes_out).sum()
    }

    /// Requests an HTTP peer parsed, over all its connections, in connection
    /// order.
    #[must_use]
    pub fn requests(&self) -> Vec<RequestRecord> {
        self.connections()
            .into_iter()
            .flat_map(|c| c.requests)
            .collect()
    }

    /// [`VirtualNet::assert_untouched`] for this address.
    ///
    /// # Panics
    ///
    /// When it was touched.
    #[track_caller]
    pub fn assert_untouched(&self) {
        self.net.assert_untouched(self.addr);
    }
}

/// The engine's listener on the virtual network: what `listener::serve`
/// accepts from. Its streams are [`Counted`], so a test can read what the
/// engine's client end received.
#[derive(Debug)]
pub struct NetListener {
    inner: VirtualTcpListener,
    addr: SocketAddr,
    net: VirtualNet,
}

impl NetListener {
    /// Stops accepting: `accept` fails (which ends `serve` with
    /// `ListenerClosed`) and new connections are refused.
    pub fn close(&self) {
        self.net.close(self.addr);
        self.inner.close();
    }

    pub(crate) const fn from_parts(
        inner: VirtualTcpListener,
        addr: SocketAddr,
        net: VirtualNet,
    ) -> Self {
        Self { inner, addr, net }
    }

    /// The address it listens on.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// One accept, with the connection's id.
    pub(crate) fn poll_accept_conn(
        &self,
        task: &mut Context<'_>,
    ) -> Poll<io::Result<(NetStream, SocketAddr, Option<ConnId>)>> {
        self.inner.poll_accept(task).map_ok(|(stream, remote)| {
            let far = self.net.accepted(self.addr, remote);
            let stream = Faulty::linked(stream, &far.plan, far.link, End::Far.side());
            (Counted::new(stream, far.counters), remote, far.id)
        })
    }
}

impl Drop for NetListener {
    fn drop(&mut self) {
        self.close();
    }
}

impl TcpListenerApi for NetListener {
    type Stream = NetStream;

    fn bind<A: ToSocketAddrs + Send + 'static>(
        _addr: A,
    ) -> impl std::future::Future<Output = io::Result<Self>> + Send {
        std::future::ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a lab listener comes from VirtualNet::listen",
        )))
    }

    async fn accept(&self) -> io::Result<(NetStream, SocketAddr)> {
        poll_fn(|task| self.poll_accept(task)).await
    }

    fn poll_accept(&self, task: &mut Context<'_>) -> Poll<io::Result<(NetStream, SocketAddr)>> {
        self.poll_accept_conn(task)
            .map_ok(|(stream, remote, _)| (stream, remote))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }

    fn set_ttl(&self, _ttl: u32) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
