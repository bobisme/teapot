//! The sandbox gate between a browser and its proxy listener (bn-3a3c).
//!
//! # Generations
//!
//! A [`SandboxGate`] is closed when made. [`SandboxGate::open`] starts a new
//! generation; [`SandboxGate::close`] ends it. A connection takes a
//! [`Ticket`] when the listener accepts it, in the accept loop, before its
//! task is spawned ([`SandboxGate::ticket`]): a connection accepted while the
//! gate is closed gets none and is closed at once, and a later open never
//! revives it. A ticket is valid only while the gate is open in the
//! generation it was taken in, so a connection from before a close stays
//! dead after the gate opens again.
//!
//! # What a close stops
//!
//! - The connection's task ([`Gated`]): every poll checks the ticket first,
//!   and a close wakes every gated task, so a live connection (a keep-alive
//!   client, a `CONNECT` tunnel) ends at its next poll. It is not dropped
//!   there (bn-23vf): it runs on under the revoked ticket, every gated effect
//!   and every read through [`GateChecked`] refused ([`refusal`]), so it ends
//!   what it was doing and records its flows' ends; it is dropped once it
//!   returns, or after [`DRAIN_GRACE`].
//! - Every upstream byte written while a gated task is polled
//!   ([`GateChecked`], the engine's dialer's streams): while a task polls,
//!   its ticket is the thread's current ticket ([`write_allowed`]), and a
//!   write under a ticket that is no longer valid fails before it reaches
//!   the socket. A task a gated task starts (an HTTP/2 connection's driver)
//!   carries the same ticket ([`current_ticket`]).
//! - Reuse of upstream connections: every pool key carries the [`Lane`] it
//!   was opened in, so a pooled connection (an HTTP/1 idle connection, an
//!   HTTP/2 owner) serves only callers holding a ticket of the same gate
//!   and generation. An HTTP/2 owner therefore runs under the same ticket
//!   as every stream it carries: the close wakes and ends it, and its
//!   driver also checks the ticket before every frame it writes
//!   (`h2::driver`).
//! - Work on other threads ([`Ticket::on_close`]): an `impersonate`
//!   transaction binds its cancellation to its ticket before its worker is
//!   spawned, and the close cancels it before returning, under the lock
//!   the worker's own start decision takes. One cancelled first stays
//!   dormant; one that started first is in flight.
//!
//! - Bytes while a renderer is not verified ([`Census`], th-ipnd1r): a
//!   gate whose browser passed its check holds that browser's census.
//!   Every gated write, upstream (the request) and back to the browser (the
//!   response: the listener wraps the client's stream in [`GateChecked`]
//!   too), asks it first, and a census that sees a renderer it has not
//!   verified closes the gate there, before the byte moves
//!   (`browser::census`).
//!
//! # The permit (th-2lzhfc)
//!
//! Every gated side effect (a write or flush through [`GateChecked`], a
//! connect through [`Permitted`]) runs as [`Ticket::permitted`]: the
//! census first (it may close the gate, so never under a permit), then a
//! permit (the gate's in-flight count goes up), then the exact ticket
//! again under it, then the one nonblocking poll, then the permit is
//! returned. [`SandboxGate::close`] flips the state and then waits until
//! no permit is out (spinning, then yielding: each is one system call)
//! before it switches listeners, runs cancellations and wakes tasks. Both
//! sides use sequentially consistent operations, so either the close sees
//! the permit and waits for its write, or the writer sees the flip and
//! writes nothing. After the close returns, no gated byte moves under the
//! revoked generation. Closing while holding a permit would wait for
//! itself; a debug assertion catches it.
//!
//! Paths outside the chokepoint: the `impersonate` worker writes on its own
//! thread through its own TLS stack; it is bound by [`Ticket::on_close`]
//! (the close cancels it before returning; a write already in its system
//! call there may complete). Name resolution for a target host is not
//! gated. A busy listener's refusal (`503`) goes to the browser before the
//! connection's task, and carries nothing from a target.
//!
//! Owner: bn-3a3c.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::time::Sleep;

/// Why a gated connection or write was stopped.
pub const SANDBOX_UNVERIFIED: &str = "browser-sandbox-unverified";

/// Why a close ended the gate's open generation (bn-gwd3).
///
/// Every close of an open gate logs its cause and the generation it ends
/// ([`SandboxGate::close_for`]): a browser's end at `info`, every other
/// cause at `warn`, so the engine log shows it at its default level. A
/// connection of the generation reads it back with [`Ticket::closed_by`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseCause {
    /// The browser is ending (the session is over, or a crawl ends its
    /// browser): not a sandbox failure.
    Ended,
    /// The gate closes while the browser's sandbox is checked again before
    /// it opens (`LiveBrowser::pass_sandbox_gate`).
    Recheck,
    /// A census reading did not hold: what it read (the process it could not
    /// verify).
    Census(String),
    /// The sandbox watcher's last full reading is older than `limit`:
    /// `gap` is its age, `None` when it never read in full.
    HeartbeatStale {
        /// How old the last full reading was.
        gap: Option<std::time::Duration>,
        /// The age at which a reading is stale.
        limit: std::time::Duration,
    },
    /// A check of the renderers found one not verified: the reading's
    /// detail.
    Unverified(String),
    /// The sandbox watcher is not running: why.
    WatcherFailed(String),
    /// A caller that names no cause ([`SandboxGate::close`]).
    Unstated,
}

impl CloseCause {
    /// Whether the close is a sandbox failure (or may be one), not the
    /// browser's planned end or a planned check.
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        !matches!(self, Self::Ended | Self::Recheck)
    }
}

impl std::fmt::Display for CloseCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ended => f.write_str("the browser is ending"),
            Self::Recheck => f.write_str("the sandbox is checked again before the gate opens"),
            Self::Census(what) => write!(f, "a census reading did not hold: {what}"),
            Self::HeartbeatStale {
                gap: Some(gap),
                limit,
            } => write!(
                f,
                "the sandbox watcher's heartbeat is stale: its last full reading is {} ms old (limit {} ms)",
                gap.as_millis(),
                limit.as_millis()
            ),
            Self::HeartbeatStale { gap: None, limit } => write!(
                f,
                "the sandbox watcher's heartbeat is stale: it has not read in full yet (limit {} ms)",
                limit.as_millis()
            ),
            Self::Unverified(detail) => write!(f, "a renderer is not verified: {detail}"),
            Self::WatcherFailed(why) => write!(f, "the sandbox watcher failed: {why}"),
            Self::Unstated => f.write_str("no cause stated"),
        }
    }
}

/// The two steps of a close's cancellation ([`Ticket::on_close`]).
///
/// bn-1ek8s: a close runs the first for every registration before it runs
/// the second for any. Work that ends can let other work of the same
/// generation go on (the `impersonate` transport's turns on a host), which
/// must be cancelled by then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseStep {
    /// Decide the cancellation; wake nothing. Must not block or call the
    /// gate: the registrations' lock is held.
    Cancel,
    /// Wake the cancelled work so that it ends.
    Wake,
}

/// A cancellation a close runs ([`Ticket::on_close`]).
#[derive(Clone)]
struct Cancel(Arc<dyn Fn(CloseStep) + Send + Sync>);

impl std::fmt::Debug for Cancel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cancel")
    }
}

/// The next gate's identity ([`Lane`]).
static NEXT_GATE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct Inner {
    /// This gate's identity, unique in the process.
    id: u64,
    /// `generation << 1 | open`.
    state: AtomicU64,
    /// The gated tasks to wake on a close, by task id.
    wakers: Mutex<BTreeMap<u64, Waker>>,
    /// Work a close cancels before it returns ([`Ticket::on_close`]), by
    /// registration id.
    cancels: Mutex<BTreeMap<u64, Cancel>>,
    /// The listeners the gate switches ([`Activation`]). Its lock also
    /// serializes [`SandboxGate::open`] and [`SandboxGate::close`], so a
    /// listener's state always follows the gate's last transition.
    listeners: Mutex<Vec<Listener>>,
    /// What every gated byte asks first ([`Census`]); none: the ticket
    /// alone decides.
    census: Mutex<CensusSlot>,
    next_task: AtomicU64,
    /// Gated side effects in progress, each under a permit
    /// ([`Ticket::permitted`]); a close waits for none to be left.
    in_flight: AtomicU64,
    /// The current generation's close record, shared with its tickets
    /// ([`Ticket::closed_by`]): the state the close ended (generation and
    /// open bit) and its cause. bn-23vf: a new record per open, so a ticket
    /// keeps its own generation's cause after later generations close.
    closed_by: Mutex<CloseRecord>,
    /// Tests: where the next permitted effect pauses.
    #[cfg(any(test, feature = "test-hooks"))]
    pause: Mutex<Option<(WritePhase, WritePause)>>,
}

/// The gate's [`Census`], if one is set.
#[derive(Default, Clone)]
struct CensusSlot(Option<Arc<dyn Census>>);

impl std::fmt::Debug for CensusSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Census"
        } else {
            "NoCensus"
        })
    }
}

/// The browser's renderers, asked before every gated byte moves.
///
/// bn-3a3c, th-ipnd1r: a gate with a census asks it before a gated task
/// writes a byte upstream (the request) and before it writes one back to
/// the browser (the response). A census that does not hold closes the gate
/// there, synchronously ([`SandboxGate::renderers_hold`]).
pub trait Census: Send + Sync {
    /// Whether every renderer under the browser is verified now. `full`
    /// reads every process again; otherwise the census may answer from what
    /// it verified, as long as it sees every process started since.
    fn holds(&self, full: bool) -> bool;

    /// [`Self::holds`], with why not: the cause the gate's close logs
    /// (bn-gwd3).
    ///
    /// # Errors
    ///
    /// The cause, when the census does not hold.
    fn verdict(&self, full: bool) -> Result<(), CloseCause> {
        if self.holds(full) {
            Ok(())
        } else {
            Err(CloseCause::Census("the census did not hold".to_owned()))
        }
    }
}

/// A listener the gate switches, held weakly (it lives with its serve loop).
#[derive(Clone)]
struct Listener(std::sync::Weak<dyn Activation>);

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Listener")
    }
}

/// A listener whose kernel socket follows the gate.
///
/// bn-3a3c, th-1l6xsm: it listens only while the gate is open, so no handshake completes, and
/// no connection waits in a backlog, while the gate is closed
/// (`browser::gate_listener`).
pub trait Activation: Send + Sync {
    /// The gate opened in a new generation: start listening.
    fn activate(&self);
    /// The gate closed: stop listening (resetting every queued connection)
    /// and keep the port reserved.
    fn deactivate(&self);
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            id: NEXT_GATE.fetch_add(1, Ordering::Relaxed),
            state: AtomicU64::new(0),
            wakers: Mutex::default(),
            cancels: Mutex::default(),
            listeners: Mutex::default(),
            census: Mutex::default(),
            next_task: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            closed_by: Mutex::default(),
            #[cfg(any(test, feature = "test-hooks"))]
            pause: Mutex::new(None),
        }
    }
}

/// Which upstream connections a caller may reuse.
///
/// bn-3a3c, review cr-11s8az: part of every pool key (`upstream::pool::PoolKey`). A
/// connection opened for a gated connection is pooled under its gate and
/// generation, and only connections holding that same ticket reuse it: an
/// ungated caller never gets a gated connection or the other way round, two
/// browser gates never share, and a reopen never reuses a connection of an
/// earlier generation. So every stream on a pooled HTTP/2 connection holds
/// the ticket its owner task runs under.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Lane {
    /// Opened outside any gated task.
    #[default]
    Ungated,
    /// Opened under a ticket: its gate and generation.
    Gated {
        /// The gate's identity.
        gate: u64,
        /// The gate's state (generation and open bit) the ticket holds.
        state: u64,
    },
}

/// The lane of the task this thread is polling.
#[must_use]
pub fn current_lane() -> Lane {
    CURRENT.with(|c| {
        c.borrow().as_ref().map_or(Lane::Ungated, |t| Lane::Gated {
            gate: t.gate.0.id,
            state: t.state,
        })
    })
}

/// The gate (module docs). Cheap to clone; every clone is the same gate.
#[derive(Debug, Clone, Default)]
pub struct SandboxGate(Arc<Inner>);

impl SandboxGate {
    /// A closed gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether target traffic may pass now.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.0.state.load(Ordering::SeqCst) & 1 == 1
    }

    /// The gate's generation and open bit now. Every open starts a new
    /// generation, so an open gate whose epoch is the same at two times
    /// stayed open, in one generation, between them: no close came in
    /// between (bn-3v94: a browser crawl page that ends under the epoch it
    /// began in had none of its traffic cut by the gate).
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.0.state.load(Ordering::SeqCst)
    }

    /// Whether `epoch` ([`Self::epoch`]) is of an open gate.
    #[must_use]
    pub const fn epoch_open(epoch: u64) -> bool {
        epoch & 1 == 1
    }

    /// Opens the gate in a new generation. The product opens it only in
    /// `LiveBrowser::pass_sandbox_gate`, after the check passed.
    /// Its listeners start listening only after the new generation is the
    /// gate's: every connection they accept is of that generation.
    pub fn open(&self) {
        let listeners = self.lock_listeners();
        // bn-23vf: the new generation's own close record, swapped in with
        // the flip under the record's lock, which [`Self::ticket`] takes
        // too: a ticket's generation and record always match.
        let mut record = self
            .0
            .closed_by
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *record = CloseRecord::default();
        let mut state = self.0.state.load(Ordering::SeqCst);
        loop {
            let next = (((state >> 1) + 1) << 1) | 1;
            match self.0.state.compare_exchange_weak(
                state,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(now) => state = now,
            }
        }
        drop(record);
        for listener in listeners.iter().filter_map(|l| l.0.upgrade()) {
            listener.activate();
        }
    }

    /// Lets the gate switch `listener`: it is activated now if the gate is
    /// open, and on every later open; deactivated on every close.
    pub fn attach(&self, listener: std::sync::Weak<dyn Activation>) {
        let mut listeners = self.lock_listeners();
        listeners.retain(|l| l.0.strong_count() > 0);
        if self.is_open()
            && let Some(live) = listener.upgrade()
        {
            live.activate();
        }
        listeners.push(Listener(listener));
    }

    /// Waits until no permitted effect is in progress: each is one
    /// nonblocking poll, so this waits at most one system call.
    fn wait_for_permits(&self) {
        let mut spins = 0_u32;
        while self.0.in_flight.load(Ordering::SeqCst) != 0 {
            if spins < 64 {
                std::hint::spin_loop();
                spins += 1;
            } else {
                std::thread::yield_now();
            }
        }
    }

    /// Tests: the next permitted effect under this gate pauses at `phase`
    /// until the returned pause is released.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn pause_next_write(&self, phase: WritePhase) -> WritePause {
        let pause = WritePause::default();
        *self.0.pause.lock().unwrap_or_else(PoisonError::into_inner) = Some((phase, pause.clone()));
        pause
    }

    #[cfg(any(test, feature = "test-hooks"))]
    fn pause_at(&self, phase: WritePhase) {
        let mut slot = self.0.pause.lock().unwrap_or_else(PoisonError::into_inner);
        let pause = match slot.take() {
            Some((at, pause)) if at == phase => pause,
            other => {
                *slot = other;
                return;
            }
        };
        drop(slot);
        pause.reached.store(true, Ordering::SeqCst);
        while !pause.released.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[cfg(not(any(test, feature = "test-hooks")))]
    #[allow(clippy::unused_self, reason = "the test seam's signature")]
    const fn pause_at(&self, _phase: WritePhase) {}

    fn lock_listeners(&self) -> std::sync::MutexGuard<'_, Vec<Listener>> {
        self.0
            .listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// [`Self::close_for`] with no cause stated (tests, and callers whose
    /// gate is already closed).
    pub fn close(&self) {
        self.close_for(&CloseCause::Unstated);
    }

    /// Closes the gate: every ticket of the generation is invalid from now
    /// on, every cancellation registered under it ([`Ticket::on_close`]) has
    /// run when this returns, its listeners have stopped listening (the
    /// kernel resets every connection still in their backlogs), and every
    /// gated task is woken to end its connection (bn-23vf: [`Gated`] drains it).
    ///
    /// A close that ends an open generation logs `cause` and the generation
    /// (bn-gwd3), and records it for the generation's tickets
    /// ([`Ticket::closed_by`]); a close of a closed gate logs nothing.
    pub fn close_for(&self, cause: &CloseCause) {
        // A close under a permit would wait for itself (th-2lzhfc).
        debug_assert_eq!(
            PERMITS.with(Cell::get),
            0,
            "SandboxGate::close called while this thread holds a write permit"
        );
        let listeners = self.lock_listeners();
        // Opens and closes are serialized by the listeners' lock: the state
        // read here is the one the flip below ends. The cause is recorded
        // before the flip, so a ticket that sees itself revoked finds it.
        let ended = self.0.state.load(Ordering::SeqCst);
        let was_open = ended & 1 == 1;
        if was_open {
            let record = self
                .0
                .closed_by
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            *record.0.lock().unwrap_or_else(PoisonError::into_inner) = Some((ended, cause.clone()));
        }
        // A registration checks its ticket under this lock: one made before
        // the flip is cancelled here; one after it is refused. bn-1ek8s: the
        // flip comes under the lock too, after every cancellation is decided:
        // a task that sees its ticket revoked drops its request, and what
        // that lets go on is already cancelled.
        let cancels = {
            let mut registered = self
                .0
                .cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let cancels = std::mem::take(&mut *registered);
            for cancel in cancels.values() {
                (cancel.0)(CloseStep::Cancel);
            }
            self.0.state.fetch_and(!1, Ordering::SeqCst);
            drop(registered);
            cancels
        };
        // Every effect that took its permit before the flip has finished
        // once this returns; one after it sees the flip and does nothing.
        self.wait_for_permits();
        for listener in listeners.iter().filter_map(|l| l.0.upgrade()) {
            listener.deactivate();
        }
        drop(listeners);
        for cancel in cancels.into_values() {
            (cancel.0)(CloseStep::Wake);
        }
        let wakers =
            std::mem::take(&mut *self.0.wakers.lock().unwrap_or_else(PoisonError::into_inner));
        for waker in wakers.into_values() {
            waker.wake();
        }
        if was_open {
            log_close(self.0.id, ended >> 1, cause);
        }
    }

    /// Sets (or, with `None`, removes) the [`Census`] every gated byte
    /// asks first. The product sets it before the gate first opens
    /// (`LiveBrowser::pass_sandbox_gate`).
    pub fn set_census(&self, census: Option<Arc<dyn Census>>) {
        *self.0.census.lock().unwrap_or_else(PoisonError::into_inner) = CensusSlot(census);
    }

    /// Whether the gate's [`Census`] holds (true without one). One that
    /// does not hold closes the gate before this returns: close first, the
    /// settling comes later (`browser::census`).
    #[must_use]
    pub fn renderers_hold(&self, full: bool) -> bool {
        let census = self
            .0
            .census
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(census) = census.0 else {
            return true;
        };
        match census.verdict(full) {
            Ok(()) => true,
            Err(cause) => {
                self.close_for(&cause);
                false
            }
        }
    }

    /// A ticket for a connection accepted now; `None` while the gate is
    /// closed.
    #[must_use]
    pub fn ticket(&self) -> Option<Ticket> {
        // bn-23vf: the generation and its close record read under the
        // record's lock, which [`Self::open`] holds across its swap and
        // flip.
        let record = self
            .0
            .closed_by
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let state = self.0.state.load(Ordering::SeqCst);
        self.pause_at(WritePhase::InTicket);
        let ticket = (state & 1 == 1).then(|| Ticket {
            gate: self.clone(),
            state,
            closed_by: record.clone(),
        });
        drop(record);
        ticket
    }
}

/// One generation's close: the state it ended and its cause (bn-gwd3,
/// bn-23vf). Shared by the gate and the generation's tickets.
#[derive(Debug, Clone, Default)]
struct CloseRecord(Arc<Mutex<Option<(u64, CloseCause)>>>);

/// A connection's right to reach a target: the gate's generation when the
/// connection was accepted.
#[derive(Debug, Clone)]
pub struct Ticket {
    gate: SandboxGate,
    state: u64,
    /// Its generation's close record ([`Self::closed_by`]).
    closed_by: CloseRecord,
}

impl Ticket {
    /// Why the gate closed this ticket's generation; `None` while it is
    /// open. bn-23vf: each generation keeps its own cause, so a later
    /// generation's close never replaces it.
    #[must_use]
    pub fn closed_by(&self) -> Option<CloseCause> {
        let closed = self
            .closed_by
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        closed
            .as_ref()
            .filter(|(state, _)| *state == self.state)
            .map(|(_, cause)| cause.clone())
    }

    /// Whether the gate is still open in this ticket's generation.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.gate.0.state.load(Ordering::SeqCst) == self.state
    }

    /// Whether a gated byte may move now: the ticket is valid and the
    /// gate's [`Census`] holds (which closes the gate when it does not).
    #[must_use]
    pub fn allowed(&self) -> bool {
        self.valid() && self.gate.renderers_hold(false) && self.valid()
    }

    /// Runs `effect` (one nonblocking write, flush or connect step) only
    /// under this ticket, synchronised with [`SandboxGate::close`]
    /// (th-2lzhfc): the census first (it may close the gate, so never under
    /// a permit), then a permit, then the ticket again under it. A close
    /// that flips the gate waits for every permit taken before the flip,
    /// and an effect whose permit comes after the flip sees it and does not
    /// run. `None` when it did not run.
    pub fn permitted<T>(&self, effect: impl FnOnce() -> T) -> Option<T> {
        if !self.allowed() {
            return None;
        }
        self.gate.pause_at(WritePhase::BeforePermit);
        let permit = Permit::take(&self.gate.0);
        if !self.valid() {
            return None;
        }
        self.gate.pause_at(WritePhase::InPermit);
        let out = effect();
        drop(permit);
        Some(out)
    }

    /// Registers `cancel` to run, synchronously, in the [`SandboxGate::close`]
    /// that ends this ticket's generation, once for each [`CloseStep`]; `None` (and `cancel` never runs)
    /// when the ticket is no longer valid. The registration ends when the
    /// returned guard drops. Work that starts on another thread (the
    /// `impersonate` worker) binds its cancellation here, so the close takes
    /// part in that work's own cancel-or-start decision.
    #[must_use]
    pub fn on_close(&self, cancel: Arc<dyn Fn(CloseStep) + Send + Sync>) -> Option<OnClose> {
        let mut cancels = self
            .gate
            .0
            .cancels
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !self.valid() {
            return None;
        }
        let id = self.gate.0.next_task.fetch_add(1, Ordering::Relaxed);
        cancels.insert(id, Cancel(cancel));
        drop(cancels);
        Some(OnClose {
            gate: self.gate.clone(),
            id,
        })
    }

    /// Ready once the ticket is no longer valid; else registers `cx`, as
    /// gated task `id`, to be woken by the close.
    fn poll_revoked(&self, id: u64, cx: &Context<'_>) -> Poll<()> {
        if !self.valid() {
            return Poll::Ready(());
        }
        self.gate
            .0
            .wakers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, cx.waker().clone());
        // A close between the check and the registration took the waker
        // list before this one was in it.
        if self.valid() {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }

    fn forget(&self, id: u64) {
        self.gate
            .0
            .wakers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
    }
}

/// Logs a close that ended generation `generation` of gate `gate`
/// (bn-gwd3): the browser's planned end at `info`, every other cause at
/// `warn`. Both show in the engine log at its default level (`info`).
fn log_close(gate: u64, generation: u64, cause: &CloseCause) {
    if cause.is_failure() {
        tracing::warn!(gate, generation, %cause, "the browser sandbox gate closed");
    } else {
        tracing::info!(gate, generation, %cause, "the browser sandbox gate closed");
    }
}

/// A registration made by [`Ticket::on_close`]; dropping it ends it.
#[derive(Debug)]
pub struct OnClose {
    gate: SandboxGate,
    id: u64,
}

impl Drop for OnClose {
    fn drop(&mut self) {
        self.gate
            .0
            .cancels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

/// Where a test pauses a permitted effect ([`SandboxGate::pause_next_write`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePhase {
    /// After the census check, before the permit is taken.
    BeforePermit,
    /// Under the permit, after the ticket was checked again, before the
    /// effect.
    InPermit,
    /// bn-23vf: in [`SandboxGate::ticket`], between reading the generation
    /// and taking its close record (not a write).
    InTicket,
}

/// A test's handle on a paused effect.
#[derive(Debug, Clone, Default)]
pub struct WritePause {
    reached: Arc<std::sync::atomic::AtomicBool>,
    released: Arc<std::sync::atomic::AtomicBool>,
}

impl WritePause {
    /// Whether the effect has reached the pause.
    #[must_use]
    pub fn reached(&self) -> bool {
        self.reached.load(Ordering::SeqCst)
    }

    /// Lets the effect go on.
    pub fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
    }
}

/// One permitted effect in progress ([`Ticket::permitted`]).
struct Permit<'a>(&'a Inner);

impl<'a> Permit<'a> {
    fn take(inner: &'a Inner) -> Self {
        PERMITS.with(|p| p.set(p.get() + 1));
        inner.in_flight.fetch_add(1, Ordering::SeqCst);
        Self(inner)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
        PERMITS.with(|p| p.set(p.get() - 1));
    }
}

/// Runs `effect` under the polling task's ticket ([`Ticket::permitted`]);
/// directly outside a gated task. Refused (`BrokenPipe`,
/// [`SANDBOX_UNVERIFIED`]) when the ticket does not allow it.
pub fn gated_effect<T>(effect: impl FnOnce() -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    match current_ticket() {
        None => effect(),
        Some(ticket) => ticket
            .permitted(effect)
            .unwrap_or_else(|| Poll::Ready(Err(refusal()))),
    }
}

/// A future (a connect) whose every poll is a permitted effect
/// ([`gated_effect`]).
///
/// The inner future is boxed as `dyn Future + Send` (bn-3tjt): `Send` is
/// proved here, once, for the connect alone (asupersync's
/// `TcpSocket::connect` and its reactor fallback), and a future that holds
/// a dial sees a type whose `Send` is stated instead of proving it again
/// through every level of the connect. Deep `Send` proofs fail with E0275
/// at rustc's recursion limit (the connector's `run_negotiated`). The box
/// is the one allocation the connect already had.
pub struct Permitted<'a, T>(Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>);

impl<'a, T> Permitted<'a, T> {
    /// `connect`, each of whose polls will be a permitted effect.
    pub fn new(connect: impl Future<Output = io::Result<T>> + Send + 'a) -> Self {
        Self(Box::pin(connect))
    }
}

impl<T> std::fmt::Debug for Permitted<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Permitted").finish_non_exhaustive()
    }
}

impl<T> Future for Permitted<'_, T> {
    type Output = io::Result<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = self.get_mut().0.as_mut();
        gated_effect(|| inner.poll(cx))
    }
}

thread_local! {
    /// How many permits this thread holds ([`Ticket::permitted`]).
    static PERMITS: Cell<u32> = const { Cell::new(0) };
    /// The ticket of the gated task this thread is polling, if any.
    static CURRENT: RefCell<Option<Ticket>> = const { RefCell::new(None) };
    /// The refusal witness of the gated task this thread is polling
    /// ([`take_refusal`]).
    static REFUSED: RefCell<Option<Arc<Witness>>> = const { RefCell::new(None) };
}

/// What a gated task's polls tell [`Gated`] (bn-4ouw, bn-23vf).
#[derive(Debug, Default)]
struct Witness {
    /// The gate refused one of its effects ([`take_refusal`]).
    refused: AtomicBool,
    /// It is recording how the gate cut it ([`finalizing`]).
    finalizing: AtomicBool,
}

/// Whether a gated write (upstream, or back to the browser) may happen now:
/// true outside a gated task, and inside one while its ticket is
/// [`Ticket::allowed`].
#[must_use]
pub fn write_allowed() -> bool {
    let ticket = CURRENT.with(|c| c.borrow().clone());
    ticket.as_ref().is_none_or(Ticket::allowed)
}

/// Whether the gate refused an effect (a write, a flush, a connect step)
/// of the gated task this thread is polling since the last call, and forgets
/// it (bn-4ouw).
///
/// The refusing site itself sets this ([`refusal`]): a failure the task
/// sees after a `true` here is the gate's cut, not the peer's. A failure of
/// an effect that ran under its permit leaves it `false` even when a close
/// came while it ran, and a read never sets it. False outside a gated task.
#[must_use]
pub fn take_refusal() -> bool {
    REFUSED.with(|r| {
        r.borrow()
            .as_ref()
            .is_some_and(|witness| witness.refused.swap(false, Ordering::SeqCst))
    })
}

/// The error of a gated effect the gate refused (`BrokenPipe`,
/// [`SANDBOX_UNVERIFIED`]), noted for the polling gated task's
/// [`take_refusal`]. Every site that refuses on the gate's behalf makes its
/// error here.
#[must_use]
pub fn refusal() -> io::Error {
    REFUSED.with(|r| {
        if let Some(witness) = r.borrow().as_ref() {
            witness.refused.store(true, Ordering::SeqCst);
        }
    });
    io::Error::new(io::ErrorKind::BrokenPipe, SANDBOX_UNVERIFIED)
}

/// A refusal ([`refusal`]) when the polling gated task's ticket was revoked.
///
/// bn-23vf: the task is draining ([`Gated`]). `None` outside a gated task
/// and while its ticket is valid. For reads (and the
/// `impersonate` stream's polls): they move nothing to a target, but a
/// connection the gate cut must end, and say why.
#[must_use]
pub fn refusal_if_revoked() -> Option<io::Error> {
    let revoked = CURRENT.with(|c| c.borrow().as_ref().is_some_and(|t| !t.valid()));
    revoked.then(refusal)
}

/// [`refusal_if_revoked`] for failed work bound by [`Ticket::on_close`].
///
/// bn-1ek8s: a close cancels such work before it revokes the ticket, so
/// this waits for a close that is between the two. A failure the close
/// caused always gives its refusal.
#[must_use]
pub fn refusal_behind_failure() -> Option<io::Error> {
    if let Some(ticket) = current_ticket() {
        drop(
            ticket
                .gate
                .0
                .cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
    refusal_if_revoked()
}

/// Ready with the gate's refusal ([`refusal`]: the polling gated task's
/// refusal mark is set) once the ticket of the gated task that made it is
/// revoked; never ready outside a gated task.
///
/// bn-23vf: for a wait no I/O ends (a Lua hook's reply, an operator's
/// decision): [`Gated`] keeps a revoked task running to finish what it was
/// doing, and such a wait would last past its drain. Select the wait
/// against this, or use [`unless_revoked`].
#[must_use]
pub fn revoked() -> Revoked {
    let ticket = current_ticket();
    let id = ticket
        .as_ref()
        .map_or(0, |t| t.gate.0.next_task.fetch_add(1, Ordering::Relaxed));
    Revoked { ticket, id }
}

/// [`revoked`].
pub struct Revoked {
    ticket: Option<Ticket>,
    id: u64,
}

impl Future for Revoked {
    type Output = io::Error;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Error> {
        let this = self.get_mut();
        match &this.ticket {
            Some(ticket) => ticket.poll_revoked(this.id, cx).map(|()| refusal()),
            None => Poll::Pending,
        }
    }
}

impl Drop for Revoked {
    fn drop(&mut self) {
        if let Some(ticket) = &self.ticket {
            ticket.forget(self.id);
        }
    }
}

/// `wait`, unless the polling gated task's ticket is revoked while
/// `committed` is still false (bn-23vf): then the gate's refusal, with the
/// task's refusal mark set ([`revoked`]).
///
/// For an operation that may wait on anything (admission, a resolver, the
/// connector) until it sets `committed`, from where on it reports a cut
/// itself (an HTTP/2 open, whose frames may already be on the wire).
///
/// # Errors
///
/// The gate's refusal ([`refusal`]) once the ticket is revoked before
/// `committed`.
pub async fn unless_revoked_until<F: Future>(
    committed: &AtomicBool,
    wait: F,
) -> io::Result<F::Output> {
    let mut revoked = std::pin::pin!(revoked());
    let mut wait = std::pin::pin!(wait);
    std::future::poll_fn(|cx| {
        if !committed.load(Ordering::SeqCst)
            && let Poll::Ready(refused) = revoked.as_mut().poll(cx)
        {
            return Poll::Ready(Err(refused));
        }
        wait.as_mut().poll(cx).map(Ok)
    })
    .await
}

/// `wait`, unless the polling gated task's ticket is revoked first.
///
/// Then the gate's refusal, with the task's refusal mark set
/// ([`revoked`]). A revoked ticket wins over a ready `wait`, and `wait` is
/// not polled once the ticket is revoked.
///
/// # Errors
///
/// The gate's refusal ([`refusal`]) once the ticket is revoked.
pub async fn unless_revoked<F: Future>(wait: F) -> io::Result<F::Output> {
    let mut revoked = std::pin::pin!(revoked());
    let mut wait = std::pin::pin!(wait);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(refused) = revoked.as_mut().poll(cx) {
            return Poll::Ready(Err(refused));
        }
        wait.as_mut().poll(cx).map(Ok)
    })
    .await
}

/// The polling gated task records how the gate cut it (bn-23vf).
///
/// Its flow's tag and end, or a tunnel's: [`Gated`] gives that a budget of
/// its own, [`FINALIZE_GRACE`] from now, once, so the waits that came
/// before (the drain's [`DRAIN_GRACE`]) cannot use it up. Nothing outside a
/// gated task.
pub fn finalizing() {
    REFUSED.with(|r| {
        if let Some(witness) = r.borrow().as_ref() {
            witness.finalizing.store(true, Ordering::SeqCst);
        }
    });
}

/// The budget a gated task has to record how the gate cut it
/// ([`finalizing`]): the capture's wait for one record
/// (`relay::timeouts::DEFAULT_CAPTURE_GIVE_UP`, 30 s) and a margin.
pub const FINALIZE_GRACE: Duration = Duration::from_secs(35);

/// The longest a cut's records may wait for the store in all
/// ([`FINALIZE_GRACE`] less its margin).
pub const FINALIZE_BUDGET: Duration = Duration::from_secs(30);

/// Why the polling gated task's ticket was closed: its own generation's
/// cause ([`Ticket::closed_by`]). Read it when the cut is seen, before any
/// await. `None` outside a gated task and while the ticket is open.
#[must_use]
pub fn closed_cause() -> Option<CloseCause> {
    current_ticket().and_then(|t| t.closed_by())
}

/// The opening words of a cut flow's reason (bn-23vf): the gate's cause,
/// where the close named one. A planned close (the browser ending) is not
/// called a sandbox failure.
#[must_use]
pub fn cut_reason(cause: Option<&CloseCause>) -> String {
    match cause {
        Some(cause) if !cause.is_failure() => {
            format!("the browser's sandbox gate closed ({cause})")
        }
        Some(cause) if *cause != CloseCause::Unstated => {
            format!("the browser's sandbox gate closed ({SANDBOX_UNVERIFIED}: {cause})")
        }
        _ => format!(
            "the browser's sandbox gate closed ({SANDBOX_UNVERIFIED}: the browser is ending, or a renderer is not verified)"
        ),
    }
}

/// Polls `f` with `refused` as the polling gated task's refusal witness.
fn with_witness<T>(refused: &Arc<Witness>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<Witness>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            REFUSED.with(|r| *r.borrow_mut() = previous);
        }
    }
    let previous = REFUSED.with(|r| r.replace(Some(Arc::clone(refused))));
    let _restore = Restore(previous);
    f()
}

/// The ticket of the gated task this thread is polling, if any: a task it
/// starts (an HTTP/2 connection's driver) is gated by it too
/// ([`gated`]).
#[must_use]
pub fn current_ticket() -> Option<Ticket> {
    CURRENT.with(|c| c.borrow().clone())
}

/// Polls `f` with `ticket` as the thread's current ticket.
fn with_current<T>(ticket: &Ticket, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Ticket>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            CURRENT.with(|c| *c.borrow_mut() = previous);
        }
    }
    let previous = CURRENT.with(|c| c.replace(Some(ticket.clone())));
    let _restore = Restore(previous);
    f()
}

/// How long a gated task whose ticket was revoked may run on ([`Gated`]).
///
/// As long as the relay waits for the store to take a capture record
/// (`relay::timeouts::DEFAULT_CAPTURE_GIVE_UP`), so a flow's end waiting
/// on the store is still recorded (bn-23vf).
pub const DRAIN_GRACE: Duration = Duration::from_secs(30);

/// A task that runs only while its ticket is valid (module docs).
///
/// bn-23vf: once the ticket is revoked the task is not dropped at once. It
/// is polled on under the revoked ticket, so every gated effect and every
/// gated read fails at its own site ([`refusal`], noted for
/// [`take_refusal`]): the task ends its exchange as the gate's cut and
/// records it. It is dropped when it returns, or after [`DRAIN_GRACE`]
/// (outside a runtime, after one such poll). Either way the output is
/// `None`.
pub struct Gated<F> {
    ticket: Option<Ticket>,
    /// This task's own key in the gate's waker list (tasks may share a
    /// ticket).
    id: u64,
    /// Set when the gate refused one of this task's effects
    /// ([`take_refusal`]).
    refused: Arc<Witness>,
    inner: Option<Pin<Box<F>>>,
    /// What the task does now: runs, or drains after its ticket was revoked.
    phase: Phase,
}

/// A [`Gated`] task's phase.
enum Phase {
    /// The ticket is valid.
    Running,
    /// The ticket was revoked: polled on until it returns or the deadline
    /// (none outside a runtime: one last poll).
    Draining(Option<Sleep>),
    /// bn-23vf: draining, and recording how the gate cut it
    /// ([`finalizing`]): its own deadline, [`FINALIZE_GRACE`] from when it
    /// began.
    Finalizing(Option<Sleep>),
}

impl<F> std::fmt::Debug for Gated<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gated")
            .field("ticket", &self.ticket)
            .field("id", &self.id)
            .field("refused", &self.refused)
            .field("running", &self.inner.is_some())
            .field("draining", &!matches!(self.phase, Phase::Running))
            .finish()
    }
}

/// `inner` gated by `ticket`; with no ticket it runs ungated (a listener
/// without a gate).
pub fn gated<F: Future>(ticket: Option<Ticket>, inner: F) -> Gated<F> {
    let id = ticket
        .as_ref()
        .map_or(0, |t| t.gate.0.next_task.fetch_add(1, Ordering::Relaxed));
    Gated {
        ticket,
        id,
        refused: Arc::default(),
        inner: Some(Box::pin(inner)),
        phase: Phase::Running,
    }
}

impl<F: Future> Future for Gated<F> {
    /// `None` when the ticket ended it.
    type Output = Option<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(None);
        };
        let Some(ticket) = this.ticket.as_ref() else {
            return inner.as_mut().poll(cx).map(Some);
        };
        if matches!(this.phase, Phase::Running) && ticket.poll_revoked(this.id, cx).is_ready() {
            ticket.forget(this.id);
            let deadline = Cx::current().map(|rt| asupersync::time::sleep(rt.now(), DRAIN_GRACE));
            this.phase = Phase::Draining(deadline);
        }
        let refused = &this.refused;
        let polled = with_current(ticket, || with_witness(refused, || inner.as_mut().poll(cx)));
        if matches!(this.phase, Phase::Draining(_))
            && this.refused.finalizing.load(Ordering::SeqCst)
        {
            let deadline =
                Cx::current().map(|rt| asupersync::time::sleep(rt.now(), FINALIZE_GRACE));
            this.phase = Phase::Finalizing(deadline);
        }
        let (Phase::Draining(deadline) | Phase::Finalizing(deadline)) = &mut this.phase else {
            if polled.is_ready() {
                this.inner = None;
                ticket.forget(this.id);
            }
            return polled.map(Some);
        };
        let grace = deadline
            .as_mut()
            .is_some_and(|sleep| Pin::new(sleep).poll(cx).is_pending());
        if polled.is_pending() && grace {
            return Poll::Pending;
        }
        // Drops what is left of the connection: its client and upstream
        // streams.
        this.inner = None;
        Poll::Ready(None)
    }
}

impl<F> Drop for Gated<F> {
    fn drop(&mut self) {
        if let Some(ticket) = &self.ticket {
            ticket.forget(self.id);
        }
    }
}

/// A stream whose writes fail while the polling task's ticket is not
/// [`Ticket::allowed`] (module docs): the engine dialer's upstream streams
/// and a gated connection's client stream.
#[derive(Debug)]
pub struct GateChecked<S>(pub S);

impl<S: AsyncRead + Unpin> AsyncRead for GateChecked<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(refused) = refusal_if_revoked() {
            return Poll::Ready(Err(refused));
        }
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GateChecked<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let inner = &mut self.get_mut().0;
        gated_effect(|| Pin::new(inner).poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let inner = &mut self.get_mut().0;
        gated_effect(|| Pin::new(inner).poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = &mut self.get_mut().0;
        gated_effect(|| Pin::new(inner).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// Tests: the engine log lines (JSON) `f` writes on this thread, at the
/// engine's default configuration (`[log]` absent: `info`).
#[cfg(test)]
pub(crate) fn engine_log_lines(f: impl FnOnce()) -> Vec<serde_json::Value> {
    use crate::obs::log::{LogOptions, build};
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("engine.log");
    let clock = crate::clock::SystemClock::shared();
    let (subscriber, handle) = build(
        path.clone(),
        &teapot_store::config::log::LogConfig::default(),
        LogOptions::default(),
        &clock,
    )
    .expect("the engine log");
    tracing::subscriber::with_default(subscriber, f);
    assert!(handle.flush(std::time::Duration::from_secs(60)));
    std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-gwd3: every close of an open gate logs its cause and the
    /// generation it ends in the engine log at its default level (the
    /// browser's end at `info`, a failure at `warn`), and the generation's
    /// tickets read the cause back. A close of a closed gate logs nothing.
    #[test]
    fn every_close_of_an_open_gate_logs_its_cause_and_generation() {
        let gate = SandboxGate::new();
        let (mut first, mut second) = (None, None);
        let lines = engine_log_lines(|| {
            gate.close_for(&CloseCause::Unverified("never open".to_owned()));
            gate.open();
            first = gate.ticket();
            gate.close_for(&CloseCause::Ended);
            gate.close_for(&CloseCause::WatcherFailed("already closed".to_owned()));
            gate.open();
            second = gate.ticket();
            assert_eq!(second.as_ref().and_then(Ticket::closed_by), None, "open");
            gate.close_for(&CloseCause::Census(
                "pid 9: a renderer in seccomp mode 0, not 2 (no filter yet)".to_owned(),
            ));
        });
        let closes: Vec<_> = lines
            .iter()
            .filter(|l| l["message"] == "the browser sandbox gate closed")
            .collect();
        assert_eq!(closes.len(), 2, "{lines:#?}");
        assert_eq!(closes[0]["level"], "INFO");
        assert_eq!(closes[0]["generation"], 1);
        assert_eq!(closes[0]["cause"], "the browser is ending");
        assert_eq!(closes[1]["level"], "WARN");
        assert_eq!(closes[1]["generation"], 2);
        assert_eq!(
            closes[1]["cause"],
            "a census reading did not hold: pid 9: a renderer in seccomp mode 0, not 2 (no filter yet)"
        );
        // bn-23vf: each generation keeps its own cause.
        assert_eq!(first.expect("open").closed_by(), Some(CloseCause::Ended));
        let cause = second.expect("open").closed_by().expect("closed");
        assert!(cause.is_failure());
        assert!(!CloseCause::Ended.is_failure());
        assert!(!CloseCause::Recheck.is_failure());
    }

    /// bn-gwd3: a census that does not hold closes the gate with its
    /// verdict as the cause.
    #[test]
    fn a_census_close_logs_the_census_verdict() {
        struct Stale;
        impl Census for Stale {
            fn holds(&self, _full: bool) -> bool {
                false
            }
            fn verdict(&self, _full: bool) -> Result<(), CloseCause> {
                Err(CloseCause::HeartbeatStale {
                    gap: Some(std::time::Duration::from_millis(250)),
                    limit: std::time::Duration::from_millis(100),
                })
            }
        }
        let gate = SandboxGate::new();
        gate.set_census(Some(Arc::new(Stale)));
        gate.open();
        let ticket = gate.ticket().expect("open");
        let lines = engine_log_lines(|| assert!(!ticket.allowed()));
        assert!(!gate.is_open());
        assert!(matches!(
            ticket.closed_by(),
            Some(CloseCause::HeartbeatStale { .. })
        ));
        assert_eq!(lines.len(), 1, "{lines:#?}");
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(
            lines[0]["cause"],
            "the sandbox watcher's heartbeat is stale: its last full reading is 250 ms old (limit 100 ms)"
        );
    }

    struct Count(Arc<AtomicU64>);

    impl std::task::Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn block<F: Future>(f: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
        f.poll(cx)
    }

    #[test]
    fn a_ticket_lives_only_in_its_generation() {
        let gate = SandboxGate::new();
        assert!(gate.ticket().is_none(), "closed: no ticket");
        gate.open();
        let first = gate.ticket().expect("open");
        assert!(first.valid());
        gate.close();
        assert!(!first.valid());
        gate.open();
        assert!(!first.valid(), "a reopen never revives an old ticket");
        assert!(gate.ticket().expect("open again").valid());
    }

    #[test]
    fn a_close_runs_its_generation_s_cancellations_before_it_returns() {
        let gate = SandboxGate::new();
        gate.open();
        let ticket = gate.ticket().expect("open");
        let ran = Arc::new(AtomicU64::new(0));
        let counter = |ran: &Arc<AtomicU64>| -> Arc<dyn Fn(CloseStep) + Send + Sync> {
            let ran = Arc::clone(ran);
            Arc::new(move |step| {
                if step == CloseStep::Wake {
                    ran.fetch_add(1, Ordering::SeqCst);
                }
            })
        };
        let kept = ticket.on_close(counter(&ran)).expect("valid");
        let ended = ticket.on_close(counter(&ran)).expect("valid");
        drop(ended);
        gate.close();
        assert_eq!(ran.load(Ordering::SeqCst), 1, "the live registration ran");
        assert!(ticket.on_close(counter(&ran)).is_none(), "revoked: refused");
        gate.open();
        assert!(
            ticket.on_close(counter(&ran)).is_none(),
            "a reopen revives nothing"
        );
        gate.close();
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        drop(kept);
    }

    /// bn-1ek8s: a close cancels everything registered before it wakes any
    /// of it, and before a task can see its ticket revoked.
    #[test]
    fn a_close_cancels_every_registration_before_it_wakes_one() {
        let gate = SandboxGate::new();
        gate.open();
        let ticket = gate.ticket().expect("open");
        let steps = Arc::new(Mutex::new(Vec::new()));
        let kept: Vec<_> = (0..3)
            .map(|n| {
                let (steps, seen) = (Arc::clone(&steps), ticket.clone());
                ticket
                    .on_close(Arc::new(move |step| {
                        steps.lock().expect("steps").push((step, n, seen.valid()));
                    }))
                    .expect("valid")
            })
            .collect();
        gate.close();
        let (cancel, wake) = (CloseStep::Cancel, CloseStep::Wake);
        assert_eq!(
            *steps.lock().expect("steps"),
            [
                (cancel, 0, true),
                (cancel, 1, true),
                (cancel, 2, true),
                (wake, 0, false),
                (wake, 1, false),
                (wake, 2, false),
            ]
        );
        drop(kept);
    }

    #[test]
    fn a_close_wakes_every_task_sharing_a_ticket() {
        let gate = SandboxGate::new();
        gate.open();
        let ticket = gate.ticket();
        let mut first = std::pin::pin!(gated(ticket.clone(), std::future::pending::<()>()));
        let mut second = std::pin::pin!(gated(ticket, std::future::pending::<()>()));
        let woken = Arc::new(AtomicU64::new(0));
        let waker = Waker::from(Arc::new(Count(Arc::clone(&woken))));
        let mut cx = Context::from_waker(&waker);
        assert!(block(first.as_mut(), &mut cx).is_pending());
        assert!(block(second.as_mut(), &mut cx).is_pending());
        gate.close();
        assert_eq!(woken.load(Ordering::SeqCst), 2);
        assert_eq!(block(first.as_mut(), &mut cx), Poll::Ready(None));
        assert_eq!(block(second.as_mut(), &mut cx), Poll::Ready(None));
    }

    #[test]
    fn a_close_wakes_and_ends_a_gated_task_and_refuses_its_writes() {
        let gate = SandboxGate::new();
        gate.open();
        let ticket = gate.ticket();
        let polls = Arc::new(AtomicU64::new(0));
        let allowed = Arc::new(Mutex::new(Vec::new()));
        let (p, a) = (Arc::clone(&polls), Arc::clone(&allowed));
        let mut task = std::pin::pin!(gated(
            ticket,
            std::future::poll_fn(move |_| {
                p.fetch_add(1, Ordering::SeqCst);
                a.lock().expect("lock").push(write_allowed());
                Poll::<()>::Pending
            })
        ));
        let woken = Arc::new(AtomicU64::new(0));
        let waker = Waker::from(Arc::new(Count(Arc::clone(&woken))));
        let mut cx = Context::from_waker(&waker);
        assert!(block(task.as_mut(), &mut cx).is_pending());
        assert_eq!(*allowed.lock().expect("lock"), [true]);
        assert!(write_allowed(), "outside the task nothing is gated");
        gate.close();
        assert_eq!(woken.load(Ordering::SeqCst), 1, "the close woke it");
        assert_eq!(block(task.as_mut(), &mut cx), Poll::Ready(None));
        // bn-23vf: polled once more, to end what it was doing, with every
        // write refused; outside a runtime nothing waits for it after that.
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        assert_eq!(*allowed.lock().expect("lock"), [true, false]);
        assert_eq!(block(task.as_mut(), &mut cx), Poll::Ready(None));
        assert_eq!(polls.load(Ordering::SeqCst), 2, "dropped after its drain");
        // A write under a revoked ticket never reaches the stream.
        let revoked = {
            gate.open();
            let t = gate.ticket().expect("open");
            gate.close();
            t
        };
        let wrote = with_current(&revoked, write_allowed);
        assert!(!wrote);
    }

    // ---- th-2lzhfc: the permit a gated write takes, against a close -------

    /// What a gated stream's peer received.
    #[derive(Clone, Default)]
    struct Peer(Arc<Mutex<Vec<u8>>>);

    impl Peer {
        fn received(&self) -> Vec<u8> {
            self.0.lock().expect("peer").clone()
        }
    }

    impl AsyncWrite for Peer {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().expect("peer").extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut n = 0;
            for buf in bufs {
                self.0.lock().expect("peer").extend_from_slice(buf);
                n += buf.len();
            }
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// One `poll_write` of `bytes` through a [`GateChecked`] stream, as a
    /// gated task under `ticket` makes it.
    fn gated_write(
        ticket: &Ticket,
        stream: &mut GateChecked<Peer>,
        bytes: &[u8],
    ) -> io::Result<usize> {
        let mut cx = Context::from_waker(Waker::noop());
        match with_current(ticket, || Pin::new(stream).poll_write(&mut cx, bytes)) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn wait_reached(pause: &WritePause) {
        for _ in 0..5000 {
            if pause.reached() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("the writer never reached its pause");
    }

    /// bn-23vf (review cr-1btk0z): a ticket taken while a close and the
    /// next open race it keeps its own generation's close record. The
    /// close and the reopen come between the ticket's read of the
    /// generation and its take of the record: they wait for the ticket, and
    /// the ticket still reads the cause its generation closed for.
    #[test]
    fn a_ticket_racing_a_close_and_a_reopen_keeps_its_generation_s_cause() {
        let gate = SandboxGate::new();
        gate.open();
        let pause = gate.pause_next_write(WritePhase::InTicket);
        let taker = {
            let gate = gate.clone();
            std::thread::spawn(move || gate.ticket())
        };
        wait_reached(&pause);
        let flipper = {
            let gate = gate.clone();
            std::thread::spawn(move || {
                gate.close_for(&CloseCause::Census("pid 9: no filter".to_owned()));
                gate.open();
            })
        };
        // Long enough for the close and the reopen to finish, did nothing
        // hold them.
        std::thread::sleep(std::time::Duration::from_millis(100));
        pause.release();
        let ticket = taker.join().expect("taker").expect("the gate was open");
        flipper.join().expect("flipper");
        assert_eq!(ticket.state >> 1, 1, "the first generation's ticket");
        assert_eq!(
            ticket.closed_by(),
            Some(CloseCause::Census("pid 9: no filter".to_owned()))
        );
        assert_eq!(gate.ticket().expect("reopened").closed_by(), None);
    }

    /// A writer started on its own thread under an open gate's ticket.
    fn writer(
        phase: WritePhase,
        write: impl FnOnce(&Ticket, &mut GateChecked<Peer>) -> io::Result<usize> + Send + 'static,
    ) -> (
        SandboxGate,
        Peer,
        WritePause,
        std::thread::JoinHandle<io::Result<usize>>,
    ) {
        let gate = SandboxGate::new();
        gate.open();
        let ticket = gate.ticket().expect("open");
        let peer = Peer::default();
        let mut stream = GateChecked(peer.clone());
        let pause = gate.pause_next_write(phase);
        let thread = std::thread::spawn(move || write(&ticket, &mut stream));
        wait_reached(&pause);
        (gate, peer, pause, thread)
    }

    fn assert_refused(result: &io::Result<usize>) {
        assert!(
            matches!(result, Err(e) if e.kind() == io::ErrorKind::BrokenPipe
                && e.to_string() == SANDBOX_UNVERIFIED),
            "{result:?}"
        );
    }

    /// (a) A close while a writer holds its permit (paused between the
    /// check and the write) does not return until that write is done; the
    /// write already permitted is the only one.
    #[test]
    fn a_close_waits_for_a_write_already_inside_its_permit() {
        let (gate, peer, pause, thread) = writer(WritePhase::InPermit, gate_write_twice);
        let closer = {
            let gate = gate.clone();
            std::thread::spawn(move || gate.close())
        };
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!closer.is_finished(), "the close returned under a permit");
        assert_eq!(gate.0.in_flight.load(Ordering::SeqCst), 1);
        pause.release();
        let first = thread.join().expect("writer");
        closer.join().expect("closer");
        assert_eq!(first.expect("the permitted write"), 3);
        assert_eq!(peer.received(), b"one", "only the permitted write");
    }

    /// The permitted write, then (after the close) a second one, which is
    /// refused.
    fn gate_write_twice(ticket: &Ticket, stream: &mut GateChecked<Peer>) -> io::Result<usize> {
        let first = gated_write(ticket, stream, b"one");
        while ticket.valid() {
            std::thread::yield_now();
        }
        assert_refused(&gated_write(ticket, stream, b"two"));
        first
    }

    /// (b) A writer paused after the census check but before its permit:
    /// the close returns, and the writer then fails the check under the
    /// permit; not one byte reaches the peer.
    #[test]
    fn a_writer_past_the_census_check_fails_under_the_permit_after_a_close() {
        let (gate, peer, pause, thread) = writer(WritePhase::BeforePermit, |ticket, stream| {
            gated_write(ticket, stream, b"GET / HTTP/1.1\r\n\r\n")
        });
        gate.close();
        pause.release();
        assert_refused(&thread.join().expect("writer"));
        assert_eq!(peer.received(), b"");
    }

    /// (c) The same for a vectored write carrying an HTTP/2 frame (header
    /// and payload, as the driver writes them) ...
    #[test]
    fn a_vectored_h2_frame_past_the_census_check_fails_under_the_permit_after_a_close() {
        use asupersync::http::h2::Frame;
        use asupersync::http::h2::frame::SettingsFrame;
        let frame = crate::h2::raw::encode(&Frame::Settings(SettingsFrame::new(Vec::new())))
            .expect("SETTINGS");
        let bytes = frame.bytes().to_vec();
        let (gate, peer, pause, thread) =
            writer(WritePhase::BeforePermit, move |ticket, stream| {
                let (head, payload) = bytes.split_at(9);
                let bufs = [io::IoSlice::new(head), io::IoSlice::new(payload)];
                let mut cx = Context::from_waker(Waker::noop());
                match with_current(ticket, || {
                    Pin::new(stream).poll_write_vectored(&mut cx, &bufs)
                }) {
                    Poll::Ready(result) => result,
                    Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
                }
            });
        gate.close();
        pause.release();
        assert_refused(&thread.join().expect("writer"));
        assert_eq!(peer.received(), b"");
    }

    /// ... and for a TLS record (a client's first flight, through the
    /// same stream below TLS).
    #[test]
    fn a_tls_record_past_the_census_check_fails_under_the_permit_after_a_close() {
        struct Sync<'a>(&'a Ticket, &'a mut GateChecked<Peer>);
        impl io::Write for Sync<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                gated_write(self.0, self.1, buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let config = rustls::ClientConfig::builder_with_provider(teapot_tls::provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut tls = rustls::ClientConnection::new(
            Arc::new(config),
            "target.test".try_into().expect("name"),
        )
        .expect("client");
        assert!(tls.wants_write(), "a client hello to send");
        let (gate, peer, pause, thread) =
            writer(WritePhase::BeforePermit, move |ticket, stream| {
                tls.write_tls(&mut Sync(ticket, stream))
            });
        gate.close();
        pause.release();
        assert_refused(&thread.join().expect("writer"));
        assert_eq!(peer.received(), b"");
    }

    /// (d) A close under a permit would wait for itself: the debug
    /// assertion names it.
    #[test]
    #[should_panic(expected = "while this thread holds a write permit")]
    fn a_close_under_a_permit_is_caught() {
        let gate = SandboxGate::new();
        gate.open();
        let ticket = gate.ticket().expect("open");
        let _ = ticket.permitted(|| gate.close());
    }

    // ---- bn-4ouw: the refusal witness, set only where the gate refuses ----

    /// A census whose renderers never hold: the first gated effect closes
    /// the gate and is refused.
    struct NeverHolds;

    impl Census for NeverHolds {
        fn holds(&self, _full: bool) -> bool {
            false
        }
    }

    /// A stream whose every write and read fails with an ordinary error
    /// (a reset); `during` runs inside the effect first.
    struct Failing {
        during: Option<Box<dyn FnOnce() + Send>>,
    }

    impl Failing {
        fn fail<T>(&mut self) -> Poll<io::Result<T>> {
            if let Some(during) = self.during.take() {
                during();
            }
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "the peer reset the connection",
            )))
        }
    }

    impl AsyncWrite for Failing {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().fail()
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().fail()
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for Failing {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.get_mut().fail()
        }
    }

    /// Runs `effect` once inside a gated task of `gate`'s current ticket;
    /// its result and the task's [`take_refusal`] right after it.
    fn in_task<T>(
        gate: &SandboxGate,
        mut effect: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> (io::Result<T>, bool) {
        let mut task = std::pin::pin!(gated(
            gate.ticket(),
            std::future::poll_fn(move |cx| effect(cx).map(|r| (r, take_refusal())))
        ));
        let waker = Waker::from(Arc::new(Count(Arc::default())));
        let mut cx = Context::from_waker(&waker);
        match block(task.as_mut(), &mut cx) {
            Poll::Ready(Some(out)) => out,
            other => panic!("the task did not run once: {:?}", other.is_ready()),
        }
    }

    /// Where [`close_during`] keeps its closing thread.
    type Closer = Arc<Mutex<Option<std::thread::JoinHandle<()>>>>;

    /// A close from another thread while `gate`'s effect holds its permit:
    /// it flips the state at once and waits for the permit to return.
    fn close_during(gate: &SandboxGate) -> (Box<dyn FnOnce() + Send>, Closer) {
        let handle = Closer::default();
        let (g, h) = (gate.clone(), Arc::clone(&handle));
        let during = Box::new(move || {
            let closer = g.clone();
            *h.lock().expect("handle") = Some(std::thread::spawn(move || closer.close()));
            while g.is_open() {
                std::thread::yield_now();
            }
        });
        (during, handle)
    }

    /// Waits for [`close_during`]'s close to return.
    fn join(closer: &Closer) {
        let thread = closer.lock().expect("handle").take();
        if let Some(thread) = thread {
            thread.join().expect("close");
        }
    }

    #[test]
    fn a_refused_write_and_a_refused_connect_are_the_gate_s_cut() {
        let gate = SandboxGate::new();
        gate.set_census(Some(Arc::new(NeverHolds)));
        gate.open();
        let mut stream = GateChecked(Peer::default());
        let (wrote, refused) = in_task(&gate, |cx| Pin::new(&mut stream).poll_write(cx, b"x"));
        assert!(refused, "the write's refusal was not noted");
        assert_refused(&wrote);
        assert_eq!(stream.0.received(), b"");
        assert!(!take_refusal(), "noted outside the task");

        let gate = SandboxGate::new();
        gate.set_census(Some(Arc::new(NeverHolds)));
        gate.open();
        let mut connect = Permitted::new(async { Ok(()) });
        let (connected, refused) = in_task(&gate, |cx| Pin::new(&mut connect).poll(cx));
        assert!(refused, "the connect's refusal was not noted");
        assert!(
            matches!(&connected, Err(e) if e.to_string() == SANDBOX_UNVERIFIED),
            "{connected:?}"
        );
    }

    #[test]
    fn an_ordinary_error_racing_a_close_stays_ordinary() {
        let gate = SandboxGate::new();
        gate.open();
        let ticket = gate.ticket().expect("open");
        let (during, closer) = close_during(&gate);
        let mut stream = GateChecked(Failing {
            during: Some(during),
        });
        let (wrote, refused) = in_task(&gate, |cx| Pin::new(&mut stream).poll_write(cx, b"x"));
        join(&closer);
        assert!(!ticket.valid(), "the close did not come during the write");
        assert!(!refused, "an ordinary error was taken for the gate's cut");
        assert!(
            matches!(&wrote, Err(e) if e.kind() == io::ErrorKind::ConnectionReset),
            "{wrote:?}"
        );
    }

    #[test]
    fn a_read_error_is_never_the_gate_s_cut() {
        let gate = SandboxGate::new();
        gate.open();
        let ticket = gate.ticket().expect("open");
        let (during, closer) = close_during(&gate);
        let mut stream = GateChecked(Failing {
            during: Some(during),
        });
        let mut buf = [0_u8; 4];
        let (read, refused) = in_task(&gate, |cx| {
            let mut buf = ReadBuf::new(&mut buf);
            Pin::new(&mut stream).poll_read(cx, &mut buf)
        });
        join(&closer);
        assert!(!ticket.valid());
        assert!(!refused, "a read error was taken for the gate's cut");
        assert!(read.is_err());
    }

    /// bn-23vf: a task polled on after the close (draining) has its reads
    /// refused at the stream, noted as the gate's cut; the stream itself is
    /// never read.
    #[test]
    fn a_read_after_a_close_is_the_gate_s_refusal() {
        let gate = SandboxGate::new();
        gate.open();
        let got = Arc::new(Mutex::new(None));
        let out = Arc::clone(&got);
        let mut stream = GateChecked(Failing { during: None });
        let mut first = true;
        let mut task = std::pin::pin!(gated(
            gate.ticket(),
            std::future::poll_fn(move |cx| {
                if std::mem::take(&mut first) {
                    return Poll::Pending;
                }
                let mut buf = [0_u8; 4];
                let mut buf = ReadBuf::new(&mut buf);
                let read = Pin::new(&mut stream)
                    .poll_read(cx, &mut buf)
                    .map(|r| r.map_err(|e| e.to_string()));
                *out.lock().expect("lock") = Some((read, take_refusal()));
                Poll::Ready(())
            })
        ));
        let waker = Waker::from(Arc::new(Count(Arc::default())));
        let mut cx = Context::from_waker(&waker);
        assert!(block(task.as_mut(), &mut cx).is_pending());
        gate.close();
        assert_eq!(block(task.as_mut(), &mut cx), Poll::Ready(None));
        let (read, refused) = got
            .lock()
            .expect("lock")
            .take()
            .expect("polled after the close");
        assert!(refused, "the read's refusal was not noted");
        assert_eq!(read, Poll::Ready(Err(SANDBOX_UNVERIFIED.to_owned())));
    }
}
