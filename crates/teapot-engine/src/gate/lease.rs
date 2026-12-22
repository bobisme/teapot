//! Leases: long-lived connections end when the pass no longer allows them
//! (bn-2iq).
//!
//! The gate checks a connection when it opens. A raw or pass-through tunnel,
//! a WebSocket (or any `101`) relay and a long response body then run for as
//! long as their two sides keep them up, so without more the window's end, a
//! revocation, a replaced pass or a narrowing edit would not reach them.
//! Every such relay therefore holds a [`Lease`], taken from the gate for the
//! exact address it connected to ([`Gate::lease`]), and selects on
//! [`Lease::revoked`] beside its own I/O. Nothing polls per byte:
//!
//! - **The gate revokes.** After every recheck that changed something (an
//!   edit applied, a stop latched; `super::watch`) the gate re-asks the
//!   question it asked at admit for every live lease: the address, its port
//!   and every name the connection carried, on the live state
//!   ([`Gate::probe_address`], both passes and a latched stop, counted
//!   nowhere). A lease that is no longer allowed is revoked and its relay's
//!   task is woken. A widening edit, or a narrowing that does not touch the
//!   lease's address, port or names, revokes nothing and wakes nobody.
//! - **A timer at `valid_until`.** A pass's window ends by the clock, with
//!   no edit and no recheck tick. The revocation future arms one runtime
//!   timer at the earliest `valid_until` of the start and the current pass,
//!   computed from the gate's clock (`SharedClock`: the lab clock in tests,
//!   so the end is exact in virtual time). When it fires the gate latches
//!   the stop (`observe_window`) and revokes every lease the stop ends, the
//!   firing one included. The timer lives inside the relay's own future:
//!   nothing is spawned per connection.
//!
//! Why a lease ends ([`RevokeReason`]) is the tag on its flow:
//! `pass-window-ended` (the window ended), `pass-stopped` (revoked, replaced,
//! unreadable or invalid: a latched stop) and `pass-narrowed` (an applied
//! edit that removed what the connection was admitted for). Each revocation
//! is counted by reason (`super::status::GateStatus::closed`).
//!
//! Relayed traffic admitted off-pass (`pass.relay = "allow"`, an unlisted
//! address) stays: the same question still allows it, as it would a new
//! connection. A gate with no pass gives leases that never end.
//!
//! In-flight exchanges: plan 9.5 says a stop "stops every job and all
//! originated traffic" and that requests are sized so that "nothing is sent
//! that could still be running when the window closes"; it does not let an
//! exchange outlive a stop or an edit that removed its destination. So the
//! HTTP/1 loop ends an exchange whose lease is revoked at its next upstream
//! wait (a request body write, a response read), and refuses the next
//! request as before. An idle kept-alive client connection needs nothing:
//! its next request is checked again.
//!
//! Owner: bn-2iq (in bn-3e1's gate).

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Waker};

use asupersync::Cx;
use asupersync::time::Sleep;
use hallpass::time::OffsetDateTime;
use teapot_core::names::canonical::CanonicalName;

use super::decide::{Gate, Permit, State, Stop};
use super::refusal::Refusal;
#[cfg(feature = "impersonate")]
use crate::stop::DispatchCancelHandle;

/// The tag of a connection the end of the pass window closed.
pub const PASS_WINDOW_ENDED_TAG: &str = "pass-window-ended";
/// The tag of a connection a latched pass stop closed.
pub const PASS_STOPPED_TAG: &str = "pass-stopped";
/// The tag of a connection a narrowing edit closed.
pub const PASS_NARROWED_TAG: &str = "pass-narrowed";

/// Why the gate ended a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RevokeReason {
    /// The window of the start or the current pass ended.
    WindowEnded,
    /// A latched stop other than the window's end: revoked, replaced,
    /// unreadable or invalid.
    Stopped,
    /// An applied edit no longer allows the address, port or a name.
    Narrowed,
}

impl RevokeReason {
    /// The flow tag (and counter key).
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::WindowEnded => PASS_WINDOW_ENDED_TAG,
            Self::Stopped => PASS_STOPPED_TAG,
            Self::Narrowed => PASS_NARROWED_TAG,
        }
    }

    fn of(stop: Option<&Stop>) -> Self {
        match stop {
            Some(stop) if stop.refusal.code() == "expired" => Self::WindowEnded,
            Some(_) => Self::Stopped,
            None => Self::Narrowed,
        }
    }
}

/// A revoked lease: why, and the refusal a new connection would get now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    /// Why.
    pub reason: RevokeReason,
    /// The refusal, with hallpass's code and message.
    pub refusal: Box<Refusal>,
}

impl Revoked {
    /// The flow's error text: what closed it.
    #[must_use]
    pub fn message(&self) -> String {
        format!(
            "closed by the pass gate ({}); {}",
            self.reason.tag(),
            self.refusal.line()
        )
    }
}

/// What a live lease was admitted for, and its state.
#[derive(Debug)]
struct Cell {
    addr: SocketAddr,
    permit: Option<Permit>,
    name: Option<CanonicalName>,
    state: Mutex<CellState>,
}

#[derive(Default)]
struct CellState {
    revoked: Option<Revoked>,
    waker: Option<Waker>,
    /// Typed transaction cancellations run under this lock before `revoked`
    /// is published.
    dispatch_cancels: Vec<Weak<dyn crate::stop::DispatchCancel>>,
    /// A deadline that already passed and did not end this lease (relayed
    /// off-pass traffic outlives a stop): never armed again, by any
    /// [`Revocation`] of this lease.
    spent: Option<OffsetDateTime>,
}

impl std::fmt::Debug for CellState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CellState")
            .field("revoked", &self.revoked)
            .field("waker", &self.waker)
            .field("dispatch_cancels", &self.dispatch_cancels.len())
            .field("spent", &self.spent)
            .finish()
    }
}

/// What a revoked lease still has to wake. bn-1ek8s: a sweep revokes every
/// lease it ends before it wakes any, or the first transaction to end gives
/// its host's turn to one the sweep has not reached
/// ([`crate::stop::DispatchCancel`]).
#[must_use = "the lease is revoked, but its relay sleeps until `notify`"]
struct PendingRevoke {
    dispatches: Vec<Arc<dyn crate::stop::DispatchCancel>>,
    waker: Option<Waker>,
}

impl PendingRevoke {
    fn notify(self) {
        for dispatch in self.dispatches {
            dispatch.wake_dispatch();
        }
        if let Some(waker) = self.waker {
            waker.wake();
        }
    }
}

impl Cell {
    fn lock(&self) -> MutexGuard<'_, CellState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The revocation, or registers `waker` for it.
    fn poll(&self, waker: &Waker) -> Option<Revoked> {
        let mut state = self.lock();
        if state.revoked.is_none() {
            match &state.waker {
                Some(w) if w.will_wake(waker) => {}
                _ => state.waker = Some(waker.clone()),
            }
        }
        state.revoked.clone()
    }

    /// Revokes, and wakes nobody yet; `None` when it already was revoked.
    fn revoke(&self, revoked: Revoked) -> Option<PendingRevoke> {
        let mut state = self.lock();
        if state.revoked.is_some() {
            return None;
        }
        // Nothing registers once `revoked` is set, so the list ends here.
        let dispatches: Vec<_> = std::mem::take(&mut state.dispatch_cancels)
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for dispatch in &dispatches {
            let _ = dispatch.cancel_dispatch();
        }
        state.revoked = Some(revoked);
        Some(PendingRevoke {
            dispatches,
            waker: state.waker.take(),
        })
    }

    /// Wakes the relay without revoking (the deadline moved).
    fn nudge(&self) {
        let waker = self.lock().waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// The gate's live leases and its count of closed connections by reason.
#[derive(Debug, Default)]
pub(super) struct LeaseTable {
    next: AtomicU64,
    live: Mutex<BTreeMap<u64, Arc<Cell>>>,
    closed: Mutex<BTreeMap<&'static str, u64>>,
    /// The deadline the live leases were last told about.
    deadline: Mutex<Option<OffsetDateTime>>,
}

impl LeaseTable {
    fn live(&self) -> MutexGuard<'_, BTreeMap<u64, Arc<Cell>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Connections closed, by reason tag.
    pub(super) fn closed(&self) -> BTreeMap<String, u64> {
        self.closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| ((*k).to_owned(), *v))
            .collect()
    }
}

/// A long-lived connection's hold on the gate (module docs). Dropping it
/// releases it.
#[derive(Debug)]
pub struct Lease {
    held: Option<Held>,
}

/// A non-owning check of a live lease's exact address and resolved name.
///
/// It lets originated work on an existing connection ask the pass its own
/// question without extending that connection's lifetime.
#[derive(Debug, Clone)]
pub struct LeaseGuard {
    held: Option<Guarded>,
}

impl PartialEq for LeaseGuard {
    fn eq(&self, other: &Self) -> bool {
        match (&self.held, &other.held) {
            (Some(left), Some(right)) => left.cell.ptr_eq(&right.cell),
            (None, None) => true,
            _ => false,
        }
    }
}

impl Eq for LeaseGuard {}

#[derive(Debug, Clone)]
struct Guarded {
    gate: Gate,
    cell: std::sync::Weak<Cell>,
}

/// Why an exact live-connection check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseCheckError {
    /// The owning lease/connection has ended.
    Closed,
    /// The current pass refuses this originated permit at the connected
    /// address or name.
    Refused(Refusal),
}

#[derive(Debug)]
struct Held {
    gate: Gate,
    id: u64,
    cell: Arc<Cell>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(held) = &self.held {
            held.gate.inner.leases.live().remove(&held.id);
        }
    }
}

impl Lease {
    /// A lease that never ends: for a connection no pass binds.
    #[must_use]
    pub const fn never() -> Self {
        Self { held: None }
    }

    /// A non-owning exact-address guard for originated work reusing this
    /// connection. An unbound lease always passes while the relay is live;
    /// the relay's own registration contains that lifetime.
    #[must_use]
    pub fn guard(&self) -> LeaseGuard {
        LeaseGuard {
            held: self.held.as_ref().map(|held| Guarded {
                gate: held.gate.clone(),
                cell: Arc::downgrade(&held.cell),
            }),
        }
    }

    /// The revocation, if the gate has revoked this lease.
    #[must_use]
    pub fn revocation(&self) -> Option<Revoked> {
        self.held
            .as_ref()
            .and_then(|h| h.cell.lock().revoked.clone())
    }

    /// Registers the typed worker cancellation under the same lock used to
    /// publish revocation. An already-revoked lease cancels it immediately.
    #[cfg(feature = "impersonate")]
    pub(crate) fn bind_dispatch_cancel(&self, cancel: &DispatchCancelHandle) {
        let Some(held) = &self.held else {
            return;
        };
        let mut state = held.cell.lock();
        if state.revoked.is_some() {
            drop(state);
            let _ = cancel.cancel_dispatch();
            cancel.wake_dispatch();
        } else {
            state.dispatch_cancels.push(Arc::downgrade(cancel));
        }
    }

    /// Resolves when the gate revokes this lease (module docs); never for
    /// [`Lease::never`]. Poll it beside the relay's I/O, first, so that no
    /// byte moves once it is ready.
    #[must_use]
    pub const fn revoked<'a>(&'a self, cx: &'a Cx) -> Revocation<'a> {
        Revocation {
            lease: self,
            cx,
            timer: None,
        }
    }

    /// Runs `fut` until it finishes or the lease is revoked, whichever comes
    /// first (the revocation is polled first).
    ///
    /// # Errors
    ///
    /// The revocation, when it came first; `fut` is dropped.
    pub async fn cut<F: Future>(&self, cx: &Cx, fut: F) -> Result<F::Output, Revoked> {
        let mut fut = std::pin::pin!(fut);
        let mut revoked = self.revoked(cx);
        std::future::poll_fn(|task| {
            if let Poll::Ready(r) = Pin::new(&mut revoked).poll(task) {
                return Poll::Ready(Err(r));
            }
            fut.as_mut().poll(task).map(Ok)
        })
        .await
    }
}

impl LeaseGuard {
    /// Checks the connected address and resolved name with `permit`'s
    /// originated provenance against the current pass. This probes only; a
    /// refusal of an injection does not revoke a relayed/off-pass connection.
    ///
    /// # Errors
    ///
    /// [`LeaseCheckError::Closed`] when the connection ended, or
    /// [`LeaseCheckError::Refused`] when the current pass refuses it.
    pub fn check(&self, permit: &Permit) -> Result<(), LeaseCheckError> {
        self.check_then(permit, || ())
    }

    /// Poll a live connection's writer with the originated address decision
    /// still in force. The poll must be synchronous and nonblocking.
    pub(crate) fn check_then<T>(
        &self,
        permit: &Permit,
        poll: impl FnOnce() -> T,
    ) -> Result<T, LeaseCheckError> {
        let Some(held) = &self.held else {
            return Ok(poll());
        };
        let cell = held.cell.upgrade().ok_or(LeaseCheckError::Closed)?;
        held.gate
            .address_check_then(cell.addr, Some(permit), cell.name.as_ref(), false, |_| {
                poll()
            })
            .map_err(LeaseCheckError::Refused)
    }
}

/// [`Lease::revoked`]'s future.
#[derive(Debug)]
pub struct Revocation<'a> {
    lease: &'a Lease,
    cx: &'a Cx,
    /// The armed timer and the `valid_until` it is for.
    timer: Option<(OffsetDateTime, Sleep)>,
}

impl Future for Revocation<'_> {
    type Output = Revoked;

    fn poll(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<Revoked> {
        let this = self.get_mut();
        let Some(held) = &this.lease.held else {
            return Poll::Pending;
        };
        loop {
            if let Some(revoked) = held.cell.poll(task.waker()) {
                return Poll::Ready(revoked);
            }
            let Some(until) = held.gate.deadline() else {
                return Poll::Pending;
            };
            if held.cell.lock().spent == Some(until) {
                return Poll::Pending;
            }
            let left = until - held.gate.now();
            if !left.is_positive() {
                this.timer = None;
                held.cell.lock().spent = Some(until);
                held.gate.sweep();
                continue;
            }
            let sleep = match &mut this.timer {
                Some((armed, sleep)) if *armed == until => sleep,
                slot => {
                    let nanos = u64::try_from(left.whole_nanoseconds()).unwrap_or(u64::MAX);
                    let deadline = this.cx.now().saturating_add_nanos(nanos);
                    &mut slot.insert((until, Sleep::new(deadline))).1
                }
            };
            if Pin::new(sleep).poll(task).is_pending() {
                return Poll::Pending;
            }
            this.timer = None;
            if this.cx.is_cancel_requested() {
                // A sleep ends early on cancellation; the relay sees the
                // cancellation itself. Never armed again.
                held.cell.lock().spent = Some(until);
                return Poll::Pending;
            }
            // Fired: the next turn sees the clock at or past `until`.
        }
    }
}

impl Gate {
    /// A lease for a connection the gate admitted to `addr` for `permit`
    /// (the request's names; `None`: originated traffic carrying only
    /// `name`) and `name` (the name the target was resolved from, `None`
    /// for an IP literal): the same question as the admit. Checked again
    /// now, so a revocation between the admit and this call is not missed:
    /// such a lease is revoked already. With no pass, a lease that never
    /// ends.
    #[must_use]
    pub fn lease(
        &self,
        addr: SocketAddr,
        permit: Option<&Permit>,
        name: Option<&CanonicalName>,
    ) -> Lease {
        if !matches!(*self.lock(), State::Bound(_)) {
            return Lease::never();
        }
        let cell = Arc::new(Cell {
            addr,
            permit: permit.cloned(),
            name: name.cloned(),
            state: Mutex::new(CellState::default()),
        });
        let table = &self.inner.leases;
        {
            let mut told = table
                .deadline
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if told.is_none() {
                *told = self.deadline();
            }
        }
        let id = table.next.fetch_add(1, Ordering::Relaxed);
        table.live().insert(id, Arc::clone(&cell));
        let lease = Lease {
            held: Some(Held {
                gate: self.clone(),
                id,
                cell,
            }),
        };
        if let Some(held) = &lease.held
            && let Some(pending) = self.judge_lease(&held.cell, None)
        {
            pending.notify();
        }
        lease
    }

    /// The earliest `valid_until` of the start and the current pass.
    fn deadline(&self) -> Option<OffsetDateTime> {
        match &*self.lock() {
            State::Bound(bound) => Some(
                bound
                    .start
                    .pass
                    .approval
                    .valid_until
                    .min(bound.current.pass.approval.valid_until),
            ),
            State::Unbound | State::Failed { .. } => None,
        }
    }

    /// Re-asks the admit question for every live lease and revokes those no
    /// longer allowed (module docs). Called after a recheck that changed
    /// something and when a lease's window timer fires. Returns how many it
    /// revoked.
    pub fn sweep(&self) -> usize {
        let now = self.now();
        let stop = match &mut *self.lock() {
            State::Bound(bound) => {
                bound.observe_window(now);
                bound.stop.clone()
            }
            State::Unbound | State::Failed { .. } => None,
        };
        let deadline = self.deadline();
        let moved = {
            let mut told = self
                .inner
                .leases
                .deadline
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let moved = *told != deadline;
            *told = deadline;
            moved
        };
        let cells: Vec<Arc<Cell>> = self.inner.leases.live().values().cloned().collect();
        let mut revoked = Vec::new();
        for cell in &cells {
            if let Some(pending) = self.judge_lease(cell, stop.as_ref()) {
                revoked.push(pending);
            } else if moved {
                // `valid_until` moved earlier: the relay re-arms its timer.
                cell.nudge();
            }
        }
        let count = revoked.len();
        for pending in revoked {
            pending.notify();
        }
        count
    }

    /// Revokes `cell` when the live gate no longer admits it, and gives what
    /// to wake then; `None` when it did not revoke it now.
    fn judge_lease(&self, cell: &Cell, stop: Option<&Stop>) -> Option<PendingRevoke> {
        let Err(refusal) = self.probe_address(cell.addr, cell.permit.as_ref(), cell.name.as_ref())
        else {
            return None;
        };
        let stop = stop.cloned().or_else(|| match &*self.lock() {
            State::Bound(bound) => bound.stop.clone(),
            State::Unbound | State::Failed { .. } => None,
        });
        let reason = RevokeReason::of(stop.as_ref());
        let pending = cell.revoke(Revoked {
            reason,
            refusal: Box::new(refusal),
        })?;
        tracing::info!(reason = reason.tag(), "connection closed by the pass gate");
        *self
            .inner
            .leases
            .closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(reason.tag())
            .or_insert(0) += 1;
        Some(pending)
    }
}

#[cfg(all(test, feature = "impersonate"))]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, Weak};

    use super::{Cell, CellState, Held, Lease, RevokeReason, Revoked};
    use crate::clock::SystemClock;
    use crate::gate::refusal::{Refusal, RefusalCode};
    use crate::gate::{Gate, GateSettings, RelayPolicy};
    use crate::stop::{DispatchCancel, DispatchCancelHandle};

    /// Records its steps, by name.
    struct StepWitness {
        name: usize,
        steps: Arc<Mutex<Vec<(&'static str, usize)>>>,
    }

    impl StepWitness {
        fn note(&self, step: &'static str) {
            self.steps.lock().expect("steps").push((step, self.name));
        }
    }

    impl DispatchCancel for StepWitness {
        fn cancel_dispatch(&self) -> bool {
            self.note("cancel");
            false
        }

        fn wake_dispatch(&self) {
            self.note("wake");
        }
    }

    /// bn-1ek8s: a sweep cancels the transactions of every lease it ends
    /// before it wakes any: the first to end frees its host's turn for the
    /// next in line.
    #[test]
    fn a_sweep_cancels_every_dispatch_before_it_wakes_one() {
        let gate = Gate::failed(
            "missing.pass.toml".into(),
            Refusal::new(RefusalCode::PassRequired, "test refusal"),
            GateSettings {
                required: true,
                relay: RelayPolicy::Block,
            },
            SystemClock::shared(),
        );
        let steps = Arc::new(Mutex::new(Vec::new()));
        let held: Vec<_> = (0..3)
            .map(|name| {
                let cell = Arc::new(Cell {
                    addr: "127.0.0.1:443".parse().expect("address"),
                    permit: None,
                    name: None,
                    state: Mutex::new(CellState::default()),
                });
                let id = name as u64;
                gate.inner.leases.live().insert(id, Arc::clone(&cell));
                let lease = Lease {
                    held: Some(Held {
                        gate: gate.clone(),
                        id,
                        cell,
                    }),
                };
                let cancel: DispatchCancelHandle = Arc::new(StepWitness {
                    name,
                    steps: Arc::clone(&steps),
                });
                lease.bind_dispatch_cancel(&cancel);
                (lease, cancel)
            })
            .collect();

        assert_eq!(gate.sweep(), 3, "the gate refuses every lease");

        assert_eq!(
            *steps.lock().expect("steps"),
            [
                ("cancel", 0),
                ("cancel", 1),
                ("cancel", 2),
                ("wake", 0),
                ("wake", 1),
                ("wake", 2),
            ]
        );
        assert!(held.iter().all(|(lease, _)| lease.revocation().is_some()));
    }

    struct LockWitness {
        cell: Weak<Cell>,
        called: AtomicBool,
        under_authoritative_lock: AtomicBool,
    }

    impl DispatchCancel for LockWitness {
        fn cancel_dispatch(&self) -> bool {
            self.called.store(true, Ordering::Release);
            let under_lock = self
                .cell
                .upgrade()
                .is_some_and(|cell| cell.state.try_lock().is_err());
            self.under_authoritative_lock
                .store(under_lock, Ordering::Release);
            false
        }

        fn wake_dispatch(&self) {}
    }

    #[test]
    fn lease_cancels_registered_dispatch_under_revocation_lock_without_polling() {
        let gate = Gate::unbound(
            GateSettings {
                required: false,
                relay: RelayPolicy::Allow,
            },
            SystemClock::shared(),
        );
        let cell = Arc::new(Cell {
            addr: "127.0.0.1:443".parse().expect("address"),
            permit: None,
            name: None,
            state: Mutex::new(CellState::default()),
        });
        let lease = Lease {
            held: Some(Held {
                gate,
                id: 1,
                cell: Arc::clone(&cell),
            }),
        };
        let witness = Arc::new(LockWitness {
            cell: Arc::downgrade(&cell),
            called: AtomicBool::new(false),
            under_authoritative_lock: AtomicBool::new(false),
        });
        let cancel: DispatchCancelHandle = witness.clone();
        lease.bind_dispatch_cancel(&cancel);

        cell.revoke(Revoked {
            reason: RevokeReason::Narrowed,
            refusal: Box::new(Refusal::new(RefusalCode::PassRequired, "test revocation")),
        })
        .expect("revoked now")
        .notify();

        assert!(witness.called.load(Ordering::Acquire));
        assert!(
            witness.under_authoritative_lock.load(Ordering::Acquire),
            "typed dispatch cancellation must precede revocation publication"
        );
        assert!(lease.revocation().is_some());
    }
}
