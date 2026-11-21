//! One hook call from an async task (plan 5.4, 8; spike 3; bn-2zkj).
//!
//! [`HookCaller::call`] gives the call a fresh [`OpId`], makes an asupersync
//! `oneshot`, wraps its sender's `send_blocking` as the call's
//! [`teapot_lua::handoff::ReplyFn`], and `try_send`s the [`HookCall`]
//! (`teapot_lua::hook::HookHost::try_call`): a full queue is
//! [`HookOutcome::Busy`] at once. It then awaits the reply with
//! `asupersync::time::timeout(cx.now(), deadline, rx.recv(cx))`: expired is
//! [`HookOutcome::TimedOut`]. The receiver is dropped when the wait ends, so
//! a late reply finds no one; it is counted ([`HookCaller::late_replies`])
//! and dropped. A reply whose op id is not the call's is dropped the same
//! way. Never blocks an async worker: the only blocking step,
//! [`HookCaller::stop`], runs in teardown and is bounded by
//! [`teapot_lua::hook::STOP_BOUND`].
//!
//! Time is the runtime's (`cx.now()`): under the lab runtime it is virtual.
//! The hook thread itself is a real thread, so tests of this file run on
//! the real runtime (`tests/lab/lua_host.rs` says why).
//!
//! The thread behind the caller can change (bn-240q): the watchdog
//! (`watchdog.rs`) abandons a stuck hook thread ([`HookCaller::abandon`]:
//! calls are `Stopped` at once from then on, so no flow waits on it) and
//! installs a fresh one ([`HookCaller::install`]). Each call reads the
//! current thread under a mutex (one uncontended lock and an `Arc` clone
//! per call, next to a round trip of 11 to 33 us).
//!
//! Owner: bn-2zkj; the replaceable thread: bn-240q.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::time::timeout;
use teapot_lua::Limits;
use teapot_lua::handoff::{
    FlowSnapshot, HookCall, HookEvent, HookOutcome, HookRef, HookReply, OpId,
};
use teapot_lua::hook::{HookHost, Refused, Setup, StartError, StopOutcome, Work};
use teapot_lua::limits::{Gauge, MIN_HOOK_DEADLINE};
use teapot_lua::script::Generation;

/// What a hook call asks for; [`HookCaller::call`] adds the id and the reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookRequest {
    /// The set the hooks were matched in.
    pub generation: Generation,
    /// Which event.
    pub event: HookEvent,
    /// The hooks whose filter matched, in load order.
    pub hooks: Vec<HookRef>,
    /// The flow; `None` for `start` and `stop`.
    pub flow: Option<Box<FlowSnapshot>>,
}

/// The engine's side of the hook state: the thread's handle, the deadline,
/// the op ids and the late-reply count. Shareable across async workers.
#[derive(Debug)]
pub struct HookCaller {
    /// The thread; `None` when it could not start or was abandoned: every
    /// call is `Stopped` then.
    host: Mutex<Slot>,
    /// How long a call waits for its reply.
    deadline: Duration,
    /// The next call's id.
    next_op: AtomicU64,
    /// Replies that arrived after their wait ended, or for another op.
    late: Arc<AtomicU64>,
}

/// The hook thread in use, and whether [`HookCaller::stop`] has run (a
/// thread installed after that is stopped at once).
#[derive(Debug, Default)]
struct Slot {
    current: Option<Arc<HookHost>>,
    closed: bool,
}

impl HookCaller {
    /// Starts the hook thread with `setup` under `limits`. The deadline is
    /// `limits.hook_deadline`, never below [`MIN_HOOK_DEADLINE`].
    ///
    /// # Errors
    ///
    /// [`StartError`] when the thread or its set-up fails.
    pub fn start(limits: &Limits, setup: Setup) -> Result<Self, StartError> {
        Ok(Self::with_host(
            limits,
            Some(HookHost::start(limits, setup)?),
        ))
    }

    /// A caller with no hook thread: every call is [`HookOutcome::Stopped`]
    /// and the flow goes on unedited. Used when the thread cannot start.
    #[must_use]
    pub fn unavailable(limits: &Limits) -> Self {
        Self::with_host(limits, None)
    }

    fn with_host(limits: &Limits, host: Option<HookHost>) -> Self {
        Self {
            host: Mutex::new(Slot {
                current: host.map(Arc::new),
                closed: false,
            }),
            deadline: limits.hook_deadline.max(MIN_HOOK_DEADLINE),
            next_op: AtomicU64::new(1),
            late: Arc::new(AtomicU64::new(0)),
        }
    }

    /// The hook thread in use now.
    fn current(&self) -> Option<Arc<HookHost>> {
        self.host
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .clone()
    }

    /// What the watchdog reads of the thread in use (bn-240q); `None` when
    /// there is none.
    #[must_use]
    pub fn gauge(&self) -> Option<Gauge> {
        self.current().map(|h| h.gauge().clone())
    }

    /// Gives up the thread in use without waiting for it (bn-240q,
    /// [`HookHost::abandon`]): from now on every call is `Stopped` at once
    /// until [`HookCaller::install`]. True when there was a thread to give
    /// up.
    pub fn abandon(&self) -> bool {
        let taken = self
            .host
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .current
            .take();
        taken.is_some_and(|host| host.abandon())
    }

    /// Puts `host` in use (bn-240q: a fresh state after an abandon). After
    /// [`HookCaller::stop`] the host is stopped instead and false returned,
    /// so no thread outlives the engine.
    pub fn install(&self, host: HookHost) -> bool {
        let mut slot = self.host.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.closed {
            drop(slot);
            host.stop();
            return false;
        }
        let old = slot.current.replace(Arc::new(host));
        drop(slot);
        if let Some(old) = old {
            old.abandon();
        }
        true
    }

    /// The deadline in force.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Replies dropped so far: they came after their call's wait ended
    /// (timeout, cancel) or named an op that was not their call's.
    #[must_use]
    pub fn late_replies(&self) -> u64 {
        self.late.load(Ordering::Relaxed)
    }

    /// Sends one hook call and waits for its reply, at most the deadline.
    ///
    /// Returns at once with [`HookOutcome::Busy`] when the queue is full and
    /// [`HookOutcome::Stopped`] when the thread is stopping or gone; with
    /// [`HookOutcome::TimedOut`] when the deadline passes first. The reply's
    /// `op` is always the call's.
    pub async fn call(&self, cx: &Cx, request: HookRequest) -> HookReply {
        let op = OpId(self.next_op.fetch_add(1, Ordering::Relaxed));
        let reply = |outcome| HookReply { op, outcome };
        let Some(host) = self.current() else {
            return reply(HookOutcome::Stopped);
        };
        let (tx, mut rx) = oneshot::channel::<HookReply>();
        let late = Arc::clone(&self.late);
        let call = HookCall {
            op,
            generation: request.generation,
            event: request.event,
            hooks: request.hooks,
            flow: request.flow,
            reply: Box::new(move |answer: HookReply| {
                // The late-reply guard: only this call's answer, and only
                // while its wait lasts.
                if answer.op != op {
                    tracing::warn!(%op, got = %answer.op, "a hook reply for another op; dropped");
                    late.fetch_add(1, Ordering::Relaxed);
                } else if tx.send_blocking(answer).is_err() {
                    tracing::debug!(%op, "a late hook reply; dropped");
                    late.fetch_add(1, Ordering::Relaxed);
                }
            }),
        };
        match host.try_call(call) {
            Ok(()) => {}
            Err(Refused::Busy) => return reply(HookOutcome::Busy),
            Err(Refused::Stopped) => return reply(HookOutcome::Stopped),
        }
        match timeout(cx.now(), self.deadline, rx.recv(cx)).await {
            Ok(Ok(answer)) => answer,
            // The thread stopped with the call queued, or this task was
            // cancelled: either way no answer is coming.
            Ok(Err(_)) => reply(HookOutcome::Stopped),
            Err(_) => {
                tracing::debug!(%op, deadline_ms = self.deadline.as_millis(), "a hook call timed out");
                reply(HookOutcome::TimedOut)
            }
        }
    }

    /// bn-2nel: sends one hook call without waiting for it: a notification
    /// (`flow_error`). `done` gets the outcome on the hook thread when the
    /// call ran, or here at once when it was refused (`Busy`, `Stopped`).
    /// No deadline applies: nothing waits, and the call is bounded on the
    /// thread by the instruction limit like any other.
    pub fn notify(&self, request: HookRequest, done: Box<dyn FnOnce(HookOutcome) + Send>) {
        let op = OpId(self.next_op.fetch_add(1, Ordering::Relaxed));
        let Some(host) = self.current() else {
            return done(HookOutcome::Stopped);
        };
        let done = std::sync::Arc::new(std::sync::Mutex::new(Some(done)));
        let on_thread = std::sync::Arc::clone(&done);
        let call = HookCall {
            op,
            generation: request.generation,
            event: request.event,
            hooks: request.hooks,
            flow: request.flow,
            reply: Box::new(move |answer: HookReply| {
                let taken = on_thread
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(done) = taken {
                    done(answer.outcome);
                }
            }),
        };
        let refused = match host.try_call(call) {
            Ok(()) => return,
            Err(Refused::Busy) => HookOutcome::Busy,
            Err(Refused::Stopped) => HookOutcome::Stopped,
        };
        let taken = done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(done) = taken {
            done(refused);
        }
    }

    /// Queues `work` on the hook thread (bn-3vtc: a script load), without
    /// waiting.
    ///
    /// # Errors
    ///
    /// As [`HookHost::try_run`], the work handed back; [`Refused::Stopped`]
    /// when there is no hook thread.
    pub fn try_run(&self, work: Work) -> Result<(), (Refused, Work)> {
        match self.current() {
            Some(host) => host.try_run(work),
            None => Err((Refused::Stopped, work)),
        }
    }

    /// Stops the hook thread and joins it within
    /// [`teapot_lua::hook::STOP_BOUND`], a call in flight or not. Blocks the
    /// caller for at most that bound; called once, in teardown.
    pub fn stop(&self) -> StopOutcome {
        let host = {
            let mut slot = self.host.lock().unwrap_or_else(PoisonError::into_inner);
            slot.closed = true;
            slot.current.take()
        };
        host.map_or(StopOutcome::AlreadyStopped, |h| h.stop())
    }
}

impl super::Lua {
    /// The hook state's caller (bn-2zkj): the pipeline stage (bn-39op) and
    /// the other hooks (bn-2nel) send their calls through it.
    #[must_use]
    pub fn hook(&self) -> &HookCaller {
        &self.hook
    }
}
