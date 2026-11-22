//! The hook state (plan 5.4, 8; spike 3; bn-2zkj).
//!
//! [`HookHost::start`] spawns a std thread that creates one `mlua::Lua` and
//! never moves it; the handle the engine keeps holds no `Lua` (compile-time:
//! [`HookHost`] is `Send + Sync`, and `mlua::Lua` is not `Send`, see the
//! tests). Calls arrive as [`HookCall`]s on a bounded
//! `std::sync::mpsc::sync_channel` ([`crate::Limits::hook_queue`]);
//! [`HookHost::try_call`] on a full queue is [`Refused::Busy`] at once and
//! never blocks. The thread answers each call through its
//! [`crate::handoff::ReplyFn`].
//!
//! What a call runs is the [`Dispatch`] the thread builds at start (from a
//! [`Setup`], on the thread, so it may hold Lua values). A Lua error in a
//! call is caught and answered as [`HookOutcome::Failed`] with the script,
//! line and message ([`script_error`]); a panic in the dispatcher is caught
//! too. Either way the thread survives and takes the next call.
//!
//! Stop ([`HookHost::stop`]) sets a flag and sends an explicit stop message
//! on the queue (the control path: the flag is read before every message,
//! so a full queue cannot keep the stop out). The instruction hook
//! (every [`crate::limits::INSTRUCTION_STEP`] instructions) reads the same
//! flag, so a call that is running Lua ends at once with
//! [`HookOutcome::Stopped`]. The thread is joined within [`STOP_BOUND`]; a
//! thread stuck in a blocking native call is left to end by itself
//! ([`StopOutcome::Detached`]). Calls still queued at stop are dropped
//! unanswered, which the engine's wait sees as a closed reply channel
//! (`Stopped`).
//!
//! The deadline is the engine's (`engine/lua/call.rs`): it awaits the reply
//! with [`crate::Limits::hook_deadline`], and a late reply goes nowhere.
//!
//! A thread stuck where no limit reaches (a `__close` handler, a native
//! call: see `limits.rs`) is found by the engine's watchdog through
//! [`HookHost::gauge`] and given up with [`HookHost::abandon`]: calls are
//! refused at once from then on, and the thread is left to end by itself
//! (bn-240q).
//!
//! Owner: bn-2zkj. `limits` (instruction and memory limits) is bn-2zqg's;
//! its seams are the `bn-2zqg` comments below.

pub mod limits;

use std::any::Any;
use std::convert::Infallible;
use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use mlua::Lua;

use crate::Limits;
use crate::error::{ErrorKind, ScriptError};
use crate::handoff::{FlowChange, HookCall, HookOutcome, HookReply};
use crate::limits::{Gauge, Limiter, TopLevel};
use limits::InstructionLimitHit;

/// How long [`HookHost::stop`] waits for the thread to end (bn-2zkj: "joined
/// within 1 s even with a call in flight").
pub const STOP_BOUND: Duration = Duration::from_secs(1);

/// The name of the hook thread (`ps`, debuggers, panics).
pub const THREAD_NAME: &str = "lua-hook";

/// The script name a failure carries when it is the host's, not a script's
/// (a panic in the dispatcher).
pub const HOST_SCRIPT: &str = "teapot";

/// Runs the hooks of one call, on the hook thread.
///
/// Built by a [`Setup`] on the thread, so it may hold `mlua` values; it is
/// never `Send`. The production dispatcher (the loaded scripts' hooks by
/// [`crate::handoff::HookRef`], flow objects in and edits out) is built from
/// bn-3vtc (load), bn-2430 (`t.on`), bn-1px3 and bn-1plx (flow objects).
pub trait Dispatch {
    /// Runs the hooks `call` names, in order, and returns what they changed.
    ///
    /// The call is taken by value (bn-39op): its snapshot, bodies included,
    /// moves into the flow object instead of being cloned. Its `reply` has
    /// been taken out by the host and is a no-op here.
    ///
    /// # Errors
    ///
    /// The failing hook's script, its Lua error, and what the hooks before
    /// it changed.
    fn run(&mut self, lua: &Lua, call: HookCall) -> Result<FlowChange, Box<HookFailure>>;
}

/// A hook that failed: which script, the Lua error, the edits before it.
#[derive(Debug)]
pub struct HookFailure {
    /// The failing script's name.
    pub script: String,
    /// What Lua (or the dispatcher) raised.
    pub cause: mlua::Error,
    /// What the hooks before the failing one changed.
    pub partial: FlowChange,
}

impl HookFailure {
    /// A failure of `script` with nothing changed before it.
    #[must_use]
    pub fn new(script: impl Into<String>, cause: mlua::Error) -> Self {
        Self {
            script: script.into(),
            cause,
            partial: FlowChange::default(),
        }
    }
}

/// Builds the [`Dispatch`] on the hook thread, once, after the state is made
/// and before the first call. An error ends the thread and fails
/// [`HookHost::start`].
pub type Setup = Box<dyn FnOnce(&Lua) -> mlua::Result<Box<dyn Dispatch>> + Send>;

/// Why [`HookHost::try_call`] did not queue a call. The call is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The queue is full: the flow goes on unedited (`HookOutcome::Busy`).
    Busy,
    /// The thread has stopped or is stopping (`HookOutcome::Stopped`).
    Stopped,
}

/// How [`HookHost::stop`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    /// The thread ended within [`STOP_BOUND`] and was joined.
    Joined,
    /// The thread did not end within [`STOP_BOUND`] (a blocking native
    /// call); it was left to end by itself.
    Detached,
    /// An earlier stop already ended it.
    AlreadyStopped,
}

/// Why the hook thread could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The OS refused the thread.
    #[error("cannot start the Lua hook thread: {0}")]
    Spawn(#[source] std::io::Error),
    /// The state or the [`Setup`] failed (Lua's message).
    #[error("cannot set up the Lua hook state: {0}")]
    Setup(String),
    /// The thread ended before it said it was ready (a panic in the setup).
    #[error("the Lua hook thread ended during set-up")]
    Died,
}

/// What travels on the hook queue.
enum Msg {
    /// One call.
    Call(HookCall),
    /// Work on the state between two calls (bn-3vtc: a script load).
    Run(Work),
    /// The explicit stop message.
    Stop,
}

/// Work that runs on the hook thread between two calls, with the state
/// (bn-3vtc: loading scripts).
///
/// The second argument gives each script's top level a fresh per-call
/// instruction budget and reports an overrun ([`TopLevel`]). A panic in it
/// is caught and logged; the thread goes on.
pub type Work = Box<dyn FnOnce(&Lua, &dyn TopLevel) + Send>;

/// The engine's handle on the hook thread. Holds no Lua value.
pub struct HookHost {
    /// The bounded queue into the thread.
    queue: SyncSender<Msg>,
    /// Set once by [`HookHost::stop`]; read by the loop and the instruction
    /// hook.
    stopping: Arc<AtomicBool>,
    /// The thread and the channel that closes when it ends; `None` once
    /// stopped.
    thread: Mutex<Option<(JoinHandle<()>, Receiver<Infallible>)>>,
    /// What the watchdog reads of the state (bn-240q).
    gauge: Gauge,
}

impl fmt::Debug for HookHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HookHost")
            .field("stopping", &self.stopping.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl HookHost {
    /// Spawns the hook thread, makes its Lua state there, runs `setup` on
    /// it, and returns once the state is ready.
    ///
    /// # Errors
    ///
    /// [`StartError`] when the thread cannot be spawned or the set-up fails;
    /// no thread is left running.
    pub fn start(limits: &Limits, setup: Setup) -> Result<Self, StartError> {
        let (queue, calls) = mpsc::sync_channel::<Msg>(limits.hook_queue.max(1));
        let (ready_tx, ready_rx) = mpsc::channel::<Result<Gauge, String>>();
        let (exit_tx, exit_rx) = mpsc::channel::<Infallible>();
        let stopping = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stopping);
        let limits = *limits;
        let join = std::thread::Builder::new()
            .name(THREAD_NAME.to_owned())
            .spawn(move || {
                // Dropped when the thread ends, panic or not: closes `exit_rx`.
                let _exit = exit_tx;
                let Some((lua, mut dispatch, limiter)) = set_up(&limits, &flag, setup, &ready_tx)
                else {
                    return;
                };
                drop(ready_tx);
                serve(&lua, dispatch.as_mut(), &limiter, &calls, &flag);
            })
            .map_err(StartError::Spawn)?;
        match ready_rx.recv() {
            Ok(Ok(gauge)) => Ok(Self {
                queue,
                stopping,
                thread: Mutex::new(Some((join, exit_rx))),
                gauge,
            }),
            Ok(Err(message)) => {
                let _ = join.join();
                Err(StartError::Setup(message))
            }
            Err(_) => {
                let _ = join.join();
                Err(StartError::Died)
            }
        }
    }

    /// Queues `call` without waiting.
    ///
    /// # Errors
    ///
    /// [`Refused::Busy`] when the queue is full, [`Refused::Stopped`] when
    /// the thread is stopping or gone. The call is dropped either way; its
    /// reply function is not called.
    pub fn try_call(&self, call: HookCall) -> Result<(), Refused> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(Refused::Stopped);
        }
        match self.queue.try_send(Msg::Call(call)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(Refused::Busy),
            Err(TrySendError::Disconnected(_)) => Err(Refused::Stopped),
        }
    }

    /// Queues `work` (bn-3vtc) behind the calls already queued, without
    /// waiting.
    ///
    /// # Errors
    ///
    /// As [`HookHost::try_call`], with the work handed back so the caller
    /// may try again (a full queue). Work still queued at stop is dropped
    /// without running.
    pub fn try_run(&self, work: Work) -> Result<(), (Refused, Work)> {
        if self.stopping.load(Ordering::Acquire) {
            return Err((Refused::Stopped, work));
        }
        match self.queue.try_send(Msg::Run(work)) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(Msg::Run(work))) => Err((Refused::Busy, work)),
            Err(TrySendError::Disconnected(Msg::Run(work))) => Err((Refused::Stopped, work)),
            Err(_) => unreachable!("only a Run message was sent"),
        }
    }

    /// True once [`HookHost::stop`] was called (or the thread is gone).
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// What the watchdog reads of the state: the call running, whether its
    /// limiter tripped (bn-240q).
    #[must_use]
    pub const fn gauge(&self) -> &Gauge {
        &self.gauge
    }

    /// Gives the thread up without waiting for it (bn-240q: it is stuck
    /// where no limit reaches): the stop flag is set, so every later call
    /// and work is refused at once ([`Refused::Stopped`]) and the running
    /// call ends at its next instruction hook if it ever gets back to Lua;
    /// the stop message is sent; the thread is detached, never joined.
    /// Calls still queued are dropped unanswered when it ends, if it ends.
    /// Never blocks. True when the thread was still held (not stopped or
    /// abandoned before).
    pub fn abandon(&self) -> bool {
        self.stopping.store(true, Ordering::Release);
        let _ = self.queue.try_send(Msg::Stop);
        let taken = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // Dropping the handle detaches the thread.
        taken.is_some()
    }

    /// Stops the thread: sets the stop flag (a running call ends at its next
    /// instruction hook), sends the stop message, and joins the thread
    /// within [`STOP_BOUND`]. Calls still queued are dropped unanswered.
    /// Safe to call more than once.
    pub fn stop(&self) -> StopOutcome {
        self.stopping.store(true, Ordering::Release);
        // A full queue is fine: the loop reads the flag before every message.
        let _ = self.queue.try_send(Msg::Stop);
        let taken = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some((join, exited)) = taken else {
            return StopOutcome::AlreadyStopped;
        };
        match exited.recv_timeout(STOP_BOUND) {
            Ok(never) => match never {},
            Err(RecvTimeoutError::Disconnected) => {
                if join.join().is_err() {
                    tracing::warn!("the Lua hook thread panicked");
                }
                StopOutcome::Joined
            }
            Err(RecvTimeoutError::Timeout) => {
                tracing::warn!(
                    bound_ms = STOP_BOUND.as_millis(),
                    "the Lua hook thread did not stop in time (a blocking native call); left to end by itself"
                );
                StopOutcome::Detached
            }
        }
    }
}

impl Drop for HookHost {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Makes the state and the dispatcher on the hook thread; reports to
/// `ready`. `None` when set-up failed (already reported).
fn set_up(
    limits: &Limits,
    stopping: &Arc<AtomicBool>,
    setup: Setup,
    ready: &mpsc::Sender<Result<Gauge, String>>,
) -> Option<(Lua, Box<dyn Dispatch>, Limiter)> {
    // The state is created here and never leaves this thread.
    let lua = Lua::new();
    // bn-2zqg, bn-16am: the instruction hook ends the running call when the
    // host is stopping or the call is past its budget (one hook per state).
    let built = limits::set_memory_limit(&lua, limits)
        .and_then(|()| {
            limits::install(&lua, limits, Arc::clone(stopping), || {
                mlua::Error::external(Interrupted)
            })
        })
        .and_then(|limiter| {
            // bn-39op: the dispatcher reads the budget between hooks
            // ([`spent`]).
            lua.set_app_data(limiter.clone());
            Ok((setup(&lua)?, limiter))
        });
    match built {
        Ok((dispatch, limiter)) => {
            let _ = ready.send(Ok(limiter.gauge().clone()));
            Some((lua, dispatch, limiter))
        }
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
            None
        }
    }
}

/// The thread's loop: one message at a time until stop.
fn serve(
    lua: &Lua,
    dispatch: &mut dyn Dispatch,
    limiter: &Limiter,
    calls: &Receiver<Msg>,
    stopping: &AtomicBool,
) {
    while let Ok(msg) = calls.recv() {
        if stopping.load(Ordering::Acquire) {
            break;
        }
        match msg {
            Msg::Stop => break,
            Msg::Call(call) => answer(lua, dispatch, limiter, call),
            Msg::Run(work) => {
                if panic::catch_unwind(AssertUnwindSafe(|| work(lua, limiter))).is_err() {
                    tracing::error!("panic in work on the hook thread");
                }
            }
        }
        // bn-240q: idle between messages, also after a panic left a top
        // level unsettled (the watchdog would see it as stuck).
        limiter.gauge().end();
        limiter.running(None);
    }
    tracing::debug!("the Lua hook thread stopped");
}

/// Runs one call and sends its reply. Never panics out.
fn answer(lua: &Lua, dispatch: &mut dyn Dispatch, limiter: &Limiter, mut call: HookCall) {
    limiter.fresh(lua);
    // The reply stays here; the call itself moves into the dispatcher.
    let reply = std::mem::replace(&mut call.reply, Box::new(|_| {}));
    let op = call.op;
    let ran = panic::catch_unwind(AssertUnwindSafe(|| dispatch.run(lua, call)));
    // bn-16am: the normal step back if the call hit the limit.
    limiter.settle(lua);
    let budget = limiter.budget();
    let hit = || InstructionLimitHit {
        limit: budget.limit(),
    };
    let outcome = match ran {
        // Whatever error came out last (a script that caught the stop may
        // end on another one), a stopping state ends the call as stopped.
        Ok(Err(failure)) if limiter.stopping() || is_interrupt(&failure.cause) => {
            HookOutcome::Stopped
        }
        Ok(Ok(_)) if limiter.stopping() => HookOutcome::Stopped,
        // A script that caught the limit error and returned anyway (or whose
        // coroutine the hook suspended) still failed its call.
        Ok(Ok(change)) if budget.exceeded() => HookOutcome::Failed {
            error: ScriptError::new(HOST_SCRIPT, ErrorKind::InstructionLimit, hit().to_string()),
            partial: change,
        },
        // The limit error, or what a script that caught it ended on
        // ("C stack overflow", "error in error handling").
        Ok(Err(failure)) if budget.exceeded() => HookOutcome::Failed {
            error: ScriptError::new(
                failure.script,
                ErrorKind::InstructionLimit,
                hit().to_string(),
            ),
            partial: failure.partial,
        },
        Ok(Ok(change)) => HookOutcome::Done(change),
        Ok(Err(failure)) => HookOutcome::Failed {
            error: script_error(&failure.script, &failure.cause),
            partial: failure.partial,
        },
        Err(panic) => {
            let message = format!("the hook host failed: {}", panic_text(panic.as_ref()));
            tracing::error!(%op, %message, "panic in a hook call");
            HookOutcome::Failed {
                error: ScriptError::new(HOST_SCRIPT, ErrorKind::BadResult, message),
                partial: FlowChange::default(),
            }
        }
    };
    reply(HookReply { op, outcome });
}

/// The error to blame on a hook that returned with the call's budget spent.
///
/// A hook that caught the limit error and returned is failed itself, not
/// the next one, which would fail at its first instruction (bn-39op). The
/// stop error when stopping; `None` in a state without the hook host's
/// limiter.
#[must_use]
pub fn spent(lua: &Lua) -> Option<mlua::Error> {
    let limiter = lua.app_data_ref::<Limiter>()?;
    if limiter.stopping() {
        return Some(mlua::Error::external(Interrupted));
    }
    let budget = limiter.budget();
    budget.exceeded().then(|| {
        mlua::Error::external(InstructionLimitHit {
            limit: budget.limit(),
        })
    })
}

/// The error the instruction hook raises when the host is stopping.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("the Lua hook state is stopping")]
struct Interrupted;

/// True when `error` is (or wraps) the stop interrupt.
fn is_interrupt(error: &mlua::Error) -> bool {
    error.downcast_ref::<Interrupted>().is_some()
}

fn panic_text(panic: &(dyn Any + Send)) -> &str {
    panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("a panic")
}

/// A Lua error as a [`ScriptError`] of `script`: the kind, the line Lua
/// reported, and Lua's message without the `chunk:line:` prefix and the
/// traceback.
#[must_use]
pub fn script_error(script: &str, error: &mlua::Error) -> ScriptError {
    match error {
        mlua::Error::CallbackError { cause, .. } | mlua::Error::WithContext { cause, .. } => {
            script_error(script, cause)
        }
        mlua::Error::RuntimeError(text) => located(script, ErrorKind::Runtime, text),
        mlua::Error::SyntaxError { message, .. } => located(script, ErrorKind::Syntax, message),
        mlua::Error::MemoryError(_) => {
            ScriptError::new(script, ErrorKind::MemoryLimit, limits::MEMORY_MESSAGE)
        }
        _ if let Some(hit) = error.downcast_ref::<InstructionLimitHit>() => {
            ScriptError::new(script, ErrorKind::InstructionLimit, hit.to_string())
        }
        _ if is_interrupt(error) => {
            ScriptError::new(script, ErrorKind::Stopped, Interrupted.to_string())
        }
        other => ScriptError::new(script, ErrorKind::Runtime, other.to_string()),
    }
}

/// `text` with its `chunk:line: ` prefix taken off into the line.
fn located(script: &str, kind: ErrorKind, text: &str) -> ScriptError {
    let first = text
        .split_once("\nstack traceback:")
        .map_or(text, |(head, _)| head)
        .trim_end();
    match split_location(first) {
        Some((line, message)) => ScriptError::new(script, kind, message).at_line(line),
        None => ScriptError::new(script, kind, first),
    }
}

/// Finds Lua's `<chunk>:<line>: <message>` and returns the line and message.
fn split_location(text: &str) -> Option<(u32, &str)> {
    for (at, _) in text.match_indices(':') {
        let rest = &text[at + 1..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            continue;
        }
        let Some(message) = rest[digits..].strip_prefix(':') else {
            continue;
        };
        let line = rest[..digits].parse().ok()?;
        return Some((line, message.trim_start()));
    }
    None
}

/// A [`Setup`] with no scripts: every call is answered with no change. The
/// engine starts with it until the loader (bn-3vtc) loads a set; with no
/// hooks registered, the engine sends no call at all (bn-2430).
pub fn no_scripts() -> Setup {
    Box::new(|_| Ok(Box::new(NoScripts)))
}

struct NoScripts;

impl Dispatch for NoScripts {
    fn run(&mut self, _: &Lua, call: HookCall) -> Result<FlowChange, Box<HookFailure>> {
        if !call.hooks.is_empty() {
            tracing::debug!(op = %call.op, "a hook call before any script was loaded");
        }
        Ok(FlowChange::default())
    }
}

/// A [`Setup`] that runs one Lua chunk named `script`: the chunk returns a
/// function, which every call runs as `f(event, op)`; the strings it returns
/// (a list, or nothing) become the change's tags.
///
/// For tests of the host and of the engine's wait before the loader
/// (bn-3vtc) exists, and for the fault suite (bn-a8jf). Errors name
/// `script` and the chunk's own line numbers.
pub fn chunk(script: &str, source: &str) -> Setup {
    let script = script.to_owned();
    let source = source.to_owned();
    Box::new(move |lua| {
        let hook: mlua::Function = lua.load(source).set_name(format!("={script}")).eval()?;
        Ok(Box::new(Chunk { script, hook }))
    })
}

struct Chunk {
    script: String,
    hook: mlua::Function,
}

impl Dispatch for Chunk {
    fn run(&mut self, _: &Lua, call: HookCall) -> Result<FlowChange, Box<HookFailure>> {
        let tags: Option<Vec<String>> = self
            .hook
            .call((call.event.as_str(), call.op.0))
            .map_err(|cause| Box::new(HookFailure::new(self.script.clone(), cause)))?;
        Ok(FlowChange {
            tags: tags.unwrap_or_default(),
            ..FlowChange::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::Receiver;

    use super::*;
    use crate::handoff::{HookEvent, OpId};
    use crate::script::Generation;

    /// Generous: only a hang guard (WORKER rule 11).
    const HANG_GUARD: Duration = Duration::from_secs(30);

    fn call(op: u64, event: HookEvent) -> (HookCall, Receiver<HookReply>) {
        let (tx, rx) = mpsc::channel();
        let call = HookCall {
            op: OpId(op),
            generation: Generation(1),
            event,
            hooks: Vec::new(),
            flow: None,
            reply: Box::new(move |reply| {
                let _ = tx.send(reply);
            }),
        };
        (call, rx)
    }

    fn ask(host: &HookHost, op: u64, event: HookEvent) -> HookReply {
        let (call, rx) = call(op, event);
        host.try_call(call).expect("queued");
        rx.recv_timeout(HANG_GUARD).expect("answered")
    }

    #[test]
    fn the_handle_holds_no_lua_state() {
        // And `mlua::Lua` is not `Send` (no `send` feature): this only
        // compiles if exactly one impl of `NotSend<_>` applies to it.
        trait NotSend<A> {
            fn check() {}
        }
        impl<T: ?Sized> NotSend<()> for T {}
        struct IsSend;
        impl<T: ?Sized + Send> NotSend<IsSend> for T {}
        const fn shareable<T: Send + Sync>() {}

        shareable::<HookHost>();
        <Lua as NotSend<_>>::check();
    }

    #[test]
    fn a_call_round_trips() {
        let host = HookHost::start(
            &Limits::default(),
            chunk(
                "tagger",
                "return function(event, op) return { event .. ':' .. op } end",
            ),
        )
        .expect("start");
        let reply = ask(&host, 7, HookEvent::Request);
        assert_eq!(reply.op, OpId(7));
        let HookOutcome::Done(change) = reply.outcome else {
            panic!("{:?}", reply.outcome);
        };
        assert_eq!(change.tags, ["request:7"]);
        assert_eq!(host.stop(), StopOutcome::Joined);
        assert_eq!(host.stop(), StopOutcome::AlreadyStopped);
    }

    #[test]
    fn a_lua_error_names_script_and_line_and_the_next_call_works() {
        let source = "return function(event)\n  if event == 'request' then\n    error('boom')\n  end\n  return { 'ok' }\nend";
        let host = HookHost::start(&Limits::default(), chunk("orders", source)).expect("start");
        let reply = ask(&host, 1, HookEvent::Request);
        let HookOutcome::Failed { error, partial } = reply.outcome else {
            panic!("{:?}", reply.outcome);
        };
        assert_eq!(error.script, "orders");
        assert_eq!(error.kind, ErrorKind::Runtime);
        assert_eq!(error.line, Some(3));
        assert_eq!(error.message, "boom");
        assert!(partial.is_empty());
        let reply = ask(&host, 2, HookEvent::Response);
        assert_eq!(
            reply.outcome,
            HookOutcome::Done(FlowChange {
                tags: vec!["ok".to_owned()],
                ..FlowChange::default()
            })
        );
    }

    #[test]
    fn a_bad_chunk_fails_the_start() {
        let err = HookHost::start(&Limits::default(), chunk("bad", "return function("))
            .expect_err("syntax");
        assert!(
            matches!(err, StartError::Setup(ref m) if m.contains("bad:1")),
            "{err}"
        );
    }

    #[test]
    fn a_full_queue_is_busy_at_once() {
        let limits = Limits {
            hook_queue: 1,
            hook_instructions: u64::MAX,
            ..Limits::default()
        };
        let source = "return function(event) if event == 'request' then while true do end end end";
        let host = HookHost::start(&limits, chunk("spin", source)).expect("start");
        // The first call spins on the thread; wait until it has left the
        // queue (a second call fits once it has).
        let (first, first_rx) = call(1, HookEvent::Request);
        host.try_call(first).expect("queued");
        let mut second = Some(call(2, HookEvent::Response));
        let second_rx = loop {
            let (c, rx) = second.take().expect("call");
            match host.try_call(c) {
                Ok(()) => break rx,
                Err(Refused::Busy) => {
                    second = Some(call(2, HookEvent::Response));
                    std::thread::yield_now();
                }
                Err(Refused::Stopped) => panic!("stopped"),
            }
        };
        let (third, _third_rx) = call(3, HookEvent::Response);
        assert_eq!(host.try_call(third), Err(Refused::Busy));
        // bn-1nkg: the first call has left the queue, but the loop reads the
        // stop flag between taking a message and starting it, and a call
        // stopped there is dropped unanswered like a queued one. Wait until
        // it runs (it shows on the gauge) so the stop below ends it mid-call.
        let mut waited = 0;
        while host.gauge().running().is_none() {
            assert!(waited < 30_000, "the call never started");
            std::thread::sleep(Duration::from_millis(1));
            waited += 1;
        }
        // Stop ends the spinning call and drops the queued one.
        assert_eq!(host.stop(), StopOutcome::Joined);
        assert_eq!(
            first_rx.recv_timeout(HANG_GUARD).expect("answered").outcome,
            HookOutcome::Stopped
        );
        assert!(
            second_rx.recv_timeout(HANG_GUARD).is_err(),
            "dropped unanswered"
        );
        let (late, _) = call(4, HookEvent::Request);
        assert_eq!(host.try_call(late), Err(Refused::Stopped));
    }

    #[test]
    fn a_panicking_dispatcher_does_not_end_the_thread() {
        struct Panics(u32);
        impl Dispatch for Panics {
            fn run(&mut self, _: &Lua, _: HookCall) -> Result<FlowChange, Box<HookFailure>> {
                self.0 += 1;
                assert!(self.0 > 1, "first call panics");
                Ok(FlowChange::default())
            }
        }
        let host = HookHost::start(&Limits::default(), Box::new(|_| Ok(Box::new(Panics(0)))))
            .expect("start");
        let reply = ask(&host, 1, HookEvent::Request);
        assert!(
            matches!(reply.outcome, HookOutcome::Failed { ref error, .. } if error.script == HOST_SCRIPT && error.kind == ErrorKind::BadResult),
            "{:?}",
            reply.outcome
        );
        assert_eq!(
            ask(&host, 2, HookEvent::Request).outcome,
            HookOutcome::Done(FlowChange::default())
        );
    }

    fn limited(instructions: u64, memory: usize) -> Limits {
        Limits {
            hook_instructions: instructions,
            memory,
            ..Limits::default()
        }
    }

    #[test]
    fn a_runaway_hook_ends_with_the_instruction_limit_and_the_next_call_works() {
        let source = "return function(event)\n  if event == 'request' then while true do end end\n  return { 'ok' }\nend";
        let host =
            HookHost::start(&limited(100_000, 256 << 20), chunk("spin", source)).expect("start");
        let HookOutcome::Failed { error, .. } = ask(&host, 1, HookEvent::Request).outcome else {
            panic!("expected a failure");
        };
        assert_eq!(error.script, "spin");
        assert_eq!(error.kind, ErrorKind::InstructionLimit);
        assert!(error.message.contains("100000"), "{}", error.message);
        assert!(
            error.message.contains("hook-instructions"),
            "{}",
            error.message
        );
        // The budget is per call: a short call after the overrun passes.
        for op in 2..4 {
            assert_eq!(
                ask(&host, op, HookEvent::Response).outcome,
                HookOutcome::Done(FlowChange {
                    tags: vec!["ok".to_owned()],
                    ..FlowChange::default()
                })
            );
        }
        // And the spinner fails again, not once.
        assert!(matches!(
            ask(&host, 9, HookEvent::Request).outcome,
            HookOutcome::Failed { .. }
        ));
    }

    #[test]
    fn a_script_that_catches_the_limit_error_still_fails() {
        let source = "return function() pcall(function() while true do end end) return {} end";
        let host =
            HookHost::start(&limited(50_000, 256 << 20), chunk("sly", source)).expect("start");
        let HookOutcome::Failed { error, .. } = ask(&host, 1, HookEvent::Request).outcome else {
            panic!("expected a failure");
        };
        // bn-16am: the error now reaches the host from inside the script.
        assert_eq!(
            (error.script.as_str(), error.kind),
            ("sly", ErrorKind::InstructionLimit)
        );
    }

    /// bn-16am: hooks that catch the limit error (the nested-pcall spinner,
    /// deep recursion of pcall, xpcall with a looping handler, a coroutine
    /// the script makes). Each is the body of a hook function.
    const SWALLOWERS: &[&str] = &[
        "while true do pcall(function() while true do end end) end",
        "while true do local function g() pcall(g) end g() end",
        "local function g() pcall(g) g() end g()",
        "while true do xpcall(function() while true do end end, function(e) while true do end end) end",
        "while true do pcall(coroutine.wrap(function() while true do end end)) end",
        "while true do pcall(table.sort, { 3, 1, 2, 5, 4 }, function(a, b) while true do pcall(function() while true do end end) end end) end",
        "coroutine.wrap(function() while true do end end)()",
        "coroutine.wrap(function() local function g() pcall(g) g() end g() end)()",
    ];

    /// A hook that runs `body` on `request` and returns `{'ok'}` otherwise.
    fn swallower(body: &str) -> String {
        format!(
            "return function(event)\n  if event == 'request' then\n{body}\n  end\n  return {{ 'ok' }}\nend"
        )
    }

    #[test]
    fn a_hook_cannot_swallow_the_limit_and_the_next_call_works() {
        for body in SWALLOWERS {
            let host =
                HookHost::start(&limited(100_000, 256 << 20), chunk("sly", &swallower(body)))
                    .expect("start");
            let HookOutcome::Failed { error, .. } = ask(&host, 1, HookEvent::Request).outcome
            else {
                panic!("{body}: expected a failure");
            };
            // `teapot` when the call returned into the host after the hit
            // (a coroutine of the script's was suspended, not unwound).
            assert!(
                matches!(error.script.as_str(), "sly" | "teapot")
                    && error.kind == ErrorKind::InstructionLimit,
                "{body}: {error}"
            );
            assert!(error.message.contains("hook-instructions"), "{error}");
            assert_eq!(
                ask(&host, 2, HookEvent::Response).outcome,
                HookOutcome::Done(FlowChange {
                    tags: vec!["ok".to_owned()],
                    ..FlowChange::default()
                }),
                "{body}"
            );
            assert_eq!(host.stop(), StopOutcome::Joined);
        }
    }

    #[test]
    fn the_normal_step_is_back_after_a_hit() {
        // 50 steps of budget: a 40,000-instruction call passes after the
        // hit only if the hook is back to one call in INSTRUCTION_STEP.
        let source = "return function(event)\n  if event == 'request' then\n    while true do pcall(function() while true do end end) end\n  end\n  for i = 1, 10000 do end\n  return { 'ok' }\nend";
        let host = HookHost::start(&limited(50_000, 256 << 20), chunk("s", source)).expect("start");
        assert!(matches!(
            ask(&host, 1, HookEvent::Request).outcome,
            HookOutcome::Failed { .. }
        ));
        for op in 2..5 {
            assert!(
                matches!(
                    ask(&host, op, HookEvent::Response).outcome,
                    HookOutcome::Done(_)
                ),
                "call {op}"
            );
        }
    }

    #[test]
    fn stop_joins_with_a_hook_that_catches_the_stop() {
        let limits = Limits {
            hook_instructions: u64::MAX,
            ..Limits::default()
        };
        for body in SWALLOWERS {
            let host = HookHost::start(&limits, chunk("sly", &swallower(body))).expect("start");
            let (spin, rx) = call(1, HookEvent::Request);
            host.try_call(spin).expect("queued");
            // Wait until the thread took the call (a second fits in the queue
            // of 1,024 at once, so look at the reply instead: none yet).
            std::thread::sleep(Duration::from_millis(20));
            assert!(rx.try_recv().is_err(), "{body}: still running");
            assert_eq!(host.stop(), StopOutcome::Joined, "{body}");
            assert_eq!(
                rx.recv_timeout(HANG_GUARD).expect("answered").outcome,
                HookOutcome::Stopped,
                "{body}"
            );
        }
    }

    #[test]
    fn an_unbounded_table_ends_with_the_memory_error_and_the_state_stays_usable() {
        let source = "return function(event)\n  if event == 'request' then\n    local t = {}\n    local i = 0\n    while true do i = i + 1; t[i] = {i} end\n  end\n  return { 'ok' }\nend";
        let host =
            HookHost::start(&limited(u64::MAX, 8 << 20), chunk("hog", source)).expect("start");
        let HookOutcome::Failed { error, .. } = ask(&host, 1, HookEvent::Request).outcome else {
            panic!("expected a failure");
        };
        assert_eq!(error.script, "hog");
        assert_eq!(error.kind, ErrorKind::MemoryLimit);
        assert!(error.message.contains("memory-mb"), "{}", error.message);
        assert!(matches!(
            ask(&host, 2, HookEvent::Response).outcome,
            HookOutcome::Done(_)
        ));
        assert!(matches!(
            ask(&host, 3, HookEvent::Request).outcome,
            HookOutcome::Failed { .. }
        ));
    }

    /// Bench, not a gate (WORKER rule 11): back-to-back round trips of a
    /// trivial call with the budgeted instruction hook on. Spike 3 measured
    /// p95 8.8 to 13.4 us for the same shape. Run with
    /// `cargo test -p teapot-lua --release --locked -- --ignored --nocapture hook_overhead`.
    #[test]
    #[ignore = "bench"]
    fn hook_overhead_on_a_trivial_call() {
        let host = HookHost::start(
            &Limits::default(),
            chunk("trivial", "return function() return {} end"),
        )
        .expect("start");
        let mut micros = Vec::new();
        for op in 0..100_000 {
            let (c, rx) = call(op, HookEvent::Request);
            let t = std::time::Instant::now();
            host.try_call(c).expect("queued");
            rx.recv_timeout(HANG_GUARD).expect("answered");
            micros.push(t.elapsed().as_secs_f64() * 1e6);
        }
        micros.sort_by(f64::total_cmp);
        println!(
            "p50 {:.1} us, p95 {:.1} us, p99 {:.1} us",
            micros[micros.len() / 2],
            micros[micros.len() * 95 / 100],
            micros[micros.len() * 99 / 100]
        );
    }

    #[test]
    fn the_hook_state_refuses_gc_and_has_no_debug_library() {
        let source = "return function()\n  local ok, e = pcall(setmetatable, {}, { __gc = function() end })\n  return { tostring(ok), type(debug), tostring(e):match('__gc field is refused') and 'refused' or tostring(e) }\nend";
        let host = HookHost::start(&Limits::default(), chunk("gc", source)).expect("start");
        let HookOutcome::Done(change) = ask(&host, 1, HookEvent::Request).outcome else {
            panic!("expected a change");
        };
        assert_eq!(change.tags, ["false", "nil", "refused"]);
    }

    #[test]
    fn an_abandoned_host_refuses_calls_at_once_and_never_waits() {
        let limits = Limits {
            hook_instructions: u64::MAX,
            ..Limits::default()
        };
        let source = "return function(event) if event == 'request' then while true do end end end";
        let host = HookHost::start(&limits, chunk("spin", source)).expect("start");
        let (spin, rx) = call(1, HookEvent::Request);
        host.try_call(spin).expect("queued");
        // The spinning call shows on the gauge.
        let mut waited = 0;
        while host.gauge().running().is_none() {
            assert!(waited < 30_000, "the call never started");
            std::thread::sleep(Duration::from_millis(1));
            waited += 1;
        }
        assert!(host.abandon());
        assert!(!host.abandon(), "once");
        let (late, _) = call(2, HookEvent::Request);
        assert_eq!(host.try_call(late), Err(Refused::Stopped));
        // This thread was not stuck: the stop flag ended its call.
        assert_eq!(
            rx.recv_timeout(HANG_GUARD).expect("answered").outcome,
            HookOutcome::Stopped
        );
        assert_eq!(host.stop(), StopOutcome::AlreadyStopped);
    }

    #[test]
    fn locations_are_split_from_lua_messages() {
        assert_eq!(
            split_location("orders:12: boom: bang"),
            Some((12, "boom: bang"))
        );
        assert_eq!(split_location("[string \"a:b\"]:3: x"), Some((3, "x")));
        assert_eq!(split_location("no location here"), None);
        let e = located(
            "s",
            ErrorKind::Runtime,
            "s:4: bad\nstack traceback:\n\t[C]: in ?",
        );
        assert_eq!((e.line, e.message.as_str()), (Some(4), "bad"));
        let e = script_error("s", &mlua::Error::external(Interrupted));
        assert_eq!(e.kind, ErrorKind::Stopped);
    }
}
