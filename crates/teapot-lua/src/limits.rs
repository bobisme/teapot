//! The limits both Lua states run under.
//!
//! The engine builds [`Limits`] from the `[lua]` section of `config.toml`
//! (`teapot_store::config::lua::Lua`, which holds the keys, their defaults
//! and their bounds; this crate does not depend on teapot-store). The
//! defaults here equal the section's; `engine/lua/mod.rs` checks that they
//! agree (`limits_match_the_config_defaults`).
//!
//! | Field | Key | Default | Who |
//! |---|---|---|---|
//! | `hook_deadline` | `lua.hook_deadline_ms` | 100 ms (50 ms and up) | bn-2zkj |
//! | `hook_queue` | (none) | 1,024 calls | bn-2zkj |
//! | `hook_instructions` | `lua.hook_instructions` | 10,000,000 per call | bn-2zqg |
//! | `memory` | `lua.memory_mb` | 256 MiB per state | bn-2zqg |
//! | `check_instructions` | `lua.check_instructions` | 10,000,000 per resume | bn-3tp9 |
//! | `check_queue` | (none) | 1,024 jobs | bn-1qnr |
//!
//! The instruction hook runs every [`INSTRUCTION_STEP`] instructions (spike 3
//! measured that with a 10 M budget and left it on).
//!
//! # The instruction limiter (bn-16am)
//!
//! Both states count instructions the same way, so they share one
//! [`Budget`] and one hook, [`Limiter::install`]; each state keeps its own
//! error texts (`hook/limits.rs`, `check/budget.rs`).
//!
//! A Lua error raised in a hook is an ordinary error and `pcall` catches it.
//! So once the budget is spent, or the stop flag is set, the limiter
//! re-arms the hook of the running Lua thread to fire on *every*
//! instruction (count 1) and raises each time. The error is raised again in
//! whichever frame runs next, so it climbs one protected call per few
//! instructions and reaches the host within a bound set by the Lua call
//! depth (at most about 200 C levels on the main thread: `LUAI_MAXCCALLS`).
//! Every other hit asks to yield instead ([`Limiter::fire`]): a coroutine is
//! suspended at once, and a suspended job is dropped. The re-arm happens
//! from inside the hook with `Lua::set_global_hook`, which mlua allows (the
//! running callback is a clone, and the new triggers go to the running
//! thread with `lua_sethook`). [`Limiter::settle`] puts the normal step
//! back after the call or resume; [`Limiter::fresh`] does it too, with a new
//! budget. Until a hit, the hook is exactly the old one-in-1,000 hook: the
//! every-instruction mode costs nothing before it is needed.
//!
//! The hook is the state's *global* hook in both states, so a coroutine the
//! script makes with `coroutine.create` (it inherits the hook procedure of
//! the thread that made it) runs under the same budget. A per-thread hook
//! (`Lua::set_hook`) is looked up by thread and removes itself in a thread
//! it does not know.
//!
//! What a hook alone cannot reach, and what covers it:
//!
//! - `xpcall`'s message handler runs with hooks off when the error came
//!   from a hook (Lua 5.4 `luaG_errormsg` inside `luaD_hook`). The limiter
//!   replaces the global `xpcall` with a wrapper that skips the script's
//!   handler once the limit is hit or the state is stopping, and passes the
//!   error on.
//! - A call that returns from a protected call straight into the host (a
//!   tail call `return pcall(f)` in the outermost function) runs no
//!   instruction after the catch. The hosts check [`Budget::exceeded`] after
//!   every call, resume and top level, so the call fails anyway.
//! - Native calls (`string.rep`, `table.concat`, `t.util`) are one
//!   instruction each however long they run. The memory limit
//!   (`Lua::set_memory_limit`) bounds what they can build, but not every
//!   native call's time: Lua's pattern matcher (`string.find`, `match`,
//!   `gmatch`, `gsub`) backtracks without a bound (`("a"):rep(1e5):find(
//!   ".-.-.-.-b")` runs for hours in one call), and a plain `string.find`
//!   is O(n·m). Such a call holds the state's thread: the engine's watchdog
//!   covers it (below) by a fixed bound per call or resume, in both states
//!   (hook: 2 × deadline + 1 s; check: `lua.check-stuck-after-ms`, 10 s). `t.util`'s regular expressions run in linear time,
//!   its hashes and JSON in time linear in their input.
//! - `__gc` finalizers run with hooks off (Lua 5.4 `GCTM`): neither the
//!   budget nor stop ends one that loops. Closed (bn-240q): the global
//!   `setmetatable` of both states refuses a metatable that has a `__gc`
//!   field ([`GC_REFUSED`]). Lua 5.4 marks an object for finalization only
//!   when its metatable has `__gc` at `setmetatable` time
//!   (`luaC_checkfinalizer`, a raw lookup), so a `__gc` added later is never
//!   called; `debug.setmetatable` does not exist (`Lua::new` leaves the
//!   debug library out, and C modules cannot load), and mlua's own
//!   userdata metatables are hidden behind `__metatable`. This is complete.
//! - `__close` of a to-be-closed variable in the function the hook fired
//!   in runs with hooks off: mlua 0.12 raises a hook's error through
//!   `callback_error_ext`, whose `lua_settop` on the hook's frame closes
//!   those variables while still inside the hook (`allowhook` is 0). One
//!   that loops outlasts the budget and the stop. `setmetatable` refuses a
//!   metatable with a `__close` field ([`CLOSE_REFUSED`]), but that is NOT
//!   complete: Lua looks `__close` up when the variable is declared and
//!   again when it is closed, so `mt.__close = f` after `setmetatable`
//!   (then `local x <close> = obj`, or `obj` as the fourth value of a
//!   generic `for`), or a `__close` put in the shared string metatable,
//!   still installs one. No supported route makes the declaration safe
//!   (the hole is in mlua's hook error path), so this case is covered by
//!   the engine's watchdog only (`engine/lua/watchdog.rs`, bn-240q): a state
//!   whose thread makes no progress past a bound is abandoned and replaced
//!   without the script that was running. `__close` in outer frames runs
//!   hooked, when `pcall` unwinds.
//!
//! # What the watchdog reads (bn-240q)
//!
//! [`Gauge`] is the outside view of one state's limiter: which call,
//! resume or top level is running (a number unique in the process, 0 when
//! idle), whether the limiter has tripped (budget spent, stopping, or the
//! running job halted), and the name of the script running when the host
//! knows it. The limiter writes it at [`Limiter::fresh`] and
//! [`Limiter::settle`], once per call or resume: nothing per instruction.
//! The halt flag ([`Gauge::halt_flag`]) is the per-job stop of the check
//! state (bn-pba0): the hook reads it beside the stop flag, so a job
//! spinning in pure Lua ends within one hook step of its cancel instead of
//! at the end of its resume.
//!
//! Owner: bn-3pqx. bn-2zkj, bn-2zqg, bn-1qnr and bn-3tp9 read it; a new
//! limit is a field here and a key in the config section. The limiter:
//! bn-16am.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use mlua::debug::Debug;
use mlua::{Function, HookTriggers, Lua, VmState};

use crate::error::{ErrorKind, ScriptError};

/// How often the instruction hook runs (`HookTriggers::every_nth_instruction`).
pub const INSTRUCTION_STEP: u32 = 1_000;

/// The shortest hook deadline accepted: lower ones time out falsely on a
/// desktop (spike 3: scheduling tails of a few milliseconds).
pub const MIN_HOOK_DEADLINE: Duration = Duration::from_millis(50);

/// Limits of the two Lua states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How long the engine waits for a hook before the flow goes on
    /// unedited.
    pub hook_deadline: Duration,
    /// Calls queued for the hook thread before a call is `Busy`.
    pub hook_queue: usize,
    /// Instructions one hook call may run.
    pub hook_instructions: u64,
    /// Bytes each Lua state may allocate (`Lua::set_memory_limit`).
    pub memory: usize,
    /// Instructions a check-state coroutine may run between two yields.
    pub check_instructions: u64,
    /// Jobs queued for the check thread before a new one is refused.
    pub check_queue: usize,
}

impl Limits {
    /// The defaults of the table above.
    pub const DEFAULT: Self = Self {
        hook_deadline: Duration::from_millis(100),
        hook_queue: 1_024,
        hook_instructions: 10_000_000,
        memory: 256 * 1024 * 1024,
        check_instructions: 10_000_000,
        check_queue: 1_024,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An instruction budget (per hook call, per resume, per top level), shared
/// by the instruction hook (which spends it) and the host (which resets it).
#[derive(Debug, Clone)]
pub struct Budget {
    inner: Arc<BudgetInner>,
}

#[derive(Debug)]
struct BudgetInner {
    /// The limit per call or resume.
    limit: u64,
    /// bn-hga0: the limit of the current run: [`BudgetInner::limit`], or
    /// less after [`Budget::leave`] (a passive call's rest).
    cap: AtomicU64,
    /// Instructions run since the last reset, in steps.
    used: AtomicU64,
    /// The line the hook was on when the budget first ran out (0: unknown).
    line: AtomicU32,
}

impl Budget {
    /// A budget of `limit` instructions.
    #[must_use]
    pub fn new(limit: u64) -> Self {
        Self {
            inner: Arc::new(BudgetInner {
                limit,
                cap: AtomicU64::new(limit),
                used: AtomicU64::new(0),
                line: AtomicU32::new(0),
            }),
        }
    }

    /// The limit.
    #[must_use]
    pub fn limit(&self) -> u64 {
        self.inner.limit
    }

    /// Starts a new call: the spent count goes back to zero.
    pub fn reset(&self) {
        self.inner.used.store(0, Ordering::Relaxed);
        self.inner.line.store(0, Ordering::Relaxed);
        self.inner.cap.store(self.inner.limit, Ordering::Relaxed);
    }

    /// bn-hga0: after a [`Budget::reset`], this run may spend at most
    /// `left` (when that is below the limit): a passive call's budget spans
    /// all its resumes.
    pub fn leave(&self, left: u64) {
        self.inner
            .cap
            .store(left.min(self.inner.limit), Ordering::Relaxed);
    }

    /// bn-hga0: instructions spent since the last reset (in steps of
    /// [`INSTRUCTION_STEP`]).
    #[must_use]
    pub fn used(&self) -> u64 {
        self.inner.used.load(Ordering::Relaxed)
    }

    /// True when more than the limit was spent since the last reset.
    #[must_use]
    pub fn exceeded(&self) -> bool {
        self.inner.used.load(Ordering::Relaxed) > self.inner.cap.load(Ordering::Relaxed)
    }

    /// The line of the first overrun since the last reset, when Lua knew it.
    #[must_use]
    pub fn line(&self) -> Option<u32> {
        match self.inner.line.load(Ordering::Relaxed) {
            0 => None,
            line => Some(line),
        }
    }

    /// Spends one hook step. True when that passes the limit, and on every
    /// step after it until [`Budget::reset`]. `line` is asked only at the
    /// first overrun.
    pub fn step(&self, line: impl FnOnce() -> Option<usize>) -> bool {
        let used = self
            .inner
            .used
            .load(Ordering::Relaxed)
            .saturating_add(u64::from(INSTRUCTION_STEP));
        self.inner.used.store(used, Ordering::Relaxed);
        let over = used > self.inner.cap.load(Ordering::Relaxed);
        if over && self.inner.line.load(Ordering::Relaxed) == 0 {
            let line = line().and_then(|l| u32::try_from(l).ok()).unwrap_or(0);
            self.inner.line.store(line, Ordering::Relaxed);
        }
        over
    }
}

/// The errors a state's [`Limiter`] raises and reports: each state has its
/// own texts (`hook/limits.rs`, `check/budget.rs`).
#[derive(Debug, Clone, Copy)]
pub struct Raise {
    /// Raised when the budget (its limit given) is spent.
    pub limit: fn(u64) -> mlua::Error,
    /// Raised when the state is stopping.
    pub stop: fn() -> mlua::Error,
    /// The message of a script top level that ran past the limit.
    pub top_level: fn(u64) -> String,
}

/// The text `setmetatable` raises for a metatable with a `__gc` field
/// (bn-240q): a finalizer runs with the instruction hook off, so nothing
/// could end one that loops.
pub const GC_REFUSED: &str = "setmetatable: a metatable with a __gc field is refused: a finalizer runs with the instruction limit off, so teapot could not stop one that loops; release what you hold explicitly instead";

/// The text `setmetatable` raises for a metatable with a `__close` field
/// (bn-240q; see the module doc: the check is not complete, the watchdog
/// covers the rest).
pub const CLOSE_REFUSED: &str = "setmetatable: a metatable with a __close field is refused: a __close handler can run with the instruction limit off, so teapot could not stop one that loops; close what you hold explicitly instead";

/// The ids [`Gauge`] gives the calls, resumes and top levels of every state
/// of the process (0 is "idle").
static NEXT_RUN: AtomicU64 = AtomicU64::new(1);

/// What a watchdog reads of one state's limiter, from any thread (see "What
/// the watchdog reads" in the module doc).
///
/// Cheap to clone: every field is shared.
#[derive(Debug, Clone)]
pub struct Gauge {
    /// The id of the call, resume or top level running; 0 when idle.
    running: Arc<AtomicU64>,
    budget: Budget,
    stopping: Arc<AtomicBool>,
    /// The running job was halted (bn-pba0): the hook trips as on a stop.
    halt: Arc<AtomicBool>,
    /// The script running, when the host knows it (a job's, a top level's).
    label: Arc<Mutex<Option<String>>>,
}

impl Gauge {
    /// A gauge over `budget` and the state's `stopping` flag, idle, not
    /// halted.
    #[must_use]
    pub fn new(budget: Budget, stopping: Arc<AtomicBool>) -> Self {
        Self {
            running: Arc::new(AtomicU64::new(0)),
            budget,
            stopping,
            halt: Arc::new(AtomicBool::new(false)),
            label: Arc::default(),
        }
    }

    /// The id of the call, resume or top level running now; `None` when the
    /// state is between two of them. Two runs never share an id.
    #[must_use]
    pub fn running(&self) -> Option<u64> {
        match self.running.load(Ordering::Acquire) {
            0 => None,
            id => Some(id),
        }
    }

    /// True when the limiter raises at every instruction now: the budget is
    /// spent, the state is stopping, or the running job is halted.
    #[must_use]
    pub fn tripped(&self) -> bool {
        self.stopping.load(Ordering::Relaxed)
            || self.halt.load(Ordering::Relaxed)
            || self.budget.exceeded()
    }

    /// The flag that halts the running job (the check state's per-job stop,
    /// bn-pba0). The host sets it only while the job to halt runs, and
    /// clears it after each resume.
    #[must_use]
    pub const fn halt_flag(&self) -> &Arc<AtomicBool> {
        &self.halt
    }

    /// The script the host said is running (`None` when it did not say).
    #[must_use]
    pub fn label(&self) -> Option<String> {
        self.label
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Names the script running from now on (`None`: none).
    pub fn set_label(&self, script: Option<&str>) {
        *self.label.lock().unwrap_or_else(PoisonError::into_inner) = script.map(str::to_owned);
    }

    /// A new run begins (the limiter's `fresh`; the check state also
    /// around a job's compile, which no hook reaches).
    pub fn begin(&self) {
        let id = NEXT_RUN.fetch_add(1, Ordering::Relaxed);
        self.running.store(id, Ordering::Release);
    }

    /// The state is idle (between two calls, resumes or messages).
    pub fn end(&self) {
        self.running.store(0, Ordering::Release);
    }
}

/// The instruction hook of one state: the budget, the stop flag, and the
/// every-instruction mode after a hit (see the module doc).
///
/// Lives on the state's thread with the state; clones share everything.
#[derive(Debug, Clone)]
pub struct Limiter {
    /// The budget, the stop and halt flags, and what the watchdog reads.
    gauge: Gauge,
    /// True while some thread's hook may be in the every-instruction mode.
    tight: Arc<AtomicBool>,
    /// True when the last hit asked to yield (see [`Limiter::fire`]).
    yield_asked: Arc<AtomicBool>,
    /// Set for good once a hit has asked to yield: a coroutine may be
    /// suspended in the every-instruction mode, and is put back on the
    /// normal step when it next runs.
    yielded: Arc<AtomicBool>,
    raise: Raise,
}

/// The `setmetatable` that refuses `__gc` and `__close` (bn-240q).
const SETMETATABLE: &str = r#"
local setmetatable, rawget, type, error, gc, close = ...
return function(t, mt)
  if type(mt) == "table" then
    if rawget(mt, "__gc") ~= nil then error(gc, 2) end
    if rawget(mt, "__close") ~= nil then error(close, 2) end
  end
  return setmetatable(t, mt)
end
"#;

/// The `xpcall` that skips the script's message handler once the limit is
/// hit or the state is stopping (the handler would run with hooks off).
const XPCALL: &str = r#"
local xpcall, tripped, type = ...
return function(f, handler, ...)
  if type(handler) ~= "function" then return xpcall(f, handler, ...) end
  return xpcall(f, function(e)
    if tripped() then return e end
    return handler(e)
  end, ...)
end
"#;

impl Limiter {
    /// Installs the instruction hook as the global hook of `lua` (every
    /// coroutine made after this call inherits it, so call it before any
    /// script runs) and replaces the global `xpcall` (see the module doc).
    ///
    /// # Errors
    ///
    /// mlua's error if the hook or the wrapper cannot be set.
    pub fn install(
        lua: &Lua,
        budget: Budget,
        stopping: Arc<AtomicBool>,
        raise: Raise,
    ) -> mlua::Result<Self> {
        Self::install_gauged(lua, Gauge::new(budget, stopping), raise)
    }

    /// [`Limiter::install`] with a [`Gauge`] the host made (and keeps a
    /// clone of, for a watchdog or a halt). Also replaces the global
    /// `setmetatable` with one that refuses `__gc` and `__close`
    /// ([`GC_REFUSED`], [`CLOSE_REFUSED`]; bn-240q).
    ///
    /// # Errors
    ///
    /// mlua's error if the hook or a wrapper cannot be set.
    pub fn install_gauged(lua: &Lua, gauge: Gauge, raise: Raise) -> mlua::Result<Self> {
        let limiter = Self {
            gauge,
            tight: Arc::new(AtomicBool::new(false)),
            yield_asked: Arc::new(AtomicBool::new(false)),
            yielded: Arc::new(AtomicBool::new(false)),
            raise,
        };
        limiter.arm(lua, INSTRUCTION_STEP)?;
        let watch = limiter.clone();
        let tripped = lua.create_function(move |_, ()| Ok(watch.tripped()))?;
        let globals = lua.globals();
        let original: Function = globals.get("xpcall")?;
        let wrapped: Function = lua.load(XPCALL).set_name("=xpcall").call((
            original,
            tripped,
            globals.get::<Function>("type")?,
        ))?;
        globals.set("xpcall", wrapped)?;
        let guarded: Function = lua.load(SETMETATABLE).set_name("=setmetatable").call((
            globals.get::<Function>("setmetatable")?,
            globals.get::<Function>("rawget")?,
            globals.get::<Function>("type")?,
            globals.get::<Function>("error")?,
            GC_REFUSED,
            CLOSE_REFUSED,
        ))?;
        globals.set("setmetatable", guarded)?;
        Ok(limiter)
    }

    /// The budget this hook spends.
    #[must_use]
    pub const fn budget(&self) -> &Budget {
        &self.gauge.budget
    }

    /// What a watchdog reads of this state (bn-240q).
    #[must_use]
    pub const fn gauge(&self) -> &Gauge {
        &self.gauge
    }

    /// True once the state is stopping.
    #[must_use]
    pub fn stopping(&self) -> bool {
        self.gauge.stopping.load(Ordering::Relaxed)
    }

    /// True when the hook raises at every instruction now: the budget is
    /// spent, the state is stopping, or the running job is halted.
    #[must_use]
    pub fn tripped(&self) -> bool {
        self.gauge.tripped()
    }

    /// Before a call, resume or top level: the normal step back (if a hit
    /// left the every-instruction mode on) and a new budget.
    pub fn fresh(&self, lua: &Lua) {
        self.settle(lua);
        self.gauge.budget.reset();
        self.gauge.begin();
    }

    /// After a call, resume or top level: the normal step back for the
    /// state's main thread and for coroutines made from now on (a no-op
    /// unless the limit was hit), and the gauge idle. Call it from the
    /// host, never from Lua.
    pub fn settle(&self, lua: &Lua) {
        self.gauge.end();
        self.yield_asked.store(false, Ordering::Relaxed);
        if self.tight.swap(false, Ordering::Relaxed)
            && let Err(e) = self.arm(lua, INSTRUCTION_STEP)
        {
            tracing::warn!(error = %e, "cannot restore the instruction hook's step");
        }
    }

    /// The hook: when stopping or out of budget, switch the running thread
    /// to the every-instruction mode, then yield and raise in turn.
    ///
    /// The yield (`VmState::Yield`) suspends a coroutine at once, past every
    /// `pcall`, `xpcall` handler and `__close` in it. That matters because a
    /// coroutine recovers from errors at `lua_resume`'s level: its Lua call
    /// depth is not bounded by the C stack, and unwinding a deep one level
    /// by level costs time quadratic in the depth (`findpcall` per level;
    /// a 1 s spin of `g() pcall(g) g()` took 26 s to unwind). A suspended
    /// job is dropped by the check host. A script's own coroutine yields to
    /// the script that resumed it, which runs under the same spent budget:
    /// within one step its own hook fires, and it is suspended or raises in
    /// turn. Where a thread cannot yield (the main thread; inside a native
    /// call such as `table.sort`'s comparator) mlua ignores the yield, and
    /// the next instruction raises, which leaves the native call.
    fn fire(&self, lua: &Lua, debug: &Debug) -> mlua::Result<VmState> {
        // bn-pba0: a halted job ends as a stopping state does.
        let stopping = self.stopping() || self.gauge.halt.load(Ordering::Relaxed);
        if !stopping && !self.gauge.budget.step(|| debug.current_line()) {
            // A coroutine suspended by a hit is resumed in the
            // every-instruction mode; this puts it back on the normal step
            // (one step counted for one instruction, once). After the first
            // yield only: one more `set_global_hook` per step.
            if self.yielded.load(Ordering::Relaxed)
                && let Err(e) = self.arm(lua, INSTRUCTION_STEP)
            {
                tracing::warn!(error = %e, "cannot restore the instruction hook's step");
            }
            return Ok(VmState::Continue);
        }
        self.tighten(lua);
        if !self.yield_asked.swap(true, Ordering::Relaxed) {
            self.yielded.store(true, Ordering::Relaxed);
            return Ok(VmState::Yield);
        }
        self.yield_asked.store(false, Ordering::Relaxed);
        Err(if stopping {
            (self.raise.stop)()
        } else {
            (self.raise.limit)(self.gauge.budget.limit())
        })
    }

    /// Every instruction of the running thread fires the hook from now on.
    /// Set at each hit, not once: the thread running may be another
    /// coroutine than at the first hit.
    fn tighten(&self, lua: &Lua) {
        self.tight.store(true, Ordering::Relaxed);
        if let Err(e) = self.arm(lua, 1) {
            tracing::warn!(error = %e, "cannot tighten the instruction hook");
        }
    }

    /// Sets the global hook with `step`. From inside the hook this applies
    /// to the running thread; from outside, to the main thread. Both apply
    /// to coroutines made later.
    fn arm(&self, lua: &Lua, step: u32) -> mlua::Result<()> {
        let hook = self.clone();
        lua.set_global_hook(
            HookTriggers::new().every_nth_instruction(step),
            move |lua, debug| hook.fire(lua, debug),
        )
    }
}

/// What the loader (bn-3vtc) needs around each script's top level: a fresh
/// budget before, and the limit error after when the top level ran past it
/// (also when it caught the error and returned).
pub trait TopLevel {
    /// Before a top level runs.
    fn begin(&self, lua: &Lua);
    /// After the top level of `script` ran: its instruction-limit error,
    /// if it ran past the budget.
    fn overran(&self, lua: &Lua, script: &str) -> Option<ScriptError>;
    /// Names the script whose top level runs next (`None` after it), for
    /// the watchdog (bn-240q). Does nothing by default.
    fn running(&self, _script: Option<&str>) {}
}

/// A bare closure: called before each top level, never reports an overrun
/// (tests of states without a limiter).
impl<F: Fn()> TopLevel for F {
    fn begin(&self, _: &Lua) {
        self();
    }

    fn overran(&self, _: &Lua, _: &str) -> Option<ScriptError> {
        None
    }
}

impl TopLevel for Limiter {
    fn begin(&self, lua: &Lua) {
        self.fresh(lua);
    }

    fn overran(&self, lua: &Lua, script: &str) -> Option<ScriptError> {
        self.settle(lua);
        let budget = self.budget();
        if !budget.exceeded() {
            return None;
        }
        let error = ScriptError::new(
            script,
            ErrorKind::InstructionLimit,
            (self.raise.top_level)(budget.limit()),
        );
        Some(match budget.line() {
            Some(line) => error.at_line(line),
            None => error,
        })
    }

    fn running(&self, script: Option<&str>) {
        self.gauge.set_label(script);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_deadline_is_above_the_minimum() {
        assert!(Limits::default().hook_deadline >= MIN_HOOK_DEADLINE);
    }

    #[test]
    fn the_budget_runs_out_after_limit_over_step_hooks_and_resets() {
        let b = Budget::new(u64::from(INSTRUCTION_STEP) * 3);
        assert!(!b.step(|| Some(1)) && !b.step(|| Some(1)) && !b.step(|| Some(1)));
        assert!(!b.exceeded());
        assert!(b.step(|| Some(7)));
        assert!(b.exceeded());
        assert!(b.step(|| Some(9)), "stays spent");
        assert_eq!(b.line(), Some(7), "first overrun line");
        b.reset();
        assert!(!b.exceeded());
        assert_eq!(b.line(), None);
        assert!(!b.step(|| None));
    }

    #[test]
    fn an_unlimited_budget_never_runs_out() {
        let b = Budget::new(u64::MAX);
        for _ in 0..1000 {
            assert!(!b.step(|| None));
        }
    }

    #[derive(Debug, thiserror::Error)]
    #[error("limit {0}")]
    struct Hit(u64);

    #[derive(Debug, thiserror::Error)]
    #[error("stop")]
    struct Stop;

    const RAISE: Raise = Raise {
        limit: |limit| mlua::Error::external(Hit(limit)),
        stop: || mlua::Error::external(Stop),
        top_level: |limit| format!("top level over {limit}"),
    };

    fn limited(limit: u64) -> (Lua, Limiter, Arc<AtomicBool>) {
        let lua = Lua::new();
        let stopping = Arc::new(AtomicBool::new(false));
        let limiter = Limiter::install(&lua, Budget::new(limit), Arc::clone(&stopping), RAISE)
            .expect("install");
        (lua, limiter, stopping)
    }

    /// Runs `chunk` on the main thread as a host call would.
    fn run(lua: &Lua, limiter: &Limiter, chunk: &str) -> mlua::Result<mlua::Value> {
        limiter.fresh(lua);
        let r = lua.load(chunk).set_name("=s").eval::<mlua::Value>();
        limiter.settle(lua);
        r
    }

    fn is_hit(e: &mlua::Error) -> bool {
        e.downcast_ref::<Hit>().is_some()
    }

    /// The scripts the limit must end even though they catch its error.
    const SWALLOWERS: &[&str] = &[
        "while true do pcall(function() while true do end end) end",
        // The bone's recursion variant in a loop (alone it ends by itself at
        // Lua's C-stack limit, about 200 levels down).
        "while true do local function g() pcall(g) end g() end",
        // Exponential without the fix: each level catches once, then recurses.
        "local function g() pcall(g) g() end g()",
        "while true do xpcall(function() while true do end end, function(e) while true do end end) end",
        "while true do xpcall(function() while true do end end, function(e) return e end) end",
        "while true do pcall(coroutine.wrap(function() while true do end end)) end",
        "local co = coroutine.wrap(function() while true do pcall(function() while true do end end) end end) co()",
        // A `__close` that runs after the error and does work (one that
        // loops is covered by the engine's watchdog only: see the module
        // doc). Set after `setmetatable`, which refuses it in the table.
        "while true do pcall(function() local mt = {} local o = setmetatable({}, mt) mt.__close = function() for i = 1, 10 do end end local x <close> = o while true do end end) end",
        "while true do pcall(string.gsub, ('x'):rep(100), '.', function() while true do end end) end",
        "while true do pcall(table.sort, { 3, 1, 2, 5, 4 }, function() while true do pcall(function() while true do end end) end end) end",
        "coroutine.wrap(function() local function g() pcall(g) g() end g() end)()",
    ];

    #[test]
    fn a_script_cannot_swallow_the_limit_and_the_next_call_works() {
        let (lua, limiter, _) = limited(100_000);
        for chunk in SWALLOWERS {
            // Ended: with the error, or (a coroutine of the script's was
            // suspended) returned into the host with the budget spent.
            let r = run(&lua, &limiter, chunk);
            assert!(limiter.budget().exceeded(), "{chunk}: {r:?}");
            // Normal step and a fresh budget for the next call.
            let next = run(
                &lua,
                &limiter,
                "local n = 0 for i = 1, 50000 do n = n + 1 end return n",
            );
            assert_eq!(
                next.expect("next call"),
                mlua::Value::Integer(50_000),
                "{chunk}"
            );
        }
    }

    #[test]
    fn the_plain_recursion_variant_ends() {
        let (lua, limiter, _) = limited(1);
        let r = run(
            &lua,
            &limiter,
            "local function g() pcall(g) end g() return 1",
        );
        assert_eq!(
            r.expect("ends at the C-stack limit"),
            mlua::Value::Integer(1)
        );
        // It runs fewer instructions than one hook step; looped, it is in
        // SWALLOWERS and the limit ends it.
    }

    #[test]
    fn the_limit_error_reaches_the_host_through_pcall() {
        let (lua, limiter, _) = limited(100_000);
        let e = run(&lua, &limiter, SWALLOWERS[0]).expect_err("ended");
        assert!(is_hit(&e), "{e}");
    }

    #[test]
    fn the_every_instruction_mode_is_off_after_settle() {
        // A budget of 50 steps: after a hit and settle, a call of 40,000
        // instructions (40 steps) passes. Were the hook still firing on
        // every instruction, each would count as a step and it would fail.
        let (lua, limiter, _) = limited(50 * u64::from(INSTRUCTION_STEP));
        assert!(run(&lua, &limiter, SWALLOWERS[0]).is_err());
        for _ in 0..3 {
            let r = run(&lua, &limiter, "for i = 1, 10000 do end return 1");
            assert_eq!(r.expect("passes"), mlua::Value::Integer(1));
        }
        // Coroutines made after the hit get the normal step too.
        let r = run(
            &lua,
            &limiter,
            "return coroutine.wrap(function() for i = 1, 10000 do end return 2 end)()",
        );
        assert_eq!(r.expect("passes"), mlua::Value::Integer(2));
    }

    #[test]
    fn a_coroutine_suspended_by_a_hit_runs_on_the_normal_step_later() {
        let (lua, limiter, _) = limited(50 * u64::from(INSTRUCTION_STEP));
        let make = "CO = coroutine.create(function()\n  while not GO do end\n  for i = 1, 10000 do end\n  return 'done'\nend)\nreturn coroutine.resume(CO)";
        let _ = run(&lua, &limiter, make);
        assert!(limiter.budget().exceeded(), "the spin hit the limit");
        let r = run(&lua, &limiter, "return coroutine.status(CO)");
        assert_eq!(
            r.expect("status"),
            mlua::Value::String(lua.create_string("suspended").expect("s"))
        );
        // 40,000 instructions under a 50-step budget: passes only if the
        // coroutine is back on the normal step.
        let r = run(
            &lua,
            &limiter,
            "GO = true\nlocal ok, v = coroutine.resume(CO)\nreturn v",
        );
        assert_eq!(
            r.expect("resumed"),
            mlua::Value::String(lua.create_string("done").expect("s"))
        );
        assert!(!limiter.budget().exceeded());
    }

    #[test]
    fn stop_cannot_be_swallowed() {
        let (lua, limiter, stopping) = limited(u64::MAX);
        stopping.store(true, Ordering::Relaxed);
        for chunk in SWALLOWERS {
            match run(&lua, &limiter, chunk) {
                Err(e) => assert!(e.downcast_ref::<Stop>().is_some(), "{chunk}: {e}"),
                Ok(v) => assert!(chunk.contains("coroutine"), "{chunk}: {v:?}"),
            }
        }
    }

    #[test]
    fn a_coroutine_made_by_the_script_is_budgeted() {
        let (lua, limiter, _) = limited(100_000);
        let r = run(
            &lua,
            &limiter,
            "return coroutine.wrap(function() while true do end end)()",
        );
        // Suspended by the hook (not unwound): the host sees the budget spent.
        assert!(limiter.budget().exceeded(), "{r:?}");
    }

    #[test]
    fn xpcall_still_works() {
        let (lua, limiter, _) = limited(u64::MAX);
        let r = run(
            &lua,
            &limiter,
            "local ok, v = xpcall(function(a) error({a}) end, function(e) return e[1] * 2 end, 21) return v",
        );
        assert_eq!(r.expect("ran"), mlua::Value::Integer(42));
        let r = run(
            &lua,
            &limiter,
            "return select('#', xpcall(function(...) return ... end, print, 1, 2, 3))",
        );
        assert_eq!(r.expect("ran"), mlua::Value::Integer(4));
        let e = run(&lua, &limiter, "return xpcall(print)").expect_err("no handler");
        assert!(e.to_string().contains("bad argument #2 to 'xpcall'"), "{e}");
    }

    #[test]
    fn a_top_level_that_catches_the_limit_still_overran() {
        let (lua, limiter, _) = limited(100_000);
        limiter.begin(&lua);
        let r = lua
            .load("return pcall(function() while true do end end)")
            .exec();
        assert!(r.is_ok(), "the catch returned into the host: {r:?}");
        let e = limiter.overran(&lua, "sly").expect("overran");
        assert_eq!(
            (e.script.as_str(), e.kind),
            ("sly", ErrorKind::InstructionLimit)
        );
        assert_eq!(e.message, "top level over 100000");
        limiter.begin(&lua);
        assert!(limiter.overran(&lua, "fine").is_none());
    }

    // ---- bn-240q ----------------------------------------------------------

    fn refused(lua: &Lua, limiter: &Limiter, chunk: &str) -> String {
        run(lua, limiter, chunk).expect_err(chunk).to_string()
    }

    #[test]
    fn setmetatable_refuses_gc_and_a_finalizer_loop_cannot_be_installed() {
        let (lua, limiter, _) = limited(u64::MAX);
        for chunk in [
            "local _ = setmetatable({}, { __gc = function() while true do end end })",
            // Any value counts: Lua marks the object when the field is there.
            "local _ = setmetatable({}, { __gc = false })",
            "local mt = {} rawset(mt, '__gc', true) local _ = setmetatable({}, mt)",
        ] {
            let e = refused(&lua, &limiter, chunk);
            assert!(e.contains(GC_REFUSED), "{chunk}: {e}");
            assert!(e.contains("s:1:"), "the script's line: {e}");
        }
        // Added after `setmetatable`, a `__gc` is never called (Lua 5.4
        // marks for finalization at `setmetatable` only): the loop below
        // would hang the collection otherwise.
        let r = run(
            &lua,
            &limiter,
            "local mt = {} local o = setmetatable({}, mt)\n\
             mt.__gc = function() while true do end end\n\
             o = nil collectgarbage() collectgarbage() return 'collected'",
        );
        assert_eq!(
            r.expect("no finalizer ran"),
            mlua::Value::String(lua.create_string("collected").expect("s"))
        );
        // A plain metatable still works, and `setmetatable` returns its table.
        let r = run(
            &lua,
            &limiter,
            "local o = setmetatable({}, { __index = { x = 7 } }) return o.x",
        );
        assert_eq!(r.expect("works"), mlua::Value::Integer(7));
        assert_eq!(
            run(
                &lua,
                &limiter,
                "local t = {} return setmetatable(t, nil) == t"
            )
            .expect("works"),
            mlua::Value::Boolean(true)
        );
    }

    #[test]
    fn setmetatable_refuses_close_but_a_late_close_is_left_to_the_watchdog() {
        let (lua, limiter, _) = limited(u64::MAX);
        let e = refused(
            &lua,
            &limiter,
            "local x <close> = setmetatable({}, { __close = function() end })",
        );
        assert!(e.contains(CLOSE_REFUSED), "{e}");
        // The bypasses the module doc names: not refused (the engine's
        // watchdog covers one that loops). This test pins that statement.
        for chunk in [
            "local mt = {} local o = setmetatable({}, mt) mt.__close = function() N = (N or 0) + 1 end do local x <close> = o end return N",
            "local mt = {} local o = setmetatable({}, mt) mt.__close = function() N = (N or 0) + 1 end for _ in function() return nil end, nil, nil, o do end return N",
        ] {
            lua.globals().set("N", mlua::Value::Nil).expect("reset");
            let r = run(&lua, &limiter, chunk);
            assert_eq!(r.expect(chunk), mlua::Value::Integer(1), "{chunk}");
        }
    }

    #[test]
    fn the_debug_library_is_absent_so_the_hook_cannot_be_removed() {
        let (lua, limiter, _) = limited(100_000);
        limiter.fresh(&lua);
        let v: (String, String, bool) = lua
            .load("return type(debug), type(package.loaded.debug), (pcall(require, 'debug'))")
            .eval()
            .expect("ran");
        limiter.settle(&lua);
        assert_eq!(v, ("nil".to_owned(), "nil".to_owned(), false));
    }

    #[test]
    fn a_halt_ends_a_spinning_call_within_one_step() {
        let (lua, limiter, _) = limited(u64::MAX);
        let halt = Arc::clone(limiter.gauge().halt_flag());
        let trip = lua
            .create_function(move |_, ()| {
                halt.store(true, Ordering::Relaxed);
                Ok(())
            })
            .expect("fn");
        lua.globals().set("trip", trip).expect("set");
        // Each loop turn is a few instructions: after the halt, at most one
        // hook step (1,000 instructions) runs before the stop error.
        let e = run(
            &lua,
            &limiter,
            "N = 0 trip() while true do pcall(function() while true do N = N + 1 end end) end",
        )
        .expect_err("halted");
        assert!(e.downcast_ref::<Stop>().is_some(), "{e}");
        let n: u64 = lua.globals().get("N").expect("N");
        assert!(n <= u64::from(INSTRUCTION_STEP), "{n} turns after the halt");
        assert!(limiter.tripped());
        limiter.gauge().halt_flag().store(false, Ordering::Relaxed);
        let r = run(&lua, &limiter, "return 1");
        assert_eq!(r.expect("next call"), mlua::Value::Integer(1));
    }

    #[test]
    fn the_gauge_shows_each_run_and_idle_between() {
        let (lua, limiter, _) = limited(u64::MAX);
        let gauge = limiter.gauge().clone();
        assert_eq!(gauge.running(), None);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (g, s) = (gauge.clone(), Arc::clone(&seen));
        let look = lua
            .create_function(move |_, ()| {
                s.lock().expect("lock").push(g.running());
                Ok(())
            })
            .expect("fn");
        lua.globals().set("look", look).expect("set");
        run(&lua, &limiter, "look()").expect("ran");
        run(&lua, &limiter, "look()").expect("ran");
        let seen = seen.lock().expect("lock").clone();
        assert!(seen.iter().all(Option::is_some), "{seen:?}");
        assert_ne!(seen[0], seen[1], "each run has its own id");
        assert_eq!(gauge.running(), None, "idle after settle");
        assert!(!gauge.tripped());
        limiter.running(Some("orders"));
        assert_eq!(gauge.label().as_deref(), Some("orders"));
        limiter.running(None);
        assert_eq!(gauge.label(), None);
    }
}
