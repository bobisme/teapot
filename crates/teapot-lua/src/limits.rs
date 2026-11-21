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
//!   (`Lua::set_memory_limit`) bounds what they can build, and so their
//!   time.
//! - `__gc` finalizers run with hooks off (Lua 5.4 `GCTM`): neither the
//!   budget nor stop ends one that loops. Not covered.
//! - `__close` of a to-be-closed variable in the function the hook fired
//!   in runs with hooks off: mlua 0.12 raises a hook's error through
//!   `callback_error_ext`, whose `lua_settop` on the hook's frame closes
//!   those variables while still inside the hook (`allowhook` is 0). One
//!   that loops outlasts the budget and the stop. Not covered (it needs a
//!   change in mlua); `__close` in outer frames runs hooked, when `pcall`
//!   unwinds.
//!
//! Owner: bn-3pqx. bn-2zkj, bn-2zqg, bn-1qnr and bn-3tp9 read it; a new
//! limit is a field here and a key in the config section. The limiter:
//! bn-16am.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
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
    }

    /// True when more than the limit was spent since the last reset.
    #[must_use]
    pub fn exceeded(&self) -> bool {
        self.inner.used.load(Ordering::Relaxed) > self.inner.limit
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
        let over = used > self.inner.limit;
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

/// The instruction hook of one state: the budget, the stop flag, and the
/// every-instruction mode after a hit (see the module doc).
///
/// Lives on the state's thread with the state; clones share everything.
#[derive(Debug, Clone)]
pub struct Limiter {
    budget: Budget,
    stopping: Arc<AtomicBool>,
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
        let limiter = Self {
            budget,
            stopping,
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
        Ok(limiter)
    }

    /// The budget this hook spends.
    #[must_use]
    pub const fn budget(&self) -> &Budget {
        &self.budget
    }

    /// True once the state is stopping.
    #[must_use]
    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::Relaxed)
    }

    /// True when the hook raises at every instruction now: the budget is
    /// spent or the state is stopping.
    #[must_use]
    pub fn tripped(&self) -> bool {
        self.stopping() || self.budget.exceeded()
    }

    /// Before a call, resume or top level: the normal step back (if a hit
    /// left the every-instruction mode on) and a new budget.
    pub fn fresh(&self, lua: &Lua) {
        self.settle(lua);
        self.budget.reset();
    }

    /// After a call, resume or top level: the normal step back for the
    /// state's main thread and for coroutines made from now on. A no-op
    /// unless the limit was hit. Call it from the host, never from Lua.
    pub fn settle(&self, lua: &Lua) {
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
        let stopping = self.stopping();
        if !stopping && !self.budget.step(|| debug.current_line()) {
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
            (self.raise.limit)(self.budget.limit())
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
        if !self.budget.exceeded() {
            return None;
        }
        let error = ScriptError::new(
            script,
            ErrorKind::InstructionLimit,
            (self.raise.top_level)(self.budget.limit()),
        );
        Some(match self.budget.line() {
            Some(line) => error.at_line(line),
            None => error,
        })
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
        // loops is not covered: see the module doc).
        "while true do pcall(function() local x <close> = setmetatable({}, { __close = function() for i = 1, 10 do end end }) while true do end end) end",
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
}
