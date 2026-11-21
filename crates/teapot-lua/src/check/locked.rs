//! The state of one `lua eval` on a locked engine (`--allow-eval`; plan 13;
//! bn-2mrh, from bn-21o9).
//!
//! A [`crate::ops::JobKind::LockedEval`] job does not run in the check
//! state. The scheduler builds a fresh `mlua::Lua` for that one job
//! ([`state`]), on the check thread, runs the job's coroutine in it, and
//! drops it when the job ends. So the chunk shares no global, registry,
//! metatable (the strings' one included), upvalue or `package.loaded` with
//! the state the loaded scripts run in, nor with the next eval: whatever it
//! changes goes away with it.
//!
//! Why a fresh state per eval and not one kept for evals and reset between
//! them: resetting a Lua state is not a thing Lua offers (the registry,
//! the string metatable and every library table would have to be rebuilt
//! by hand, and anything missed would leak from one eval to the next),
//! while building one costs well under a millisecond: the base, coroutine,
//! table, string, utf8 and math libraries and the reading part of `t`.
//!
//! What the state has:
//!
//! - Lua's base library without `dofile` and `loadfile`; `coroutine`,
//!   `table`, `string`, `utf8`, `math`. No `io`, `os`, `debug` or `package`
//!   (never opened, so no `require` of a module, no C loader).
//! - `load` compiles text only (a binary chunk is refused, as Lua's own mode
//!   `"t"` refuses it), in this state's globals unless given another table.
//! - `require("teapot")` gives `t`, which is [`crate::api::read_only_module`]
//!   (reads of flows and scope, `t.util`); any other name raises.
//! - `getmetatable` gives only a metatable the chunk set itself with
//!   `setmetatable`: not the strings' one, not those of `t`'s values. (They
//!   are this state's own, so nothing outside the eval could be reached
//!   through them; hiding them keeps the chunk from breaking the `t` it
//!   reads with, and keeps the routes bn-21o9 tested closed as before.)
//!
//! The limits are the check state's: the same per-resume instruction
//! budget, stop and halt flags (one [`Gauge`], so the engine's watchdog
//! and stuck bound, `CheckHost::stop`, `cancel` and the stop path reach a
//! locked eval as any job), the `__gc`/`__close` refusal and the `xpcall`
//! wrapper of [`crate::limits::Limiter`], and a memory limit of
//! [`Limits::memory`] of its own.
//!
//! Owner: bn-2mrh.

use mlua::{Function, Lua, LuaOptions, StdLib};

use crate::limits::{Gauge, Limiter, Limits};

/// The libraries opened (the base library always is).
fn libs() -> StdLib {
    StdLib::COROUTINE | StdLib::TABLE | StdLib::STRING | StdLib::UTF8 | StdLib::MATH
}

/// The text `require` of any other name than `teapot` raises.
pub const NO_REQUIRE: &str =
    "lua eval on a locked engine (--allow-eval) has no require but require('teapot')";

/// Sets the globals that differ from a plain state (module doc). Runs after
/// the limiter, so the `setmetatable` it wraps is the one that refuses
/// `__gc` and `__close`.
const GLOBALS: &str = r"
local t, no_require = ...
local G = _G
local load, getmetatable, setmetatable, error, type, select =
  load, getmetatable, setmetatable, error, type, select
G.dofile, G.loadfile = nil, nil
local mine = setmetatable({}, { __mode = 'k' })
G.setmetatable = function(x, m)
  local r = setmetatable(x, m)
  if type(m) == 'table' then mine[m] = true end
  return r
end
G.getmetatable = function(v)
  local m = getmetatable(v)
  if m ~= nil and mine[m] then return m end
  return nil
end
G.load = function(chunk, name, mode, ...)
  if select('#', ...) > 0 then return load(chunk, name, 't', ...) end
  return load(chunk, name, 't')
end
G.require = function(name)
  if name == 'teapot' then return t end
  error(no_require, 2)
end
";

/// A locked eval's own state and the instruction hook installed in it.
#[derive(Clone)]
pub(super) struct Own {
    /// The state; dropped with the job.
    pub(super) lua: Lua,
    /// Its limiter, over the check state's gauge.
    pub(super) limiter: Limiter,
}

/// Builds the state of one locked eval (module doc). `main` is the check
/// state, read only for the engine's services (`t.scope`); `gauge` is the
/// check state's, so every limit and stop of the check state applies.
///
/// # Errors
///
/// A Lua error while building it (out of memory). The job then fails: a
/// locked eval never runs in a state without its limits.
pub(super) fn state(main: &Lua, limits: &Limits, gauge: Gauge) -> mlua::Result<Own> {
    let lua = Lua::new_with(libs(), LuaOptions::new())?;
    lua.set_memory_limit(limits.memory)?;
    if let Some(access) = crate::access::of(main) {
        crate::access::attach(&lua, access);
    }
    let limiter = super::budget::install_gauged(&lua, gauge)?;
    let t = crate::api::read_only_module(&lua)?;
    lua.load(GLOBALS)
        .set_name("=eval-state")
        .call::<()>((t, NO_REQUIRE))?;
    Ok(Own { lua, limiter })
}

/// The chunk of a locked eval as the function its coroutine runs: text
/// only, named `eval` so errors read `eval:3: ...`.
pub(super) fn compile(own: &Own, chunk: &str) -> mlua::Result<Function> {
    own.lua
        .load(chunk)
        .set_name(format!("={}", super::EVAL_NAME))
        .set_mode(mlua::chunk::ChunkMode::Text)
        .into_function()
}

#[cfg(test)]
mod tests;
