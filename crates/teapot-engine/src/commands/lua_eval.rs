//! Handler of `lua eval` (bn-hnd4): a `teapot_lua::ops::JobKind::Eval` job
//! in the check state; the value is printed like a script command's result.
//!
//! The policy lock refuses it while locked (`LOCKED`, rule
//! `UnlessAllowEval`) and the audit middleware records it (mutating). The
//! job runs through [`crate::lua::commands::run_job`], the path `scripts run`
//! and script commands share: submit, wait, cancel when the caller goes.
//! On a locked engine (so started with `--allow-eval`) the chunk runs
//! without `os`, `io`, `debug` and file loading ([`LOCKED_PRELUDE`],
//! bn-21o9; plan 13).
//!
//! Owner: bn-hnd4. Types: `teapot_api::commands::lua_eval`.

use asupersync::Cx;
use sha2::{Digest as _, Sha256};
use teapot_api::commands::lua_eval::{EvalResult, LuaEval, LuaEvalArgs, MAX_CODE_BYTES};
use teapot_api::registry::{CommandError, Handler, Reply};
use teapot_lua::Digest;
use teapot_lua::check::EVAL_NAME;
use teapot_lua::ops::{Caller, JobKind};

use crate::engine::EngineCtx;
use crate::lua::commands::{job_error, run_job};

/// Binds `t` for the chunk, on the chunk's own first line so that line
/// numbers in errors are the user's.
const PRELUDE: &str = "local t = require('teapot'); ";

/// bn-21o9: the prelude on a locked engine started with `--allow-eval`
/// (plan 13: `lua eval` is kept "with Lua's `os`, `io`, `debug` and
/// native-library loading removed"). Before it, a chunk there kept `io` and
/// `os`, so `lua eval --yes` could write the approval store or `config.toml`
/// itself and undo the lock it was let through.
///
/// The chunk runs with its own `_ENV`, a deep copy of the globals (tables
/// only, recursively, each table once, so cycles such as `_G._G` are kept)
/// without `io`, `os`, `debug`, `package`, `dofile` and `loadfile`; `t` is
/// a deep copy of `require('teapot')` in the same way, so an assignment
/// such as `t.http.send = f` or `string.format = f` changes only the
/// chunk's copy and never what a loaded script calls. `require` gives only
/// that `t`; `load` compiles text only, in this environment unless given
/// another; `_G` is the copy; `getmetatable` hands out only a metatable the
/// chunk set itself (not the strings' one, whose `__index` is the shared
/// `string` table, nor the one shared by the scripts' flow lists). One
/// line, so line numbers in errors stay the user's.
const LOCKED_PRELUDE: &str = "local _ENV, t = (function(G, real) \
     local seen = {} \
     local function copy(x) if seen[x] then return seen[x] end local out = {} seen[x] = out \
     for k, v in G.next, x do if G.type(v) == 'table' then v = copy(v) end out[k] = v end return out end \
     local env, t = copy(G), copy(real) \
     env.io, env.os, env.debug, env.package, env.dofile, env.loadfile = nil, nil, nil, nil, nil, nil \
     local load, getmetatable, setmetatable, error, type = G.load, G.getmetatable, G.setmetatable, G.error, G.type \
     local mine = setmetatable({}, {__mode = 'k'}) \
     env.setmetatable = function(x, m) local r = setmetatable(x, m) if type(m) == 'table' then mine[m] = true end return r end \
     env.getmetatable = function(v) local m = getmetatable(v) if m ~= nil and mine[m] then return m end return nil end \
     env.load = function(chunk, name, mode, chunk_env) \
     if chunk_env == nil then chunk_env = env end return load(chunk, name, 't', chunk_env) end \
     env.require = function(name) if name == 'teapot' then return t end \
     error(\"lua eval on a locked engine (--allow-eval) has no require but require('teapot')\", 2) end \
     env._G = env \
     return env, t end)(_G, require('teapot')); ";

impl Handler<EngineCtx> for LuaEval {
    async fn run(ctx: &EngineCtx, args: LuaEvalArgs) -> Result<Reply<EvalResult>, CommandError> {
        let code = args.code.expose();
        if code.len() > MAX_CODE_BYTES {
            return Err(CommandError::usage(
                "code-too-large",
                format!(
                    "the code is longer than {MAX_CODE_BYTES} bytes; put it in a file and use `scripts run`"
                ),
            )
            .with_fix("teapot scripts run ./file.lua"));
        }
        if code.trim().is_empty() {
            return Err(CommandError::usage("no-code", "there is no code to run")
                .with_fix("teapot lua eval 'return 1 + 1' --yes"));
        }
        let cx = Cx::current().ok_or_else(|| {
            CommandError::system(
                "no-runtime",
                "the command runs outside the engine's runtime",
            )
        })?;
        let length = code.len() as u64;
        let digest = Digest(Sha256::digest(code.as_bytes()).into()).to_hex();
        // The lock let it through only because of `--allow-eval`.
        let prelude = if ctx.policy.is_locked() {
            LOCKED_PRELUDE
        } else {
            PRELUDE
        };
        let result = run_job(
            &ctx.lua,
            &cx,
            JobKind::Eval {
                chunk: format!("{prelude}{code}"),
            },
            Caller {
                script: Some(EVAL_NAME.to_owned()),
                depth: 0,
            },
        )
        .await
        .map_err(|e| job_error("lua eval", e))?;
        Ok(Reply::new(EvalResult {
            result,
            length,
            digest,
        })
        .next("teapot flows list --limit 20"))
    }
}
