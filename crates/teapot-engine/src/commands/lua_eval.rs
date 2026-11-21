//! Handler of `lua eval` (bn-hnd4): a `teapot_lua::ops::JobKind::Eval` job
//! in the check state; the value is printed like a script command's result.
//!
//! The policy lock refuses it while locked (`LOCKED`, rule
//! `UnlessAllowEval`) and the audit middleware records it (mutating). The
//! job runs through [`crate::lua::commands::run_job`], the path `scripts run`
//! and script commands share: submit, wait, cancel when the caller goes.
//! On a locked engine (so started with `--allow-eval`) the chunk is a
//! `JobKind::LockedEval` job: it runs in a fresh Lua state built for it
//! alone, without `os`, `io`, `debug`, `package` and file loading, with
//! only the reading part of `t`, under the check state's limits; nothing
//! it does reaches the state the loaded scripts run in (plan 13; bn-21o9,
//! bn-2mrh; `teapot_lua::check`, "A locked eval runs in a state of its
//! own").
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
/// The same in a locked eval's own state, where `require('teapot')` gives
/// the reading `t` (bn-2mrh).
const PRELUDE: &str = "local t = require('teapot'); ";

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
        let chunk = format!("{PRELUDE}{code}");
        // The lock let it through only because of `--allow-eval`: the chunk
        // runs in a state of its own (bn-2mrh).
        let kind = if ctx.policy.is_locked() {
            JobKind::LockedEval { chunk }
        } else {
            JobKind::Eval { chunk }
        };
        let result = run_job(
            &ctx.lua,
            &cx,
            kind,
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
