//! What each yielded operation does in the engine (plan 8.2).
//!
//! The runner (`super::runner`) hands each `teapot_lua::ops::OpRequest` to
//! [`run`], in a task of the job's own region; one match arm per variant,
//! each owned by the bone of its file:
//!
//! - `HttpSend`: `http.rs` (bn-33ca), through `ctx.replay` only, origin
//!   `script`. `HttpSendAll`: the same, many at once (bn-3adi).
//! - `Cmd`: `cmd.rs` (bn-125r), through the registry and its middleware as
//!   client `script:<name>` (`ClientKind::Lua`), no terminal.
//! - `FlowsList`, `FlowsGet`: `flows.rs` (bn-2ps4), store reads.
//! - `Sleep`: the scheduler's own fake op (bn-1qnr), on the runtime's clock
//!   (virtual under the lab).
//!
//! An arm runs inside the job's region: when the job is cancelled, its
//! awaits are cancelled (a cancelled `sleep` ends early) and whatever it
//! returns is dropped by the check thread. An arm that admits originated
//! work does it with `crate::stop::Work::in_job` and the job's id, so
//! `teapot stop` cuts it too.
//!
//! Owner: bn-1qnr (this file and the dispatch). The arms' files: their bones.

pub mod cmd;
pub mod flows;
pub mod http;
// bn-1vwh (M4, notes/m4-layout.md): `t.sessions.check`.
pub mod sessions;
// M5 (notes/m5-layout.md, bn-2qw2): the active check context (bn-2hj1, then
// bn-bgg0's `ctx:timing`) and `t.findings` (bn-3jf5).
pub mod check;
pub mod findings;

use asupersync::Cx;
use teapot_lua::ops::{JobId, OpError, OpRequest, OpResult, OpValue};

use crate::engine::EngineCtx;

/// The reason of an operation that ended because its job was cancelled.
pub const CANCELLED: &str = "cancelled";

/// Runs one operation of `job`. `engine` is `None` before the runner is
/// attached to an engine (and in tests that run the runner alone).
///
/// # Errors
///
/// The operation's [`OpError`]: refused, failed, cancelled with its job
/// ([`CANCELLED`]), or not available yet.
pub async fn run(cx: &Cx, engine: Option<&EngineCtx>, job: JobId, request: OpRequest) -> OpResult {
    tracing::trace!(%job, "check-state operation");
    let _ = engine;
    // bn-3v8u: a macro step's compute command sends nothing
    // (`crate::macros::run`).
    if matches!(
        request,
        OpRequest::HttpSend(_) | OpRequest::HttpSendAll(_) | OpRequest::Cmd { .. }
    ) && crate::macros::run::is_compute_job(job)
    {
        return Err(crate::macros::run::compute_send_refused(name(&request)));
    }
    // bn-200o: a fuzz payload command (`cmd:NAME`) only reads
    // (`crate::lua::payload`).
    if let Some(error) = crate::lua::payload::refusal(job, &request) {
        return Err(error);
    }
    // bn-34w5: an active check sends only through its `ctx` operations,
    // which the scan counts (`check::refusal`).
    if let Some(error) = engine.and_then(|engine| check::refusal(engine, job, &request)) {
        return Err(error);
    }
    match request {
        // bn-1qnr: the fake op of the scheduler's tests.
        OpRequest::Sleep(wait) => {
            asupersync::time::sleep(cx.now(), wait).await;
            if cx.is_cancel_requested() {
                Err(cancelled())
            } else {
                Ok(OpValue::Unit)
            }
        }
        // bn-33ca: `OpRequest::HttpSend` (`http.rs`).
        OpRequest::HttpSend(send) => match engine {
            Some(engine) => {
                // bn-17me: a refused send is recorded (`refusals.rs`).
                // bn-1vwh: through `ctx.sessions`, as a CLI send is.
                let result = http::send_with_sessions_recorded(
                    cx,
                    &engine.sessions,
                    &engine.clock,
                    job,
                    send,
                    engine.lua.refusals(),
                )
                .await;
                // As `requests send`: the flow id it returns can be read at
                // once (`t.flows.get`).
                engine.replay.committed().await;
                result
            }
            None => Err(no_engine("t.http.send")),
        },
        // bn-3adi: `OpRequest::HttpSendAll` (`http.rs`).
        OpRequest::HttpSendAll(batch) => match engine {
            Some(engine) => {
                let result = http::send_all_with_sessions_recorded(
                    cx,
                    &engine.sessions,
                    &engine.clock,
                    job,
                    batch,
                    engine.lua.refusals(),
                )
                .await;
                engine.replay.committed().await;
                result
            }
            None => Err(no_engine("t.http.send_all")),
        },
        // bn-125r: `OpRequest::Cmd` (`cmd.rs`).
        OpRequest::Cmd {
            name,
            args,
            script,
            depth,
        } => cmd::run(engine, name, args, script, depth).await,
        // bn-2ps4: `OpRequest::FlowsList`, `OpRequest::FlowsGet` (`flows.rs`).
        request @ (OpRequest::FlowsList { .. } | OpRequest::FlowsGet { .. }) => {
            flows::run(cx, engine, request).await
        }
        // M4 (notes/m4-layout.md): one arm per bone, under its own slot.
        // bn-1vwh: `t.sessions.list`, `get`, `check` (`sessions.rs`).
        // bn-k64x: with the job, so the check's probes carry it and the tag.
        OpRequest::Sessions(op) => sessions::run(engine, job, op).await,
        // M5 (notes/m5-layout.md): one arm per bone, under its own slot.
        // bn-2hj1: `OpRequest::Check(_)`: ctx:send, ctx:baseline, ctx:report (`check.rs`).
        OpRequest::Check(op) => match engine {
            Some(engine) => check::run(cx, engine, job, op).await,
            None => Err(no_engine("ctx:send")),
        },

        // bn-bgg0: `ctx:timing` (an arm of `check.rs`'s op, or its own variant there).

        // bn-3jf5: `OpRequest::Findings(_)`: t.findings.list, get (`findings.rs`).
        request @ OpRequest::Findings(_) => findings::run(cx, engine, request).await,
        other => Err(OpError {
            code: 1,
            reason: "not-available".to_owned(),
            message: format!("this operation is not available yet: {}", name(&other)),
            fix: None,
        }),
    }
}

/// bn-td0z: the `fix` a script's error table holds. A script reads it as a
/// string it may run, so a line whose arguments recording changed (one a
/// person typed a credential into) is not handed over: the table has no fix,
/// as the JSON envelope has none.
pub(super) fn fix_text(error: &teapot_api::registry::CommandError) -> Option<String> {
    error
        .fix_line()
        .and_then(|line| line.runnable().0)
        .map(|line| line.as_str().to_owned())
}

/// The error of an operation that needs the engine, run without one.
fn no_engine(api: &str) -> OpError {
    OpError {
        code: 1,
        reason: "not-available".to_owned(),
        message: format!("{api} needs a running engine"),
        fix: None,
    }
}

/// The error of an operation whose job was cancelled.
#[must_use]
pub fn cancelled() -> OpError {
    OpError {
        code: 1,
        reason: CANCELLED.to_owned(),
        message: "the job was cancelled".to_owned(),
        fix: None,
    }
}

const fn name(request: &OpRequest) -> &'static str {
    match request {
        OpRequest::HttpSend(_) => "t.http.send",
        OpRequest::HttpSendAll(_) => "t.http.send_all",
        OpRequest::Cmd { .. } => "t.cmd",
        OpRequest::FlowsList { .. } => "t.flows.list",
        OpRequest::FlowsGet { .. } => "t.flows.get",
        OpRequest::Sessions(_) => "t.sessions",
        OpRequest::Sleep(_) => "sleep",
        // M5 (notes/m5-layout.md): one arm per bone, under its own slot.
        // bn-2hj1: "ctx:send", "ctx:baseline", "ctx:report".
        OpRequest::Check(_) => "ctx",

        // bn-3jf5: "t.findings".
        OpRequest::Findings(_) => "t.findings",
        _ => "operation",
    }
}
