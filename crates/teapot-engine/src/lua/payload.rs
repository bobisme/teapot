//! A fuzz payload source's command (`cmd:NAME`) runs as a pure producer of
//! data (bn-200o).
//!
//! `fuzz.start` runs the script command once, before the run, and takes
//! the list it returns as payload values. The fuzz job is the run's one
//! sender: it counts every request against `--max-requests` and the pass.
//! A request the command sent itself would leave outside that count, so
//! the command's job is marked ([`run`]) and every operation of it that
//! sends or changes something is refused before it runs ([`refusal`],
//! called by `super::ops::run`): `t.http.send`, `t.http.send_all`,
//! `t.sessions.check`, `t.cmd` of anything but a built-in read-only command
//! that sends nothing (so never another script command, whose job would
//! not be marked). The rule is the passive check's
//! (`teapot_lua::check::not_a_read`); the word is this context's own,
//! `not-in-payload` (bn-34w5, the lead's decision: each data or check
//! context has its word), and so are the message and fix. A refusal sends
//! nothing and costs no unit. Reads (`t.flows`, `t.sessions.list`) work.
//!
//! A macro step's compute command is the other data-only command context
//! (`crate::macros::run::is_compute_job`, `compute-cannot-send`); an active
//! check's run is refused the same way outside its `ctx` operations
//! (`super::ops::check::refusal`, `not-in-check`).
//!
//! Owner: bn-200o.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::json;
use teapot_api::registry::{CommandError, Envelope};
use teapot_lua::error::Reason;
use teapot_lua::ops::{JobId, OpError, OpRequest};

use crate::engine::EngineCtx;

/// The jobs running a payload command, with the commands their `t.cmd` may
/// call. Ids are unique in the process (`super::next_job_id`).
static PAYLOAD_JOBS: Mutex<BTreeMap<u64, Arc<[String]>>> = Mutex::new(BTreeMap::new());

/// Unmarks the job when the call ends (or its future is dropped).
struct Marked(JobId);

impl Drop for Marked {
    fn drop(&mut self) {
        PAYLOAD_JOBS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(self.0).0);
    }
}

/// Runs the script command `name` (no arguments) as a payload command: as
/// `super::Lua::run_command`, in a job that may only read (module docs).
///
/// # Errors
///
/// As `run_command`; a send or a change the command did not catch ends it
/// with `not-in-payload` ([`refusal`]).
pub async fn run(ctx: &EngineCtx, name: &str) -> Result<Envelope, CommandError> {
    let job = super::next_job_id();
    PAYLOAD_JOBS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(job.0, crate::checks::passive::read_only_commands(ctx));
    let _marked = Marked(job);
    ctx.lua.run_command_as(job, name, json!({})).await
}

/// The refusal of `request` when `job` runs a payload command and the
/// request is not a read; `None` otherwise.
#[must_use]
pub fn refusal(job: JobId, request: &OpRequest) -> Option<OpError> {
    let commands = PAYLOAD_JOBS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&job.0)
        .cloned()?;
    let api = teapot_lua::check::not_a_read(request, &commands)?;
    let api = match request {
        OpRequest::Cmd { name, .. } => format!("t.cmd(\"{name}\")"),
        _ => api.to_owned(),
    };
    Some(refused(&api))
}

/// The `not-in-payload` error of `api` in a payload command.
#[must_use]
pub fn refused(api: &str) -> OpError {
    Reason::NotInPayload.error(
        format!(
            "{api} is refused in a fuzz payload command (cmd:NAME): a payload command only computes and returns the payload values and never sends or changes anything; the fuzz job sends every request itself and counts it against --max-requests and the pass"
        ),
        Some(
            "return the values from the command and let the fuzz job send them; to send from a script, write an active check (t.check.active) and run it with teapot scan"
                .to_owned(),
        ),
    )
}

/// The failure of the payload source `cmd:name` as the fuzz command's
/// error with `reason`: the command's own message, reason (in the text)
/// and fix are kept.
#[must_use]
pub fn source_error(name: &str, reason: &'static str, error: &CommandError) -> CommandError {
    let out = CommandError::usage(
        reason,
        format!(
            "the payload source cmd:{name} failed: {} ({})",
            error.message(),
            error.reason()
        ),
    );
    match error.fix_line() {
        Some(fix) => out.with_fix(fix),
        None => out,
    }
}
