//! What crosses between the engine and the check thread (plan 5.4, 8;
//! spike 3).
//!
//! The engine starts a [`Job`] (a script command, `lua eval`, `scripts run`;
//! checks and leads in M5). The check thread runs it as a coroutine. A call
//! that waits (`t.http.send`, `t.cmd`, `t.flows.*`) is a Lua wrapper around
//! `coroutine.yield(op)`: the host gives the operation an [`OpId`], hands the
//! [`OpRequest`] to the engine's [`OpRunner`], and parks the coroutine. The
//! runner does the work on asupersync, in the job's own region, and calls
//! the [`CompletionFn`]; the host resumes the coroutine with the
//! [`OpResult`]. A completion for an op the host no longer knows (job
//! cancelled or stopped) is dropped.
//!
//! The check thread holds a sender to its own queue (for completions), so
//! closing the queue never ends it: it stops on an explicit stop message
//! (spike 3, found as a test hang; bn-1qnr).
//!
//! Owner: bn-3pqx (the types). bn-1qnr (scheduler, [`OpRunner`] contract,
//! cancel), bn-33ca ([`OpRequest::HttpSend`]), bn-3adi
//! ([`OpRequest::HttpSendAll`], [`OpValue::Batch`]), bn-125r ([`OpRequest::Cmd`]),
//! bn-2ps4 ([`OpRequest::FlowsList`], [`OpRequest::FlowsGet`]), bn-6keo,
//! bn-hnd4 and bn-3j1u ([`JobKind`]). Each fills its own variant's payload.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;
use teapot_core::flow::FlowId;

use crate::access::SessionInfo;
use crate::error::ScriptError;
use crate::handoff::{FlowSnapshot, OpId};

/// The id of one job in the check state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JobId(pub u64);

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Who started a job. `t.cmd` calls made by the job run as this caller's
/// script client (`script:<name>`), with the rules of a client with no
/// terminal (lead decision, bn-125r).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The script the job belongs to (`None` for `lua eval`).
    pub script: Option<String>,
    /// How deep in script-to-script calls this job is (limit 8, bn-125r).
    pub depth: u8,
}

impl Caller {
    /// The deepest a script command may run: a job a client started is
    /// depth 0, a script command it calls with `t.cmd` depth 1, and so on;
    /// a call that would run one at depth 9 is refused (`call-too-deep`), so
    /// a command that calls itself ends instead of filling the check state
    /// (bn-125r).
    pub const MAX_DEPTH: u8 = 8;
}

/// What a job runs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JobKind {
    /// A command a script registered with `t.command` (bn-6keo).
    Command {
        /// The registered name.
        name: String,
        /// The arguments, a JSON object checked against the command's spec.
        args: Value,
    },
    /// `teapot lua eval '<chunk>'` (bn-hnd4).
    Eval {
        /// The chunk's text.
        chunk: String,
    },
    /// `teapot lua eval` on a locked engine started with `--allow-eval`
    /// (bn-2mrh): the chunk runs in a fresh state of its own, built for it
    /// and dropped after it, with no OS library and only the reading part
    /// of `t` (`check::locked`). Same limits as any job.
    LockedEval {
        /// The chunk's text (compiled as text only).
        chunk: String,
    },
    /// `teapot scripts run FILE` (bn-3j1u).
    RunFile {
        /// The file; its stem names the script (chunk name, `script:<name>`
        /// tags).
        path: PathBuf,
        /// Its arguments, given to the chunk as `...`.
        args: Box<[String]>,
        /// The bytes the engine checked (a project file's digest was
        /// approved at these bytes) and that run: the file is not read
        /// again.
        source: Box<[u8]>,
    },
    /// bn-hga0: one passive check on one flow (`teapot_engine::checks::passive`).
    Passive(Box<PassiveCall>),
    /// bn-2hj1: one active check on one endpoint and point
    /// (`teapot_engine::lua::ops::check::run_active`): `run(ctx)` with the
    /// active ctx (`crate::api::check_ctx`).
    Active(Box<crate::api::check_ctx::ActiveCall>),
}

/// One passive call (bn-hga0): check `check` of script `script` runs as
/// `run(flow)` on a read-only snapshot.
///
/// The check state enforces what passive means: an operation that sends or
/// changes anything (`t.http.send`, `t.http.send_all`,
/// `t.sessions.check`, `t.sessions.get` with values, a `t.cmd` of a
/// command not in [`PassiveCall::read_only_commands`], and any operation
/// not known to read) is answered with `not-in-passive`
/// ([`crate::error::Reason::NotInPassive`]) before it reaches the
/// [`OpRunner`], so nothing of it runs. The call has its own instruction
/// budget across all its resumes; the job's result is `run`'s return value
/// as JSON (the reports).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassiveCall {
    /// The script that registered the check.
    pub script: String,
    /// The check's id.
    pub check: String,
    /// The flow, bodies already cut to the engine's bound; shared by the
    /// calls of every check on that flow (copied into the state when the
    /// call begins).
    pub flow: std::sync::Arc<FlowSnapshot>,
    /// Lua instructions for the whole call (`[checks] passive-instructions`);
    /// the per-resume limit still applies when it is lower.
    pub instructions: u64,
    /// Commands a passive `t.cmd` may call: registry commands that change
    /// nothing. Script commands are never in it (their job would not be
    /// passive).
    pub read_only_commands: std::sync::Arc<[String]>,
    /// bn-3k31k: the flow has not ended; `None` for one that has. An
    /// operation that reads the store counts as a read of it too.
    pub open: Option<crate::handoff::Asked>,
}

/// A job for the check state.
pub struct Job {
    /// Its id.
    pub id: JobId,
    /// What it runs.
    pub kind: JobKind,
    /// Who asked.
    pub caller: Caller,
    /// Where its result goes, once.
    pub done: JobDoneFn,
}

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Job")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("caller", &self.caller)
            .finish_non_exhaustive()
    }
}

/// A job's result: the returned Lua value as JSON (bn-6keo: `{"result": ...}`),
/// or the error.
pub type JobResult = Result<Value, JobError>;

/// Delivers a job's result to whoever started it. Called at most once.
pub type JobDoneFn = Box<dyn FnOnce(JobResult) + Send>;

/// Admits a dequeued job on the check thread before Lua work begins.
/// An error finishes the job without running it.
pub type JobStartFn = Box<dyn FnOnce() -> Result<(), JobError> + Send>;

/// Why a job ended without a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JobError {
    /// The script raised, or ran out of a limit.
    #[error("{0}")]
    Script(ScriptError),
    /// The job was cancelled (`teapot stop`, a reload that removed its
    /// command, the caller went away).
    #[error("the job was cancelled")]
    Cancelled,
    /// The check thread is stopping or its queue is full.
    #[error("the check state is not accepting jobs: {0}")]
    Unavailable(String),
    /// bn-6keo: an operation inside the job refused (out of scope, policy
    /// locked, ...) and the script did not catch it: the operation's own
    /// code, reason and fix.
    #[error("{0}")]
    Refused(OpError),
    /// bn-6keo: no running script has the command a
    /// [`JobKind::Command`] names (a reload removed it).
    #[error("no script command named {0}")]
    NoCommand(String),
}

/// A waiting operation a job yielded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpRequest {
    /// `t.http.send{...}` (bn-33ca): through the replay client, origin
    /// `script`, one unit per request and per redirect hop.
    HttpSend(HttpSend),
    /// `t.http.send_all(requests, {concurrency = n})` (bn-3adi): each send
    /// exactly as [`OpRequest::HttpSend`], at most `concurrency` in flight,
    /// in one operation of the job. Answered with [`OpValue::Batch`].
    HttpSendAll(HttpSendAll),
    /// `t.cmd(name, args)` (bn-125r): through the registry and its
    /// middleware (policy lock, levels, audit).
    Cmd {
        /// The dotted command name.
        name: String,
        /// Its arguments, a JSON object (`yes` included as the script gave
        /// it; the engine takes it out as the confirmation).
        args: Value,
        /// The calling job's script ([`crate::check::current_script`]):
        /// the audit row's client is `script:<name>`.
        script: Option<String>,
        /// The calling job's depth ([`Caller::depth`]): a script command it
        /// calls runs one deeper, at most [`Caller::MAX_DEPTH`].
        depth: u8,
    },
    /// `t.flows.list(filter, {limit = n})` (bn-2ps4).
    FlowsList {
        /// The filter text (M1 filter language).
        filter: String,
        /// At most this many rows (default 1,000, at most 10,000).
        limit: u32,
        /// Start after this cursor (a `next` an earlier list gave).
        after: Option<String>,
    },
    /// `t.flows.get(id)` (bn-2ps4).
    FlowsGet {
        /// The flow.
        id: FlowId,
    },
    /// Waits on the engine's clock and returns nothing: the fake op of the
    /// scheduler's tests (bn-1qnr), never reachable from a script.
    Sleep(Duration),
    /// `t.sessions.list`, `get` and `check` in the check state (bn-1vwh).
    Sessions(SessionsOp),
    // M5 (notes/m5-layout.md): one variant per bone, under its own slot. The
    // enum is non-exhaustive: the engine's `other =>` arm answers
    // `not-available` until a bone's arm lands.
    // bn-2hj1: `Check(CheckOp)`: ctx:send, ctx:baseline, ctx:report (bn-bgg0
    // adds ctx:timing as a `CheckOp` variant, not a new one here).
    /// An active check's `ctx:send`, `ctx:baseline`, `ctx:report` (bn-2hj1;
    /// `crate::api::check_ctx`): only in a [`JobKind::Active`] job;
    /// answered with [`OpValue::Check`].
    Check(crate::api::check_ctx::CheckOp),

    // bn-3jf5: `Findings(FindingsOp)`: t.findings.list, get.
    /// `t.findings.list` and `t.findings.get` in the check state (bn-3jf5):
    /// read only; answered with [`OpValue::Json`].
    Findings(crate::api::findings::FindingsOp),
}

/// The three `t.sessions` operations of the check state (bn-1vwh).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionsOp {
    /// `t.sessions.list()`: every session, names only (secret names read
    /// from the project).
    List,
    /// `t.sessions.get(name, {values = bool})`.
    Get {
        /// The session.
        name: String,
        /// `values = true`: the cookie, header and secret values come back
        /// (counted and audited by the engine).
        values: bool,
        /// The calling script ([`crate::check::current_script`]), for the
        /// audit row of a values read.
        script: Option<String>,
    },
    /// `t.sessions.check(name)`: the logged-out probe (bn-2pcb).
    Check {
        /// The session.
        name: String,
        /// bn-k64x: the calling script ([`crate::check::current_script`]):
        /// the probe flows are tagged `script:<name>`.
        script: Option<String>,
    },
}

/// What `t.sessions.check` found (bn-1vwh; the probe is bn-2pcb's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCheck {
    /// `logged-in`, `logged-out` or `unknown`.
    pub verdict: String,
    /// For people: why, in words (never a credential value).
    pub message: String,
    /// The flow of the probe, when one was sent.
    pub flow: Option<FlowId>,
}

/// A flow `t.http.send` sent as a session, with what the session did to it
/// (bn-1vwh).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentFlow {
    /// The last hop's flow, as for a send with no session.
    pub flow: FlowSnapshot,
    /// The session it was sent as (`anon` for the pseudo-session).
    pub session: String,
    /// The header names the origin rule left off (names only, no values).
    pub withheld: Vec<String>,
}

/// The fields of `t.http.send{method, url, headers, body, follow, timeout}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpSend {
    /// The method.
    pub method: String,
    /// The absolute URL.
    pub url: String,
    /// Header fields in order, exact bytes.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The body; `None` for none.
    pub body: Option<Vec<u8>>,
    /// Redirects to follow (0: none; each hop spends a unit). `follow =
    /// true` in Lua is [`HttpSend::FOLLOW_DEFAULT`].
    pub follow: u8,
    /// The send's own timeout, if the script gave one.
    pub timeout: Option<Duration>,
    /// The script that sent it ([`crate::check::current_script`]): the
    /// flow is tagged `script:<name>` (bn-33ca).
    pub script: Option<String>,
    /// `session = "<name>"` (or `"anon"`): sent through the session
    /// (bn-1vwh); `None` sends the request as built.
    pub session: Option<String>,
}

impl HttpSend {
    /// The redirects `follow = true` follows.
    pub const FOLLOW_DEFAULT: u8 = 10;
}

/// The fields of `t.http.send_all(requests, {concurrency = n})` (bn-3adi).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpSendAll {
    /// The sends, in request order (at most [`HttpSendAll::MAX_REQUESTS`]).
    pub requests: Vec<HttpSend>,
    /// Most sends in flight at once (1 to [`HttpSendAll::MAX_CONCURRENCY`]).
    pub concurrency: u8,
}

impl HttpSendAll {
    /// Most requests one batch takes.
    pub const MAX_REQUESTS: usize = 1_000;
    /// Sends in flight when the script names no `concurrency`.
    pub const CONCURRENCY_DEFAULT: u8 = 10;
    /// Most sends in flight one batch asks for.
    pub const MAX_CONCURRENCY: u8 = 50;
}

/// What an operation gave back.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpValue {
    /// Nothing (`Sleep`).
    Unit,
    /// A JSON value (a command's result).
    Json(Value),
    /// One flow with its bodies (`t.flows.get`, the flow `t.http.send`
    /// stored).
    Flow(Box<FlowSnapshot>),
    /// Flows from a list, and whether the limit cut it.
    Flows {
        /// The rows.
        flows: Vec<FlowSnapshot>,
        /// True when more matched than the limit, or a scan limit stopped
        /// the query early.
        cut: bool,
        /// Where to continue when `cut` (the CLI's `--after`).
        next: Option<String>,
    },
    /// One outcome per request of a batch, in request order
    /// ([`OpRequest::HttpSendAll`]): a failed entry never fails the batch.
    Batch(Vec<OpResult>),
    /// `t.http.send{session = ...}`: the flow, the session it was sent as
    /// and what the origin rule withheld (bn-1vwh).
    Sent(Box<SentFlow>),
    /// `t.sessions.list()` (bn-1vwh).
    SessionList(Vec<SessionInfo>),
    /// `t.sessions.get(name)`: `None` when there is no such session
    /// (bn-1vwh).
    Session(Option<Box<SessionInfo>>),
    /// `t.sessions.check(name)` (bn-1vwh).
    SessionCheck(SessionCheck),
    /// bn-2hj1: an active check's operation ([`OpRequest::Check`]).
    Check(crate::api::check_ctx::CheckValue),
}

/// Why an operation failed. Raised in Lua as a table with these fields
/// (bn-125r, bn-33ca: `code`, `reason`, `message`, `fix`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct OpError {
    /// The exit code the CLI would use (1, 2, 4).
    pub code: i32,
    /// The stable reason (`out-of-scope`, `policy-locked`, ...).
    pub reason: String,
    /// For people.
    pub message: String,
    /// The command that fixes it, when there is one.
    pub fix: Option<String>,
}

/// An operation's outcome.
pub type OpResult = Result<OpValue, OpError>;

/// Delivers an operation's outcome back to the check thread. Called at most
/// once, from any thread; it never blocks.
pub type CompletionFn = Box<dyn FnOnce(OpResult) + Send>;

/// Runs waiting operations for the check state. The engine implements it
/// on asupersync (`engine/lua/runner.rs`, bn-1qnr); tests implement it with
/// a fake.
pub trait OpRunner: Send + Sync {
    /// Starts `request` for `job`. When it finishes, call `done` with the
    /// outcome. Must return at once.
    fn start(&self, job: JobId, op: OpId, request: OpRequest, done: CompletionFn);

    /// Stops every operation of `job` (its region is cancelled; its sockets
    /// close). Completions already on their way are dropped by the host.
    /// The host also calls it once when a job ends any other way, so the
    /// runner can release the job's region (bn-1qnr).
    fn cancel(&self, job: JobId);

    /// Every job there is ends now; a [`Self::cancel`] for each follows
    /// (bn-1n7ys). From here on no operation sends a request it has not
    /// started, so that the end of one job does not start a request of the
    /// next. Operations started after this call are not affected.
    fn all_ending(&self) {}
}
