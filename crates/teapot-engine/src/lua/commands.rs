//! Script commands in the engine (plan 2, 8.2; bn-6keo).
//!
//! A dynamic layer beside the static registry (`commands::ENGINE`): each
//! loaded `t.command` becomes a command with a name, help, an argument spec
//! and a handler that runs as a job in the check state. It exists only
//! while this engine runs with the script loaded; a reload that removes it
//! makes the name unknown (with the nearest name suggested). A name that
//! collides with a built-in fails the script's load ([`reserved`], given to
//! the check state at start).
//!
//! # How a call runs
//!
//! [`Layer`] is the registry's `Dynamic` layer (`commands::engine_registry`).
//! The registry finds the command in [`super::Lua::script_commands`] (the
//! running [`super::loader::ScriptSet`]'s registrations, described once per
//! generation), checks its arguments against the declaration, runs the
//! middleware (policy lock, audit: client as the caller's, command name as
//! registered) and the confirmation of its declared level, then
//! [`Layer::run`] submits a [`JobKind::Command`] job and awaits its result.
//! The result is the handler's return value under `result`. Dropping the
//! future (the client disconnected, or pressed Ctrl-C) cancels the job.
//!
//! # Classification
//!
//! Script commands are not in `commands::ALL`, so
//! `policy_lock::every_mutating_command_is_classified` does not see them
//! (lead decision). Each declares at registration whether it mutates
//! (default yes: it is audited and needs a running engine) and its level
//! (default 2: a client with no terminal must give `--yes`; level 3 cannot
//! be declared). No script command is in the policy lock's `LOCKED` table:
//! a script command cannot have a built-in's name (so never `pass.*` or
//! `scripts.trust`), and what it does to the policy it does through
//! `t.cmd`, which goes through the lock again (bn-125r).
//!
//! # Errors
//!
//! A Lua error in the handler is exit 1 (`script-error`) with the script,
//! line and message; a refusal an operation inside raised and the script
//! did not catch keeps its own exit code, reason and fix; a command a
//! reload removed while the call was on its way is `unknown-command`.
//!
//! Owner: bn-6keo (with the registry change in `teapot-api/src/registry/`
//! and the CLI's unknown-name lookup in `crates/teapot/src/`).

use std::borrow::Cow;
use std::sync::{Arc, Mutex, PoisonError};
use teapot_api::registry::CommandLine;

use asupersync::Cx;
use asupersync::channel::oneshot;
use serde_json::Value;
use teapot_api::commands::script_commands::{RESULT_KEY, ScriptArg, ScriptCommand};
use teapot_api::registry::{
    CommandError, CommandInfo, Dynamic, DynamicFuture, Envelope, ErrorClass, Exit, Request, argv,
    reason,
};
use teapot_lua::ScriptError;
use teapot_lua::api::command::Reserved;
use teapot_lua::error::ErrorKind;
use teapot_lua::ops::{Caller, Job, JobError, JobId, JobKind, JobResult, OpError};
use teapot_lua::registrations::{ArgKind, CommandReg};
use teapot_lua::script::Generation;

use super::loader::{ScriptSet, ScriptStatus};
use crate::engine::EngineCtx;

/// One script command of the running set.
#[derive(Debug, Clone)]
pub struct Entry {
    /// What `commands list` shows.
    pub command: ScriptCommand,
    /// How the registry and the CLI describe it.
    pub info: CommandInfo,
}

/// The engine's script commands: the running set's, described once per
/// generation.
#[derive(Debug, Default)]
pub struct ScriptCommands {
    described: Mutex<Option<(Generation, Arc<Vec<Entry>>)>>,
}

impl ScriptCommands {
    /// None yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// The description of `reg` from `script`.
#[must_use]
pub fn describe(script: &str, reg: &CommandReg) -> ScriptCommand {
    ScriptCommand {
        name: reg.name.clone(),
        summary: reg.help.clone(),
        script: script.to_owned(),
        line: reg.line,
        mutates: reg.mutates,
        level: reg.level.number(),
        level_declared: reg.level_declared,
        args: reg
            .args
            .iter()
            .map(|a| ScriptArg {
                name: a.name.clone(),
                kind: kind_name(a.kind).to_owned(),
                required: a.required,
                positional: a.positional,
                help: a.help.clone(),
                secret: a.secret,
                redact: a.redact.map(|r| r.as_str().to_owned()),
            })
            .collect(),
    }
}

const fn kind_name(kind: ArgKind) -> &'static str {
    kind.as_str()
}

/// The commands of `set`'s running scripts, in load order; a name a script
/// loaded earlier took is left out.
fn entries(set: &ScriptSet) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    for e in &set.scripts {
        let runs = matches!(
            e.status,
            ScriptStatus::Loaded
                | ScriptStatus::Failed {
                    previous_running: true,
                    ..
                }
        );
        if !runs {
            continue;
        }
        for reg in &e.registrations.commands {
            if out.iter().any(|x| x.command.name == reg.name) {
                continue;
            }
            let command = describe(&e.id.name, reg);
            match command.info() {
                Ok(info) => out.push(Entry { command, info }),
                Err(error) => {
                    tracing::warn!(script = %e.id, command = %reg.name, %error, "a script command cannot be described; it is left out");
                }
            }
        }
    }
    out
}

/// The names script commands may not take: every built-in command and
/// noun, and the global flags (as argument names).
#[must_use]
pub fn reserved() -> Reserved {
    let infos = teapot_api::commands::all().unwrap_or_default();
    #[cfg(debug_assertions)]
    let hidden = teapot_api::commands::debug::all().unwrap_or_default();
    #[cfg(not(debug_assertions))]
    let hidden: Vec<CommandInfo> = Vec::new();
    let names: Vec<&'static str> = infos
        .iter()
        .chain(&hidden)
        .map(CommandInfo::name)
        // `help` is clap's own subcommand.
        .chain(["help"])
        .collect();
    let globals = argv::GLOBALS
        .iter()
        .flat_map(|g| [g.id, g.long])
        .chain(["help", "version"]);
    Reserved::new(names, globals)
}

impl super::Lua {
    /// The script commands of the running set, in load order.
    #[must_use]
    pub fn script_commands(&self) -> Arc<Vec<Entry>> {
        let set = self.scripts();
        let mut described = self
            .commands
            .described
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((generation, entries)) = described.as_ref()
            && *generation == set.generation
        {
            return Arc::clone(entries);
        }
        let fresh = Arc::new(entries(&set));
        *described = Some((set.generation, Arc::clone(&fresh)));
        drop(described);
        fresh
    }

    /// Runs the script command `name` with `args` (a JSON object the
    /// caller has checked against its declaration, as the registry does)
    /// and waits for its result. Dropping the future cancels the job. Not
    /// through the registry: no middleware and no confirmation (tests, and
    /// callers that did those themselves).
    ///
    /// # Errors
    ///
    /// `unknown-command` when the running set has no such command; else as
    /// a call through the registry.
    pub async fn run_command(&self, name: &str, args: Value) -> Result<Envelope, CommandError> {
        let info = self
            .script_commands()
            .iter()
            .find(|e| e.command.name == name)
            .map(|e| e.info.clone())
            .ok_or_else(|| {
                CommandError::usage(reason::UNKNOWN_COMMAND, format!("no command named {name}"))
            })?;
        run(self, &info, args).await
    }

    /// [`Self::run_command`] as the job `job` (bn-200o: the caller marks
    /// the id before the job starts, `super::payload`).
    pub(crate) async fn run_command_as(
        &self,
        job: JobId,
        name: &str,
        args: Value,
    ) -> Result<Envelope, CommandError> {
        let info = self
            .script_commands()
            .iter()
            .find(|e| e.command.name == name)
            .map(|e| e.info.clone())
            .ok_or_else(|| {
                CommandError::usage(reason::UNKNOWN_COMMAND, format!("no command named {name}"))
            })?;
        run_as(self, job, &info, args).await
    }

    /// The check state's counters (jobs running, cancelled, ...); `None`
    /// when it is not running.
    #[must_use]
    pub fn check_stats(&self) -> Option<teapot_lua::check::CheckStats> {
        self.check.current().and_then(|c| c.stats())
    }
}

/// Cancels the job when the call's future is dropped before the result.
struct CancelOnDrop<'a> {
    lua: &'a super::Lua,
    job: JobId,
    armed: bool,
}

impl Drop for CancelOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            tracing::debug!(job = %self.job, "a script command's caller went away; cancelling it");
            self.lua.cancel_job(self.job);
        }
    }
}

/// The registry's dynamic layer: the script commands of the running set.
#[derive(Debug, Clone, Copy, Default)]
pub struct Layer;

impl Dynamic<EngineCtx> for Layer {
    fn get(&self, ctx: &EngineCtx, name: &str) -> Option<CommandInfo> {
        ctx.lua
            .script_commands()
            .iter()
            .find(|e| e.command.name == name)
            .map(|e| e.info.clone())
    }

    fn names(&self, ctx: &EngineCtx) -> Vec<String> {
        ctx.lua
            .script_commands()
            .iter()
            .map(|e| e.command.name.clone())
            .collect()
    }

    fn run<'a>(
        &'a self,
        ctx: &'a EngineCtx,
        info: &'a CommandInfo,
        _request: &'a Request,
        args: Value,
    ) -> DynamicFuture<'a> {
        Box::pin(run(&ctx.lua, info, args))
    }
}

/// Runs the script command `info` with `args` as a job and waits for it.
async fn run(lua: &super::Lua, info: &CommandInfo, args: Value) -> Result<Envelope, CommandError> {
    run_as(lua, super::next_job_id(), info, args).await
}

/// [`run`] as the job `job`.
async fn run_as(
    lua: &super::Lua,
    job: JobId,
    info: &CommandInfo,
    args: Value,
) -> Result<Envelope, CommandError> {
    let name = info.name();
    let script = lua
        .script_commands()
        .iter()
        .find(|e| e.command.name == name)
        .map(|e| e.command.script.clone());
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "a script command ran outside the runtime")
    })?;
    // bn-125r: one deeper than the job whose `t.cmd` called it, bounded.
    let depth = super::ops::cmd::job_depth(name)?;
    let result = run_job_as(
        lua,
        &cx,
        job,
        JobKind::Command {
            name: name.to_owned(),
            args,
        },
        Caller {
            script,
            // bn-125r: a command called by `t.cmd` from a job is one deeper.
            depth,
        },
    )
    .await;
    match result {
        Ok(value) => Ok(Envelope {
            key: Cow::Borrowed(RESULT_KEY),
            value,
            advice: Vec::new(),
            exit: Exit::Success,
        }),
        Err(e) => Err(job_error(name, e)),
    }
}

/// Submits `kind` as a job in the check state and waits for its result.
///
/// The one path of script commands, `scripts run` and `lua eval` (bn-hnd4).
/// Dropping the returned future (the client went away) cancels the job.
///
/// # Errors
///
/// The job's own [`JobError`]; [`JobError::Unavailable`] when the check
/// state refused it or ended before the job did.
pub async fn run_job(
    lua: &super::Lua,
    cx: &Cx,
    kind: JobKind,
    caller: Caller,
) -> Result<Value, JobError> {
    run_job_as(lua, cx, super::next_job_id(), kind, caller).await
}

/// [`run_job`] as the job `job` (an id from `super::next_job_id`).
async fn run_job_as(
    lua: &super::Lua,
    cx: &Cx,
    job: JobId,
    kind: JobKind,
    caller: Caller,
) -> Result<Value, JobError> {
    let (tx, mut rx) = oneshot::channel::<JobResult>();
    let mut guard = CancelOnDrop {
        lua,
        job,
        armed: true,
    };
    let submitted = lua.submit(Job {
        id: job,
        kind,
        caller,
        done: Box::new(move |result| {
            let _ = tx.send_blocking(result);
        }),
    });
    let result = match submitted {
        Ok(()) => rx.recv(cx).await.unwrap_or_else(|_| {
            Err(JobError::Unavailable(
                "the check state ended before the job finished".to_owned(),
            ))
        }),
        Err(e) => Err(e),
    };
    guard.armed = false;
    result
}

/// A job's failure as the command's error (module doc, "Errors").
#[must_use]
pub fn job_error(name: &str, error: JobError) -> CommandError {
    match error {
        // bn-pba0: ended by the stop path: exit 4 with the stop's reason.
        JobError::Script(ScriptError {
            stop: Some(stop), ..
        }) => refused(*stop, &format!("{name} was stopped: ")),
        JobError::Script(e) => {
            let reason = match e.kind {
                ErrorKind::InstructionLimit => "script-instruction-limit",
                ErrorKind::MemoryLimit => "script-memory-limit",
                ErrorKind::BadResult => "script-bad-result",
                ErrorKind::Stopped => {
                    return CommandError::system(
                        "engine-stopping",
                        format!("{name} was stopped with the check state: {e}"),
                    );
                }
                _ => "script-error",
            };
            CommandError::usage(reason, format!("{name} failed: {e}"))
        }
        JobError::Refused(op) => refused(op, ""),
        JobError::Cancelled => CommandError::system("cancelled", format!("{name} was cancelled")),
        JobError::NoCommand(_) => CommandError::usage(
            reason::UNKNOWN_COMMAND,
            format!("no command named {name} (a script reload removed it)"),
        )
        .with_fix("teapot commands list"),
        JobError::Unavailable(why) => {
            CommandError::system("lua-unavailable", format!("{name} cannot run now: {why}"))
        }
        other => CommandError::system(reason::INTERNAL, format!("{name} failed: {other}")),
    }
}

/// An operation's refusal (or a stop, bn-pba0) as a command error: its own
/// exit code, reason and fix; `prefix` before its message.
#[must_use]
pub fn refused(op: OpError, prefix: &str) -> CommandError {
    let class = match op.code {
        1 => ErrorClass::Usage,
        3 => ErrorClass::GateFailed,
        4 => ErrorClass::Refused,
        _ => ErrorClass::System,
    };
    let error = CommandError::with_reason(
        class,
        op.reason,
        "script-refused",
        format!("{prefix}{}", op.message),
    );
    match op.fix.as_deref().and_then(CommandLine::stored_hint) {
        Some(fix) => error.with_fix(fix),
        None => error,
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn errors_keep_the_script_line_or_the_refusal() {
        let e = job_error(
            "orders.dump",
            JobError::Script(ScriptError::new("orders", ErrorKind::Runtime, "boom").at_line(7)),
        );
        assert_eq!(e.exit(), Exit::Usage);
        assert_eq!(e.reason(), "script-error");
        assert_eq!(e.message(), "orders.dump failed: orders:7: boom");
        let e = job_error(
            "orders.dump",
            JobError::Refused(OpError {
                code: 4,
                reason: "out-of-scope".into(),
                message: "not in scope".into(),
                fix: Some("teapot scope add x".into()),
            }),
        );
        assert_eq!(
            (e.exit(), e.reason(), e.fix()),
            (Exit::Refused, "out-of-scope", Some("teapot scope add x"))
        );
        let e = job_error("orders.dump", JobError::NoCommand("orders.dump".into()));
        assert_eq!(e.reason(), reason::UNKNOWN_COMMAND);
    }

    #[test]
    fn every_built_in_and_its_noun_is_reserved() {
        let r = reserved();
        assert_eq!(r.clash("flows.dump").as_deref(), Some("flows"));
        assert_eq!(r.clash("commands.mine").as_deref(), Some("commands"));
        assert_eq!(r.clash("help").as_deref(), Some("help"));
        assert_eq!(r.clash("orders.dump"), None);
        assert!(r.args.contains("dry_run") && r.args.contains("json"));
    }
}
