//! `t.cmd` in the engine (plan 2, 8.2; bn-125r).
//!
//! Runs the command through the engine's registry with all its middleware
//! (policy lock, audit, [`ScriptRules`]), as a client with no terminal:
//! kind `ClientKind::Lua`, id `script:<name>` (the calling job's script;
//! `script:eval` for `lua eval`). So a script reaches the engine through the
//! same commands, argument checks and refusals as the CLI (plan 2, "one
//! vocabulary").
//!
//! - **Levels.** `yes = true` in the arguments is taken out and given as
//!   the confirmation `Yes`, as the CLI's `--yes`; nothing gives `Typed`, so
//!   a level-3 command is refused (exit 4, `human-confirmation-required`)
//!   with the terminal command as the fix, and a level-2 command without
//!   `yes` fails (exit 1) with the `t.cmd` call that confirms it as the fix.
//! - **Policy lock.** Its middleware refuses for a script as for every
//!   client (exit 4, `policy-locked`).
//! - **Refused from scripts.** [`ScriptRules`], a registry middleware,
//!   refuses `teapot_lua::api::cmd::SCRIPT_REFUSED` (trust and approval,
//!   scope widening, code that trust did not load, a person's terminal or
//!   desktop; exit 4, `not-from-script`) and a `-` where the CLI would read
//!   standard input (exit 1, `needs-stdin`), for `ClientKind::Lua` clients
//!   only. As middleware, the refusal is audited like any other. `run`
//!   refuses the listed names before the registry (whatever the arguments,
//!   also for names not registered yet) and writes their audit row itself
//!   ([`audit_refusal`], with its bound).
//! - **Script commands.** A script command called this way runs as a new
//!   job of the check state, one deeper than the caller ([`CALL_DEPTH`],
//!   read by `lua::commands`). The caller's coroutine is parked on this
//!   operation, so the check thread is free to run the callee: there is no
//!   wait on the check thread itself. A call that would run deeper than
//!   `Caller::MAX_DEPTH` (8) fails with `call-too-deep` ([`job_depth`]).
//! - **Streaming commands** return `{items, cut, result}` with at most
//!   [`MAX_ITEMS`] items: the sink closes after that, which ends the
//!   command as a client that went away would.
//!
//! A refusal or failure becomes a `teapot_lua::ops::OpError` (the CLI's
//! exit code, reason, message and fix), raised in Lua as a table.
//!
//! Owner: bn-125r.

use std::sync::{Arc, OnceLock};
use teapot_api::registry::CommandLine;

use serde_json::{Map, Value, json};
use teapot_api::registry::{
    AuditRecord, AuditSink as _, ClientKind, CommandError, Confirmation, Destructive, Invocation,
    ItemSink, Middleware, Registry, Request, StreamClosed, reason,
};
use teapot_lua::api::cmd::{DEPTH_REASON, REFUSED_REASON, STDIN_REASON, refused, stdin_arg};
use teapot_lua::ops::{Caller, OpError, OpResult, OpValue};

use crate::clock::Clock as _;
use crate::commands::projects::EngineAudit;
use crate::engine::EngineCtx;

/// Most items a streaming command gives one `t.cmd` call.
pub const MAX_ITEMS: usize = 1_000;

/// The prefix of a script's client id: `script:<name>` (lead decision).
pub const CLIENT_PREFIX: &str = "script:";

asupersync::task_local! {
    /// The depth a script command started by this `t.cmd` runs at: the
    /// calling job's depth plus one. Unset for every other caller (depth 0).
    pub static CALL_DEPTH: u8;
}

/// The registry `t.cmd` runs commands in, set once after the registry is
/// built (`engine.rs`, the bn-125r slot).
#[derive(Default)]
pub struct CmdRegistry(OnceLock<Arc<Registry<EngineCtx>>>);

impl std::fmt::Debug for CmdRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CmdRegistry")
            .field("attached", &self.0.get().is_some())
            .finish()
    }
}

impl super::super::Lua {
    /// Gives `t.cmd` the engine's registry. Called once, after the registry
    /// is built; a second call is ignored.
    pub fn attach_registry(&self, registry: &Arc<Registry<EngineCtx>>) {
        let _ = self.cmd.0.set(Arc::clone(registry));
    }

    /// The engine's registry, once attached (tests call commands through
    /// it as a client would).
    #[must_use]
    pub fn registry(&self) -> Option<&Arc<Registry<EngineCtx>>> {
        self.cmd.0.get()
    }
}

/// The depth a script command job starts at: [`CALL_DEPTH`] inside a
/// `t.cmd`, else 0.
///
/// # Errors
///
/// Exit 1 `call-too-deep` when the depth is above `Caller::MAX_DEPTH`.
pub fn job_depth(name: &str) -> Result<u8, CommandError> {
    let depth = CALL_DEPTH.try_get().unwrap_or(0);
    if depth > Caller::MAX_DEPTH {
        return Err(CommandError::usage(
            DEPTH_REASON,
            format!(
                "{name} was not run: script commands calling script commands are at most {} deep; this call would be {depth}",
                Caller::MAX_DEPTH
            ),
        )
        .with_fix("check the script for a command that calls itself through t.cmd"));
    }
    Ok(depth)
}

/// Runs `t.cmd(name, args)` of a job of `script` at `depth`.
///
/// # Errors
///
/// The command's refusal or failure as an [`OpError`]; not-available without
/// an engine or before the registry is attached.
pub async fn run(
    engine: Option<&EngineCtx>,
    name: String,
    args: Value,
    script: Option<String>,
    depth: u8,
) -> OpResult {
    let Some(engine) = engine else {
        return Err(unavailable("t.cmd needs a running engine"));
    };
    let Some(registry) = engine.lua.registry() else {
        return Err(unavailable(
            "t.cmd: the engine's commands are not ready yet",
        ));
    };
    let client = teapot_api::registry::Client {
        kind: ClientKind::Lua,
        id: Some(format!(
            "{CLIENT_PREFIX}{}",
            script.as_deref().unwrap_or(teapot_lua::check::EVAL_NAME)
        )),
    };
    let mut map = match args {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    let yes = map.remove("yes");
    // Before the arguments are checked, so the answer does not depend on
    // them, and also for a name this build has not registered yet. The
    // attempt is audited (`audit_refusal`). The registry's `ScriptRules`
    // refuses the same names again (any other `ClientKind::Lua` path).
    if let Some(error) = refusal(&name) {
        let confirmation = if yes == Some(Value::Bool(true)) {
            Confirmation::Yes
        } else {
            Confirmation::None
        };
        audit_refusal(engine, registry, &name, &map, client, confirmation, &error);
        return Err(op_error(&name, &error));
    }
    let confirmation = match yes {
        None | Some(Value::Null | Value::Bool(false)) => Confirmation::None,
        Some(Value::Bool(true)) => Confirmation::Yes,
        Some(other) => {
            return Err(OpError {
                code: 1,
                reason: reason::INVALID_ARGUMENTS.to_owned(),
                message: format!("t.cmd: yes is true or false, not {other}"),
                fix: None,
            });
        }
    };
    let request = Request::new(&name, Value::Object(map), client, engine.clock.now_utc())
        .confirmed(confirmation);
    let streaming = registry
        .get(&name)
        .is_some_and(teapot_api::registry::CommandInfo::is_streaming);
    let mut items = Bounded::default();
    let result = CALL_DEPTH
        .scope(
            depth.saturating_add(1),
            registry.invoke(engine, &request, &mut items),
        )
        .await;
    match result {
        Ok(envelope) if streaming => Ok(OpValue::Json(json!({
            "items": items.items,
            "cut": items.cut,
            "result": envelope.value,
        }))),
        Ok(envelope) => Ok(OpValue::Json(envelope.value)),
        Err(error) => Err(op_error(&name, &error)),
    }
}

/// The refusal of a command [`teapot_lua::api::cmd::SCRIPT_REFUSED`]
/// lists: exit 4, `not-from-script`, the CLI command a person runs as the
/// fix.
#[must_use]
pub fn refusal(name: &str) -> Option<CommandError> {
    let entry = refused(name)?;
    Some(
        CommandError::refused(
            REFUSED_REASON,
            format!(
                "{name} cannot be called from a script: {}; a person runs it",
                entry.why
            ),
        )
        .with_fix(CommandLine::for_command(&name.replace('.', " "))),
    )
}

/// Writes the audit row of a pre-check refusal ([`refusal`]) through the
/// same writer as the registry's audit middleware: client `script:<name>`,
/// the command name, exit 4, `not-from-script`, the pass in force.
///
/// The arguments are recorded as the registry would record them
/// (`CommandInfo::redact`: secrets as references, undeclared keys dropped);
/// for a name this build has not registered, as `{}`, since nothing says
/// which of them are secret.
///
/// Bound: one row per `t.cmd` call, written with the writer's `try_send` on
/// its bounded queue (a full queue drops the row and logs it, as the
/// middleware counts a failed write). Each call is a full round trip of the
/// job (yield, the runner, resume), the same cost per row as a refused
/// command through the registry, so a script looping on a refused call
/// writes no faster than one looping on any other refused command.
fn audit_refusal(
    engine: &EngineCtx,
    registry: &Registry<EngineCtx>,
    name: &str,
    args: &Map<String, Value>,
    client: teapot_api::registry::Client,
    confirmation: Confirmation,
    error: &CommandError,
) {
    let args = Value::Object(args.clone());
    let (args, destructive) = registry.get(name).map_or_else(
        || (Value::Object(Map::new()), Destructive::Reversible),
        |info| (info.redact(&args), info.spec().destructive),
    );
    let record = AuditRecord {
        at: engine.clock.now_utc(),
        command: name.to_owned(),
        client,
        args,
        destructive,
        confirmation,
        pass: crate::policy_lock::pass_in_force(&engine.gate),
        exit: error.exit(),
        reason: Some(error.reason().to_owned()),
    };
    if let Err(e) = EngineAudit::new(engine.capture.clone()).write(&record) {
        tracing::warn!(command = name, error = %e, "the audit row of a refused t.cmd was not written");
    }
}

/// A command error as the table a script sees, with fixes a script can use.
#[must_use]
pub fn op_error(name: &str, error: &CommandError) -> OpError {
    let words = name.replace('.', " ");
    let (message, fix) = match error.reason() {
        reason::CONFIRMATION_REQUIRED => (
            format!("{name} is destructive (level 2); a script confirms it with yes = true"),
            Some(format!("t.cmd(\"{name}\", {{ ..., yes = true }})")),
        ),
        reason::HUMAN_CONFIRMATION_REQUIRED => (
            format!(
                "{name} needs a person to type its confirmation at a terminal (level 3); a script can never confirm it"
            ),
            Some(format!("teapot {words}")),
        ),
        _ => (error.message().to_owned(), error.fix().map(str::to_owned)),
    };
    OpError {
        code: i32::from(error.exit().code()),
        reason: error.reason().to_owned(),
        message,
        fix,
    }
}

fn unavailable(message: &str) -> OpError {
    OpError {
        code: 2,
        reason: "not-available".to_owned(),
        message: message.to_owned(),
        fix: None,
    }
}

/// A sink that keeps at most [`MAX_ITEMS`] items, then closes.
#[derive(Debug, Default)]
struct Bounded {
    items: Vec<Value>,
    cut: bool,
}

impl ItemSink for Bounded {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        if self.items.len() >= MAX_ITEMS {
            self.cut = true;
            return Err(StreamClosed);
        }
        self.items.push(item);
        Ok(())
    }
}

/// The registry middleware that applies the script rules to `ClientKind::Lua`
/// requests (module doc). Other clients pass untouched.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScriptRules;

impl Middleware for ScriptRules {
    fn before(&self, invocation: &Invocation<'_>) -> Result<(), CommandError> {
        if invocation.request.client.kind != ClientKind::Lua {
            return Ok(());
        }
        let name = invocation.name();
        let words = name.replace('.', " ");
        if let Some(error) = refusal(name) {
            return Err(error);
        }
        if let Some(arg) = stdin_arg(name, invocation.args()) {
            return Err(CommandError::usage(
                STDIN_REASON,
                format!(
                    "{name}: {arg} = \"-\" reads standard input, which a script does not have; put the text itself in {arg}"
                ),
            )
            .with_fix(CommandLine::for_command(&words).with_tail("--help")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use teapot_api::registry::{CommandInfo, Exit};

    use super::*;

    #[test]
    fn the_sink_keeps_the_bound_and_says_it_cut() {
        let mut sink = Bounded::default();
        for i in 0..MAX_ITEMS {
            assert!(sink.send(json!(i)).is_ok());
        }
        assert!(!sink.cut);
        assert_eq!(sink.send(json!("one more")), Err(StreamClosed));
        assert!(sink.cut);
        assert_eq!(sink.items.len(), MAX_ITEMS);
    }

    #[test]
    fn confirmation_errors_name_what_a_script_can_do() {
        let e = op_error(
            "flows.delete",
            &CommandError::usage(reason::CONFIRMATION_REQUIRED, "needs --yes")
                .with_fix("teapot flows delete --yes"),
        );
        assert_eq!(e.code, 1);
        assert_eq!(
            e.fix.as_deref(),
            Some("t.cmd(\"flows.delete\", { ..., yes = true })")
        );
        let e = op_error(
            "ca.export",
            &CommandError::refused(reason::HUMAN_CONFIRMATION_REQUIRED, "at a terminal"),
        );
        assert_eq!(e.code, i32::from(Exit::Refused.code()));
        assert!(e.message.contains("can never confirm it"), "{}", e.message);
        assert_eq!(e.fix.as_deref(), Some("teapot ca export"));
    }

    #[test]
    fn the_depth_is_bounded() {
        assert_eq!(job_depth("x").expect("outside a t.cmd"), 0);
        let ok = CALL_DEPTH.sync_scope(Caller::MAX_DEPTH, || job_depth("x"));
        assert_eq!(ok.expect("at the bound"), Caller::MAX_DEPTH);
        let err = CALL_DEPTH
            .sync_scope(Caller::MAX_DEPTH + 1, || job_depth("x"))
            .expect_err("too deep");
        assert_eq!(err.reason(), DEPTH_REASON);
        assert_eq!(err.exit(), Exit::Usage);
    }

    #[test]
    fn every_refused_command_exists_in_the_engine() {
        // A renamed command would leave its refusal on a name nobody calls.
        let mut names: Vec<&str> = teapot_api::commands::all()
            .unwrap_or_default()
            .iter()
            .map(CommandInfo::name)
            .collect();
        names.sort_unstable();
        // Declared by M3 bones not merged yet: refused by name already.
        let pending = ["lua.eval", "scripts.new"];
        for entry in teapot_lua::api::cmd::SCRIPT_REFUSED {
            assert!(
                names.binary_search(&entry.command).is_ok() || pending.contains(&entry.command),
                "{} is not a command",
                entry.command
            );
        }
        for (command, _) in teapot_lua::api::cmd::STDIN_ARGS {
            assert!(names.binary_search(command).is_ok(), "{command}");
        }
    }
}
