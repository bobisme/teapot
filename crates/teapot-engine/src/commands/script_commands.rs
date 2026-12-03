//! `teapot commands list`: the running engine's script commands (bn-6keo;
//! types in `teapot_api::commands::script_commands`).
//!
//! In the engine: every command of the running script set, in load order
//! (`crate::lua::Lua::script_commands`). Offline there is no engine, so
//! there are no script commands (bn-152 default 3): the list is empty and
//! the advice says how to get them.
//!
//! Owner: bn-6keo.

use std::future::{Future, ready};
use teapot_api::registry::CommandLine;

use teapot_api::commands::script_commands::{CommandsList, ScriptCommand};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, NoArgs, Reply};

use super::Offline;
use crate::engine::EngineCtx;

impl Handler<EngineCtx> for CommandsList {
    fn run(
        ctx: &EngineCtx,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<ScriptCommand>>, CommandError>> + Send {
        let rows: Vec<ScriptCommand> = ctx
            .lua
            .script_commands()
            .iter()
            .map(|e| e.command.clone())
            .collect();
        let reply = if rows.is_empty() {
            Reply::new(rows).advise(Advice::new(
                AdviceLevel::Info,
                "no-script-commands",
                "no loaded script registers a command (t.command); scripts are in ~/.config/teapot/scripts/ and .teapot/scripts/",
            ))
        } else {
            let first = rows[0].words();
            Reply::new(rows).next(CommandLine::for_command(&first).with_tail("--help"))
        };
        ready(Ok(reply))
    }
}

impl Handler<Offline> for CommandsList {
    fn run(
        _ctx: &Offline,
        _args: NoArgs,
    ) -> impl Future<Output = Result<Reply<Vec<ScriptCommand>>, CommandError>> + Send {
        ready(Ok(Reply::new(Vec::new())
            .advise(Advice::new(
                AdviceLevel::Info,
                "engine-not-running",
                "script commands exist only while an engine that loaded the scripts runs; none runs for this project",
            ))
            .next("teapot proxy start")))
    }
}
