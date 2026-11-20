//! The `teapot` binary: the `clap` front end, output formatting, `doctor` and
//! `guide`. It stays thin and calls commands through `teapot-api`. It must not
//! hold proxy, storage or protocol logic of its own.
//!
//! Module owners for M1 are listed in `notes/m1-layout.md`.
//!
//! One run: build the CLI from the command declarations
//! (`teapot_api::commands::all`), parse the command line, choose where the
//! command runs ([`route`]), run it with the confirmation a person gives, and
//! print the result or the error in the chosen format. No command has code
//! of its own here.

mod cli;
mod doctor;
mod errors;
mod format;
mod globals;
mod guide;
mod quickstart;
mod route;
mod schema;
mod tui;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

#[cfg(debug_assertions)]
use teapot_api::commands::debug;
use teapot_api::registry::{CommandError, Confirmation, Exit};
use teapot_engine::commands::{Offline, offline_registry};

use crate::cli::Catalog;
use crate::errors::StartupError;
use crate::format::PrintItems;
use crate::globals::Env;
#[cfg(test)]
use crate::route::NoEngine;
use crate::route::{
    Backend, Call, Engines, InProcess, Launching, Prompt, SocketEngines, Start, TerminalPrompt,
};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let env = Env::from_process();
    // bn-1nb: `teapot` (with only start flags) at a terminal opens the TUI.
    if env.stdout_tty
        && env.stdin_tty
        && let Some(tui_args) = tui::wants_tui(&args)
    {
        let style = globals::prescan(&args, &env);
        let vars = std::env::vars_os().collect();
        return ExitCode::from(tui::run(&tui_args, &vars, &mut std::io::stderr(), &style).code());
    }
    let mut prompt = env
        .interactive()
        .then(|| TerminalPrompt::new(std::io::stdin().lock(), std::io::stderr()));
    let exit = run(
        &args,
        &env,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        &SocketEngines::from_process(),
        prompt.as_mut().map(|p| p as &mut dyn Prompt),
    );
    drop(prompt);
    // bn-1a5: `teapot run` exits with its command's status.
    ExitCode::from(teapot_engine::commands::run::child_exit_code().unwrap_or_else(|| exit.code()))
}

/// Every command the CLI shows, plus the hidden `debug` noun in debug builds.
fn catalog() -> Result<Catalog, StartupError> {
    // The `debug` noun is test scaffolding and `debug sibling` runs any
    // program, so release builds leave it out; tests run debug builds.
    #[cfg(debug_assertions)]
    let hidden = debug::all()?;
    #[cfg(not(debug_assertions))]
    let hidden = Vec::new();
    Ok(Catalog::new(teapot_api::commands::all()?, hidden)?)
}

/// The registry run in this process when no engine runs.
fn offline(project: Option<std::path::PathBuf>) -> Result<Box<dyn Backend>, CommandError> {
    let registry = offline_registry(project.clone()).map_err(StartupError::from)?;
    // Debug builds only, as in `catalog`.
    #[cfg(debug_assertions)]
    let registry = {
        let mut registry = registry;
        debug::register(&mut registry).map_err(StartupError::from)?;
        registry
    };
    Ok(Box::new(InProcess::new(registry, Offline::new(project))))
}

/// Reads what a command names on the caller's side, so that an engine, which
/// has neither the caller's standard input nor its working directory, gets
/// the text.
fn read_inputs(command: &str, args: &mut serde_json::Value) -> Result<(), CommandError> {
    // bn-3g0: `decode` and `encode` take `-` (standard input) and `@FILE`.
    if matches!(
        command,
        teapot_api::commands::decode::DECODE | teapot_api::commands::decode::ENCODE
    ) {
        teapot_api::commands::decode::resolve_input(args, &mut std::io::stdin().lock())?;
    }
    // bn-2bn: `intercept queue resume --request FILE|-` and `--body -`, read
    // in the caller's directory.
    if command == teapot_api::commands::intercept::QUEUE_RESUME {
        let cwd = std::env::current_dir().map_err(|e| {
            CommandError::system("cwd-unreadable", format!("working directory: {e}"))
        })?;
        teapot_api::commands::intercept::resolve_input(args, &mut std::io::stdin().lock(), &cwd)?;
    }
    // bn-21q: `flows replay --request FILE|-`, `--body -` and a relative
    // `--raw-file`, read or made absolute.
    if command == teapot_api::commands::flows_replay::NAME {
        let cwd = std::env::current_dir().map_err(|e| {
            CommandError::system("cwd-unreadable", format!("working directory: {e}"))
        })?;
        teapot_api::commands::flows_replay::resolve_input(
            args,
            &mut std::io::stdin().lock(),
            &cwd,
        )?;
    }
    Ok(())
}

/// Runs one command line and returns the exit code.
fn run(
    args: &[OsString],
    env: &Env,
    stdout: &mut (dyn Write + Send),
    stderr: &mut dyn Write,
    engines: &dyn Engines,
    prompt: Option<&mut dyn Prompt>,
) -> Exit {
    let early = globals::prescan(args, env);
    let catalog = match catalog() {
        Ok(c) => c,
        Err(e) => return errors::report(stderr, &e.into(), &early),
    };
    if args.len() <= 1 {
        let text = if env.stdout_tty {
            quickstart::TUI_NOTICE.to_owned()
        } else {
            quickstart::text(&catalog)
        };
        return if stdout.write_all(text.as_bytes()).is_ok() {
            Exit::Success
        } else {
            Exit::System
        };
    }
    let mut parsed = match catalog.parse(args) {
        Ok(p) => p,
        Err(e) => {
            return errors::clap_failure(&e, &catalog, &cli::words(args), &early, stdout, stderr);
        }
    };
    let mut style = parsed.globals.style(env);
    let info = parsed.info;
    style.blocks = info.spec().wide_as_blocks;
    if style.fields.is_empty() {
        style.fields = info
            .spec()
            .columns
            .iter()
            .map(|c| (*c).to_owned())
            .collect();
    }
    // bn-1nb: then `--client`, the TUI whose selection `@sel` is.
    if let Err(e) = tui::apply_globals(&mut parsed, &catalog) {
        return errors::report(stderr, &e, &style);
    }
    let project = parsed.globals.project.clone();
    let mut backend = match route::select(info, project.as_deref(), engines, || {
        // bn-6vy: with no engine, `proxy start` runs one from here.
        if info.name() == teapot_api::commands::proxy::START {
            Ok(Box::new(Start::new(project.clone(), args.to_vec())) as Box<dyn Backend>)
        } else if route::starts_engine(info.name()) {
            // bn-1a5: `browser` and `run` start an engine for themselves.
            Ok(Box::new(Launching::new(project.clone())) as Box<dyn Backend>)
        } else {
            offline(project.clone())
        }
    }) {
        Ok(b) => b,
        Err(e) => return errors::report(stderr, &e, &style),
    };
    if let Err(e) = read_inputs(info.name(), &mut parsed.args) {
        return errors::report(stderr, &e, &style);
    }
    let call = Call {
        command: info.name().to_owned(),
        args: parsed.args,
        confirmation: if parsed.globals.yes {
            Confirmation::Yes
        } else {
            Confirmation::None
        },
    };
    let words = info.spec().words();
    let result = {
        let mut items = PrintItems::new(stdout, &style);
        route::invoke(&mut *backend, call, &words, prompt, &mut items)
    };
    match result {
        // The engine under playpen: its launcher prints the result.
        Ok(envelope) if !backend.prints_result() => envelope.exit,
        Err(e) if !backend.prints_result() => e.exit(),
        // bn-1a5: `teapot run`'s command owns standard output and the
        // terminal: its result goes to standard error, and only as JSON.
        Ok(envelope) if info.name() == teapot_api::commands::run::NAME => {
            if style.format == format::Format::Json {
                let _ = format::write_envelope(stderr, &envelope, &style);
            }
            envelope.exit
        }
        Ok(envelope) => {
            let document = info
                .spec()
                .document
                .filter(|_| style.format != format::Format::Json)
                .map(|field| {
                    format::write_document(stdout, stderr, &envelope, field, &style, env.stdout_tty)
                });
            let written =
                document.unwrap_or_else(|| format::write_envelope(stdout, &envelope, &style));
            if written.is_err() {
                // The reader went away (a closed pipe); nothing to report to.
                return Exit::System;
            }
            envelope.exit
        }
        Err(e) => errors::report(stderr, &e, &style),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_args(args: &[&str]) -> (Exit, String, String) {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run(&args, &Env::default(), &mut out, &mut err, &NoEngine, None);
        (
            exit,
            String::from_utf8(out).expect("utf-8"),
            String::from_utf8(err).expect("utf-8"),
        )
    }

    #[test]
    fn the_declarations_build() {
        catalog().expect("builds");
    }

    #[test]
    fn echo_runs_offline() {
        let (exit, out, err) = run_args(&["teapot", "debug", "echo", "hi"]);
        assert_eq!((exit, err.as_str()), (Exit::Success, ""));
        assert_eq!(out, "1  2  hi\nNext: teapot debug echo again\n");
    }

    #[test]
    fn streaming_prints_items_then_the_result() {
        let (exit, out, _) = run_args(&["teapot", "debug", "tail", "a", "b", "--json"]);
        assert_eq!(exit, Exit::Success);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines,
            [
                r#"{"bytes":1,"id":1,"text":"a"}"#,
                r#"{"bytes":1,"id":2,"text":"b"}"#,
                r#"{"tail":{"sent":2},"advice":[]}"#,
            ]
        );
    }
}
