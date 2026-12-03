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
mod demo;
mod doctor;
mod errors;
mod format;
mod globals;
mod guide;
mod printed;
mod progress;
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
        return ExitCode::from(tui::run(&tui_args, &vars, &mut std::io::stderr(), &style));
    }
    let mut prompt = env.interactive().then(|| {
        TerminalPrompt::new(
            |line: &mut String| route::read_prompt_line(&mut std::io::stdin().lock(), line),
            std::io::stderr(),
        )
    });
    let exit = run(
        &args,
        &env,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        &SocketEngines::from_process(),
        prompt.as_mut().map(|p| p as &mut dyn Prompt),
    );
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

/// bn-3mhv: an engine has another working directory, so every file argument
/// the registry marks (`ArgHint::path`) is made absolute against this one.
fn absolute_paths(
    spec: &teapot_api::registry::CommandSpec,
    args: &mut serde_json::Value,
) -> Result<(), CommandError> {
    let cwd = std::env::current_dir()
        .map_err(|e| CommandError::system("cwd-unreadable", format!("working directory: {e}")))?;
    teapot_api::registry::resolve_paths(spec, args, &cwd);
    Ok(())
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
    // bn-hnd4: `lua eval -` reads the chunk from standard input.
    if command == teapot_api::commands::lua_eval::NAME {
        teapot_api::commands::lua_eval::resolve_input(args, &mut std::io::stdin().lock())?;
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
    // bn-4rt6: `sessions create` reads `--cookie`, `--header` and `--secret`
    // values given as `@FILE` or `-`, so they stay out of argv.
    if command == teapot_api::commands::sessions::CREATE {
        let cwd = std::env::current_dir().map_err(|e| {
            CommandError::system("cwd-unreadable", format!("working directory: {e}"))
        })?;
        teapot_api::commands::sessions::resolve_input(args, &mut std::io::stdin().lock(), &cwd)?;
    }
    Ok(())
}

/// bn-6keo: the index and text of the first command word of `args` (after
/// the program; global flags and their values skipped), up to `--`.
fn first_word(args: &[OsString]) -> Option<(usize, String)> {
    let mut skip_value = false;
    for (at, arg) in args.iter().enumerate().skip(1) {
        let word = arg.to_string_lossy();
        if skip_value {
            skip_value = false;
            continue;
        }
        if word == "--" {
            return None;
        }
        if let Some(flag) = word.strip_prefix("--") {
            skip_value = !flag.contains('=')
                && teapot_api::registry::argv::global_flag(flag).is_some_and(|g| g.takes_value);
            continue;
        }
        if word.starts_with('-') {
            continue;
        }
        return Some((at, word.into_owned()));
    }
    None
}

/// bn-6keo: the `--project` of `args`, if given.
fn project_arg(args: &[OsString]) -> Option<std::path::PathBuf> {
    let mut words = args.iter().skip(1);
    while let Some(w) = words.next() {
        if w == "--" {
            return None;
        }
        if w == "--project" {
            return words.next().map(std::path::PathBuf::from);
        }
        if let Some(dir) = w.to_str().and_then(|w| w.strip_prefix("--project=")) {
            return Some(dir.into());
        }
    }
    None
}

/// bn-6keo: the running engine's script commands, as the CLI describes
/// commands; `None` when no engine runs. `quick` (a listing for help, which
/// is an extra section) waits at most [`route::LISTING_WAIT`] per step; a
/// word that must be resolved (bn-mn8z) waits as any routed command does.
fn engine_script_commands(
    project: Option<&std::path::Path>,
    engines: &dyn Engines,
    quick: bool,
) -> Result<Option<Vec<teapot_api::commands::script_commands::ScriptCommand>>, CommandError> {
    use teapot_api::commands::script_commands::LIST;
    let connected = if quick {
        engines.connect_for_listing(project)?
    } else {
        engines.connect(project)?
    };
    let Some(mut engine) = connected else {
        return Ok(None);
    };
    let call = Call {
        command: LIST.to_owned(),
        args: serde_json::json!({}),
        confirmation: Confirmation::None,
    };
    let envelope = engine.invoke(&call, &mut teapot_api::registry::NoItems)?;
    teapot_api::registry::from_wire(envelope.value)
        .map(Some)
        .map_err(|e| {
            CommandError::system(
                "engine-reply",
                format!("the engine's list of script commands did not parse: {e}"),
            )
        })
}

/// bn-6keo: script commands on the command line.
///
/// When the first command word is not a built-in noun or command, or the
/// line asks for the root help (`teapot help`, `teapot --help`), the CLI
/// asks the running engine for its script commands (`commands list`) and
/// adds them to `catalog`, so they parse, show `--help` and list in the
/// root help like built-ins. A dotted first word under a script noun
/// (`orders.dump`) is split into its words. With no engine running, a
/// first word that could only be a script command (no built-in is near it)
/// is exit 2 with the command that starts one.
///
/// Built-in help and built-in commands never depend on the engine (bn-61zf):
/// it is asked only for such a word or a root listing, within
/// [`route::LISTING_WAIT`] per step. When it cannot answer (a stale socket,
/// an engine that never replies, an older one, a garbage reply) the built-in
/// catalog is used as it is, and the returned note says why script commands
/// could not be listed.
///
/// # Errors
///
/// Exit 2 when no engine runs for such a word.
fn script_commands(
    args: &[OsString],
    catalog: Catalog,
    engines: &dyn Engines,
) -> Result<(Vec<OsString>, Catalog, Option<String>), CommandError> {
    let mut args = args.to_vec();
    let first = first_word(&args);
    let help_only = || args.iter().skip(1).any(|a| a == "--help" || a == "-h");
    let unknown = match &first {
        Some((_, word)) if word == "help" => false,
        Some((_, word)) => {
            let noun = word.split('.').next().unwrap_or_default();
            !catalog.knows(noun)
        }
        None => false,
    };
    let root_help = match &first {
        Some((_, word)) => word == "help",
        None => help_only(),
    };
    if !unknown && !root_help {
        return Ok((args, catalog, None));
    }
    let project = project_arg(&args);
    let mut note = None;
    let mut answered = false;
    let listed = match engine_script_commands(project.as_deref(), engines, root_help) {
        Ok(listed) => listed,
        // bn-mn8z: only the engine knows whether a script defines these
        // words, so a word that is no built-in is never called unknown
        // because the engine could not be asked: the error says so. An
        // engine that answers "no such command" (an older one) has answered.
        Err(e) if !root_help && e.reason() != "unknown-command" => {
            let words = first
                .as_ref()
                .map_or_else(String::new, |(_, w)| w.replace('.', " "));
            return Err(CommandError::system(
                "engine-unreachable",
                format!(
                    "teapot {} is not a built-in command, and the engine could not be asked whether a script defines it: {} ({})",
                    words.escape_default(),
                    e.message().chars().take(200).collect::<String>().escape_default(),
                    e.reason()
                ),
            )
            .with_fix("teapot proxy status"));
        }
        Err(_) if !root_help => {
            answered = true;
            None
        }
        // The help listing is an extra section: the built-in catalog
        // stands, and one note says why the script commands are missing.
        Err(e) => {
            note = Some(format!(
                "Note: script commands could not be listed: {} ({})",
                e.message()
                    .chars()
                    .take(200)
                    .collect::<String>()
                    .escape_default(),
                e.reason()
            ));
            None
        }
    };
    let Some(listed) = listed else {
        if let Some((_, word)) = first.filter(|_| unknown && note.is_none() && !answered)
            && teapot_api::commands::script_commands::is_name(&word)
            && catalog.suggest(&cli::words(&args)).is_empty()
        {
            let words = word.replace('.', " ");
            return Err(CommandError::system(
                "engine-not-running",
                format!(
                    "teapot {words} is not a built-in command; if a script defines it (t.command), it needs a running engine that loaded the script, and none runs for this project"
                ),
            )
            .with_fix("teapot proxy start"));
        }
        return Ok((args, catalog, note));
    };
    let extra =
        teapot_api::commands::script_commands::infos(&listed, &|name| catalog.get(name).is_some());
    let catalog = catalog
        .with(extra)
        .map_err(|e| CommandError::system(teapot_api::registry::reason::INTERNAL, e.to_string()))?;
    // A dotted word under a script noun is its words, so a misspelt verb
    // gets clap's nearest-verb suggestion as a built-in's does.
    if let Some((at, word)) = first
        && word.contains('.')
        && catalog.knows(word.split('.').next().unwrap_or_default())
    {
        let words: Vec<OsString> = word.split('.').map(OsString::from).collect();
        args.splice(at..=at, words);
    }
    Ok((args, catalog, None))
}

/// [`script_commands`], with its note (one line on stderr, never in front of
/// a JSON error: stderr stays parseable).
fn script_commands_noted(
    args: &[OsString],
    catalog: Catalog,
    engines: &dyn Engines,
    stderr: &mut dyn Write,
    style: &format::Style,
) -> Result<(Vec<OsString>, Catalog), CommandError> {
    let (args, catalog, note) = script_commands(args, catalog, engines)?;
    if let Some(note) = note
        && style.format != format::Format::Json
    {
        let _ = writeln!(stderr, "{note}");
    }
    Ok((args, catalog))
}

/// What a command's declaration says about how its text is laid out.
pub(crate) fn apply_spec(style: &mut format::Style, spec: &teapot_api::registry::CommandSpec) {
    style.blocks = spec.wide_as_blocks;
    style.ascii = spec.ascii_text;
    style.bool_words = spec.bool_words;
    style.rows_field = spec.rows_field.map(str::to_owned);
    style.facts = spec.facts_as_lines;
    style.omit_empty = spec.omit_empty;
    style.fields_given = !style.fields.is_empty();
    if style.fields.is_empty() {
        style.fields = spec.columns.iter().map(|c| (*c).to_owned()).collect();
    }
}

/// Runs one command line and returns the exit code.
#[allow(
    clippy::too_many_lines,
    reason = "the common front end keeps parse, route and format order together"
)]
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
    // bn-6keo: an unknown name may be a script command of the running engine.
    let (args, catalog) = match script_commands_noted(args, catalog, engines, stderr, &early) {
        Ok(found) => found,
        Err(e) => return errors::report(stderr, &e, &early),
    };
    let args = args.as_slice();
    let mut parsed = match catalog.parse(args) {
        Ok(p) => p,
        Err(e) => {
            return errors::clap_failure(&e, &catalog, &cli::words(args), &early, stdout, stderr);
        }
    };
    let mut style = parsed.globals.style(env);
    let info = parsed.info;
    // bn-2ru6: `proxy status` text is the summary too (its full record is
    // ~170 lines); `--fields` or `--json` give the full record.
    let summarize_status = style.fields.is_empty()
        && (style.format == format::Format::Pretty
            || (style.format == format::Format::Text
                && matches!(info.name(), "scan.start" | "proxy.status")));
    apply_spec(&mut style, info.spec());
    // bn-1nb: then `--client`, the TUI whose selection `@sel` is.
    if let Err(e) = tui::apply_globals(&mut parsed, &catalog) {
        return errors::report(stderr, &e, &style);
    }
    if info.name() == teapot_api::commands::demo::NAME {
        return demo::run(
            parsed.args,
            parsed.globals.project.as_deref().map(std::path::Path::new),
            env,
            stdout,
            stderr,
            &style,
        );
    }
    let project = parsed.globals.project.clone();
    let printed = printed::Printed::new(project.as_deref(), env.cwd.as_deref(), &env.vars);
    let fixed = |e: CommandError| printed.error(e);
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
        Err(e) => return errors::report(stderr, &fixed(e), &style),
    };
    if backend.reaches_engine()
        && let Err(e) = absolute_paths(info.spec(), &mut parsed.args)
    {
        return errors::report(stderr, &fixed(e), &style);
    }
    if let Err(e) = read_inputs(info.name(), &mut parsed.args) {
        return errors::report(stderr, &fixed(e), &style);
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
    let (words, look) = (info.spec().words(), info.spec().preview);
    // bn-obj1: JSON output (flag or `TEAPOT_FORMAT`) never waits on a yes/no
    // question, even at a terminal; the caller gets the structured refusal.
    let json = style.format == format::Format::Json;
    let mut typed_only = prompt.map(|p| (json, route::TypedOnly(p)));
    let prompt = typed_only.as_mut().map(|(json, p)| {
        if *json {
            p as &mut dyn Prompt
        } else {
            &mut *p.0
        }
    });
    // bn-2boh: a waited scan's progress on stderr, erased (the reporter
    // dropped) before the result is printed.
    let reporter = (backend.reaches_engine()
        && progress::wanted(&call.command, &call.args, &style, env))
    .then(|| progress::Reporter::start(engines, project.clone(), env.term_dumb))
    .flatten();
    let result = printed.result({
        let mut items = PrintItems::new(stdout, &style, info.spec().json_only_items);
        route::invoke(&mut *backend, call, &words, look, prompt, &mut items)
    });
    drop(reporter);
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
            let envelope = if summarize_status
                && let Some(summary) = format::status_summary(info.name(), &envelope)
            {
                style.fields.clear();
                summary
            } else {
                envelope
            };
            let document = info
                .spec()
                .document
                .filter(|_| style.format != format::Format::Json)
                .map(|field| {
                    format::write_document(stdout, stderr, &envelope, field, &style, env.stdout_tty)
                });
            // bn-6keo: a script command's result is laid out by its shape.
            let script = info.is_dynamic();
            let written =
                document.unwrap_or_else(|| format::write_result(stdout, &envelope, &style, script));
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
        assert_eq!(
            out,
            "id  bytes  text\n1   2      hi\nNext: teapot debug echo again\n"
        );
        // bn-20av: `--no-header` drops the header row.
        let (_, out, _) = run_args(&["teapot", "debug", "echo", "hi", "--no-header"]);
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
