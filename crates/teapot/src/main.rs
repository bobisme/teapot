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
// bn-3czy: engine pipe.
mod engine_pipe;
mod errors;
mod format;
mod globals;
mod guide;
// bn-gwy8: oob serve|client.
mod oob;
mod printed;
mod progress;
// bn-2id7: proxy qr.
mod qr;
mod quickstart;
// bn-1n7m: --remote.
mod remote;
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
    // bn-4u95v: a detached engine masks its own standard output and error
    // before anything else runs: the process that started it shows that
    // text, and only this process knows the secrets it registers.
    teapot_engine::obs::stderr_mask::install(&env.vars);
    let code = main_with(&args, &env);
    teapot_engine::obs::stderr_mask::finish();
    code
}

/// [`main`] once the standard streams are set up.
fn main_with(args: &[OsString], env: &Env) -> ExitCode {
    // bn-1zne: under the tests, end with the test that started this process
    // (debug builds, and only when TEAPOT_TEST_OWNER is set).
    teapot_engine::test_owner::watch(&env.vars);
    // bn-3czy: `teapot engine pipe`, before anything that may reach an
    // engine; standard output carries only the protocol.
    if engine_pipe::wanted(args) {
        let exit = engine_pipe::run(
            args,
            env,
            std::io::stdin(),
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        );
        return ExitCode::from(exit.code());
    }
    // bn-gwy8: `teapot oob ...`, the out-of-band server and its clients;
    // never an engine.
    if oob::wanted(args) {
        let exit = oob::run(args, env, &mut std::io::stdout(), &mut std::io::stderr());
        return ExitCode::from(exit.code());
    }
    // bn-1nb: `teapot` (with only start flags) at a terminal opens the TUI.
    if env.stdout_tty
        && env.stdin_tty
        && let Some(tui_args) = tui::wants_tui(args)
    {
        let style = globals::prescan(args, env);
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
        args,
        env,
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
/// the text. bn-1n7m: the files it reads are listed in
/// [`remote::READ_HERE`], which the `--remote` path check uses.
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
    // M6.5 (notes/m6-5-layout.md): token commands read `TOKEN` given as `-`
    // or `@FILE` here (`token::resolve_input`); each bone adds its command.
    // bn-1645: token decode.
    // bn-2znx: token edit|sign.
    // bn-1r3d: token crack.
    if matches!(
        command,
        teapot_api::commands::token::DECODE
            | teapot_api::commands::token_edit::EDIT
            | teapot_api::commands::token_crack::CRACK
    ) {
        teapot_api::commands::token::resolve_input(args, &mut std::io::stdin().lock())?;
    }
    if command == teapot_api::commands::token_edit::SIGN {
        teapot_api::commands::token_edit::resolve_sign_input(args, &mut std::io::stdin().lock())?;
    }
    // bn-1hvi: token attack reads --public-key, --key and --own-key here.
    if command == teapot_api::commands::token_attack::NAME {
        teapot_api::commands::token_attack::resolve_input(args, &mut std::io::stdin().lock())?;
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
                    teapot_api::registry::clipped_for_record(e.message(), 200).escape_default(),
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
    style.null_words = spec.null_words;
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
    // bn-1n7m: with `--remote`, every engine is the one on DEST; nothing
    // below opens a local project or runs a handler here.
    let remote = match remote::scan(args).and_then(|dest| {
        dest.map(|dest| remote::Remote::new(&dest, project_arg(args).as_deref()))
            .transpose()
    }) {
        Ok(remote) => remote,
        Err(e) => return errors::report(stderr, &e, &early),
    };
    let remote_engines = remote.clone().map(route::RemoteEngines::new);
    let engines: &dyn Engines = match &remote_engines {
        Some(remote) => remote,
        None => engines,
    };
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
    // bn-1n7m: clap read `--remote` as the scan did, or nothing runs; a
    // command that starts an engine or runs here is refused before ssh.
    if parsed.globals.remote.as_deref() != remote.as_ref().map(remote::Remote::dest) {
        let e = CommandError::usage(
            "remote-ambiguous",
            "--remote is given where it is not read as the global flag; give it once, before the command",
        )
        .with_fix("teapot --remote user@host proxy status");
        return errors::report(stderr, &e, &style);
    }
    if let Some(remote) = &remote
        && let Err(e) = remote.refuse_local(info.name(), &parsed.args)
    {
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
    let printed = remote.as_ref().map_or_else(
        || printed::Printed::new(project.as_deref(), env.cwd.as_deref(), &env.vars),
        printed::Printed::remote,
    );
    let fixed = |e: CommandError| printed.error(e);
    // bn-1n7m: a file argument under `--remote` is the remote host's; a
    // relative one is refused before ssh starts.
    if let Some(remote) = &remote
        && let Err(e) = remote::check_paths(info.spec(), info.name(), &parsed.args, remote.dest())
    {
        return errors::report(stderr, &fixed(e), &style);
    }
    let mut backend = match route::select(info, project.as_deref(), engines, || {
        if remote.is_some() {
            // `RemoteEngines` never answers "no engine": fail closed.
            Err(CommandError::system(
                teapot_api::registry::reason::INTERNAL,
                "--remote found no engine and nothing may run here",
            ))
        } else if info.name() == teapot_api::commands::proxy::START {
            // bn-6vy: with no engine, `proxy start` runs one from here.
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
    if remote.is_none()
        && backend.reaches_engine()
        && let Err(e) = absolute_paths(info.spec(), &mut parsed.args)
    {
        return errors::report(stderr, &fixed(e), &style);
    }
    if let Err(e) = read_inputs(info.name(), &mut parsed.args) {
        return errors::report(stderr, &fixed(e), &style);
    }
    // bn-2id7: `--invert` changes only how `proxy qr` is drawn here.
    let invert = info.name() == teapot_api::commands::proxy_qr::NAME
        && parsed
            .args
            .get("invert")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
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
        // bn-2id7: the setup URL encoded and drawn here (`qr`).
        Ok(mut envelope) if info.name() == teapot_api::commands::proxy_qr::NAME => {
            if let Err(e) = qr::attach(&mut envelope) {
                return errors::report(stderr, &e, &style);
            }
            if qr::write(stdout, &envelope, &style, invert).is_err() {
                return Exit::System;
            }
            envelope.exit
        }
        Ok(envelope) => {
            let envelope = if summarize_status
                && let Some(summary) = format::status_summary(info.name(), &envelope)
            {
                style.fields.clear();
                style.fold_long = true;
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

    /// bn-13yf round 12: the clap error path (a word `flows show 1` does not
    /// take, repeated by clap's text and the JSON message) withholds the
    /// value of every sensitive name, in every separator and spacing and
    /// both key quotings, generated from the one list
    /// (TESTMARKER-13yf-clap-name-matrix). The catalog is built once.
    #[test]
    fn a_clap_error_withholds_every_sensitive_value_in_every_form() {
        use teapot_core::redact::{sensitive_exact_names, sensitive_name_parts};
        const OPAQUE: &str = "OPAQUE13YF";
        let catalog = catalog().expect("builds");
        // bn-13yf round 13: bare, quoted, and quoted values whose end a
        // scanner can get wrong (the secret where a wrong end leaks it).
        let value_forms = |v: &str| -> Vec<String> {
            let mut out = vec![v.to_owned(), format!("\"{v}\"")];
            for n in 1..=6 {
                let run = "\\".repeat(n);
                out.push(if n % 2 == 1 {
                    format!("\"pre{run}\"{v}\"")
                } else {
                    format!("\"{v}{run}\"")
                });
            }
            out.push(format!("'pre\\'{v}'"));
            out.push(format!("\"pre\\\"{v}"));
            out.push(format!("\"{v}"));
            out
        };

        // Every listed name; its `x-` and `_token` forms reach the same
        // recorder and are in teapot-api's `name_matrix`.
        let names = sensitive_exact_names().iter().chain(sensitive_name_parts());
        let spacings = [("", ""), ("", " "), ("", "\t"), (" ", ""), (" ", " ")];
        let (mut cases, mut leaked) = (0, Vec::new());
        for (i, name) in names.enumerate() {
            for sep in ['=', ':'] {
                // A representative slice per name: every spacing, the key
                // quoting turning with the spacing and the name (so every
                // pair of them is met across the names), a quoted value now
                // and then; and always the bare `name = value`.
                // The value forms past the first two turn with the name and
                // the separator, each with its own spacing and key quoting.
                let forms = value_forms(OPAQUE);
                let slice = spacings
                    .into_iter()
                    .enumerate()
                    .map(|(n, (before, after))| {
                        (
                            ["", "\"", "'"][(n + i) % 3],
                            before,
                            after,
                            forms[usize::from((n + i) % 4 == 0)].clone(),
                        )
                    })
                    .chain(
                        (2..forms.len())
                            .filter(|f| (f + i + usize::from(sep == ':')) % 2 == 0)
                            .map(|f| {
                                let (before, after) = spacings[(f + i) % spacings.len()];
                                (
                                    ["", "\"", "'"][(f + i) % 3],
                                    before,
                                    after,
                                    forms[f].clone(),
                                )
                            }),
                    );
                for (key_quote, before, after, value) in
                    slice.chain([("", " ", " ", OPAQUE.to_owned())])
                {
                    let n = before.len() + after.len();
                    let word = format!("{key_quote}{name}{key_quote}{before}{sep}{after}{value}");
                    // Text and JSON in turn.
                    let json = (n + usize::from(sep == ':')) % 2 == 1;
                    let mut args: Vec<OsString> = ["teapot", "flows", "show", "1", word.as_str()]
                        .iter()
                        .map(OsString::from)
                        .collect();
                    if json {
                        args.push("--json".into());
                    }
                    let early = globals::prescan(&args, &Env::default());
                    let Err(e) = catalog.parse(&args) else {
                        panic!("{word:?} parses");
                    };
                    let (mut out, mut err) = (Vec::new(), Vec::new());
                    let _ = errors::clap_failure(
                        &e,
                        &catalog,
                        &cli::words(&args),
                        &early,
                        &mut out,
                        &mut err,
                    );
                    cases += 1;
                    let shown = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out),
                        String::from_utf8_lossy(&err)
                    );
                    if shown.contains(OPAQUE) {
                        leaked.push(format!("{word:?} json={json}: {shown}"));
                    }
                }
            }
        }
        assert!(
            leaked.is_empty(),
            "{} of {cases} clap errors leave the value:\n{}",
            leaked.len(),
            leaked.join("\n")
        );
    }

    /// bn-13yf round 14: a clap error quoting a JSON key in any spelling
    /// (`\uXXXX` anywhere, all escaped, `\/`, a surrogate pair, a key that
    /// hides its name; plain and shown inside a string) withholds the value
    /// of a sensitive one and of a lookalike of one, and keeps a different
    /// non-ASCII name's
    /// (TESTMARKER-13yf-clap-key-encodings). A slice: every spelling of
    /// every name, the form and separator turning with them.
    #[test]
    fn a_clap_error_reads_every_key_spelling_decoded() {
        use teapot_core::redact::{Redactor, scan, sensitive_exact_names, sensitive_name_parts};
        const OPAQUE: &str = "OPAQUE13YF";
        let catalog = catalog().expect("builds");
        let redactor = Redactor::standard();
        let (mut cases, mut leaked, mut widened) = (0, Vec::new(), Vec::new());
        let names = sensitive_exact_names().iter().chain(sensitive_name_parts());
        let groups = names
            .map(|name| scan::spellings(name))
            .chain([scan::kept_spellings()]);
        for (i, spellings) in groups.enumerate() {
            for (j, spelling) in spellings.into_iter().enumerate() {
                let withheld = spelling.imitates
                    || spelling
                        .decoded
                        .as_deref()
                        .is_none_or(|n| redactor.is_sensitive_name(n.as_bytes()));
                let sep = [':', '='][(i + j) % 2];
                let (written, escaped) = (&spelling.written, spelling.escaped());
                let word = match (i + j) % 3 {
                    0 => format!("{{\"{written}\"{sep}\"{OPAQUE}\"}}"),
                    1 => format!("{{\"{written}\"{sep} {OPAQUE}}}"),
                    _ => format!("\"{{\\\"{escaped}\\\"{sep}\\\"{OPAQUE}\\\"}}\""),
                };
                let args: Vec<OsString> = ["teapot", "flows", "show", "1", word.as_str()]
                    .iter()
                    .map(OsString::from)
                    .collect();
                let early = globals::prescan(&args, &Env::default());
                let Err(e) = catalog.parse(&args) else {
                    panic!("{word:?} parses");
                };
                let (mut out, mut err) = (Vec::new(), Vec::new());
                let _ = errors::clap_failure(
                    &e,
                    &catalog,
                    &cli::words(&args),
                    &early,
                    &mut out,
                    &mut err,
                );
                cases += 1;
                let shown = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&err)
                );
                match (withheld, shown.contains(OPAQUE)) {
                    (true, true) => leaked.push(format!("{word:?}: {shown}")),
                    (false, false) => widened.push(format!("{word:?}: {shown}")),
                    _ => {}
                }
            }
        }
        assert!(
            leaked.is_empty() && widened.is_empty(),
            "{} of {cases} clap errors leave the value, {} withhold a kept one:\n{}\n--\n{}",
            leaked.len(),
            widened.len(),
            leaked.join("\n"),
            widened.join("\n")
        );
    }

    /// bn-13yf round 15: a clap error quoting a wrapped key (`` `n` ``,
    /// `**n**`, `[n]`, `«n»`, mixed: `scan::wrapped`) withholds the value of a
    /// sensitive name and keeps a wrapped word of `scan::KEPT_WORDS`'s
    /// (TESTMARKER-13yf-clap-wrapped-keys). A slice: every wrapper of every
    /// name, the separator and value form turning with them.
    /// bn-13yf round 16: a clap error reads a field by the one header-kind
    /// decision: no token of a multi-word or multi-cookie value under any
    /// field name, in any spelling, survives
    /// (TESTMARKER-13yf-clap-header-kinds).
    #[test]
    fn a_clap_error_masks_every_field_by_its_kind() {
        use teapot_core::redact::scan;
        let catalog = catalog().expect("builds");
        // A default run reads one value of every kind (`scan::sampled_field_cases`);
        // `TEAPOT_FULL_TESTS=1` reads every case (bn-2v9p).
        let all = scan::field_cases();
        assert!(all.len() > 5_000, "{}", all.len());
        let kinds = |cases: &[scan::FieldCase]| {
            cases
                .iter()
                .map(|c| c.kind)
                .collect::<std::collections::BTreeSet<_>>()
        };
        let cases = scan::sampled_field_cases();
        eprintln!("sample offset {}", scan::sample_offset());
        assert_eq!(kinds(&cases), kinds(&all), "every kind is read");
        let mut leaked = Vec::new();
        for case in &cases {
            let args: Vec<OsString> = ["teapot", "flows", "show", "1", case.text.as_str()]
                .iter()
                .map(OsString::from)
                .collect();
            let early = globals::prescan(&args, &Env::default());
            let Err(e) = catalog.parse(&args) else {
                panic!("{:?} parses", case.text);
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let _ =
                errors::clap_failure(&e, &catalog, &cli::words(&args), &early, &mut out, &mut err);
            let shown = format!(
                "{}{}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
            if case.secrets.iter().any(|s| shown.contains(s)) {
                leaked.push(format!("{:?}: {shown}", case.text));
            }
        }
        assert!(
            leaked.is_empty(),
            "{} of {} clap errors leave a value token:\n{}",
            leaked.len(),
            cases.len(),
            leaked[..leaked.len().min(5)].join("\n")
        );
    }

    /// th-1p6cny: a clap error never shows a part of a sensitive value
    /// glued after another, and keeps the text after a white space
    /// delimiter where every part closes (it reads a word with `=` as a
    /// query, where `,` and `;` join). Generated cases
    /// (`PROPTEST_CASES`, else 2,000).
    #[test]
    fn a_clap_error_withholds_every_part_of_a_value() {
        use teapot_core::redact::scan;
        let catalog = catalog().expect("builds");
        // 2,000 seeds in a full run (`TEAPOT_FULL_TESTS=1`), else 300 from
        // a rotating start (bn-2v9p); `PROPTEST_CASES` sets the count.
        let wanted = scan::parts_cases_wanted(if scan::full_tests() { 2_000 } else { 300 });
        let start = if scan::full_tests() {
            0
        } else {
            scan::sample_offset() as u64 * 7_919
        };
        eprintln!("sample offset {}", scan::sample_offset());
        let (mut leaked, mut widened) = (Vec::new(), Vec::new());
        let mut checked_kept = 0;
        for seed in start..start + wanted {
            let case = scan::seeded_parts_case(seed);
            let args: Vec<OsString> = ["teapot", "flows", "show", "1", case.text.as_str()]
                .iter()
                .map(OsString::from)
                .collect();
            let early = globals::prescan(&args, &Env::default());
            let Err(e) = catalog.parse(&args) else {
                panic!("{:?} parses", case.text);
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let _ =
                errors::clap_failure(&e, &catalog, &cli::words(&args), &early, &mut out, &mut err);
            let shown = format!(
                "{}{}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
            if shown.contains(scan::PART_SECRET) {
                leaked.push(format!("{:?}: {shown}", case.text));
            }
            if case.provable && case.spaced {
                checked_kept += 1;
                if !shown.contains(scan::PART_KEPT) {
                    widened.push(format!("{:?}: {shown}", case.text));
                }
            }
        }
        assert!(checked_kept > 0, "no case checks the kept text");
        assert!(
            leaked.is_empty() && widened.is_empty(),
            "{} of {wanted} clap errors leave a part, {} withhold the kept text:\n{}\n--\n{}",
            leaked.len(),
            widened.len(),
            leaked[..leaked.len().min(5)].join("\n"),
            widened[..widened.len().min(5)].join("\n")
        );
    }

    /// bn-3jfd: a clap error never repeats the secret of a
    /// `user:secret@host` token (no scheme, `git` or proxy style, quoted,
    /// bracketed, after `=` or a URL's scheme), and keeps a kept text
    /// (`user@host`, a time before `@`). The matrix:
    /// `scan::userinfo_cases` (a slice by default, all of it under
    /// `TEAPOT_FULL_TESTS=1`).
    #[test]
    fn a_clap_error_never_repeats_a_userinfo_secret() {
        use teapot_core::redact::scan;
        let catalog = catalog().expect("builds");
        eprintln!("sample offset {}", scan::sample_offset());
        // clap quotes the word (`'text'`): `scan::userinfo_failures_quoted`.
        let failures = scan::userinfo_failures_quoted(|text| {
            let args: Vec<OsString> = ["teapot", "flows", "show", "1", text]
                .iter()
                .map(OsString::from)
                .collect();
            let early = globals::prescan(&args, &Env::default());
            let Err(e) = catalog.parse(&args) else {
                panic!("{text:?} parses");
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let _ =
                errors::clap_failure(&e, &catalog, &cli::words(&args), &early, &mut out, &mut err);
            format!(
                "{}{}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            )
        });
        assert!(failures.is_empty(), "{}", failures.report());
    }

    /// bn-oex6: a clap error quoting a sensitive key's container value
    /// withholds it whole and keeps a non-sensitive key's
    /// (TESTMARKER-oex6-clap-containers), with any count of wrapper
    /// characters before it (th-iio7gz). A slice: every 53rd case of the three
    /// matrices (with the backslash one, th-rvg6ax), the key form, wrapper,
    /// count and backslash run turning with them.
    #[test]
    fn a_clap_error_withholds_every_container_value() {
        use teapot_core::redact::scan;
        let catalog = catalog().expect("builds");
        // A full run (`TEAPOT_FULL_TESTS=1`) reads every 53rd case; a default
        // one every 211th from a rotating start (bn-2v9p). The fragments are
        // few and always all read. name_matrix.rs reads every case.
        let (stride, floor) = if scan::full_tests() {
            (53, 900)
        } else {
            (211, 220)
        };
        eprintln!("sample offset {}", scan::sample_offset());
        let cases: Vec<scan::ContainerCase> = scan::sample(
            scan::container_cases()
                .into_iter()
                .chain(scan::wrapper_count_cases())
                .chain(scan::backslash_cases())
                .chain(scan::unproven_cases())
                .collect(),
            stride,
        )
        .into_iter()
        .chain(scan::fragment_cases())
        .collect();
        assert!(cases.len() > floor, "{}", cases.len());
        assert!(
            cases.iter().any(|c| c.withheld) && cases.iter().any(|c| !c.withheld),
            "both a withheld and a kept case"
        );
        let (mut leaked, mut widened) = (Vec::new(), Vec::new());
        for case in &cases {
            let args: Vec<OsString> = ["teapot", "flows", "show", "1", case.text.as_str()]
                .iter()
                .map(OsString::from)
                .collect();
            let early = globals::prescan(&args, &Env::default());
            let Err(e) = catalog.parse(&args) else {
                panic!("{:?} parses", case.text);
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let _ =
                errors::clap_failure(&e, &catalog, &cli::words(&args), &early, &mut out, &mut err);
            let shown = format!(
                "{}{}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
            match (case.withheld, shown.contains(scan::CONTAINER_SECRET)) {
                (true, true) => leaked.push(format!("{:?}: {shown}", case.text)),
                (false, false) => widened.push(format!("{:?}: {shown}", case.text)),
                _ => {}
            }
        }
        assert!(
            leaked.is_empty() && widened.is_empty(),
            "{} of {} clap errors leave the value, {} withhold a kept one:\n{}\n--\n{}",
            leaked.len(),
            cases.len(),
            widened.len(),
            leaked[..leaked.len().min(5)].join("\n"),
            widened[..widened.len().min(5)].join("\n")
        );
    }

    #[test]
    fn a_clap_error_reads_every_wrapped_key() {
        use teapot_core::redact::{scan, sensitive_exact_names, sensitive_name_parts};
        const OPAQUE: &str = "OPAQUE13YF";
        let catalog = catalog().expect("builds");
        let values = [
            OPAQUE.to_owned(),
            format!("\"{OPAQUE}\""),
            format!("`{OPAQUE}`"),
            format!("Digest {OPAQUE}"),
        ];
        let mut words = Vec::new();
        let names = sensitive_exact_names()
            .iter()
            .chain(sensitive_name_parts())
            .chain(&["Authorization"]);
        for (i, name) in names.enumerate() {
            for (j, key) in scan::wrapped(name).into_iter().enumerate() {
                let sep = [':', '='][(i + j) % 2];
                let value = if name.to_ascii_lowercase().ends_with("authorization") {
                    &values[3]
                } else {
                    &values[(i + j) % 3]
                };
                words.push((format!("{key}{sep} {value}"), true));
            }
        }
        for word in scan::KEPT_WORDS {
            for key in scan::wrapped(word) {
                words.push((format!("{key}: {OPAQUE}"), false));
            }
        }
        let (mut leaked, mut widened) = (Vec::new(), Vec::new());
        for (word, withheld) in &words {
            let args: Vec<OsString> = ["teapot", "flows", "show", "1", word.as_str()]
                .iter()
                .map(OsString::from)
                .collect();
            let early = globals::prescan(&args, &Env::default());
            let Err(e) = catalog.parse(&args) else {
                panic!("{word:?} parses");
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let _ =
                errors::clap_failure(&e, &catalog, &cli::words(&args), &early, &mut out, &mut err);
            let shown = format!(
                "{}{}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
            match (withheld, shown.contains(OPAQUE)) {
                (true, true) => leaked.push(format!("{word:?}: {shown}")),
                (false, false) => widened.push(format!("{word:?}: {shown}")),
                _ => {}
            }
        }
        assert!(
            leaked.is_empty() && widened.is_empty(),
            "{} of {} clap errors leave the value, {} withhold a kept one:\n{}\n--\n{}",
            leaked.len(),
            words.len(),
            widened.len(),
            leaked.join("\n"),
            widened.join("\n")
        );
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
