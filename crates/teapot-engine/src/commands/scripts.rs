//! Handlers of `scripts list`, `scripts reload` and `scripts run` (bn-3j1u).
//!
//! `list` runs offline too (files only; no counters): it finds the scripts
//! with `teapot_lua::loader::discover` and says none is loaded. With an
//! engine it shows `Lua::scripts()` (what the last load did). `reload` calls
//! `Lua::reload_scripts`; the directory scan runs on a thread of its own,
//! not on an async worker. `run` starts a `teapot_lua::ops::JobKind::RunFile`
//! job (a project file must be trusted; a file outside the script
//! directories must be the user's own, and is refused while the policy is
//! locked). Audit rows for reload and run come from the registry's audit
//! middleware (both are mutating); `list` is read-only and has none.
//!
//! Owner: bn-3j1u. Types: `teapot_api::commands::scripts`.

use std::fmt::Write as _;
use std::fs;
use std::future::{Future, ready};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use teapot_api::commands::checks::state as check_state;
use teapot_api::commands::scripts::{
    HookRow, ReloadResult, RunResult, ScriptCheckRow, ScriptLeadRow, ScriptRow, ScriptsList,
    ScriptsListArgs, ScriptsReload, ScriptsReloadArgs, ScriptsRun, ScriptsRunArgs, state,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::dirs::Env;
use teapot_lua::error::{ErrorKind, ScriptError};
use teapot_lua::loader::{Places, bundled, discover_opened};
use teapot_lua::ops::{Caller, JobError, JobKind, OpError};
use teapot_lua::registrations::Registrations;
use teapot_lua::script::{ScriptId, Source};

use super::Offline;
use super::projects::{ProjectCtx, located};
use crate::checks::Registry;
use crate::engine::EngineCtx;
use crate::lua::commands::run_job;
use crate::lua::health::{self, CheckHealth, HealthReport, ScriptHealth};
use crate::lua::loader::{
    LoadError, ScriptDirs, ScriptEntry, ScriptSet, ScriptStatus, TrustCheck, off_worker,
};
use crate::lua::refusals::Refusals;
use crate::lua::trust::{Verdict, open_nonblocking, untrusted_message};

/// The most rows `scripts list` returns; scripts are files in two
/// directories, and a directory holding more is a mistake worth saying so.
const MAX_ROWS: usize = 1_000;

// ---- Rows ---------------------------------------------------------------------

/// The place of a script as a word.
fn place(source: Source) -> String {
    source.as_str().to_owned()
}

/// `at:line: message`, or `at: message` when Lua gave no line.
fn at_line(at: &str, line: Option<u32>, message: &str) -> String {
    line.map_or_else(
        || format!("{at}: {message}"),
        |line| format!("{at}:{line}: {message}"),
    )
}

fn located_error(id: &ScriptId, error: &ScriptError) -> String {
    let at = id
        .path
        .as_ref()
        .map_or_else(|| id.name.clone(), |p| p.display().to_string());
    at_line(&at, error.line, &error.message)
}

/// The hooks of a script, structured (bn-2kig): the event, the filter and
/// the line as fields, and the display string the text table shows.
fn hooks_of(registrations: &Registrations) -> Vec<HookRow> {
    registrations
        .hooks
        .iter()
        .map(|h| {
            let mut text = h.event.as_str().to_owned();
            if let Some(filter) = &h.filter {
                text.push(' ');
                text.push_str(filter);
            }
            if let Some(line) = h.line {
                let _ = write!(text, " (line {line})");
            }
            HookRow {
                event: h.event.as_str().to_owned(),
                filter: h.filter.clone(),
                line: h.line,
                text,
            }
        })
        .collect()
}

/// The checks of a script (bn-2kig), each with its state in the check
/// registry: the registration of this script and id, when the registry has
/// it, else `not-loaded`.
fn checks_of(
    registrations: &Registrations,
    script: &str,
    registry: &Registry,
) -> Vec<ScriptCheckRow> {
    registrations
        .checks
        .iter()
        .map(|c| {
            let state = registry
                .entries()
                .iter()
                .find(|e| e.origin.script() == Some(script) && e.check.id == c.id)
                .map_or(check_state::NOT_LOADED, |e| e.state.as_str());
            ScriptCheckRow {
                id: c.id.clone(),
                kind: c.kind.as_str().to_owned(),
                severity: c.severity.as_str().to_owned(),
                line: c.line,
                state: state.to_owned(),
            }
        })
        .collect()
}

/// The lead rules of a script (bn-2kig). A rule runs while its script does:
/// `state` is the script row's state (`running` runs them, `disabled` stops
/// them, anything else means nothing of the script runs).
fn leads_of(registrations: &Registrations, script_state: &str) -> Vec<ScriptLeadRow> {
    let state = match script_state {
        state::RUNNING => check_state::ENABLED,
        state::DISABLED => check_state::DISABLED,
        _ => check_state::NOT_LOADED,
    };
    registrations
        .leads
        .iter()
        .map(|l| ScriptLeadRow {
            id: l.id.clone(),
            weight: l.weight,
            line: l.line,
            state: state.to_owned(),
        })
        .collect()
}

/// A row with nothing but identity; the callers fill in the state.
fn blank(id: &ScriptId, state: &str, generation: Option<u64>) -> ScriptRow {
    ScriptRow {
        name: id.name.clone(),
        source: place(id.source),
        state: state.to_owned(),
        file: id.path.as_ref().map(|p| p.display().to_string()),
        generation,
        hooks: Vec::new(),
        checks: Vec::new(),
        leads: Vec::new(),
        commands: Vec::new(),
        signatures: Vec::new(),
        error: None,
        error_line: None,
        error_kind: None,
        previous_running: false,
        overridden_by: None,
        note: None,
        fix: None,
        calls: 0,
        errors: 0,
        limit_hits: 0,
        timeouts: 0,
        busy: 0,
        p95_us: None,
        consecutive_failures: 0,
        last_failure: None,
        refused_sends: 0,
        last_refused_send: None,
    }
}

/// Puts each script's refused sends in its row (bn-17me): the count, the
/// last one, and that one in the note (the text table has no column for it).
fn with_refusals(rows: &mut [ScriptRow], refusals: &Refusals) {
    // An overridden row shares its name with the script that ran instead.
    for row in rows.iter_mut().filter(|r| r.state != state::OVERRIDDEN) {
        let Some(refused) = refusals.of_script(&row.name) else {
            continue;
        };
        row.refused_sends = refused.refused;
        let Some(last) = refused.last else {
            continue;
        };
        let text = format!("{} to {} at {}", last.reason, last.destination, last.at);
        let note = format!(
            "{} refused send{}, the last {text}",
            refused.refused,
            if refused.refused == 1 { "" } else { "s" }
        );
        row.note = Some(match row.note.take() {
            Some(before) => format!("{before}; {note}"),
            None => note,
        });
        row.last_refused_send = Some(text);
    }
}

/// The note and fix of an untrusted project script (bn-2o5i): whether it
/// changed since it was trusted, what it would override once trusted, and
/// the command that trusts it.
fn mark_untrusted(row: &mut ScriptRow, changed: bool, would_override: Option<Source>) {
    state::UNTRUSTED.clone_into(&mut row.state);
    let mut note = if changed {
        "changed since trusted, so nothing of it runs".to_owned()
    } else {
        "not trusted, so nothing of it runs".to_owned()
    };
    if let Some(by) = would_override {
        let _ = write!(note, "; it would override {by} once trusted");
    }
    row.note = Some(note);
    row.fix = Some(CommandLine::with_classed(
        "teapot scripts trust {}",
        &[(ArgClass::Filter, &row.name)],
    ));
}

/// Puts a script's health in its row: the counters, the last failure and,
/// for a disabled script, the state, the reason and the fix (bn-30oe). The
/// report's `state` and `reason` are `Health::disabled`'s answer (bn-240q):
/// disabled by failures, by the watchdog, or because Lua is off, all read
/// the same.
fn with_health(row: &mut ScriptRow, health: &ScriptHealth, lua_off: bool) {
    row.calls = health.total.calls;
    row.errors = health.total.errors;
    row.limit_hits = health.total.limits;
    row.timeouts = health.total.timeouts;
    row.busy = health.total.busy;
    row.p95_us = health.p95_us;
    row.consecutive_failures = u64::from(health.consecutive_failures);
    if let Some(failure) = &health.last_failure {
        row.last_failure = Some(failure_text(failure));
    }
    // A loaded script, or one a replacement left out (bn-240q).
    let left_out = row.error_kind.as_deref() == Some(ErrorKind::Disabled.as_str());
    if health.state != health::DISABLED || !(row.state == state::RUNNING || left_out) {
        // bn-339l: a running script with a failed hook call says which one
        // in the note column (the text table has no column for it).
        if row.state == state::RUNNING
            && row.note.is_none()
            && let Some(last) = &row.last_failure
        {
            row.note = Some(format!("last failure: {last}"));
        }
        return;
    }
    state::DISABLED.clone_into(&mut row.state);
    if let Some(failure) = &health.last_failure {
        let at = row.file.clone().unwrap_or_else(|| row.name.clone());
        row.error = Some(at_line(&at, failure.line, &failure.message));
        row.error_line = failure.line;
        row.error_kind = Some(failure.kind.clone());
    }
    let fix = if lua_off {
        health::FIX_RESTART
    } else {
        health::FIX_RELOAD
    };
    row.fix = Some(CommandLine::fixed(fix));
    let reason = health.reason.as_deref().unwrap_or("disabled");
    row.note = Some(if lua_off {
        format!("{reason}. Fix the script, then restart the engine (`{fix}`)")
    } else {
        format!(
            "disabled: {reason}; its hooks are not called. Fix the script, then run `{fix}` (a reload enables it again)"
        )
    });
}

/// `request hook, line 12: boom`; a failure of no hook (the watchdog's) is
/// its message alone.
fn failure_text(failure: &health::Failure) -> String {
    if failure.hook.is_empty() {
        return failure.message.clone();
    }
    let line = failure
        .line
        .map_or_else(String::new, |l| format!(", line {l}"));
    format!("{} hook{line}: {}", failure.hook, failure.message)
}

/// One row of what the engine loaded.
fn engine_row(
    entry: &ScriptEntry,
    generation: u64,
    health: &HealthReport,
    registry: &Registry,
) -> ScriptRow {
    let mut row = blank(&entry.id, state::RUNNING, Some(generation));
    row.hooks = hooks_of(&entry.registrations);
    row.checks = checks_of(&entry.registrations, &entry.id.name, registry);
    row.commands = entry
        .registrations
        .commands
        .iter()
        .map(|c| c.name.clone())
        .collect();
    // bn-1jao: the challenge signature ids it declared.
    row.signatures = entry
        .registrations
        .signatures
        .iter()
        .map(|s| s.signature.id.clone())
        .collect();
    match &entry.status {
        ScriptStatus::Loaded => {}
        ScriptStatus::Failed {
            error,
            previous_running,
        } => {
            // After a failed reload the older revision may run on:
            // `previous_running` says so; the state is about the file.
            state::ERROR.clone_into(&mut row.state);
            row.error = Some(located_error(&entry.id, error));
            row.error_line = error.line;
            row.error_kind = Some(error.kind.to_string());
            row.previous_running = *previous_running;
            row.note = Some(if *previous_running {
                "the previous revision is still running".to_owned()
            } else {
                "nothing of this script runs".to_owned()
            });
        }
        ScriptStatus::Untrusted {
            changed,
            would_override,
        } => mark_untrusted(&mut row, *changed, *would_override),
        ScriptStatus::Overridden { by } => {
            state::OVERRIDDEN.clone_into(&mut row.state);
            row.overridden_by = Some(place(*by));
            row.note = Some(format!("a script of the same name from {by} runs instead"));
        }
    }
    if let Some(h) = health.scripts.iter().find(|h| h.name == entry.id.name)
        && !matches!(entry.status, ScriptStatus::Overridden { .. })
    {
        with_health(&mut row, h, health.lua_off.is_some());
    }
    // bn-2kig: lead rules follow their script's final state (after health).
    row.leads = leads_of(&entry.registrations, &row.state);
    row
}

/// bn-2kig: each check's and lead rule's state as `checks list` shows it,
/// quarantine included (bn-gmw9).
fn with_check_health(rows: &mut [ScriptRow], health: &CheckHealth) {
    for row in rows {
        for check in &mut row.checks {
            check.state = super::checks::overlaid_state(&check.id, &check.state, health);
        }
        for lead in &mut row.leads {
            lead.state = super::checks::overlaid_state(&lead.id, &lead.state, health);
        }
    }
}

/// The rows of a loaded set, in load order.
fn rows_of(set: &ScriptSet, health: &HealthReport, registry: &Registry) -> Vec<ScriptRow> {
    set.scripts
        .iter()
        .take(MAX_ROWS)
        .map(|e| engine_row(e, set.generation.0, health, registry))
        .collect()
}

/// The rows of the files on disk, for a process with no engine. A project
/// script is judged by `trust` as the engine would judge it.
fn offline_rows(dirs: &ScriptDirs, trust: &TrustCheck) -> Vec<ScriptRow> {
    let mut changed = std::collections::HashMap::new();
    let found = discover_opened(
        &Places {
            bundled: bundled::ALL,
            user: dirs.user.clone(),
            project: dirs.project.clone(),
        },
        &mut |file| {
            let verdict = trust(file);
            changed.insert(file.id.name.clone(), verdict == Verdict::Changed);
            verdict == Verdict::Trusted
        },
        open_nonblocking,
    );
    let mut rows: Vec<ScriptRow> = Vec::new();
    for file in &found.scripts {
        let mut row = blank(&file.id, state::NOT_LOADED, None);
        row.note = Some(
            if file.id.source.needs_trust() {
                "no engine is running; it is trusted, so it runs when one starts"
            } else {
                "no engine is running, so nothing is loaded"
            }
            .to_owned(),
        );
        rows.push(row);
    }
    for file in &found.untrusted {
        let mut row = blank(&file.id, state::NOT_LOADED, None);
        mark_untrusted(
            &mut row,
            changed.get(&file.id.name).copied().unwrap_or(false),
            file.would_override,
        );
        rows.push(row);
    }
    for (id, error) in &found.problems {
        let mut row = blank(id, state::ERROR, None);
        row.error = Some(located_error(id, error));
        row.error_line = error.line;
        row.error_kind = Some(error.kind.to_string());
        rows.push(row);
    }
    for id in &found.overridden {
        let by = found
            .scripts
            .iter()
            .find(|f| f.id.name == id.name)
            .map_or(Source::Project, |f| f.id.source);
        let mut row = blank(id, state::OVERRIDDEN, None);
        row.overridden_by = Some(place(by));
        row.note = Some(format!("a script of the same name from {by} wins"));
        rows.push(row);
    }
    rows.truncate(MAX_ROWS);
    rows
}

/// The script directories of an offline process.
fn offline_dirs(ctx: &Offline) -> Result<ScriptDirs, CommandError> {
    let found = located(ctx)?;
    let env: Env = std::env::vars_os().collect();
    Ok(ScriptDirs::of(&env, &found.dir))
}

fn counts(rows: &[ScriptRow]) -> (u64, u64, u64) {
    let count = |s: &str| rows.iter().filter(|r| r.state == s).count() as u64;
    (
        count(state::RUNNING),
        count(state::ERROR),
        count(state::UNTRUSTED),
    )
}

// ---- list ---------------------------------------------------------------------

fn list_offline(ctx: &Offline) -> Result<Reply<Vec<ScriptRow>>, CommandError> {
    // No readable approval store (no project yet): nothing is trusted.
    let trust = super::scripts_trust::offline_trust(ctx)
        .unwrap_or_else(|| std::sync::Arc::new(|_: &_| Verdict::Untrusted));
    // bn-20av: the CLI adds `--project` to every printed command when the
    // person's working directory does not lead to this project.
    let rows = offline_rows(&offline_dirs(ctx)?, &trust);
    let mut reply = Reply::new(rows.clone());
    reply = reply.advise(Advice::new(
        AdviceLevel::Info,
        "engine-not-running",
        "no engine is running: these are the files found, none is loaded; start one with `teapot proxy start`",
    ));
    for row in rows.iter().filter(|r| r.state == state::ERROR) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "script-unreadable",
            format!(
                "{}: {}",
                row.name,
                row.error.as_deref().unwrap_or("unreadable")
            ),
        ));
    }
    for row in rows.iter().filter(|r| r.state == state::UNTRUSTED) {
        reply = reply.advise(untrusted_advice(row));
    }
    Ok(reply.next("teapot proxy start"))
}

fn list_engine(ctx: &EngineCtx) -> Reply<Vec<ScriptRow>> {
    let set = ctx.lua.scripts();
    let report = ctx.lua.health().report();
    let registry = ctx.checks.registry(&set);
    let mut rows = rows_of(&set, &report, &registry);
    with_check_health(&mut rows, ctx.lua.check_health());
    // bn-17me: the sends the pass or the scope refused.
    with_refusals(&mut rows, ctx.lua.refusals());
    // bn-1s43: the scripts the engine follows (`scripts trust --follow`).
    super::scripts_trust::mark_followed(ctx, &mut rows);
    let mut reply = Reply::new(rows.clone());
    if rows.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "no-scripts",
            "no scripts found: add a .lua file to .teapot/scripts/ or ~/.config/teapot/scripts/ (`teapot scripts new` writes one)",
        ));
    }
    for row in rows.iter().filter(|r| r.state == state::ERROR) {
        reply = reply.advise(script_error_advice(row));
    }
    for row in rows.iter().filter(|r| r.state == state::UNTRUSTED) {
        reply = reply.advise(untrusted_advice(row));
    }
    for row in rows.iter().filter(|r| r.state == state::DISABLED) {
        reply = reply.advise(disabled_advice(row));
    }
    // bn-240q: a stuck Lua state was replaced, or Lua is off.
    if let Some(problem) = ctx.lua.host_problem() {
        reply = reply.advise(Advice::new(AdviceLevel::Warn, "lua-host", problem));
    }
    match next_step(&rows, report.lua_off.is_some()) {
        Some(next) => reply.next(next),
        None => reply,
    }
}

/// The one next step that fits the state of the scripts (bn-339l): Lua off
/// first, then a disabled script (a reload enables it), an error (check
/// finds it), an untrusted one (the dry run says what trusting approves),
/// and when all run, the commands they define; nothing when there are none.
fn next_step(rows: &[ScriptRow], lua_off: bool) -> Option<CommandLine> {
    if lua_off {
        return Some(CommandLine::fixed("teapot proxy stop"));
    }
    let first = |wanted: &str| rows.iter().find(|r| r.state == wanted);
    if first(state::DISABLED).is_some() {
        Some(CommandLine::fixed("teapot scripts reload"))
    } else if let Some(r) = first(state::ERROR) {
        Some(CommandLine::with_classed(
            "teapot scripts check {}",
            &[(ArgClass::Filter, &r.name)],
        ))
    } else if let Some(r) = first(state::UNTRUSTED) {
        Some(CommandLine::with_classed(
            "teapot scripts trust {} --dry-run",
            &[(ArgClass::Filter, &r.name)],
        ))
    } else if rows
        .iter()
        .any(|r| r.state == state::RUNNING && !r.commands.is_empty())
    {
        Some(CommandLine::fixed("teapot commands list"))
    } else {
        None
    }
}

fn script_error_advice(row: &ScriptRow) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "script-error",
        format!(
            "{}: {}{}",
            row.name,
            row.error.as_deref().unwrap_or("did not load"),
            if row.previous_running {
                " (the previous revision is still running)"
            } else {
                ""
            }
        ),
    )
}

fn disabled_advice(row: &ScriptRow) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "script-disabled",
        format!(
            "{}: {}",
            row.name,
            row.note
                .as_deref()
                .unwrap_or("disabled; fix it, then `teapot scripts reload`"),
        ),
    )
}

fn untrusted_advice(row: &ScriptRow) -> Advice {
    Advice::new(
        AdviceLevel::Warn,
        "script-untrusted",
        format!(
            "{}: {}; check it with `teapot scripts trust {name} --dry-run`, then run `teapot scripts trust {name}`",
            row.name,
            row.note.as_deref().unwrap_or("not trusted"),
            name = teapot_api::shell::word(&row.name),
        ),
    )
}

macro_rules! list_handler {
    ($ctx:ty, $body:expr) => {
        impl Handler<$ctx> for ScriptsList {
            fn run(
                ctx: &$ctx,
                _args: ScriptsListArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ScriptRow>>, CommandError>> + Send {
                ready($body(ctx))
            }
        }
    };
}

list_handler!(Offline, list_offline);
list_handler!(EngineCtx, |ctx: &EngineCtx| Ok(list_engine(ctx)));

// ---- reload -------------------------------------------------------------------

fn load_error(error: &LoadError, disabling: &[String]) -> CommandError {
    match error {
        LoadError::Busy if !disabling.is_empty() => busy_disabling(disabling),
        LoadError::Busy => {
            CommandError::system("reload-busy", error.to_string()).with_fix("teapot scripts reload")
        }
        other => CommandError::system("reload-failed", other.to_string()),
    }
}

/// bn-slr6: `reload-busy` while the trust watcher disables project scripts
/// that changed on disk (or lost their approval): the same refusal (exit 2,
/// try again), worded for what is happening, with the trust command that
/// lets the changed script run again. Text only.
fn busy_disabling(names: &[String]) -> CommandError {
    let shown: Vec<String> = names
        .iter()
        .take(3)
        .map(|n| {
            teapot_api::registry::clipped_for_record(n, 64)
                .escape_default()
                .to_string()
        })
        .collect();
    let first = names.first().cloned().unwrap_or_default();
    CommandError::system(
        "reload-busy",
        format!(
            "the trust watcher is disabling project script {} right now: it changed on disk (or its approval went) since it was trusted, so it stops until it is trusted again; try the reload again when that is done",
            shown.join(", ")
        ),
    )
    .with_fix("teapot scripts reload")
    .with_advice(Advice::next(CommandLine::with_classed("teapot scripts trust {} --dry-run", &[(ArgClass::Filter, &first)])))
}

impl Handler<EngineCtx> for ScriptsReload {
    async fn run(
        ctx: &EngineCtx,
        args: ScriptsReloadArgs,
    ) -> Result<Reply<ReloadResult>, CommandError> {
        let cx = Cx::current().ok_or_else(|| {
            CommandError::system(
                "no-runtime",
                "the command runs outside the engine's runtime",
            )
        })?;
        let set = ctx
            .lua
            .reload_scripts(&cx, Some(&ctx.bus))
            .await
            .map_err(|e| load_error(&e, &ctx.lua.scripts_being_disabled()))?;
        let registry = ctx.checks.registry(&set);
        let mut all = rows_of(&set, &ctx.lua.health().report(), &registry);
        with_check_health(&mut all, ctx.lua.check_health());
        // bn-17me: the sends the pass or the scope refused.
        with_refusals(&mut all, ctx.lua.refusals());
        let (running, failed, untrusted) = counts(&all);
        let rows: Vec<ScriptRow> = match &args.name {
            None => all,
            Some(name) => {
                let one: Vec<ScriptRow> = all.iter().filter(|r| &r.name == name).cloned().collect();
                if one.is_empty() {
                    return Err(CommandError::usage(
                        "no-such-script",
                        format!(
                            "no script called `{}` was found",
                            teapot_api::registry::clipped_for_record(name, 128)
                        ),
                    )
                    .with_fix("teapot scripts list"));
                }
                one
            }
        };
        let mut reply = Reply::new(ReloadResult {
            generation: set.generation.0,
            running,
            failed,
            untrusted,
            hooks: set.table.len() as u64,
            scripts: rows.clone(),
        });
        for row in rows.iter().filter(|r| r.state == state::ERROR) {
            reply = reply.advise(script_error_advice(row));
        }
        for row in rows.iter().filter(|r| r.state == state::UNTRUSTED) {
            reply = reply.advise(untrusted_advice(row));
        }
        Ok(reply.next("teapot scripts list"))
    }
}

// ---- run ----------------------------------------------------------------------

/// Where a file to run is, and what was read of it.
struct Found {
    /// The file with symbolic links resolved.
    path: PathBuf,
    /// Its bytes.
    text: Vec<u8>,
    /// Which script directory it is in; `None` for neither.
    inside: Option<Source>,
    /// Whether its owner owns the project too (the user's own file).
    own: bool,
}

/// Why a file could not be taken.
enum Unreadable {
    Missing(String),
    NotAFile,
    TooLarge,
    Io(String),
}

fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// Reads `file` and says where it is; blocking, so it runs off the async
/// workers.
fn find_file(file: &Path, dirs: &ScriptDirs, project_root: &Path) -> Result<Found, Unreadable> {
    use teapot_lua::loader::discover::MAX_SCRIPT_BYTES;
    let path = fs::canonicalize(file).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Unreadable::Missing(file.display().to_string())
        } else {
            Unreadable::Io(e.to_string())
        }
    })?;
    let meta = fs::metadata(&path).map_err(|e| Unreadable::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(Unreadable::NotAFile);
    }
    if meta.len() > MAX_SCRIPT_BYTES {
        return Err(Unreadable::TooLarge);
    }
    let mut text = Vec::new();
    fs::File::open(&path)
        .and_then(|f| f.take(MAX_SCRIPT_BYTES + 1).read_to_end(&mut text))
        .map_err(|e| Unreadable::Io(e.to_string()))?;
    if text.len() as u64 > MAX_SCRIPT_BYTES {
        return Err(Unreadable::TooLarge);
    }
    let within = |dir: &Option<PathBuf>| {
        dir.as_deref()
            .is_some_and(|d| path.starts_with(canonical(d)))
    };
    let inside = if within(&dirs.project) {
        Some(Source::Project)
    } else if within(&dirs.user) {
        Some(Source::User)
    } else {
        None
    };
    let own = fs::metadata(project_root).is_ok_and(|p| p.uid() == meta.uid());
    Ok(Found {
        path,
        text,
        inside,
        own,
    })
}

fn unreadable(error: Unreadable, arg: &str) -> CommandError {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // the path quotes from the rules.
    let shown = teapot_api::registry::clipped_for_record(arg, 256);
    match error {
        Unreadable::Missing(path) => CommandError::usage(
            "no-such-file",
            format!(
                "no file at `{}`",
                teapot_api::registry::clipped_for_record(&path, 256)
            ),
        )
        .with_fix("teapot scripts list"),
        Unreadable::NotAFile => {
            CommandError::usage("not-a-file", format!("`{shown}` is not a regular file"))
        }
        Unreadable::TooLarge => CommandError::usage(
            "file-too-large",
            format!(
                "`{shown}` is larger than {} bytes, the most a script may be",
                teapot_lua::loader::discover::MAX_SCRIPT_BYTES
            ),
        ),
        Unreadable::Io(why) => CommandError::system("file-unreadable", why),
    }
}

fn job_error(error: &JobError, file: &str) -> CommandError {
    match error {
        // bn-pba0: stopped by the stop path, or refused while a pass stop
        // is latched: exit 4 with the stop's reason and fix.
        JobError::Script(ScriptError {
            stop: Some(stop), ..
        }) => crate::lua::commands::refused(OpError::clone(stop), &format!("{file}: ")),
        JobError::Refused(op) => crate::lua::commands::refused(op.clone(), &format!("{file}: ")),
        JobError::Script(e) => {
            CommandError::usage("script-error", at_line(file, e.line, &e.message))
        }
        JobError::Cancelled => CommandError::system("job-cancelled", error.to_string()),
        other => CommandError::system("check-state-unavailable", other.to_string()),
    }
}

/// The bytes a project file runs with (bn-2o5i): it is read as discovery
/// reads project scripts (no links, no special files, its modules with
/// it) and runs only at a digest the trust check approves. A file in a
/// subdirectory is a module, not a script. Blocking: off the workers.
fn trusted_project_text(
    trust: &TrustCheck,
    project: &Path,
    path: &Path,
    stem: &str,
) -> Result<Vec<u8>, CommandError> {
    let shown = path.display();
    if path.parent() != Some(canonical(project).as_path()) {
        return Err(CommandError::refused(
            "project-module",
            format!(
                "`{shown}` is in a subdirectory of the project's scripts, so it is a module; only a script directly in .teapot/scripts/ runs"
            ),
        )
        .with_fix("teapot scripts list"));
    }
    let mut verdict = Verdict::Untrusted;
    let found = discover_opened(
        &Places {
            bundled: &[],
            user: None,
            project: Some(project.to_owned()),
        },
        &mut |file| {
            let v = trust(file);
            if file.id.name == stem {
                verdict = v;
            }
            v == Verdict::Trusted
        },
        open_nonblocking,
    );
    if let Some(file) = found.scripts.into_iter().find(|f| f.id.name == stem) {
        return Ok(file.text);
    }
    if found.untrusted.iter().any(|u| u.id.name == stem) {
        return Err(CommandError::refused(
            "script-not-trusted",
            format!(
                "`{shown}` does not run: {}",
                untrusted_message(stem, verdict == Verdict::Changed)
            ),
        )
        .with_fix(CommandLine::with_classed(
            "teapot scripts trust {}",
            &[(ArgClass::Filter, &stem)],
        )));
    }
    let why = found
        .problems
        .into_iter()
        .find(|(id, _)| id.name == stem || id.name == "project")
        .map_or_else(
            || "it is not a script name teapot loads".to_owned(),
            |(_, e)| e.message,
        );
    Err(CommandError::refused(
        "script-unreadable",
        format!("`{shown}` cannot be taken as a project script: {why}"),
    )
    .with_fix("teapot scripts list"))
}

/// Whether `found` may run: a user file, or an own file outside the script
/// directories while the policy is not locked. A project file is judged by
/// [`trusted_project_text`].
fn admit(ctx: &EngineCtx, found: &Found) -> Result<(), CommandError> {
    if found.inside.is_none() {
        ctx.policy.refuse_outside_script()?;
        if !found.own {
            return Err(CommandError::refused(
                "file-not-yours",
                format!(
                    "`{}` belongs to another user than the project; only your own files run outside the script directories",
                    found.path.display()
                ),
            )
            .with_fix("teapot scripts run ~/.config/teapot/scripts/<file>.lua"));
        }
    }
    Ok(())
}

impl Handler<EngineCtx> for ScriptsRun {
    async fn run(ctx: &EngineCtx, args: ScriptsRunArgs) -> Result<Reply<RunResult>, CommandError> {
        let cx = Cx::current().ok_or_else(|| {
            CommandError::system(
                "no-runtime",
                "the command runs outside the engine's runtime",
            )
        })?;
        let file = Path::new(&args.file);
        if !file.is_absolute() {
            return Err(CommandError::usage(
                "absolute-path-needed",
                format!(
                    "`{}` is relative, and the engine runs in another directory",
                    teapot_api::registry::clipped_for_record(&args.file, 256)
                ),
            )
            .with_fix("teapot scripts run /absolute/path/to/file.lua"));
        }
        let dirs = ctx.lua.script_dirs().unwrap_or_default();
        let root = ctx.explicit().map_or_default(Path::to_owned);
        let wanted = file.to_owned();
        let found = off_worker(&cx, move || find_file(&wanted, &dirs, &root))
            .await
            .ok_or_else(|| {
                CommandError::system("file-unreadable", "the file could not be read in time")
            })?
            .map_err(|e| unreadable(e, &args.file))?;

        let stem = found
            .path
            .file_stem()
            .map_or_else(|| "script".to_owned(), |s| s.to_string_lossy().into_owned());
        admit(ctx, &found)?;
        let source = if found.inside == Some(Source::Project) {
            let trust = ctx.lua.trust_check();
            let project = ctx
                .lua
                .script_dirs()
                .and_then(|d| d.project)
                .ok_or_else(|| {
                    CommandError::system(
                        "no-project-scripts",
                        "the engine has no project scripts directory",
                    )
                })?;
            let (path, name) = (found.path.clone(), stem.clone());
            off_worker(&cx, move || {
                trusted_project_text(&trust, &project, &path, &name)
            })
            .await
            .ok_or_else(|| {
                CommandError::system("file-unreadable", "the file could not be read in time")
            })??
        } else {
            found.text
        };

        let shown = found.path.display().to_string();
        let outcome = run_job(
            &ctx.lua,
            &cx,
            JobKind::RunFile {
                path: found.path.clone(),
                args: args.args.clone().into_boxed_slice(),
                source: source.into_boxed_slice(),
            },
            Caller {
                script: Some(stem),
                depth: 0,
            },
        )
        .await;
        match outcome {
            Ok(result) => Ok(Reply::new(RunResult {
                file: shown,
                result,
            })
            .next("teapot flows list --limit 20")),
            Err(e) => Err(job_error(&e, &shown)),
        }
    }
}

#[cfg(test)]
mod busy_tests {
    use super::*;

    /// bn-slr6: a reload refused while the trust watcher disables a changed
    /// script says so and names the trust command; any other busy load
    /// keeps the plain words. Same reason and exit either way.
    #[test]
    fn a_busy_reload_says_when_the_trust_watcher_is_disabling_a_script() {
        let plain = load_error(&LoadError::Busy, &[]);
        assert_eq!(plain.reason(), "reload-busy");
        assert!(plain.message().contains("already running"), "{plain:?}");
        let watcher = load_error(&LoadError::Busy, &["sum".to_owned()]);
        assert_eq!(watcher.reason(), "reload-busy");
        assert_eq!(watcher.exit(), plain.exit());
        assert!(
            watcher
                .message()
                .contains("trust watcher is disabling project script sum"),
            "{watcher:?}"
        );
        assert_eq!(watcher.fix(), Some("teapot scripts reload"));
        let next: Vec<&str> = watcher
            .advice()
            .iter()
            .filter(|a| a.kind == "next")
            .map(|a| a.message.as_str())
            .collect();
        assert_eq!(next, ["teapot scripts trust sum --dry-run"]);
        // A hostile name is escaped in the message and quoted in the command.
        let odd = load_error(&LoadError::Busy, &["a b\u{1b}".to_owned()]);
        assert!(!odd.message().contains('\u{1b}'), "{odd:?}");
        assert!(
            odd.advice()
                .iter()
                .any(|a| a.message.starts_with("teapot scripts trust 'a b")),
            "{odd:?}"
        );
    }
}

#[cfg(test)]
mod health_tests {
    use super::*;
    use crate::lua::health::{Counts, Failure};
    use teapot_lua::script::Generation;

    fn entry() -> ScriptEntry {
        ScriptEntry {
            id: ScriptId {
                name: "noisy".to_owned(),
                source: Source::User,
                // skip-guard: test data: a path given to the code under test, never looked up here
                path: Some(PathBuf::from("/home/u/.config/teapot/scripts/noisy.lua")),
            },
            status: ScriptStatus::Loaded,
            registrations: Registrations::default(),
        }
    }

    fn health(state: &str) -> HealthReport {
        HealthReport {
            disable_after: 20,
            generation: Generation(1).0,
            disabled: 1,
            unattributed: crate::lua::health::Counts::default(),
            scripts: vec![ScriptHealth {
                name: "noisy".to_owned(),
                state: state.to_owned(),
                total: Counts {
                    calls: 20,
                    errors: 18,
                    timeouts: 2,
                    ..Counts::default()
                },
                p95_us: Some(40),
                consecutive_failures: 20,
                log_lines: 0,
                log_dropped: 0,
                hooks: Vec::new(),
                last_failure: Some(Failure {
                    hook: "request".to_owned(),
                    kind: "error".to_owned(),
                    line: Some(12),
                    message: "boom".to_owned(),
                }),
                reason: (state == health::DISABLED).then(|| {
                    "20 failures in a row, the last in its request hook at line 12: boom".to_owned()
                }),
            }],
            lua_off: None,
            host: None,
        }
    }

    #[test]
    fn a_disabled_script_says_why_where_and_the_fix() {
        let row = engine_row(&entry(), 1, &health(health::DISABLED), &Registry::default());
        assert_eq!(row.state, state::DISABLED);
        assert_eq!((row.calls, row.errors, row.timeouts), (20, 18, 2));
        assert_eq!(row.p95_us, Some(40));
        assert_eq!(
            row.error.as_deref(),
            Some("/home/u/.config/teapot/scripts/noisy.lua:12: boom") // skip-guard: test data: a path given to the code under test, never looked up here
        );
        assert_eq!(row.error_line, Some(12));
        let note = row.note.as_deref().expect("note");
        assert!(note.contains("20 failures in a row") && note.contains("scripts reload"));
        assert_eq!(row.fix.as_deref(), Some("teapot scripts reload"));
        assert_eq!(
            row.last_failure.as_deref(),
            Some("request hook, line 12: boom")
        );
        assert!(disabled_advice(&row).message.contains("scripts reload"));
    }

    #[test]
    fn a_script_the_watchdog_left_out_reads_like_one_health_disabled() {
        let mut left = entry();
        left.status = ScriptStatus::Failed {
            error: ScriptError::new("noisy", ErrorKind::Disabled, "held"),
            previous_running: false,
        };
        let mut report = health(health::DISABLED);
        report.scripts[0].reason =
            Some("held the hook thread past its limits; state replaced (1 of 3)".to_owned());
        report.scripts[0].last_failure = Some(Failure {
            hook: String::new(),
            kind: "stuck".to_owned(),
            line: None,
            message: "held the hook thread for more than 1200 ms".to_owned(),
        });
        let row = engine_row(&left, 2, &report, &Registry::default());
        assert_eq!(row.state, state::DISABLED);
        assert_eq!(row.fix.as_deref(), Some("teapot scripts reload"));
        assert!(
            row.note
                .as_deref()
                .expect("note")
                .contains("state replaced (1 of 3)"),
            "{row:?}"
        );
        assert_eq!(
            row.last_failure.as_deref(),
            Some("held the hook thread for more than 1200 ms")
        );
        // Lua off: every script row says so, the fix is a restart.
        let mut off = health("running");
        off.lua_off = Some("Lua is off: x".to_owned());
        off.scripts[0].state = health::DISABLED.to_owned();
        off.scripts[0].reason = Some("Lua is off: x".to_owned());
        let row = engine_row(&entry(), 3, &off, &Registry::default());
        assert_eq!(row.state, state::DISABLED);
        assert_eq!(row.fix.as_deref(), Some(health::FIX_RESTART));
        assert!(
            row.note
                .as_deref()
                .expect("note")
                .contains("restart the engine")
        );
    }

    #[test]
    fn a_running_script_with_failures_stays_running() {
        let row = engine_row(&entry(), 1, &health("running"), &Registry::default());
        assert_eq!(row.state, state::RUNNING);
        assert_eq!(row.error, None);
        assert_eq!(
            row.last_failure.as_deref(),
            Some("request hook, line 12: boom")
        );
        assert_eq!(
            row.note.as_deref(),
            Some("last failure: request hook, line 12: boom")
        );
    }

    #[test]
    fn the_next_step_fits_the_state() {
        let row = |name: &str, state: &str, commands: &[&str]| {
            let mut r = blank(
                &ScriptId {
                    name: name.to_owned(),
                    source: Source::User,
                    path: None,
                },
                state,
                Some(1),
            );
            r.commands = commands.iter().map(|c| (*c).to_owned()).collect();
            r
        };
        let next = |rows: &[ScriptRow]| next_step(rows, false);
        assert_eq!(
            next(&[row("a", state::UNTRUSTED, &[])]).as_deref(),
            Some("teapot scripts trust a --dry-run")
        );
        assert_eq!(
            next(&[row("a", state::ERROR, &[])]).as_deref(),
            Some("teapot scripts check a")
        );
        assert_eq!(
            next(&[row("a", state::DISABLED, &[])]).as_deref(),
            Some("teapot scripts reload")
        );
        assert_eq!(
            next(&[row("a", state::RUNNING, &["x.y"])]).as_deref(),
            Some("teapot commands list")
        );
        assert_eq!(next(&[row("a", state::RUNNING, &[])]), None);
        assert_eq!(next_step(&[], true).as_deref(), Some("teapot proxy stop"));
        // bn-20av: `--project` is the CLI's to add, not the next step's.
    }

    #[test]
    fn two_hooks_and_a_check_list_structured_with_their_lines() {
        use teapot_lua::api::check::{CheckKind, CheckReg, Profile};
        use teapot_lua::handoff::HookEvent;
        use teapot_lua::registrations::HookReg;

        let regs = Registrations {
            hooks: vec![
                HookReg {
                    event: HookEvent::Request,
                    filter: Some("host:example.com".to_owned()),
                    line: Some(4),
                },
                HookReg {
                    event: HookEvent::Response,
                    filter: None,
                    line: Some(9),
                },
            ],
            checks: vec![CheckReg {
                id: "headers.csp".to_owned(),
                kind: CheckKind::Passive,
                title: "No CSP".to_owned(),
                severity: teapot_core::findings::Severity::Low,
                confidence: teapot_core::findings::Confidence::Firm,
                description: None,
                remediation: None,
                profile: Profile::Quick,
                methods: Vec::new(),
                points: Vec::new(),
                timing: false,
                payloads: teapot_core::scan::Payloads::flat(0),
                baselines: 0,
                needs_reaction: false,
                foreign_host: false,
                last_segment: false,
                per_directory: false,
                stored: false,
                oob: false,
                line: Some(12),
            }],
            ..Registrations::default()
        };
        let hooks = hooks_of(&regs);
        assert_eq!(hooks.len(), 2);
        assert_eq!(hooks[0].event, "request");
        assert_eq!(hooks[0].filter.as_deref(), Some("host:example.com"));
        assert_eq!(hooks[0].line, Some(4));
        assert_eq!(hooks[0].text, "request host:example.com (line 4)");
        assert_eq!(hooks[1].event, "response");
        assert_eq!(hooks[1].filter, None);
        assert_eq!(hooks[1].line, Some(9));
        assert_eq!(hooks[1].text, "response (line 9)");
        // No registry holds the check (nothing is loaded): not-loaded.
        let checks = checks_of(&regs, "noisy", &Registry::default());
        assert_eq!(
            checks,
            vec![ScriptCheckRow {
                id: "headers.csp".to_owned(),
                kind: "passive".to_owned(),
                severity: "low".to_owned(),
                line: Some(12),
                state: "not-loaded".to_owned(),
            }]
        );
    }
}
