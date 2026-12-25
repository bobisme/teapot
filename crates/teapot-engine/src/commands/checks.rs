//! Handlers of `checks list|show`.
//!
//! From the check registry (`crate::checks`): with an engine,
//! `EngineCtx::checks` over the running script set; offline,
//! `Registry::offline` over the files on disk (the built-in and bundled
//! checks; user and project scripts are named, never run). Both share
//! [`list_reply`] and [`show_reply`]. Read-only, never audited.
//!
//! Owner: bn-2324 (M5, notes/m5-layout.md); bn-gmw9 adds the health fields
//! after it. Types: `teapot_api::commands::checks`.

use std::future::{Future, ready};
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::commands::checks::{
    CheckDetail, CheckHealthView, CheckOrigin, CheckRow, ChecksList, ChecksListArgs, ChecksShow,
    ChecksShowArgs, state as api_state,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Handler, Reply};
use teapot_core::dirs::Env;
use teapot_core::filter::error::nearest;
use teapot_lua::api::check::{CheckKind, Profile};
use teapot_lua::loader::{Places, bundled, discover_opened};

use super::Offline;
use super::projects::located;
use crate::checks::{Entry, Place, Registry, State, Unloaded, builtins, bundled_catalogue};
use crate::engine::EngineCtx;
use crate::lua::health::{CheckHealth, CheckHealthRow, QUARANTINED};
use crate::lua::loader::ScriptDirs;
use crate::lua::trust::{Verdict, open_nonblocking};

/// The most rows `checks list` returns.
const MAX_ROWS: usize = 2_000;

// ---- Rows ---------------------------------------------------------------------

fn origin_of(place: &Place) -> CheckOrigin {
    CheckOrigin {
        source: place.origin.source_str().to_owned(),
        script: place.origin.script().map(ToOwned::to_owned),
        file: place.origin.file().map(|f| f.display().to_string()),
        line: place.line,
    }
}

/// Why `entry` is in its state, in one line.
fn reason(entry: &Entry) -> Option<String> {
    match &entry.state {
        State::Enabled if !entry.replaces.is_empty() => Some(format!(
            "replaces {} (a later place's check with the same id replaces it)",
            entry
                .replaces
                .iter()
                .map(Place::describe)
                .collect::<Vec<_>>()
                .join(" and ")
        )),
        State::Enabled => None,
        State::Overridden { by } => Some(format!("replaced by {}", by.describe())),
        State::FileReplaced { by, file } => Some(format!(
            "its bundled file is replaced by the {by} script of the same name{}, which does not register this id",
            file.as_ref()
                .map_or_else(String::new, |f| format!(" ({})", f.display()))
        )),
        State::Conflict { with } => Some(format!(
            "{} holds this id and runs instead (two scripts of one place register it)",
            with.describe()
        )),
        State::NotLoaded => Some("no engine is running, so nothing is loaded".to_owned()),
        State::Disabled { reason } => Some(reason.clone()),
    }
}

fn replaced_by(entry: &Entry) -> Option<CheckOrigin> {
    match &entry.state {
        State::Overridden { by } | State::Conflict { with: by } => Some(origin_of(by)),
        _ => None,
    }
}

fn row(entry: &Entry) -> CheckRow {
    let c = &entry.check;
    CheckRow {
        id: c.id.clone(),
        kind: c.kind.as_str().to_owned(),
        title: c.title.clone(),
        severity: c.severity.as_str().to_owned(),
        confidence: c.confidence.as_str().to_owned(),
        profile: c.profile.as_str().to_owned(),
        // bn-3bhm.
        stored: c.stored,
        // bn-283t.
        oob: c.oob,
        source: entry.origin.source_str().to_owned(),
        state: entry.state.as_str().to_owned(),
        reason: reason(entry),
        script: entry.origin.script().map(ToOwned::to_owned),
        file: entry.origin.file().map(|f| f.display().to_string()),
        line: c.line,
        replaced_by: replaced_by(entry),
        replaces: entry.replaces.iter().map(origin_of).collect(),
        // bn-gmw9: filled by the engine handlers from `CheckHealth`
        // ([`overlay_health`]); offline there is no health.
        health: None,
    }
}

/// The advice every answer carries: what is not registered, and why.
fn registry_advice<T>(mut reply: Reply<T>, registry: &Registry) -> Reply<T> {
    if registry.generation().is_none() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "engine-not-running",
            "no engine is running: these are the built-in and bundled checks; user and project scripts are not run by a read-only command, so their checks and the bundled checks they replace show only with an engine (`teapot proxy start`)",
        ));
    }
    for u in registry.unregistered() {
        let name = u.id.name.escape_debug();
        let word = teapot_api::shell::word(&u.id.name);
        let file =
            u.id.path
                .as_ref()
                .map_or_else(String::new, |f| format!(" ({})", f.display()));
        let (level, kind, message) = match &u.why {
            Unloaded::Untrusted { changed } => (
                AdviceLevel::Warn,
                "checks-untrusted",
                format!(
                    "project script `{name}`{file} is {}: it is not loaded, so none of its checks is registered; check it with `teapot scripts trust {word} --dry-run`",
                    if *changed {
                        "changed since it was trusted"
                    } else {
                        "not trusted"
                    }
                ),
            ),
            Unloaded::Failed { error } => (
                AdviceLevel::Warn,
                "checks-script-failed",
                format!(
                    "script `{name}`{file} did not load, so its checks are not registered: {}",
                    error.escape_debug()
                ),
            ),
            Unloaded::NotRun => (
                AdviceLevel::Info,
                "checks-not-run",
                format!(
                    "{} script `{name}`{file} is not run with no engine: its checks are not listed",
                    u.id.source
                ),
            ),
        };
        reply = reply.advise(Advice::new(level, kind, message));
    }
    for e in registry.entries() {
        let warn = match &e.state {
            State::Overridden { by } if e.origin.source_str() == "bundled" => Some((
                "check-overridden",
                format!(
                    "{}: the bundled check is replaced by {}",
                    e.check.id,
                    by.describe()
                ),
            )),
            State::FileReplaced { .. } => Some((
                "check-file-replaced",
                format!(
                    "{}: the bundled check does not run: {}",
                    e.check.id,
                    reason(e).unwrap_or_default()
                ),
            )),
            State::Conflict { with } => Some((
                "check-conflict",
                format!(
                    "{}: registered by two scripts of one place; {} runs",
                    e.check.id,
                    with.describe()
                ),
            )),
            _ => None,
        };
        if let Some((kind, message)) = warn {
            reply = reply.advise(Advice::new(AdviceLevel::Warn, kind, message));
        }
    }
    reply
}

// ---- list ---------------------------------------------------------------------

fn kind_arg(kind: Option<&str>) -> Result<Option<CheckKind>, CommandError> {
    kind.map(|k| {
        CheckKind::parse(k).ok_or_else(|| {
            CommandError::usage(
                "bad-kind",
                format!("--kind is passive or active, not `{}`", k.escape_debug()),
            )
        })
    })
    .transpose()
}

fn profile_arg(profile: Option<&str>) -> Result<Option<Profile>, CommandError> {
    profile
        .map(|p| {
            Profile::parse(p).ok_or_else(|| {
                CommandError::usage(
                    "bad-profile",
                    format!(
                        "--profile is quick, standard or thorough, not `{}`",
                        p.escape_debug()
                    ),
                )
            })
        })
        .transpose()
}

/// `checks list` over `registry`.
///
/// # Errors
///
/// A usage error for a bad `--kind` or `--profile`.
pub fn list_reply(
    registry: &Registry,
    args: &ChecksListArgs,
) -> Result<Reply<Vec<CheckRow>>, CommandError> {
    let kind = kind_arg(args.kind.as_deref())?;
    let profile = profile_arg(args.profile.as_deref())?;
    let rows: Vec<CheckRow> = registry
        .entries()
        .iter()
        .filter(|e| kind.is_none_or(|k| e.check.kind == k))
        .filter(|e| profile.is_none_or(|p| e.check.profile.runs_in(p)))
        .take(MAX_ROWS)
        .map(row)
        .collect();
    let next = rows
        .first()
        .map(|r| CommandLine::with_classed("teapot checks show {}", &[(ArgClass::Filter, &r.id)]));
    let reply = registry_advice(Reply::new(rows), registry);
    Ok(match next {
        Some(next) => reply.next(next),
        None => reply.next("teapot scripts list"),
    })
}

// ---- show ---------------------------------------------------------------------

/// `checks show` of `id` over `registry`.
///
/// # Errors
///
/// A usage error (`check-not-found`, exit 1) with the nearest id.
pub fn show_reply(registry: &Registry, id: &str) -> Result<Reply<CheckDetail>, CommandError> {
    let mut all = registry.all_of(id);
    let Some(main) = all.next() else {
        let hint = nearest(id, registry.entries().iter().map(|e| e.check.id.as_str()))
            .map_or_else(String::new, |n| format!("; did you mean `{n}`?"));
        let offline = if registry.generation().is_none() {
            " (no engine is running: only built-in and bundled checks are known)"
        } else {
            ""
        };
        return Err(CommandError::usage(
            "check-not-found",
            format!("no check `{}`{hint}{offline}", id.escape_debug()),
        )
        .with_fix("teapot checks list"));
    };
    let c = &main.check;
    let detail = CheckDetail {
        id: c.id.clone(),
        kind: c.kind.as_str().to_owned(),
        title: c.title.clone(),
        severity: c.severity.as_str().to_owned(),
        confidence: c.confidence.as_str().to_owned(),
        profile: c.profile.as_str().to_owned(),
        source: main.origin.source_str().to_owned(),
        state: main.state.as_str().to_owned(),
        reason: reason(main),
        script: main.origin.script().map(ToOwned::to_owned),
        file: main.origin.file().map(|f| f.display().to_string()),
        line: c.line,
        description: c.description.clone(),
        remediation: c.remediation.clone(),
        methods: c.methods.clone(),
        points: c.points.iter().map(|p| p.as_str().to_owned()).collect(),
        timing: c.timing,
        // bn-gmw9: filled by the engine handler from `CheckHealth`.
        health: None,
        others: all.map(row).collect(),
    };
    Ok(registry_advice(Reply::new(detail), registry))
}

// ---- Handlers -----------------------------------------------------------------

/// The registry of an offline process: the files on disk, judged by trust
/// as the engine would judge them; nothing a person or a project wrote runs.
fn offline_registry(ctx: &Offline) -> Result<Registry, CommandError> {
    let found = located(ctx)?;
    let env: Env = std::env::vars_os().collect();
    let dirs = ScriptDirs::of(&env, &found.dir);
    // No readable approval store: nothing is trusted.
    let trust = super::scripts_trust::offline_trust(ctx)
        .unwrap_or_else(|| std::sync::Arc::new(|_: &_| Verdict::Untrusted));
    let found = discover_opened(
        &Places {
            bundled: bundled::ALL,
            user: dirs.user,
            project: dirs.project,
        },
        &mut |file| trust(file) == Verdict::Trusted,
        open_nonblocking,
    );
    Ok(Registry::offline(&found, &builtins(), bundled_catalogue()))
}

fn engine_registry(ctx: &EngineCtx) -> std::sync::Arc<Registry> {
    ctx.checks.registry(&ctx.lua.scripts())
}

// ---- Health overlay (bn-gmw9) --------------------------------------------------

/// The wire view of one id's health.
fn health_view(hr: &CheckHealthRow) -> CheckHealthView {
    CheckHealthView {
        state: hr.state.clone(),
        calls: hr.calls,
        failures: hr.failures,
        queue_skips: hr.queue_skips,
        consecutive_failures: hr.consecutive_failures,
        coverage: hr.coverage.clone(),
        quarantines: hr.quarantines,
        last_failure: hr.last_failure.clone(),
    }
}

/// bn-gmw9: puts the check/lead-rule health onto one row the engine built.
/// Only the registration that runs (`enabled`) carries health, since only it
/// is called; a quarantined one shows state `disabled` with the quarantine
/// reason, like any other disabled check.
fn overlay_row(row: &mut CheckRow, health: &CheckHealth) {
    if row.state != api_state::ENABLED {
        return;
    }
    let Some(hr) = health.row(&row.id) else {
        return;
    };
    if hr.state == QUARANTINED {
        api_state::DISABLED.clone_into(&mut row.state);
        row.reason.clone_from(&hr.reason);
    }
    row.health = Some(health_view(&hr));
}

/// bn-2kig: the state word `checks list` shows for one registration: its
/// registry state, with an enabled check that is quarantined (bn-gmw9)
/// shown `disabled`. `scripts list` calls this too, so both read one word.
pub(crate) fn overlaid_state(id: &str, state: &str, health: &CheckHealth) -> String {
    if state == api_state::ENABLED && health.row(id).is_some_and(|hr| hr.state == QUARANTINED) {
        return api_state::DISABLED.to_owned();
    }
    state.to_owned()
}

/// bn-gmw9: overlays health onto every row of a `checks list` answer.
fn overlay_list(rows: &mut [CheckRow], health: &CheckHealth) {
    for row in rows {
        overlay_row(row, health);
    }
}

/// bn-gmw9: overlays health onto a `checks show` detail and its other rows.
fn overlay_detail(detail: &mut CheckDetail, health: &CheckHealth) {
    if detail.state == api_state::ENABLED
        && let Some(hr) = health.row(&detail.id)
    {
        if hr.state == QUARANTINED {
            api_state::DISABLED.clone_into(&mut detail.state);
            detail.reason.clone_from(&hr.reason);
        }
        detail.health = Some(health_view(&hr));
    }
    overlay_list(&mut detail.others, health);
}

/// bn-3k31k: says so while flows wait to be judged: the counts are not final.
fn still_waiting<T>(ctx: &EngineCtx, reply: Reply<T>) -> Reply<T> {
    match crate::checks::passive::waiting_advice(ctx.passive.status().waiting, true) {
        Some(advice) => reply.advise(advice),
        None => reply,
    }
}

impl Handler<Offline> for ChecksList {
    fn run(
        ctx: &Offline,
        args: ChecksListArgs,
    ) -> impl Future<Output = Result<Reply<Vec<CheckRow>>, CommandError>> + Send {
        ready(offline_registry(ctx).and_then(|r| list_reply(&r, &args)))
    }
}

impl Handler<EngineCtx> for ChecksList {
    fn run(
        ctx: &EngineCtx,
        args: ChecksListArgs,
    ) -> impl Future<Output = Result<Reply<Vec<CheckRow>>, CommandError>> + Send {
        // bn-gmw9: overlay the check/lead-rule health onto the rows.
        ready(list_reply(&engine_registry(ctx), &args).map(|mut reply| {
            overlay_list(&mut reply.value, ctx.lua.check_health());
            still_waiting(ctx, reply)
        }))
    }
}

impl Handler<Offline> for ChecksShow {
    fn run(
        ctx: &Offline,
        args: ChecksShowArgs,
    ) -> impl Future<Output = Result<Reply<CheckDetail>, CommandError>> + Send {
        ready(offline_registry(ctx).and_then(|r| show_reply(&r, &args.id)))
    }
}

impl Handler<EngineCtx> for ChecksShow {
    fn run(
        ctx: &EngineCtx,
        args: ChecksShowArgs,
    ) -> impl Future<Output = Result<Reply<CheckDetail>, CommandError>> + Send {
        // bn-gmw9: overlay the check/lead-rule health onto the detail.
        ready(
            show_reply(&engine_registry(ctx), &args.id).map(|mut reply| {
                overlay_detail(&mut reply.value, ctx.lua.check_health());
                still_waiting(ctx, reply)
            }),
        )
    }
}
