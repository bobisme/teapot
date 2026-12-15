//! Handler of `macros run` (`crate::macros::run`, a job), and the last-run
//! lookup `macros list` and `macros show` use.
//!
//! Owner: bn-3v8u (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::macros_run`.
//!
//! The run is a job of kind `macro-run` with settings
//! `{"macro": <name>, "steps": <n>, "until": <n or null>}` and the session
//! on its row; its result is the run as `--json` prints it (steps, status,
//! class, flow, variable names and lengths), never a value. A run that
//! stops before its end ends the job `failed` with the step's reason (or
//! with the stop's or budget's own end), and the command answers that
//! reason as its error. Engine-only: it sends.

use std::fmt::Write as _;
use std::future::Future;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use serde_json::json;
use teapot_api::commands::macros_run::{
    MACRO_SETTING, MacroRun, MacrosRun, MacrosRunArgs, StepRun, VariableSet,
};
use teapot_api::commands::sessions::SessionUsed;
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Failure as _, Handler, REQUESTS_SENT, Reply, reason,
};
use teapot_core::macros::Macro;
use teapot_store::annotate::Connection;
use teapot_store::export::redact::Redactor;
use teapot_store::macros::MacroDir;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::jobs::challenge_result;
use super::session_flag::Chosen;
use crate::engine::EngineCtx;
use crate::jobs::JobSpec;
use crate::macros::run::{
    JOB_KIND, MacroEnv, MacroOutcome, StepOutcome, StepReport, StoreSecrets, Variables, check,
    references, run_in_job,
};

/// A macro's last run: when (RFC 3339) and the job's state.
pub(crate) struct LastRun {
    /// When it ended, or started if it still runs.
    pub(crate) at: String,
    /// The job's state.
    pub(crate) state: String,
}

/// The latest `macros run` job of `name` in `conn`, if any.
pub(crate) fn last_run(conn: Option<&Connection>, name: &str) -> Option<LastRun> {
    let row = teapot_store::jobs::latest_with_setting(conn?, JOB_KIND, MACRO_SETTING, name)
        .ok()
        .flatten()?;
    let ns = row.ended_at_ns.unwrap_or(row.started_at_ns);
    let at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
        .ok()?
        .format(&Rfc3339)
        .ok()?;
    Some(LastRun {
        at,
        state: row.state,
    })
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// What a run of steps `1..=last` of `mac` will do, for the confirmation
/// (`Handler::confirm_detail`): the macro's name, step numbers and counts
/// only, never a value from the file.
pub(crate) fn run_words(mac: &Macro, last: usize) -> String {
    let steps = if last == 1 {
        "step 1".to_owned()
    } else {
        format!("steps 1-{last}")
    };
    let changing: Vec<String> = mac
        .state_changing_steps()
        .into_iter()
        .filter(|&s| s <= last)
        .map(|s| s.to_string())
        .collect();
    let mut text = format!(
        "runs {steps} of {} ({last} send{})",
        mac.name,
        if last == 1 { "" } else { "s" }
    );
    if changing.is_empty() {
        text.push_str("; no step changes state");
    } else {
        let _ = write!(
            text,
            "; step{} {} change{} state",
            if changing.len() == 1 { "" } else { "s" },
            changing.join(", "),
            if changing.len() == 1 { "s" } else { "" }
        );
    }
    text
}

/// The row of step `i` (from 0) of a dry run: `planned` when the run sends it
/// (`runs`), else `not-run`, with the variables it would set by name.
pub(crate) fn planned_step(mac: &Macro, i: usize, runs: bool) -> StepRun {
    let Some(s) = mac.steps.get(i) else {
        return StepRun {
            step: count(i + 1),
            method: String::new(),
            url: String::new(),
            state_changing: false,
            compute: None,
            outcome: StepOutcome::NotRun.as_str().to_owned(),
            status: None,
            class: None,
            flow: None,
            set: Vec::new(),
            references: Vec::new(),
            reason: None,
            withheld: Vec::new(),
            csrf_refreshed: Vec::new(),
            relogin: None,
        };
    };
    let mut row = step_run(
        mac,
        &StepReport {
            step: i + 1,
            outcome: if runs {
                StepOutcome::Planned
            } else {
                StepOutcome::NotRun
            },
            status: None,
            class: None,
            flow: None,
            set: Vec::new(),
            references: references(i, s),
            reason: None,
            withheld: None,
            csrf: None,
            relogin: None,
        },
    );
    row.set = s
        .extract
        .iter()
        .map(|e| (e.name.as_str(), "extract"))
        .chain(
            s.compute
                .iter()
                .flat_map(|c| c.sets.iter().map(|n| (n.as_str(), "compute"))),
        )
        .map(|(name, by)| VariableSet {
            name: name.to_owned(),
            len: 0,
            by: by.to_owned(),
        })
        .collect();
    row
}

/// The result row of one step: names and lengths only.
pub(crate) fn step_run(mac: &Macro, report: &StepReport) -> StepRun {
    let step = mac.steps.get(report.step.saturating_sub(1));
    StepRun {
        step: count(report.step),
        method: step.map_or_default(|s| s.request.method.clone()),
        url: step.map_or_default(|s| s.request.url.as_str().to_owned()),
        state_changing: step.is_some_and(|s| s.state_changing),
        compute: step.and_then(|s| s.compute.as_ref().map(|c| c.command.clone())),
        outcome: report.outcome.as_str().to_owned(),
        status: report.status,
        class: report.class.map(str::to_owned),
        flow: report.flow.map(|f| f.0),
        set: report
            .set
            .iter()
            .map(|(name, len, by)| VariableSet {
                name: name.clone(),
                len: *len as u64,
                by: by.as_str().to_owned(),
            })
            .collect(),
        references: report.references.clone(),
        reason: report.reason.clone(),
        withheld: report.withheld.as_ref().map_or_default(|w| w.names.clone()),
        csrf_refreshed: report
            .csrf
            .as_ref()
            .map_or_default(|c| c.refreshed.iter().map(|e| e.name.clone()).collect()),
        // bn-k64x: a logged-out answer and what the sender did about it.
        relogin: report.relogin.clone(),
    }
}

/// The steps a run sends: `1..=until`.
fn last_step(mac: &Macro, until: Option<u32>) -> Result<usize, CommandError> {
    let n = mac.steps.len();
    match until {
        None => Ok(n),
        Some(u) if u >= 1 && (u as usize) <= n => Ok(u as usize),
        Some(u) => Err(CommandError::usage(
            "bad-until",
            format!("--until {u}: macro {} has steps 1 to {n}", mac.name),
        )
        .with_fix(CommandLine::with_classed(
            "teapot macros show {}",
            &[(ArgClass::Filter, &mac.name)],
        ))),
    }
}

// bn-2ife: NAME / anon / none / the project default, as every sender
// (`macros verify` resolves through it too). An unknown name is
// `no-such-session` with the nearest names; the result's `session` is the
// shared `{name, source}` (bn-slr6).
pub(crate) fn session_of(
    ctx: &EngineCtx,
    given: Option<&str>,
) -> Result<super::session_flag::Chosen, CommandError> {
    super::session_flag::choose(ctx.sessions.sessions(), given, false)
}

fn base_run(mac: &Macro, session: &SessionUsed, last: usize) -> MacroRun {
    MacroRun {
        name: mac.name.clone(),
        session: session.clone(),
        job: None,
        dry_run: false,
        outcome: String::new(),
        state_changing: mac
            .state_changing_steps()
            .into_iter()
            .filter(|&s| s <= last)
            .map(count)
            .collect(),
        units: 0,
        units_left: None,
        steps: Vec::new(),
        variables: Vec::new(),
    }
}

/// `--dry-run`: the load checks, the steps and the units; nothing sent.
fn dry_run(
    ctx: &EngineCtx,
    mac: &Macro,
    session: &Chosen,
    last: usize,
) -> Result<Reply<MacroRun>, CommandError> {
    check(
        mac,
        session.reference.as_ref(),
        ctx.sessions.sessions(),
        &StoreSecrets(ctx.project.clone()),
    )
    .map_err(|f| f.error)?;
    let mut run = base_run(mac, &session.used, last);
    run.dry_run = true;
    "planned".clone_into(&mut run.outcome);
    let plan = ctx.jobs.plan(last as u64, None);
    run.units = plan.would_send;
    run.units_left = plan.ceiling_left;
    run.steps = (0..mac.steps.len())
        .map(|i| planned_step(mac, i, i < last))
        .collect();
    let mut reply = Reply::new(run.clone()).advise(Advice::new(
        AdviceLevel::Info,
        "dry-run",
        format!(
            "nothing was sent; a run sends {} step{} ({} changing state) and spends a unit for each",
            run.units,
            if run.units == 1 { "" } else { "s" },
            run.state_changing.len()
        ),
    ));
    if plan.within_ceiling == Some(false) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "ceiling-short",
            "the pass's requests ceiling has fewer units left than the run needs",
        ));
    }
    Ok(reply)
}

/// The run's result from the runner's outcome.
fn finished(mut run: MacroRun, mac: &Macro, outcome: &MacroOutcome, last: usize) -> MacroRun {
    run.outcome = if last < mac.steps.len() {
        "until".to_owned()
    } else {
        "completed".to_owned()
    };
    run.units = outcome.sent;
    run.steps = outcome.steps.iter().map(|r| step_run(mac, r)).collect();
    run.variables = outcome
        .variables
        .lengths()
        .into_iter()
        .map(|(name, len)| {
            let by = outcome
                .steps
                .iter()
                .flat_map(|s| s.set.iter())
                .rfind(|(n, _, _)| *n == name)
                .map_or("given", |(_, _, by)| by.as_str());
            VariableSet {
                name,
                len: len as u64,
                by: by.to_owned(),
            }
        })
        .collect();
    run
}

/// bn-2vhz: a load check's fix that reruns this macro keeps `--until`.
fn keep_until(error: CommandError, mac: &Macro, until: Option<u32>) -> CommandError {
    let (Some(until), Some(fix)) = (until, error.fix_line()) else {
        return error;
    };
    let head = format!("teapot macros run {}", teapot_api::shell::word(&mac.name));
    let text = fix.as_str();
    if text.starts_with(&format!("{head} ")) && !text.contains(" --until ") {
        return error.with_fix(fix.with_tail_ids("--until {}", &[&until]));
    }
    error
}

async fn run(ctx: &EngineCtx, args: MacrosRunArgs) -> Result<Reply<MacroRun>, CommandError> {
    let name = args.name.as_str();
    let mac = MacroDir::of(&ctx.project)
        .load(name, &Redactor::standard())
        .map_err(|e| super::macros::load_error(name, &e))?
        .mac;
    let last = last_step(&mac, args.until)?;
    let chosen = session_of(ctx, args.session.as_deref())?;
    if args.dry_run {
        return dry_run(ctx, &mac, &chosen, last);
    }
    let session = chosen.reference.clone();
    let secrets = StoreSecrets(ctx.project.clone());
    // The load checks before the job: a refused macro starts no job.
    check(&mac, session.as_ref(), ctx.sessions.sessions(), &secrets)
        .map_err(|f| keep_until(f.error, &mac, args.until))?;
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "macros run has no runtime context")
    })?;
    let mut spec = JobSpec::new(
        JOB_KIND,
        json!({
            MACRO_SETTING: mac.name,
            "steps": mac.steps.len(),
            "until": args.until,
        }),
    );
    if let Some(s) = &session {
        spec = spec.session(s.as_str());
    }
    let job = ctx.jobs.start(&cx, spec).await.map_err(|e| {
        let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
        error = error.with_failure_fix(&e);
        error
    })?;
    let env = MacroEnv {
        sender: &ctx.sessions,
        clock: &ctx.clock,
        secrets: &secrets,
        lua: Some(&ctx.lua),
    };
    // Boxed: a run's future holds a whole send.
    let outcome = Box::pin(run_in_job(
        &cx,
        &env,
        &job.job_ref(),
        &mac,
        session.as_ref(),
        Variables::new(),
        Some(last),
    ))
    .await;
    // The flows can be read at once (`flows show`).
    ctx.sessions.committed().await;
    let mut result = finished(base_run(&mac, &chosen.used, last), &mac, &outcome, last);
    result.job = Some(job.id().0);
    result.units_left = ctx.allocator.left();
    let stored = serde_json::to_value(&result).unwrap_or_else(|_| json!({}));
    if let Some(failure) = &outcome.failure {
        // bn-e3up: everything the job wrote to the wire (source fetches,
        // logins, challenge follow-ups and steps), from its own account.
        let wire = job.counters().sent;
        let ended = job.fail(failure.reason(), failure.error.message(), stored);
        // bn-2tqj: `jobs list` shows the end once this answers.
        let row = ctx.jobs.end_written(&cx, ended.id).await;
        let step = failure
            .step
            .map_or_else(String::new, |s| format!(" at step {s}"));
        let mut error = failure.error.clone().with_advice(Advice::new(
            AdviceLevel::Info,
            "macro-run-ended",
            format!(
                "job {} ended {}{step}; {} of {} steps sent",
                ended.id, ended.state, outcome.sent, last
            ),
        ));
        // bn-e3up: how many requests this call sent before it stopped, as a
        // number, so a client can tell "refused before anything was sent"
        // (safe to run again) from "stopped part way" (it is not).
        error = error.with_advice(Advice::new(
            AdviceLevel::Info,
            REQUESTS_SENT,
            wire.to_string(),
        ));
        if let Some(late) = row.advice(ended.id) {
            error = error.with_advice(late);
        }
        return challenge_result(ctx, ended.id, Err(error));
    }
    let ended = job.finish(stored);
    let mut reply = Reply::new(result);
    if let Some(late) = ctx.jobs.end_written(&cx, ended.id).await.advice(ended.id) {
        reply = reply.advise(late);
    }
    if ended.state.as_str() != "completed" {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "job-ended",
            format!("job {} ended {}", ended.id, ended.state),
        ));
    }
    if let Some(flow) = outcome.steps.iter().rev().find_map(|s| s.flow) {
        reply = reply.next(CommandLine::with_ids("teapot flows show {}", &[&flow.0]));
    }
    challenge_result(ctx, ended.id, Ok(reply))
}

impl Handler<EngineCtx> for MacrosRun {
    fn run(
        ctx: &EngineCtx,
        args: MacrosRunArgs,
    ) -> impl Future<Output = Result<Reply<MacroRun>, CommandError>> + Send {
        run(ctx, args)
    }

    fn confirm_detail(ctx: &EngineCtx, args: &MacrosRunArgs) -> Option<String> {
        let mac = MacroDir::of(&ctx.project)
            .load(&args.name, &Redactor::standard())
            .ok()?
            .mac;
        let last = last_step(&mac, args.until).ok()?;
        Some(run_words(&mac, last))
    }

    // bn-2vhz: the confirmation's fix carries `--session` too when the
    // macro names another session's secrets, so one rerun gets past both.
    fn confirm_requires(ctx: &EngineCtx, args: &MacrosRunArgs) -> Vec<String> {
        let Ok(mac) = MacroDir::of(&ctx.project).load(&args.name, &Redactor::standard()) else {
            return Vec::new();
        };
        let Ok(chosen) = session_of(ctx, args.session.as_deref()) else {
            return Vec::new();
        };
        crate::macros::run::required_session(&mac.mac, chosen.reference.as_ref())
            .map(|only| format!("--session {only}"))
            .into_iter()
            .collect()
    }
}
