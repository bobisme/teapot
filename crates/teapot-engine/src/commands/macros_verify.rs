//! Handler of `macros verify` (`crate::macros::verify`, a job).
//!
//! Owner: bn-1ocx (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::macros_verify`; its module doc is the contract.
//!
//! The verification is one job of kind `macro-verify` (settings
//! `{"macro": <name>, "steps": <n>, "runs": 2}`, the session on its row).
//! Both runs go through [`run_in_job`], so every step is admitted and
//! charged by the job, goes through the session sender and obeys the origin
//! rule exactly as under `macros run`. The second run starts only when the
//! first completed (an unknown outcome in the first stops everything, so the
//! server's action is counted once). Then the flows of both runs are read
//! back with the bounded readers `macros check` uses (1 MiB per body) and
//! handed to [`compare`].
//!
//! # The marker
//!
//! On success the macro file is read again; when it still is the macro that
//! ran (same digest) it is written with `[verified]` through the store's own
//! writer, which `macros list` reads. A file changed while the runs were
//! going gets no marker (`macro-changed-during-verify`, exit 3), so a mark
//! never covers text that was not run.
//!
//! # Confirmation
//!
//! Level 2. [`Handler::confirm_detail`] gives the registry the words a
//! person or an agent is shown before `--yes`: how many steps change state,
//! that the macro "will run 2 times", and the number of requests.
//!
//! Engine-only: it sends.

use std::future::Future;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use serde_json::json;
use teapot_api::commands::macros_check::BODY_BUDGET;
use teapot_api::commands::macros_verify::{
    FINDINGS_REASON, JOB_KIND, MacroVerified, MacrosVerify, MacrosVerifyArgs, Marker, RUNS,
    RunFailed, RunStep, VerifyFinding, VerifyStep, kinds,
};
use teapot_api::commands::sessions::SessionUsed;
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Failure as _, Handler, REQUESTS_SENT, Reply, reason,
};
use teapot_core::macros::Macro;
use teapot_store::export::redact::Redactor;
use teapot_store::macros::{MacroDir, WriteMode, digest};
use teapot_store::query::FlowReader;
use time::format_description::well_known::Rfc3339;

use super::flows::open_reader;
use super::jobs::{challenge_error, challenge_result};
use super::macros::{esc, load_error};
use super::macros_check::{Budget, Read, read_flow};
use super::macros_run::session_of;
use super::session_flag::Chosen;
use crate::engine::EngineCtx;
use crate::jobs::JobSpec;
use crate::macros::run::{
    MacroEnv, MacroOutcome, StepOutcome, StepReport, StoreSecrets, Variables, check, run_in_job,
};
use crate::macros::verify::{Compared, Finding, RunView, compare, size_text, verified};

/// The units a verification needs: every step, in each run.
const fn units(steps: usize) -> u64 {
    (steps as u64) * (RUNS as u64)
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The words of the confirmation and of `--dry-run`: which steps change
/// state, that the macro will run 2 times, how many requests that is.
fn will_run(mac: &Macro) -> String {
    let changing = mac.state_changing_steps();
    let steps = mac.steps.len();
    let head = format!(
        "macro `{}` will run {RUNS} times in one job ({} each run, {} in all)",
        esc(&mac.name),
        plural(steps, "request", "requests"),
        plural(steps * RUNS as usize, "request", "requests"),
    );
    if changing.is_empty() {
        return format!("{head}; no step is marked as changing state");
    }
    let list: Vec<String> = changing.iter().map(ToString::to_string).collect();
    format!(
        "{head}; {} {} change{} state on the target and {} sent {RUNS} times ({})",
        if changing.len() == 1 { "step" } else { "steps" },
        list.join(", "),
        if changing.len() == 1 { "s" } else { "" },
        if changing.len() == 1 { "is" } else { "are" },
        plural(
            changing.len() * RUNS as usize,
            "state-changing send",
            "state-changing sends"
        ),
    )
}

fn run_step(report: &StepReport) -> RunStep {
    RunStep {
        outcome: report.outcome.as_str().to_owned(),
        status: report.status,
        class: report.class.map(str::to_owned),
        flow: report.flow.map(|f| f.0),
    }
}

fn api_finding(f: &Finding) -> VerifyFinding {
    VerifyFinding {
        step: f.step.map(count),
        kind: f.kind.to_owned(),
        location: f.location.clone(),
        name: f.name.clone(),
        size: f.size.map(size_text),
        detail: f.detail.clone(),
        fix: f.fix.as_deref().and_then(CommandLine::stored_hint),
    }
}

fn base(mac: &Macro, session: &SessionUsed) -> MacroVerified {
    MacroVerified {
        name: mac.name.clone(),
        session: session.clone(),
        job: None,
        dry_run: false,
        outcome: String::new(),
        verified: false,
        runs: RUNS,
        runs_started: 0,
        state_changing: mac.state_changing_steps().into_iter().map(count).collect(),
        state_changing_sends: (mac.state_changing_steps().len() as u64) * u64::from(RUNS),
        units: 0,
        units_left: None,
        steps: Vec::new(),
        findings: Vec::new(),
        marker: None,
        run_failure: None,
    }
}

fn step_rows(mac: &Macro, runs: &[MacroOutcome], findings: &[Finding]) -> Vec<VerifyStep> {
    mac.steps
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let first = runs.first().and_then(|r| r.steps.get(i));
            let second = runs.get(1).and_then(|r| r.steps.get(i));
            let same_class = match (first.and_then(|r| r.class), second.and_then(|r| r.class)) {
                (Some(_), Some(_)) => Some(!findings.iter().any(|f| {
                    f.step == Some(i + 1)
                        && (f.kind == kinds::CLASS_CHANGED || f.kind == kinds::REDIRECT_CHANGED)
                })),
                _ => None,
            };
            VerifyStep {
                step: count(i + 1),
                method: esc(&s.request.method),
                url: esc(s.request.url.as_str()),
                state_changing: s.state_changing,
                first: first.map(run_step),
                second: second.map(run_step),
                same_class,
            }
        })
        .collect()
}

fn verify_load_error(mac: &Macro, error: CommandError) -> CommandError {
    if error.reason() != "macro-foreign-secret" {
        return error;
    }
    let mut sessions = mac
        .secret_references()
        .into_iter()
        .map(|(session, _)| session);
    if let Some(session) = sessions.next()
        && sessions.all(|other| other == session)
    {
        return error.with_fix(CommandLine::with_classed(
            "teapot macros verify {} --session {} --dry-run",
            &[(ArgClass::Filter, &mac.name), (ArgClass::Filter, &session)],
        ));
    }
    error.with_fix(CommandLine::with_classed(
        "teapot macros show {}",
        &[(ArgClass::Filter, &mac.name)],
    ))
}

/// `--dry-run`: the load checks, the steps, the two runs' units; nothing
/// is sent.
fn dry_run(
    ctx: &EngineCtx,
    mac: &Macro,
    session: &Chosen,
) -> Result<Reply<MacroVerified>, CommandError> {
    check(
        mac,
        session.reference.as_ref(),
        ctx.sessions.sessions(),
        &StoreSecrets(ctx.project.clone()),
    )
    .map_err(|f| verify_load_error(mac, f.error))?;
    let mut out = base(mac, &session.used);
    out.dry_run = true;
    "planned".clone_into(&mut out.outcome);
    let plan = ctx.jobs.plan(units(mac.steps.len()), None);
    out.units = plan.would_send;
    out.units_left = plan.ceiling_left;
    out.steps = mac
        .steps
        .iter()
        .enumerate()
        .map(|(i, s)| VerifyStep {
            step: count(i + 1),
            method: esc(&s.request.method),
            url: esc(s.request.url.as_str()),
            state_changing: s.state_changing,
            first: None,
            second: None,
            same_class: None,
        })
        .collect();
    let mut reply = Reply::new(out).advise(Advice::new(
        AdviceLevel::Info,
        "dry-run",
        format!("nothing was sent; {}", will_run(mac)),
    ));
    if plan.within_ceiling == Some(false) {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "ceiling-short",
            "the pass's requests ceiling has fewer units left than the two runs need",
        ));
    }
    Ok(reply)
}

/// One run's flows, read back.
fn view(
    reader: &FlowReader,
    outcome: &MacroOutcome,
    budget: &mut Budget,
) -> Result<RunView, CommandError> {
    let mut out = RunView::default();
    for report in &outcome.steps {
        out.classes.push(report.class);
        let answered = matches!(report.outcome, StepOutcome::Complete | StepOutcome::Failed);
        if let Some(id) = report.flow {
            let before = budget.ended_at;
            match read_flow(reader, id, budget, report.step)? {
                Read::Ok(loaded) => {
                    if before.is_none()
                        && budget.ended_at == Some(report.step)
                        && let Some(note) = budget.note()
                    {
                        out.missing.push((report.step, note));
                    }
                    out.steps.push(Some(*loaded));
                }
                Read::Gone(why) => {
                    out.steps.push(None);
                    out.missing.push((report.step, why));
                }
            }
        } else {
            out.steps.push(None);
            if answered {
                out.missing.push((
                    report.step,
                    "no flow was recorded for it (capture is off)".to_owned(),
                ));
            }
        }
    }
    Ok(out)
}

/// The verified macro written, when the file still is the macro that ran.
fn write_marker(ctx: &EngineCtx, mac: &Macro) -> Result<Option<Marker>, CommandError> {
    let dir = MacroDir::of(&ctx.project);
    let rules = Redactor::standard();
    let now = dir
        .load(&mac.name, &rules)
        .map_err(|e| load_error(&mac.name, &e))?;
    let same = match (digest(&now.mac), digest(mac)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if !same {
        return Ok(None);
    }
    let at = ctx
        .clock
        .now_utc()
        .replace_nanosecond(0)
        .map_err(|e| CommandError::system(reason::INTERNAL, e.to_string()))?;
    let marked = verified(&now.mac, at)
        .map_err(|e| CommandError::system("macro-unwritable", e.to_string()))?;
    let written = dir
        .write(&marked, WriteMode::Replace, &rules, &[])
        .map_err(|e| CommandError::system("macro-unwritable", e.to_string()))?;
    Ok(written.verified.map(|v| Marker {
        digest: v.digest,
        at: v.at.format(&Rfc3339).unwrap_or_default(),
    }))
}

#[allow(
    clippy::too_many_lines,
    reason = "two runs, the comparison, the marker and the job's end, in their order"
)]
async fn verify(
    ctx: &EngineCtx,
    args: MacrosVerifyArgs,
) -> Result<Reply<MacroVerified>, CommandError> {
    let name = args.name.as_str();
    let mac = MacroDir::of(&ctx.project)
        .load(name, &Redactor::standard())
        .map_err(|e| load_error(name, &e))?
        .mac;
    // NAME / anon / none / the project default (`session_flag::choose`).
    let chosen = session_of(ctx, args.session.as_deref())?;
    if args.dry_run {
        return dry_run(ctx, &mac, &chosen);
    }
    let session = chosen.reference.clone();
    let secrets = StoreSecrets(ctx.project.clone());
    // The load checks before the job: a refused macro starts no job.
    check(&mac, session.as_ref(), ctx.sessions.sessions(), &secrets)
        .map_err(|f| verify_load_error(&mac, f.error))?;
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "macros verify has no runtime context")
    })?;
    let mut spec = JobSpec::new(
        JOB_KIND,
        json!({
            "macro": mac.name,
            "steps": mac.steps.len(),
            "runs": RUNS,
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
    let job_id = job.id().0;
    let env = MacroEnv {
        sender: &ctx.sessions,
        clock: &ctx.clock,
        secrets: &secrets,
        lua: Some(&ctx.lua),
    };
    let mut outcomes: Vec<MacroOutcome> = Vec::new();
    for _ in 0..RUNS {
        // Boxed: a run's future holds a whole send.
        let outcome = Box::pin(run_in_job(
            &cx,
            &env,
            &job.job_ref(),
            &mac,
            session.as_ref(),
            Variables::new(),
            None,
        ))
        .await;
        let stopped = outcome.failure.is_some();
        outcomes.push(outcome);
        if stopped {
            // The second run never starts after the first stopped: an
            // unknown outcome is never sent again.
            break;
        }
    }
    // The flows can be read at once (`flows show`).
    ctx.sessions.committed().await;
    let sent: u64 = outcomes.iter().map(|o| o.sent).sum();
    let failed = outcomes
        .iter()
        .enumerate()
        .find_map(|(i, o)| o.failure.as_ref().map(|f| (i + 1, f.clone())));

    let reader = open_reader(ctx).map_err(|error| challenge_error(ctx, job_id, error))?;
    let mut views = Vec::new();
    // One budget for both runs: what a call holds, not what a run holds.
    let mut budget = Budget::new(BODY_BUDGET);
    for o in &outcomes {
        views.push(
            view(&reader, o, &mut budget).map_err(|error| challenge_error(ctx, job_id, error))?,
        );
    }
    // A run that stopped for any reason but a missing extract is the
    // runner's own error: nothing about the macro's text explains it.
    let explains = failed
        .as_ref()
        .is_none_or(|(_, f)| f.reason() == "extract-missing");
    let compared: Compared = if explains {
        compare(&mac, &views)
    } else {
        Compared::default()
    };
    let real: Vec<&Finding> = compared
        .findings
        .iter()
        .filter(|f| f.kind != kinds::INCOMPLETE)
        .collect();

    let mut out = base(&mac, &chosen.used);
    out.job = Some(job.id().0);
    out.runs_started = count(outcomes.len());
    out.units = sent;
    out.units_left = ctx.allocator.left();
    out.steps = step_rows(&mac, &outcomes, &compared.findings);
    out.findings = compared.findings.iter().map(api_finding).collect();

    if let Some((run, failure)) = &failed
        && (!explains || real.is_empty())
    {
        // The runner's own reason and exit code.
        "failed".clone_into(&mut out.outcome);
        out.run_failure = Some(RunFailed {
            run: count(*run),
            step: failure.step.map(count),
            reason: failure.reason().to_owned(),
            message: failure.error.message().to_owned(),
        });
        let stored = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
        // bn-e3up: all the job wrote to the wire, from its own account.
        let wire = job.counters().sent;
        let ended = job.fail(failure.reason(), failure.error.message(), stored);
        // bn-2tqj: `jobs list` shows the end once this answers.
        let row = ctx.jobs.end_written(&cx, ended.id).await;
        let step = failure
            .step
            .map_or_else(String::new, |s| format!(" at step {s}"));
        let mut error = failure.error.clone().with_advice(Advice::new(
            AdviceLevel::Info,
            "macro-verify-ended",
            format!(
                "job {} ended {}: run {run}{step} stopped; {} of {} requests sent{}",
                ended.id,
                ended.state,
                sent,
                units(mac.steps.len()),
                if *run == 1 && outcomes.len() == 1 {
                    "; the second run did not start"
                } else {
                    ""
                }
            ),
        ));
        // bn-e3up: the number of requests sent, as in `macros run`.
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

    if let Some((run, failure)) = &failed {
        out.run_failure = Some(RunFailed {
            run: count(*run),
            step: failure.step.map(count),
            reason: failure.reason().to_owned(),
            message: failure.error.message().to_owned(),
        });
    }
    let clean = compared.findings.is_empty() && failed.is_none() && outcomes.len() == RUNS as usize;
    let mut extra: Vec<Advice> = Vec::new();
    if clean {
        match write_marker(ctx, &mac).map_err(|error| challenge_error(ctx, job_id, error))? {
            Some(marker) => {
                out.verified = true;
                out.marker = Some(marker);
            }
            None => extra.push(Advice::new(
                AdviceLevel::Error,
                "macro-changed-during-verify",
                "the file changed while the runs were going: no marker was written, run `macros verify` again",
            )),
        }
    }
    out.outcome = if out.verified {
        "verified".to_owned()
    } else {
        "findings".to_owned()
    };
    let stored = serde_json::to_value(&out).unwrap_or_else(|_| json!({}));
    let ended = if failed.is_some() {
        job.fail(
            FINDINGS_REASON,
            "the runs have findings and a run stopped",
            stored,
        )
    } else {
        job.finish(stored)
    };
    let mut reply = Reply::new(out.clone());
    if let Some(late) = ctx.jobs.end_written(&cx, ended.id).await.advice(ended.id) {
        reply = reply.advise(late);
    }
    for a in extra {
        reply = reply.advise(a);
    }
    if failed.is_none() && ended.state.as_str() != "completed" {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "job-ended",
            format!("job {} ended {}", ended.id, ended.state),
        ));
    }
    if !out.state_changing.is_empty() {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "state-changing-twice",
            format!(
                "{} state-changing sends were made: every state-changing step ran in each run",
                out.state_changing_sends
            ),
        ));
    }
    let reply = if out.verified {
        reply.next("teapot macros list")
    } else {
        let n = out.findings.len();
        reply
            .fail_gate(
                if clean {
                    "macro-changed-during-verify"
                } else {
                    FINDINGS_REASON
                },
                if clean {
                    "the file changed while it was verified".to_owned()
                } else {
                    format!(
                        "{} {}",
                        plural(n, "finding", "findings"),
                        if real.is_empty() {
                            "(the runs could not be compared)"
                        } else {
                            ""
                        }
                    )
                    .trim_end()
                    .to_owned()
                },
            )
            .next(CommandLine::with_classed(
                "teapot macros show {}",
                &[(ArgClass::Filter, &esc(name))],
            ))
    };
    challenge_result(ctx, ended.id, Ok(reply))
}

impl Handler<EngineCtx> for MacrosVerify {
    fn run(
        ctx: &EngineCtx,
        args: MacrosVerifyArgs,
    ) -> impl Future<Output = Result<Reply<MacroVerified>, CommandError>> + Send {
        verify(ctx, args)
    }

    fn confirm_detail(ctx: &EngineCtx, args: &MacrosVerifyArgs) -> Option<String> {
        let mac = MacroDir::of(&ctx.project)
            .load(&args.name, &Redactor::standard())
            .ok()?
            .mac;
        Some(will_run(&mac))
    }
}
