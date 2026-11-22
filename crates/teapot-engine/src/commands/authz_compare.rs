//! Handler of `authz compare` (`crate::authz`, a job).
//!
//! Owner: bn-yur1 (M4, notes/m4-layout.md). Types:
//! `teapot_api::commands::authz_compare`; its module doc is the contract.
//!
//! 1. The arguments: `--sessions` (each name as `--session` would choose it,
//!    `commands::session_flag::choose`; `none` is refused: a comparison
//!    always names who it sends as), `--reference`, the filter (checked
//!    with the words `flows list` uses for a bad one), `[authz]
//!    same-similarity` read from `config.toml` now.
//! 2. The selection ([`crate::authz::select`]) through a read-only store
//!    connection, and the units: 2 per flow plus one per candidate.
//!    `--dry-run` stops here with the count beside the pass ceiling left
//!    and the job's budget (`Jobs::plan`).
//! 3. A job of kind `authz-compare` (settings: the sessions, the reference,
//!    the methods, the flow count, the units; never a value). Without
//!    `--wait` it runs on a task of the engine runtime (it outlives the
//!    command; the reply names it). With `--wait` it runs here and the reply
//!    lists every row.
//!
//! Level 2 only with `--methods all`: [`Handler::confirm_detail`] says how
//! many state-changing requests go out per session.
//!
//! Engine-only: it sends. The sending is `crate::authz`'s; this file only
//! starts and reports it.

use std::future::Future;
use std::sync::Arc;

use asupersync::Cx;
use asupersync::channel::oneshot;
use serde_json::json;
use teapot_api::commands::authz_compare::{
    AuthzCompare, AuthzCompareArgs, AuthzCompared, ClassCounts, CompareRow, JOB_KIND, MAX_ROWS,
    MAX_SESSIONS, Methods,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Failure as _, Handler, Reply, reason,
};
use teapot_core::filter::Filter;
use teapot_core::session::SessionRef;
use teapot_store::config::Config;
use teapot_store::config::authz::Authz;

use super::flows::{filter_error, open_reader, written};
use super::session_flag::choose;
use crate::authz::{
    CompareEnv, FlowOutcome, RunOutcome, SelectOptions, Selection, StoreSink, Target, notes, run,
    select,
};
use crate::discovery::{SITEMAP_WAIT, behind_notice};
use crate::engine::EngineCtx;
use crate::jobs::{JobHandle, JobOutcome, JobSpec, StartError};

/// The reason (and the exit-2 error code) of a comparison whose result
/// rows could not be stored.
const ROWS_UNSTORED: &str = "rows-unstored";

/// The sessions of `--sessions`, each chosen as `--session` would be.
fn candidates(ctx: &EngineCtx, text: &str) -> Result<Vec<SessionRef>, CommandError> {
    let fix = "teapot authz compare --help";
    let mut out: Vec<SessionRef> = Vec::new();
    for word in text.split(',').map(str::trim).filter(|w| !w.is_empty()) {
        let chosen = choose(ctx.sessions.sessions(), Some(word), false)?;
        let Some(session) = chosen.reference else {
            return Err(CommandError::usage(
                "bad-session-name",
                "`none` cannot be compared: name sessions, or `anon` for no credentials",
            )
            .with_fix(fix));
        };
        if !out.contains(&session) {
            out.push(session);
        }
    }
    if out.is_empty() {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            "--sessions names no session: give the sessions to compare as, comma-separated (`bob,anon`)",
        )
        .with_fix(fix));
    }
    if out.len() > MAX_SESSIONS {
        return Err(CommandError::usage(
            reason::INVALID_ARGUMENTS,
            format!(
                "--sessions names {} sessions, at most {MAX_SESSIONS}",
                out.len()
            ),
        )
        .with_fix(fix));
    }
    Ok(out)
}

fn reference(ctx: &EngineCtx, given: Option<&str>) -> Result<Option<SessionRef>, CommandError> {
    let Some(text) = given else {
        return Ok(None);
    };
    let chosen = choose(ctx.sessions.sessions(), Some(text), false)?;
    chosen.reference.map(Some).ok_or_else(|| {
        CommandError::usage(
            "bad-session-name",
            "--reference none: leave --reference out to use each flow's own session",
        )
        .with_fix("teapot authz compare --help")
    })
}

fn same_similarity(ctx: &EngineCtx) -> Result<f64, CommandError> {
    Config::load(&ctx.project.config_path())
        .and_then(|c| c.section::<Authz>())
        .map_err(|e| CommandError::usage("config-invalid", e.to_string()))?
        .resolve()
        .map(|c| c.same_similarity)
        .map_err(|e| {
            CommandError::usage("config-invalid", e.to_string())
                .with_fix("teapot config set authz.same-similarity 0.95")
        })
}

/// The argument checks and the selection, shared by the run and the
/// confirmation.
struct Planned {
    candidates: Vec<SessionRef>,
    reference: Option<SessionRef>,
    selection: Selection,
    units: u64,
}

fn plan(ctx: &EngineCtx, args: &AuthzCompareArgs) -> Result<Planned, CommandError> {
    let candidates = candidates(ctx, &args.sessions)?;
    let reference = reference(ctx, args.reference.as_deref())?;
    let source = args.filter.join(" ");
    Filter::parse(&source).map_err(|e| filter_error(&source, &e, "authz compare"))?;
    let reader = open_reader(ctx)?;
    let selection = select(
        &reader,
        ctx.sessions.sessions(),
        &SelectOptions {
            filter: &source,
            methods: args.methods,
            all: args.all,
            reference: reference.as_ref(),
        },
    )
    .map_err(|e| CommandError::system(reason::INTERNAL, e))?;
    drop(reader);
    let units = selection.targets.iter().map(|t| t.units(&candidates)).sum();
    Ok(Planned {
        candidates,
        reference,
        selection,
        units,
    })
}

fn summary(c: &ClassCounts) -> String {
    format!(
        "{} same, {} different, {} denied, {} blocked, {} skipped",
        c.same, c.different, c.denied, c.blocked, c.skipped
    )
}

fn base(args: &AuthzCompareArgs, p: &Planned, ctx: &EngineCtx) -> AuthzCompared {
    let job_plan = ctx.jobs.plan(p.units, args.max_requests);
    let changing_per_session = if args.methods == Methods::All {
        p.selection.state_changing
    } else {
        0
    };
    AuthzCompared {
        job: None,
        state: "planned".to_owned(),
        dry_run: false,
        sessions: p.candidates.iter().map(|s| s.as_str().to_owned()).collect(),
        reference: p.reference.as_ref().map(|r| r.as_str().to_owned()),
        methods: args.methods,
        matched: p.selection.matched,
        flows: p.selection.targets.len() as u64,
        not_taken: p.selection.not_taken,
        skipped_state_changing: p.selection.skipped_state_changing,
        skipped_no_reference: p
            .selection
            .targets
            .iter()
            .filter(|t| t.reference.is_none())
            .count() as u64,
        state_changing_per_session: changing_per_session,
        units: p.units,
        units_left: job_plan.ceiling_left,
        max_requests: job_plan.max_requests,
        within_ceiling: job_plan.within_ceiling,
        sent: 0,
        counts: ClassCounts::default(),
        summary: summary(&ClassCounts::default()),
        rows: Vec::new(),
    }
}

/// The words of the confirmation for `--methods all`.
fn will_send(args: &AuthzCompareArgs, p: &Planned) -> String {
    let names: Vec<&str> = p.candidates.iter().map(SessionRef::as_str).collect();
    format!(
        "authz compare --methods all will send {} state-changing request{} per session (as {}), each also sent twice as its reference session: \
         methods other than GET and HEAD go out again and may change state on the target; {} requests in all over {} flow{}",
        p.selection.state_changing,
        if p.selection.state_changing == 1 { "" } else { "s" },
        names.join(", "),
        p.units,
        p.selection.targets.len(),
        if p.selection.targets.len() == 1 { "" } else { "s" },
    )
    .replace("  ", " ")
        + if args.all { "" } else { " (one flow per endpoint shape)" }
}

fn start_error(e: &StartError) -> CommandError {
    let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
    if let Some(fix) = e.fix() {
        error = error.with_fix(fix);
    }
    error
}

fn spec(args: &AuthzCompareArgs, p: &Planned) -> JobSpec {
    let mut spec = JobSpec::new(
        JOB_KIND,
        json!({
            "sessions": p.candidates.iter().map(SessionRef::as_str).collect::<Vec<_>>(),
            "reference": p.reference.as_ref().map(SessionRef::as_str),
            "methods": args.methods,
            "all": args.all,
            "flows": p.selection.targets.len(),
            "units": p.units,
        }),
    );
    if let Some(n) = args.max_requests {
        spec = spec.max_requests(n);
    }
    spec
}

/// The site map's sessions seen per shape key (bn-32pm), the facts the
/// matrix marks `seen-only-as` from; a shape with no node is absent.
type Seen = std::collections::HashMap<String, Vec<String>>;

/// [`Seen`] for the targets. Unreadable: empty, and the cells read as the
/// matrix reads a shape with no node (`public` or `check`).
fn seen_in(ctx: &EngineCtx, targets: &[Target]) -> Seen {
    let Ok(reader) = open_reader(ctx) else {
        return Seen::new();
    };
    let mut out = Seen::new();
    for t in targets {
        if out.contains_key(&t.shape_key) {
            continue;
        }
        if let Ok(Some(sessions)) = teapot_store::authz::seen_in(reader.connection(), &t.shape_key)
        {
            out.insert(t.shape_key.clone(), sessions);
        }
    }
    out
}

/// The newest flow in the store (bn-1ohf), 0 when unreadable.
fn newest_flow(ctx: &EngineCtx) -> u64 {
    open_reader(ctx)
        .ok()
        .and_then(|r| teapot_store::sitemap::newest_flow(r.connection()).ok())
        .unwrap_or(0)
}

/// The rows of a finished run, the counts and the first `check` diff.
fn rows(
    targets: &[Target],
    seen: &Seen,
    run: &RunOutcome,
) -> (Vec<CompareRow>, ClassCounts, Option<String>) {
    let mut out = Vec::new();
    let mut counts = ClassCounts::default();
    let mut first_check = None;
    for (target, flow) in targets.iter().zip(&run.flows) {
        let marks = notes(
            target.reference.as_ref(),
            &flow.cells,
            seen.get(&target.shape_key).map(Vec::as_slice),
        );
        for (cell, mark) in flow.cells.iter().zip(marks) {
            let note = mark.map(teapot_core::authz::Surprise::compare_note);
            match cell.class {
                "same" => counts.same += 1,
                "different" => counts.different += 1,
                "denied" => counts.denied += 1,
                "blocked" => counts.blocked += 1,
                _ => counts.skipped += 1,
            }
            let diff = match (cell.class, flow.references.first(), cell.candidate) {
                ("same" | "different", Some(r), Some(c)) => {
                    Some(format!("teapot flows diff {} {}", r.0, c.0))
                }
                _ => None,
            };
            if first_check.is_none()
                && mark.is_some_and(|m| m != teapot_core::authz::Surprise::Public)
                && let Some(d) = &diff
            {
                first_check = Some(d.clone());
            }
            if out.len() < MAX_ROWS {
                let mut r = row(target, flow, cell, note, diff);
                r.surprise = mark;
                out.push(r);
            }
        }
    }
    (out, counts, first_check)
}

fn row(
    target: &Target,
    flow: &FlowOutcome,
    cell: &crate::authz::Cell,
    note: Option<&str>,
    diff: Option<String>,
) -> CompareRow {
    CompareRow {
        flow: target.flow.0,
        shape_key: target.shape_key.clone(),
        method: target.method.clone(),
        path: target.path.clone(),
        reference: target.reference.as_ref().map(|r| r.as_str().to_owned()),
        session: cell.session.clone(),
        class: cell.class.to_owned(),
        reason: cell.reason.clone(),
        status: cell.status,
        length: cell.length,
        similarity: cell.similarity,
        masked: cell.masked,
        references: flow.references.iter().map(|f| f.0).collect(),
        candidate: cell.candidate.map(|f| f.0),
        diff,
        note: note.map(str::to_owned),
        surprise: None,
    }
}

/// The job's stored result: counts and codes, never a value.
fn stored(run: &RunOutcome, counts: &ClassCounts, flows: usize) -> serde_json::Value {
    json!({
        "flows": flows,
        "flows_done": run.flows.iter().filter(|f| f.ended.is_none()).count(),
        "sent": run.sent,
        "counts": counts,
        "rows_stored": run.stored,
        "rows_unstored": run.unstored,
        "ended_by": run.ended.as_ref().map(|e| e.reason.clone()),
    })
}

/// Ends the job: `failed` with [`ROWS_UNSTORED`] when result rows could
/// not be stored (a comparison `authz matrix` cannot show is no result,
/// lead, bn-2tqj), else as it ended.
fn end_job(job: JobHandle, targets: &[Target], run: &RunOutcome) -> JobOutcome {
    let (_, counts, _) = rows(targets, &Seen::new(), run);
    let result = stored(run, &counts, targets.len());
    if run.unstored > 0 {
        let message = format!(
            "{} result rows could not be stored, so authz matrix cannot show them",
            run.unstored
        );
        job.fail(ROWS_UNSTORED, &message, result)
    } else {
        job.finish(result)
    }
}

/// The exit-2 error of a run, if it is one: result rows not stored
/// (whatever the job's state), or a job that did not finish.
fn run_error(done: &str, run: &RunOutcome, ended: &JobOutcome) -> Option<CommandError> {
    if run.unstored > 0 {
        return Some(CommandError::system(
            ROWS_UNSTORED,
            format!(
                "{done}; {} result rows could not be stored (capture is not running?), so authz matrix cannot show them: the job ended {}",
                run.unstored,
                ended.state.as_str()
            ),
        ));
    }
    match ended.state.as_str() {
        "completed" | "budget" | "refused-limit" => None,
        _ => Some(CommandError::system(
            "job-stopped",
            format!(
                "{done}; the job did not finish ({})",
                ended.reason.as_deref().unwrap_or("stopped")
            ),
        )),
    }
}

/// What a finished run says, as the reply or the exit-2 error; `notices`
/// are the warning when the job's end row is not readable yet and (bn-1ohf)
/// the one when the site map was behind the words read from it.
fn finished(
    mut out: AuthzCompared,
    targets: &[Target],
    seen: &Seen,
    run: &RunOutcome,
    ended: &JobOutcome,
    notices: [Option<Advice>; 2],
) -> Result<Reply<AuthzCompared>, CommandError> {
    let (rows, counts, first_check) = rows(targets, seen, run);
    out.job = Some(ended.id);
    ended.state.as_str().clone_into(&mut out.state);
    out.sent = run.sent;
    // bn-2umc: one rule in every job report: the sends made that count
    // against a pass ceiling, ceiling or not (the need is the dry run's).
    out.units = ended.counters.units;
    out.counts = counts;
    out.summary = summary(&counts);
    out.rows = rows;
    let done = format!(
        "job {} ended {}: {} requests sent; {}; {} rows stored for authz matrix",
        ended.id,
        ended.state.as_str(),
        run.sent,
        out.summary,
        run.stored
    );
    if let Some(mut error) = run_error(&done, run, ended) {
        for notice in notices.into_iter().flatten() {
            error = error.with_advice(notice);
        }
        return Err(error.with_advice(Advice::next("teapot jobs list")));
    }
    let mut reply =
        Reply::new(out.clone()).advise(Advice::new(AdviceLevel::Info, "compared", done));
    for notice in notices.into_iter().flatten() {
        reply = reply.advise(notice);
    }
    if ended.state.as_str() != "completed" {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "job-ended",
            format!(
                "job {} ended {} before every flow was compared ({}): the rest are `skipped` with `job-ended`",
                ended.id,
                ended.state.as_str(),
                ended.reason.as_deref().unwrap_or("a budget")
            ),
        ));
    }
    if out.counts.same > 0 {
        reply = reply.advise(Advice::new(
            AdviceLevel::Info,
            "same",
            "a `same` marked public, seen-only-as or check (the word authz matrix shows for the cell) means another session got the reference's answer: read the diff, then decide",
        ));
    }
    Ok(reply.next(first_check.unwrap_or_else(|| "teapot jobs list".to_owned())))
}

/// `--dry-run`: the count beside what is left.
fn dry_run(out: AuthzCompared) -> Reply<AuthzCompared> {
    let words = format!(
        "nothing was sent: {} requests for {} flows (2 each for the reference, plus one per other session); {} units left of the pass ceiling; job budget {}",
        out.units,
        out.flows,
        out.units_left
            .map_or_else(|| "unmetered".to_owned(), |n| n.to_string()),
        out.max_requests
    );
    let short_ceiling = out.within_ceiling == Some(false);
    let short_budget = out.units > out.max_requests;
    let mut reply = Reply::new(out).advise(Advice::new(AdviceLevel::Info, "dry-run", words));
    if short_ceiling {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "ceiling-short",
            "the pass's requests ceiling has fewer units left than the comparison needs",
        ));
    }
    if short_budget {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "budget-short",
            "the job's request budget is smaller than the comparison needs: raise --max-requests or narrow the filter",
        ));
    }
    reply
}

async fn compare(
    ctx: &EngineCtx,
    args: AuthzCompareArgs,
) -> Result<Reply<AuthzCompared>, CommandError> {
    // bn-1ohf: the flows the engine had captured when the command arrived
    // are in the store (the barrier a flow reference waits on), and the
    // newest of them is what the site map is waited up to before a word is
    // read from it.
    let _written = written(ctx).await?;
    let newest = newest_flow(ctx);
    let planned = plan(ctx, &args)?;
    let threshold = same_similarity(ctx)?;
    let mut out = base(&args, &planned, ctx);
    if args.dry_run {
        out.dry_run = true;
        return Ok(dry_run(out));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "authz compare has no runtime context")
    })?;
    let job_spec = spec(&args, &planned);
    let Planned {
        candidates,
        selection,
        ..
    } = planned;
    let targets = selection.targets;
    if args.wait {
        let job = ctx
            .jobs
            .start(&cx, job_spec)
            .await
            .map_err(|e| start_error(&e))?;
        let env = CompareEnv {
            sender: &ctx.sessions,
            matcher: ctx.challenges.matcher(),
            same_similarity: threshold,
        };
        let sink = StoreSink::new(ctx.capture.clone());
        let done = Box::pin(run(
            &cx,
            &env,
            &job.job_ref(),
            &targets,
            &candidates,
            Some(&sink),
            &ctx.clock,
        ))
        .await;
        let ended = end_job(job, &targets, &done);
        // bn-2tqj: `jobs list` shows the end once this answers.
        let late = ctx.jobs.end_written(&cx, ended.id).await.advice(ended.id);
        // bn-1ohf: the site map folds behind the writer: wait for it to
        // reach the newest flow written when the command started, then
        // read; past the bound the words are the map's as it is, and the
        // answer says so.
        let notice = behind_notice(ctx.discovery.progress(), newest, SITEMAP_WAIT).await;
        let seen = seen_in(ctx, &targets);
        return finished(out, &targets, &seen, &done, &ended, [late, notice]);
    }
    let id = in_background(ctx, &cx, job_spec, targets, candidates, threshold).await?;
    out.job = Some(id);
    "running".clone_into(&mut out.state);
    Ok(Reply::new(out)
        .advise(Advice::new(
            AdviceLevel::Info,
            "running",
            format!(
                "job {id} runs in the engine; its rows are stored one flow at a time; `teapot jobs list` shows when it ends, `--wait` waits for it"
            ),
        ))
        .next("teapot jobs list"))
}

/// Without --wait: the job runs on the engine runtime and outlives the
/// command (`jobs` module docs, "Where the region lives"); its id once it
/// started.
async fn in_background(
    ctx: &EngineCtx,
    cx: &Cx,
    job_spec: JobSpec,
    targets: Vec<Target>,
    candidates: Vec<SessionRef>,
    threshold: f64,
) -> Result<u64, CommandError> {
    let (tx, mut rx) = oneshot::channel::<Result<u64, CommandError>>();
    let jobs = ctx.jobs.clone();
    let sender = ctx.sessions.clone();
    let matcher = ctx.challenges.matcher();
    let sink = StoreSink::new(ctx.capture.clone());
    let clock = ctx.clock.clone();
    let candidates = Arc::new(candidates);
    let spawned = ctx.tasks.0.try_spawn_with_cx(move |tcx| async move {
        let job = match jobs.start(&tcx, job_spec).await {
            Ok(job) => job,
            Err(e) => {
                let _ = tx.send_blocking(Err(start_error(&e)));
                return;
            }
        };
        let _ = tx.send_blocking(Ok(job.id().0));
        let env = CompareEnv {
            sender: &sender,
            matcher,
            same_similarity: threshold,
        };
        let done = Box::pin(run(
            &tcx,
            &env,
            &job.job_ref(),
            &targets,
            &candidates,
            Some(&sink),
            &clock,
        ))
        .await;
        let ended = end_job(job, &targets, &done);
        tracing::info!(
            job = ended.id,
            state = ended.state.as_str(),
            sent = done.sent,
            "authz compare ended"
        );
    });
    if let Err(e) = spawned {
        return Err(CommandError::system(
            reason::INTERNAL,
            format!("the comparison's task did not start: {e}"),
        ));
    }
    rx.recv(cx).await.map_err(|_| {
        CommandError::system(
            reason::INTERNAL,
            "the comparison's task ended before it started its job",
        )
    })?
}

impl Handler<EngineCtx> for AuthzCompare {
    fn run(
        ctx: &EngineCtx,
        args: AuthzCompareArgs,
    ) -> impl Future<Output = Result<Reply<AuthzCompared>, CommandError>> + Send {
        compare(ctx, args)
    }

    fn confirm_detail(ctx: &EngineCtx, args: &AuthzCompareArgs) -> Option<String> {
        if args.methods != Methods::All {
            return None;
        }
        let planned = plan(ctx, args).ok()?;
        Some(will_send(args, &planned))
    }
}

#[cfg(test)]
mod tests {
    use teapot_api::registry::ErrorClass;
    use teapot_store::jobs::{JobCounters, JobState};

    use super::*;

    fn ended(state: JobState, reason: Option<&str>) -> JobOutcome {
        JobOutcome {
            id: 7,
            kind: JOB_KIND.to_owned(),
            state,
            reason: reason.map(str::to_owned),
            counters: JobCounters::default(),
            result: json!({}),
        }
    }

    /// bn-2tqj (lead): result rows not stored are an error (exit 2), not a
    /// warning, whatever ended the job; without them a run ends as before.
    #[test]
    fn rows_not_stored_are_an_exit_2_error_whatever_ended_the_job() {
        let unstored = RunOutcome {
            unstored: 2,
            stored: 1,
            ..RunOutcome::default()
        };
        for (state, reason) in [
            (JobState::Failed, Some(ROWS_UNSTORED)),
            (JobState::Budget, Some("budget-requests")),
            (JobState::Stopped, Some("operator")),
        ] {
            let error = run_error("done", &unstored, &ended(state, reason)).expect("an error");
            assert_eq!(error.reason(), ROWS_UNSTORED, "{state}");
            assert_eq!(error.class(), ErrorClass::System, "{state}");
            assert!(
                error.message().contains("2 result rows"),
                "{}",
                error.message()
            );
        }
        let stored = RunOutcome::default();
        assert!(run_error("done", &stored, &ended(JobState::Completed, None)).is_none());
        assert!(
            run_error(
                "done",
                &stored,
                &ended(JobState::Budget, Some("budget-requests"))
            )
            .is_none()
        );
        let stopped = run_error("done", &stored, &ended(JobState::Stopped, Some("operator")))
            .expect("an error");
        assert_eq!(stopped.reason(), "job-stopped");
    }

    fn compared() -> AuthzCompared {
        AuthzCompared {
            job: None,
            state: "planned".to_owned(),
            dry_run: false,
            sessions: vec!["alice".to_owned()],
            reference: None,
            methods: Methods::Get,
            matched: 0,
            flows: 0,
            not_taken: 0,
            skipped_state_changing: 0,
            skipped_no_reference: 0,
            state_changing_per_session: 0,
            units: 0,
            units_left: None,
            max_requests: 0,
            within_ceiling: None,
            sent: 0,
            counts: ClassCounts::default(),
            summary: String::new(),
            rows: Vec::new(),
        }
    }

    fn kinds(advice: &[Advice]) -> Vec<String> {
        advice.iter().map(|a| a.kind.to_string()).collect()
    }

    /// bn-1ohf: the `sitemap-behind` notice reaches the person when the
    /// compare succeeds (in the reply) and when it fails (in the exit-2
    /// error), whichever slot of `notices` it is in, and with the other
    /// notice beside it.
    #[test]
    fn the_site_map_notice_is_in_the_reply_and_in_the_error_in_either_slot() {
        let behind = || {
            crate::discovery::behind_advice(&crate::discovery::Caught::Behind {
                watermark: 3,
                target: 9,
            })
        };
        let late = || Some(Advice::new(AdviceLevel::Warn, "job-row-late", "late"));
        let slots: [[Option<Advice>; 2]; 3] =
            [[late(), behind()], [behind(), late()], [behind(), None]];
        for notices in slots {
            let both = notices.iter().flatten().count() == 2;
            // Success: a completed job.
            let reply = finished(
                compared(),
                &[],
                &Seen::new(),
                &RunOutcome::default(),
                &ended(JobState::Completed, None),
                notices.clone(),
            )
            .expect("a reply");
            let got = kinds(&reply.advice);
            assert!(got.contains(&"sitemap-behind".to_owned()), "{got:?}");
            assert_eq!(got.contains(&"job-row-late".to_owned()), both, "{got:?}");
            // Failure: a job that did not finish.
            let error = finished(
                compared(),
                &[],
                &Seen::new(),
                &RunOutcome::default(),
                &ended(JobState::Stopped, Some("operator")),
                notices,
            )
            .expect_err("an error");
            assert_eq!(error.reason(), "job-stopped");
            let got = kinds(error.advice());
            assert!(got.contains(&"sitemap-behind".to_owned()), "{got:?}");
            assert_eq!(got.contains(&"job-row-late".to_owned()), both, "{got:?}");
        }
        // No notice, none in the answer.
        let reply = finished(
            compared(),
            &[],
            &Seen::new(),
            &RunOutcome::default(),
            &ended(JobState::Completed, None),
            [None, None],
        )
        .expect("a reply");
        assert!(!kinds(&reply.advice).contains(&"sitemap-behind".to_owned()));
    }
}
