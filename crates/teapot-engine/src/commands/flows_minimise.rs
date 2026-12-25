//! Handler of `flows minimise` over `crate::minimise` (job kind
//! `minimise`). Owner: bn-ouj1 (M5, notes/m5-layout.md). Types:
//! `teapot_api::commands::flows_minimise`; its module doc is the contract.
//!
//! 1. The flow (`@last` waits for the store as `flows replay` does), its
//!    request whole: a body only partly captured is refused
//!    (`body-incomplete`) before anything else.
//! 2. The method: not GET or HEAD needs `--methods all` (`state-changing`).
//! 3. The session (`--session`, the project default, else none) and the
//!    items (`teapot_core::minimise::items`): a named session's cookies and
//!    headers, and `anon`'s stripped names, are never items.
//! 4. The judge (`--keep`, parsed as a logged-out rule: response terms only)
//!    and the units: samples plus the candidate ceiling, `--max-requests`
//!    less the samples. `--dry-run` stops here.
//! 5. A job of kind `minimise` runs [`crate::minimise::run`] here; the
//!    command waits for it, then for the store, and names the new flow.
//!
//! Engine-only: it sends.

use std::future::Future;
use teapot_api::registry::CommandLine;

use asupersync::Cx;
use serde_json::json;
use teapot_api::commands::flows_minimise::{
    FlowMinimised, FlowsMinimise, FlowsMinimiseArgs, JOB_KIND, Methods, NotTried, reasons,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, ErrorClass, Failure as _, Handler, Reply, reason,
};
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{BodyRef, Completeness, Flow, FlowId};
use teapot_core::minimise::{DEFAULT_MAX_REQUESTS, End, Item, ItemOptions, Items, items};
use teapot_core::session::SessionRef;
use teapot_core::session::logged_out::CompiledRule;
use teapot_store::record::MessageKind;

use super::flows::{open_reader, written};
use super::flows_replay::{destination, incomplete, resolve, stored_body};
use super::jobs::challenge_result;
use super::session_flag::{Chosen, choose};
use crate::authz::is_safe_method;
use crate::engine::EngineCtx;
use crate::jobs::{JobOutcome, JobSpec, StartError};
use crate::minimise::{Env, Judge, RunOutcome, Stop, Target, run};
use crate::replay::{body_note, check_body, noted};

/// The reason of a refusal whose own word is not kebab-case (never in
/// practice: every send refusal has one).
const SEND_REFUSED: &str = "send-refused";

/// Most characters of the path shown.
const PATH_SHOWN: usize = 200;

/// How many needed items the summary names before `and N more`.
const SUMMARY_NAMES: usize = 8;

fn shown(text: &str, max: usize) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

/// Everything decided before a send, shared by the run, the dry run and the
/// confirmation.
struct Planned {
    id: FlowId,
    /// What to say of the stored request ([`body_note`]).
    notes: Vec<Advice>,
    target: Target,
    method: String,
    path: String,
    chosen: Chosen,
    items: Items,
    judge: Judge,
    max_requests: u64,
    candidate_ceiling: u64,
    units: u64,
    units_left: Option<u64>,
    within_ceiling: Option<bool>,
}

/// The stored body of the flow's request, whole, or why it is not.
/// bn-31fz: `flows race` reads its flows' bodies the same way.
pub(super) fn request_body(
    reader: &teapot_store::query::FlowReader,
    id: FlowId,
    flow: &Flow,
) -> Result<Option<Vec<u8>>, CommandError> {
    check_body(flow, &flow.request)?;
    let Some(body) = &flow.request.body else {
        return Ok(None);
    };
    if body.completeness != Completeness::Complete {
        return Err(incomplete(body.completeness)
            .with_fix(CommandLine::with_ids("teapot flows show {}", &[&id])));
    }
    match &body.content {
        BodyRef::Bytes(held) => Ok(Some(held.as_bytes().to_vec())),
        _ => stored_body(reader, id, MessageKind::Request),
    }
}

fn decoded(headers: &teapot_core::flow::Headers, wire: &[u8]) -> Vec<u8> {
    match decode_body(headers, wire, &DecodeLimits::default()) {
        Ok(d) => d.data,
        Err(_) => wire.to_vec(),
    }
}

/// bn-zjj3: the scan's reproductions search the same items.
pub(crate) fn item_options(ctx: &EngineCtx, session: Option<&SessionRef>) -> ItemOptions {
    match session {
        None => ItemOptions {
            fixed_headers: Vec::new(),
            cookies: true,
        },
        Some(SessionRef::Anon) => ItemOptions {
            fixed_headers: ctx.sessions.sessions().anon_strips(),
            cookies: false,
        },
        Some(SessionRef::Named(name)) => ItemOptions {
            fixed_headers: ctx
                .sessions
                .sessions()
                .with(name, |s| {
                    s.headers()
                        .iter()
                        .map(|h| h.name().to_ascii_lowercase())
                        .collect()
                })
                .unwrap_or_default(),
            cookies: false,
        },
    }
}

fn judge(id: FlowId, keep: Option<&str>) -> Result<Judge, CommandError> {
    let Some(text) = keep else {
        return Ok(Judge::Baseline);
    };
    CompiledRule::parse(text).map(Judge::Keep).map_err(|e| {
        CommandError::usage(reasons::BAD_KEEP, format!("--keep: {e}")).with_fix(
            CommandLine::with_ids("teapot flows minimise {} --keep 'status:200'", &[&id]),
        )
    })
}

async fn plan(ctx: &EngineCtx, args: &FlowsMinimiseArgs) -> Result<Planned, CommandError> {
    let written = written(ctx).await?;
    let reader = open_reader(ctx)?;
    let (id, flow, _) = resolve(&reader, &written, &args.flow)?;
    let body = request_body(&reader, id, &flow)?;
    drop(reader);
    let (method, target_text) = flow.request.line.as_ref().map_or_else(
        || (String::new(), String::new()),
        |l| {
            (
                String::from_utf8_lossy(l.method.as_bytes()).into_owned(),
                String::from_utf8_lossy(l.target.as_bytes()).into_owned(),
            )
        },
    );
    if args.methods == Methods::Get && !is_safe_method(&method) {
        return Err(CommandError::usage(
            reasons::STATE_CHANGING,
            format!(
                "flow {id} is a {} request: every candidate would repeat it, and a method other than GET or HEAD may change state on the target each time",
                shown(&method, 16)
            ),
        )
        .with_fix(CommandLine::with_ids("teapot flows minimise {} --methods all --yes", &[&id])));
    }
    let chosen = choose(ctx.sessions.sessions(), args.session.as_deref(), false)?;
    // bn-2phr: every sample and candidate is a new send from the stored
    // flow; the items are read from the request they are removed from.
    let source = crate::replay::replay_source(&flow)?;
    let decoded_body = body
        .as_deref()
        .map_or_else(Vec::new, |b| decoded(&source.headers, b));
    let items = items(
        &source,
        &decoded_body,
        &item_options(ctx, chosen.reference.as_ref()),
    );
    let judge = judge(id, args.keep.as_deref())?;
    let samples = judge.samples();
    let job_plan = ctx
        .jobs
        .plan(0, Some(args.max_requests.unwrap_or(DEFAULT_MAX_REQUESTS)));
    let max_requests = job_plan.max_requests;
    if max_requests <= samples {
        return Err(CommandError::usage(
            reasons::BUDGET_TOO_SMALL,
            format!(
                "--max-requests {max_requests} leaves no candidate after the {samples} answers to the original: give more than {samples}"
            ),
        )
        .with_fix(CommandLine::with_ids("teapot flows minimise {} --max-requests 64", &[&id])));
    }
    let candidate_ceiling = if items.is_empty() {
        0
    } else {
        max_requests - samples
    };
    let units = samples + candidate_ceiling;
    let units_left = job_plan.ceiling_left;
    let destination = destination(id, &flow)?;
    let listed = format!("{} {}", shown(&method, 16), shown(&target_text, PATH_SHOWN));
    Ok(Planned {
        id,
        notes: body_note(&flow).into_iter().collect(),
        target: Target {
            flow: id,
            request: source,
            body,
            destination,
            listed,
        },
        path: shown(&target_text, PATH_SHOWN),
        method,
        chosen,
        items,
        judge,
        max_requests,
        candidate_ceiling,
        units,
        units_left,
        within_ceiling: units_left.map(|left| units <= left),
    })
}

fn not_tried(items: &Items) -> Vec<NotTried> {
    items
        .fixed
        .iter()
        .map(|(item, why)| NotTried {
            item: item.clone(),
            why: *why,
        })
        .collect()
}

fn base(args: &FlowsMinimiseArgs, p: &Planned) -> FlowMinimised {
    FlowMinimised {
        job: None,
        state: "planned".to_owned(),
        dry_run: false,
        flow: p.id.0,
        method: shown(&p.method, 16),
        path: p.path.clone(),
        session: p.chosen.used.clone(),
        judge: p.judge.word().to_owned(),
        keep: args.keep.clone(),
        items: p.items.len() as u64,
        samples: p.judge.samples(),
        candidate_ceiling: p.candidate_ceiling,
        units: p.units,
        units_left: p.units_left,
        max_requests: p.max_requests,
        within_ceiling: p.within_ceiling,
        sent: 0,
        judgements: 0,
        end: None,
        minimal: false,
        needed: Vec::new(),
        not_needed: Vec::new(),
        not_tried: not_tried(&p.items),
        minimised: None,
        baseline: None,
        summary: String::new(),
    }
}

fn names(items: &[Item]) -> String {
    let mut out: Vec<String> = items
        .iter()
        .take(SUMMARY_NAMES)
        .map(ToString::to_string)
        .collect();
    if items.len() > SUMMARY_NAMES {
        out.push(format!("and {} more", items.len() - SUMMARY_NAMES));
    }
    out.join(", ")
}

/// `needed: cookie sid, header x-tenant; not needed: 14 others`.
fn summary(needed: &[Item], not_needed: usize, minimal: bool) -> String {
    let needed = if needed.is_empty() {
        "nothing".to_owned()
    } else {
        names(needed)
    };
    let others = if not_needed == 1 { "other" } else { "others" };
    let mut out = format!("needed: {needed}; not needed: {not_needed} {others}");
    if !minimal {
        out.push_str(" (not minimised: stopped early)");
    }
    out
}

/// `would try removing 16 items: header user-agent, ..., and 8 more`.
fn dry_summary(items: &Items) -> String {
    match items.len() {
        0 => "nothing to remove".to_owned(),
        n => format!(
            "would try removing {n} item{}: {}",
            if n == 1 { "" } else { "s" },
            names(items.items())
        ),
    }
}

/// `--dry-run`: the upper bound beside what is left.
fn dry_run(mut out: FlowMinimised, items: &Items) -> Reply<FlowMinimised> {
    out.dry_run = true;
    out.summary = dry_summary(items);
    let words = format!(
        "nothing was sent: at most {} requests (an upper bound: {} answers to the original, then at most {} candidates); {} units left of the pass ceiling",
        out.units,
        out.samples,
        out.candidate_ceiling,
        out.units_left
            .map_or_else(|| "unmetered".to_owned(), |n| n.to_string()),
    );
    let over = out.units_left.filter(|left| out.units > *left);
    let bound = out.units;
    let mut reply = Reply::new(out).advise(Advice::new(AdviceLevel::Info, "dry-run", words));
    if let Some(left) = over {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "budget-over-pass",
            format!(
                "the upper bound of {bound} requests is over the {left} units the pass has left: the run may end at the ceiling (ceiling-reached) before it is minimal; lower --max-requests to stay within it"
            ),
        ));
    }
    reply
}

fn start_error(e: &StartError) -> CommandError {
    let mut error = CommandError::new(e.class(), e.reason(), e.to_string());
    error = error.with_failure_fix(&e);
    error
}

fn spec(args: &FlowsMinimiseArgs, p: &Planned) -> JobSpec {
    let mut spec = JobSpec::new(
        JOB_KIND,
        json!({
            "flow": p.id.0,
            "judge": p.judge.word(),
            "keep": args.keep.is_some(),
            "methods": args.methods,
            "items": p.items.len(),
            "units": p.units,
        }),
    )
    .max_requests(p.max_requests);
    if let Some(SessionRef::Named(name)) = &p.chosen.reference {
        spec = spec.session(name.as_str());
    }
    spec
}

fn pick(items: &Items, at: &[usize]) -> Vec<Item> {
    at.iter()
        .filter_map(|&i| items.items().get(i).cloned())
        .collect()
}

/// The job's stored result: counts and names, never a value.
fn stored(out: &FlowMinimised) -> serde_json::Value {
    json!({
        "flow": out.flow,
        "sent": out.sent,
        "judgements": out.judgements,
        "end": out.end,
        "minimal": out.minimal,
        "minimised": out.minimised,
        "needed": out.needed,
        "not_needed": out.not_needed.len(),
    })
}

/// The error a stop or a refusal makes, if the run made one.
fn run_error(id: FlowId, done: &RunOutcome) -> Option<CommandError> {
    if let Some(refusal) = &done.refusal {
        let fix = match (refusal.reason, refusal.status) {
            (reasons::ORIGINAL_UNSTABLE, Some(status)) => CommandLine::with_ids(
                "teapot flows minimise {} --keep 'status:{}'",
                &[&id, &status],
            ),
            _ => CommandLine::with_ids("teapot flows show {}", &[&id]),
        };
        return Some(
            CommandError::new(
                ErrorClass::GateFailed,
                refusal.reason,
                format!("{}; nothing was removed", refusal.message),
            )
            .with_fix(fix),
        );
    }
    let stop = done.stop.as_ref()?;
    let error = match stop {
        Stop::Refused(e) => {
            let error = CommandError::with_reason(
                e.class(),
                e.reason().to_owned(),
                SEND_REFUSED,
                format!("a send was refused, so the run stopped: {}", e.message()),
            );
            match e.fix_line() {
                Some(fix) => error.with_fix(fix),
                None => error,
            }
        }
        Stop::Blocked { reason, flow } => CommandError::refused(
            reason,
            format!(
                "{}: the run stopped, nothing more is concluded",
                flow.map_or_else(
                    || "the job stopped work on the host after challenges".to_owned(),
                    |f| format!("flow {f} was a challenge")
                )
            ),
        ),
        Stop::Unknown { flow } => CommandError::system(
            reasons::OUTCOME_UNKNOWN,
            format!(
                "{} was written and no whole answer came; it is not sent again and the run stopped",
                flow.map_or_else(|| "a request".to_owned(), |f| format!("flow {f}"))
            ),
        ),
        Stop::Paused => CommandError::refused(
            "session-paused",
            "the session is paused (logged out again after a login), so its answers are not its own; the run stopped",
        ),
        Stop::Ended(ended) => match ended.state.as_str() {
            "budget" => return None,
            "pass-stop" | "refused-limit" => CommandError::with_reason(
                ErrorClass::Refused,
                ended.reason.clone(),
                SEND_REFUSED,
                format!(
                    "job {} ended ({}); {}",
                    ended.id, ended.reason, ended.message
                ),
            ),
            _ => CommandError::system(
                reasons::JOB_STOPPED,
                format!(
                    "job {} ended {} ({})",
                    ended.id,
                    ended.state.as_str(),
                    ended.reason
                ),
            ),
        },
    };
    Some(error)
}

fn end_job(job: crate::jobs::JobHandle, out: &FlowMinimised, done: &RunOutcome) -> JobOutcome {
    let result = stored(out);
    match (&done.refusal, &done.stop) {
        (Some(refusal), _) => job.fail(refusal.reason, &refusal.message, result),
        (None, Some(Stop::Unknown { .. })) => job.fail(
            reasons::OUTCOME_UNKNOWN,
            "an answer did not come whole",
            result,
        ),
        (None, Some(Stop::Blocked { reason, .. })) => {
            job.fail(reason, "a challenge answered", result)
        }
        _ => job.finish(result),
    }
}

fn finished(
    mut out: FlowMinimised,
    p: &Planned,
    done: &RunOutcome,
    ended: &JobOutcome,
    late: Option<Advice>,
) -> Result<Reply<FlowMinimised>, CommandError> {
    out.job = Some(ended.id);
    ended.state.as_str().clone_into(&mut out.state);
    out.units = done.sent;
    out.within_ceiling = out.units_left.map(|_| true);
    out.baseline.clone_from(&done.baseline);
    let budget_end = match &done.stop {
        Some(Stop::Ended(e)) if e.state.as_str() == "budget" => Some(e.reason.clone()),
        _ => None,
    };
    out.end = done.end.map(|e| e.as_str().to_owned()).or(budget_end);
    out.minimal = done.end == Some(End::Minimal);
    out.needed = pick(&p.items, &done.kept);
    out.not_needed = pick(&p.items, &done.removed);
    out.minimised = done.minimised.map(|f| f.0);
    out.summary = summary(&out.needed, out.not_needed.len(), out.minimal);
    let so_far = match out.minimised {
        Some(f) if done.refusal.is_none() => format!(
            "job {}: {} requests sent, {} candidates judged; the smallest request so far is flow {f}: {}",
            ended.id, out.sent, out.judgements, out.summary
        ),
        _ => format!("job {}: {} requests sent", ended.id, out.sent),
    };
    if let Some(error) = run_error(p.id, done) {
        let mut error =
            error.with_advice(Advice::new(AdviceLevel::Info, "minimised-so-far", so_far));
        if let Some(late) = late {
            error = error.with_advice(late);
        }
        return Err(error);
    }
    let mut reply = Reply::new(out.clone()).advise(Advice::new(
        AdviceLevel::Info,
        "minimised",
        format!(
            "job {} ended {}: {} requests sent, {} candidates judged",
            ended.id,
            ended.state.as_str(),
            out.sent,
            out.judgements
        ),
    ));
    if let Some(late) = late {
        reply = reply.advise(late);
    }
    if !out.minimal {
        reply = reply.advise(Advice::new(
            AdviceLevel::Warn,
            "not-minimised",
            format!(
                "the run ended at {} before a pass of single items was over: some kept items may not be needed; a larger --max-requests goes further",
                out.end.as_deref().unwrap_or("its budget")
            ),
        ));
    }
    Ok(match out.minimised {
        Some(f) => reply.next(CommandLine::with_ids("teapot flows show {}", &[&f])),
        None => reply.advise(Advice::new(
            AdviceLevel::Warn,
            "not-captured",
            "capture is off, so the smallest request was sent but not stored",
        )),
    })
}

async fn minimise(
    ctx: &EngineCtx,
    args: FlowsMinimiseArgs,
) -> Result<Reply<FlowMinimised>, CommandError> {
    let planned = plan(ctx, &args).await?;
    let out = base(&args, &planned);
    if args.dry_run {
        return Ok(noted(dry_run(out, &planned.items), &planned.notes));
    }
    let cx = Cx::current().ok_or_else(|| {
        CommandError::system(reason::INTERNAL, "flows minimise has no runtime context")
    })?;
    let job = ctx
        .jobs
        .start(&cx, spec(&args, &planned))
        .await
        .map_err(|e| start_error(&e))?;
    let env = Env {
        sender: &ctx.sessions,
        matcher: ctx.challenges.matcher(),
        session: planned.chosen.reference.clone(),
    };
    let done = Box::pin(run(
        &cx,
        &env,
        &job.job_ref(),
        &planned.target,
        &planned.items,
        &planned.judge,
        planned.candidate_ceiling,
    ))
    .await;
    // Return only once the new flows are readable.
    if done.sent > 0 {
        ctx.replay.committed().await;
    }
    let mut out = out;
    out.units_left = ctx.jobs.plan(0, None).ceiling_left;
    out.sent = done.sent;
    out.judgements = done.judgements;
    out.minimised = done.minimised.map(|f| f.0);
    out.minimal = done.end == Some(End::Minimal);
    out.needed = pick(&planned.items, &done.kept);
    out.not_needed = pick(&planned.items, &done.removed);
    out.end = done.end.map(|e| e.as_str().to_owned());
    let ended = end_job(job, &out, &done);
    let late = ctx.jobs.end_written(&cx, ended.id).await.advice(ended.id);
    let reply = finished(out, &planned, &done, &ended, late).map(|r| noted(r, &planned.notes));
    challenge_result(ctx, ended.id, reply)
}

impl Handler<EngineCtx> for FlowsMinimise {
    fn run(
        ctx: &EngineCtx,
        args: FlowsMinimiseArgs,
    ) -> impl Future<Output = Result<Reply<FlowMinimised>, CommandError>> + Send {
        minimise(ctx, args)
    }

    fn confirm_detail(_ctx: &EngineCtx, args: &FlowsMinimiseArgs) -> Option<String> {
        if args.methods != Methods::All || args.dry_run {
            return None;
        }
        Some(format!(
            "flows minimise --methods all sends flow {}'s request again up to {} times: a method other than GET or HEAD repeats its action on the target each time",
            args.flow,
            args.max_requests.unwrap_or(DEFAULT_MAX_REQUESTS)
        ))
    }
}
