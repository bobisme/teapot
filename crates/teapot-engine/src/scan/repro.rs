//! Reproductions at scan end (plan 9.7).
//!
//! After the active phase, each finding this scan found for the first time
//! gets a minimised reproduction, inside the scan's own job and budget.
//!
//! # What is minimised, and in what order
//!
//! The scan's new findings (`first_job` is the scan), **severity first**
//! (critical, high, medium, low, info), then oldest first (the finding's id).
//! The order is the one in [`ScanRepros::order`]; when the budget runs out,
//! the findings that matter most have been taken.
//!
//! # What one finding gets
//!
//! 1. **The request**: the evidence flow `crate::findings::source` chooses
//!    (the request a check sent), read whole: the first, in evidence order,
//!    whose recorded answer meets `detail.verify`, or the first with no
//!    condition (bn-2gvy). A condition that no evidence flow met:
//!    `condition-not-in-evidence`, and nothing is sent. No flow, or one
//!    whose body was not kept whole: the finding keeps what it has
//!    (`no-request`).
//! 2. **The method**: GET and HEAD only, unless the scan ran with
//!    `--methods all` (which the operator confirmed): every candidate would
//!    repeat the request. Otherwise `method`, and nothing is sent. (It comes
//!    before the condition: it is the reason a person can act on.)
//! 3. **The condition**: `detail.verify`, a response rule in the
//!    minimiser's `--keep` grammar that is true while the finding
//!    reproduces (bn-29js; a check puts it in the `detail` of `ctx:report`
//!    and the recorder keeps it as given). With none, or one that does not
//!    parse, the finding keeps its full request (`no-condition`,
//!    `bad-condition`): a reproduction is never judged by guesswork.
//! 4. **The run**: `crate::minimise::run` with the condition as the judge:
//!    the original is sent once and must satisfy it (`condition-not-met`
//!    otherwise), then candidates with parts removed, each kept only if
//!    its answer satisfies it. So a stored reproduction always satisfies
//!    `detail.verify`: it is the flow of a candidate that was sent and
//!    judged. A challenge ends the finding's run (`blocked`) and keeps the
//!    full request; a candidate already judged the same is kept even if
//!    the run ended early (the result is then `partial`).
//! 5. **The credential**: the run sends as the scan's session through the
//!    session sender, as `flows minimise` does; the session's headers (and
//!    its cookies) are never items of the search, so a reproduction
//!    carries the credential exactly as any other flow of that session is
//!    stored, and `findings repro` prints and masks it the same way. This
//!    module stores no credential of its own.
//!
//! # The budget
//!
//! Every send is one admission of the scan's job (`JobRef::admit`, so scope,
//! the pass, the window, the per-host limiter and the request budget decide)
//! and one send through `ctx.sessions`: the scan's `sent` counts them. The
//! stage is bounded twice:
//!
//! * a finding takes at most `repro-max` requests, the samples of its
//!   original included (`[scan] repro-max`, default 32; the planner counts
//!   the same number for every work item in the estimate's upper bound);
//! * the stage takes at most `repro-max` for each work item that ran
//!   ([`Stage::work_ran`]), so it never goes past the estimate's bound; a
//!   finding with less than 2 requests of it left keeps its full request
//!   (`stage-budget`).
//!
//! When the budget, the time limit or a stop ends the job, nothing more is
//! sent: the findings not yet taken keep their full request, and the report
//! says so (`budget`, `stopped`, ...) and why the stage ended.
//!
//! # What is stored
//!
//! `findings.repro_state` is `minimised` with `repro_flow` the flow of the
//! smallest request judged the same, or `not-minimised` with no flow (the
//! finding's evidence request stands) and `repro_note` `{reason, ...}`. A
//! note names items only, never values. A scan that sends nothing
//! (`--passive` alone) makes none.
//!
//! Owner: bn-zjj3 (M5, notes/m5-layout.md).

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;

use asupersync::Cx;
use serde_json::{Value, json};
use teapot_api::commands::crawl::ReasonCount;
use teapot_api::commands::flows_minimise::reasons as minimise_reasons;
use teapot_api::commands::scan::{LISTED, ScanRepros};
use teapot_core::flow::FlowId;
use teapot_core::minimise::{End, items};
use teapot_core::points;
use teapot_core::scan::Methods;
use teapot_core::session::SessionRef;
use teapot_core::session::logged_out::CompiledRule;
use teapot_store::findings::{self as store, FindingQuery, FindingRow, Repro};

use crate::authz::is_safe_method;
use crate::commands::flows_minimise::item_options;
use crate::commands::sessions::SessionHost as _;
use crate::engine::EngineCtx;
use crate::jobs::JobRef;
use crate::lua::ops::check::ActiveTarget;
use crate::minimise::{Env, Fresh, Judge, RunOutcome, Stop, Target, run_with_fresh};

/// `repro_state` of a finding with a minimised reproduction.
pub const STATE_MINIMISED: &str = "minimised";
/// `repro_state` of a finding that keeps its full request.
pub const STATE_NOT_MINIMISED: &str = "not-minimised";

/// Reasons a finding kept its full request (stable words).
pub mod reasons {
    /// `[scan] repro-max` is under 2: one request is only the original.
    pub const REPRO_MAX: &str = "repro-max";
    /// Not GET or HEAD, and the scan was not run with `--methods all`.
    pub const METHOD: &str = "method";
    /// The finding records no `detail.verify`.
    pub const NO_CONDITION: &str = "no-condition";
    /// `detail.verify` does not parse.
    pub const BAD_CONDITION: &str = "bad-condition";
    /// No evidence flow in the store, or its request cannot be sent again.
    pub const NO_REQUEST: &str = "no-request";
    /// bn-2gvy: no evidence flow's recorded answer meets the condition.
    pub const CONDITION_NOT_IN_EVIDENCE: &str = crate::findings::source::CONDITION_NOT_IN_EVIDENCE;
    /// The original's answer does not satisfy the condition any more.
    pub const CONDITION_NOT_MET: &str = "condition-not-met";
    /// A challenge answered (or the host was stopped).
    pub const BLOCKED: &str = "blocked";
    /// Nothing in the request can be removed.
    pub const NOTHING_TO_REMOVE: &str = "nothing-to-remove";
    /// Nothing was taken out before the run ended (a ceiling).
    pub const CEILING: &str = "ceiling";
    /// No whole answer, or the session is paused: never sent again.
    pub const NO_ANSWER: &str = "no-answer";
    /// The stage's own budget (`repro-max` for each work item run) is spent.
    pub const STAGE_BUDGET: &str = "stage-budget";
    /// bn-3w0b: the finding's value could not be written into step N built
    /// with fresh values (no such point there, or it cannot take it).
    pub const MACRO_POINT: &str = "macro-point";
}

/// What the stage needs besides the job.
#[derive(Debug, Clone)]
pub struct Stage {
    /// `[scan] repro-max`.
    pub repro_max: u32,
    /// Work items whose check ran: the stage's budget is `repro_max` of each.
    pub work_ran: u64,
    /// `--methods`.
    pub methods: Methods,
    /// The session every send goes as.
    pub session: Option<SessionRef>,
    /// bn-3w0b: `--macro NAME --step N`: the endpoint's macro link. A
    /// reproduction then runs the earlier steps again (inside the finding's
    /// `repro-max`) and carries the finding's value in step N built with the
    /// fresh values.
    pub macro_link: Option<Arc<crate::scan::fresh::MacroLink>>,
}

/// How a finding's turn went, before it is stored.
struct Taken {
    id: i64,
    state: &'static str,
    flow: Option<FlowId>,
    note: Value,
}

/// The report's counters as the stage builds them.
struct Tally {
    out: ScanRepros,
    reasons: BTreeMap<String, u64>,
    taken: Vec<Taken>,
}

impl Tally {
    fn full(&mut self, id: i64, reason: &str, note: Value) {
        self.out.full += 1;
        *self.reasons.entry(reason.to_owned()).or_default() += 1;
        let mut note = note;
        if let Some(map) = note.as_object_mut() {
            map.insert("reason".to_owned(), json!(reason));
        }
        self.taken.push(Taken {
            id,
            state: STATE_NOT_MINIMISED,
            flow: None,
            note,
        });
    }

    fn minimised(&mut self, id: i64, flow: Option<FlowId>, partial: bool, note: Value) {
        self.out.minimised += 1;
        if partial {
            self.out.partial += 1;
        }
        self.taken.push(Taken {
            id,
            state: STATE_MINIMISED,
            flow,
            note,
        });
    }

    fn finish(mut self) -> (ScanRepros, Vec<Taken>) {
        self.out.full_by_reason = self
            .reasons
            .into_iter()
            .map(|(reason, count)| ReasonCount { reason, count })
            .collect();
        (self.out, self.taken)
    }
}

/// The scan's new findings in the order reproductions are taken: severity
/// first, then oldest first.
fn new_findings(engine: &EngineCtx, job: u64) -> Vec<FindingRow> {
    let Ok(dir) = crate::commands::projects::existing(engine) else {
        return Vec::new();
    };
    let Ok(conn) = teapot_store::open::open_read(&dir) else {
        return Vec::new();
    };
    // The page limit (0 is the store's largest page).
    let mut rows = store::list(
        &conn,
        &FindingQuery {
            job: Some(job),
            ..FindingQuery::default()
        },
    )
    .unwrap_or_default();
    rows.retain(|r| r.first_job == Some(job));
    rows.sort_by_key(|r| (Reverse(r.severity), r.id));
    rows
}

/// The evidence request as the minimiser's target.
fn target_of(engine: &EngineCtx, row: &FindingRow, flow: FlowId) -> Option<(Target, ActiveTarget)> {
    let teapot_lua::ops::OpValue::Flow(snapshot) =
        crate::lua::ops::flows::get(engine, flow).ok()?
    else {
        return None;
    };
    let options = points::Options {
        headers: Vec::new(),
        session_cookies: Vec::new(),
    };
    let active = ActiveTarget::from_snapshot(Arc::new(*snapshot), &options).ok()?;
    let stored = active
        .raw_body
        .clone()
        .or_else(|| (!active.body.is_empty()).then(|| active.body.clone()));
    let target = Target {
        flow,
        request: active.request.clone(),
        body: stored,
        destination: active.destination.clone(),
        listed: format!("{} {}", row.endpoint.method, row.endpoint.template),
    };
    Some((target, active))
}

/// Names of at most [`LISTED`] items, for a note.
fn names(items: &teapot_core::minimise::Items, which: &[usize]) -> Vec<String> {
    which
        .iter()
        .filter_map(|&i| items.items().get(i))
        .take(LISTED)
        .map(ToString::to_string)
        .collect()
}

/// A finding's run, as the stage tells it: the reason it kept the full
/// request, or the minimised result.
enum Verdict {
    Full(String, Value),
    Minimised {
        flow: Option<FlowId>,
        partial: bool,
        note: Value,
    },
}

/// The word for a run that stopped: the job's end when the stop was the
/// job's, else the refusal's or the answer's.
fn stop_reason(ending: Option<&str>, stop: &Stop) -> String {
    match stop {
        Stop::Blocked { .. } => reasons::BLOCKED.to_owned(),
        Stop::Unknown { .. } | Stop::Paused => reasons::NO_ANSWER.to_owned(),
        Stop::Ended(e) => e.state.as_str().to_owned(),
        Stop::Refused(e) => ending.unwrap_or_else(|| e.reason()).to_owned(),
    }
}

/// Reads one run: what was found and why it ended. `ending` is the job's
/// end state when it has one. A challenge ends the finding's run with the
/// full request kept, whatever was judged before it.
fn judged(
    ending: Option<&str>,
    done: &RunOutcome,
    found: &teapot_core::minimise::Items,
) -> Verdict {
    let base = json!({
        "sent": done.sent,
        "judgements": done.judgements,
        "kept": names(found, &done.kept),
        "removed": names(found, &done.removed),
    });
    if let Some(refusal) = &done.refusal {
        let reason = if refusal.reason == minimise_reasons::KEEP_NOT_MATCHED {
            reasons::CONDITION_NOT_MET
        } else {
            reasons::BLOCKED
        };
        return Verdict::Full(reason.to_owned(), base);
    }
    let removed_any = !done.removed.is_empty();
    if let Some(stop) = &done.stop {
        let word = stop_reason(ending, stop);
        let mut note = base;
        if let Some(map) = note.as_object_mut() {
            map.insert("end".to_owned(), json!(word));
        }
        let challenged = matches!(stop, Stop::Blocked { .. });
        if removed_any && done.minimised.is_some() && !challenged {
            return Verdict::Minimised {
                flow: done.minimised,
                partial: true,
                note,
            };
        }
        return Verdict::Full(word, note);
    }
    let mut note = base;
    let end = done.end.unwrap_or(End::Ceiling);
    if let Some(map) = note.as_object_mut() {
        map.insert("end".to_owned(), json!(end.as_str()));
    }
    match end {
        End::Minimal => Verdict::Minimised {
            flow: done.minimised,
            partial: false,
            note,
        },
        End::Ceiling if removed_any && done.minimised.is_some() => Verdict::Minimised {
            flow: done.minimised,
            partial: true,
            note,
        },
        End::Ceiling => Verdict::Full(reasons::CEILING.to_owned(), note),
    }
}

/// Why the job ended the stage, when the run's stop was the job's end.
fn ended_word(job: &JobRef, stop: Option<&Stop>) -> Option<String> {
    match stop {
        Some(Stop::Ended(e)) => Some(e.state.as_str().to_owned()),
        Some(Stop::Refused(_)) => job.ending().map(|s| s.as_str().to_owned()),
        _ => None,
    }
}

/// Runs the stage (module docs). Never fails: a finding that cannot be
/// reproduced keeps its full request and the report says why.
#[allow(
    clippy::too_many_lines,
    reason = "one finding's checks in order, each a few lines"
)]
pub async fn run_stage(
    cx: &Cx,
    engine: &Arc<EngineCtx>,
    job: &JobRef,
    stage: &Stage,
) -> ScanRepros {
    let rows = new_findings(engine, job.id().0);
    let limit = u64::from(stage.repro_max);
    let budget = limit.saturating_mul(stage.work_ran);
    let mut tally = Tally {
        out: ScanRepros {
            findings: rows.len() as u64,
            limit,
            budget,
            ..ScanRepros::default()
        },
        reasons: BTreeMap::new(),
        taken: Vec::new(),
    };
    let env = Env {
        sender: &engine.sessions,
        matcher: engine.challenges.matcher(),
        session: stage.session.clone(),
    };
    let mut left = budget;
    for row in &rows {
        let id = row.id;
        if tally.out.order.len() < LISTED {
            tally.out.order.push(id);
        }
        if stage.repro_max < 2 {
            tally.full(
                id,
                reasons::REPRO_MAX,
                json!({"repro_max": stage.repro_max}),
            );
            continue;
        }
        let chosen = crate::findings::source::of(&**engine, row)
            .unwrap_or(crate::findings::source::Source::NoFlow);
        if let crate::findings::source::Source::NoneMeets { unmet, .. } = chosen {
            tally.full(
                id,
                reasons::CONDITION_NOT_IN_EVIDENCE,
                json!({"evidence": unmet.flows, "open": unmet.open, "lost": unmet.lost}),
            );
            continue;
        }
        let Some((target, active)) = chosen.flow().and_then(|flow| target_of(engine, row, flow))
        else {
            tally.full(id, reasons::NO_REQUEST, json!({}));
            continue;
        };
        let safe = target
            .request
            .method()
            .is_some_and(|m| is_safe_method(&String::from_utf8_lossy(m)));
        if !safe && stage.methods != Methods::All {
            tally.full(
                id,
                reasons::METHOD,
                json!({"fix": "scan again with --methods all --yes to minimise a request that changes state"}),
            );
            continue;
        }
        let Some(text) = row.detail.get("verify").and_then(Value::as_str) else {
            tally.full(id, reasons::NO_CONDITION, json!({}));
            continue;
        };
        let Ok(rule) = CompiledRule::parse(text) else {
            tally.full(id, reasons::BAD_CONDITION, json!({}));
            continue;
        };
        let found = items(
            &target.request,
            &active.body,
            &item_options(engine, stage.session.as_ref()),
        );
        if found.is_empty() {
            tally.full(id, reasons::NOTHING_TO_REMOVE, json!({"items": 0}));
            continue;
        }
        if let Some(state) = job.ending() {
            tally.full(id, state.as_str(), json!({}));
            tally
                .out
                .ended
                .get_or_insert_with(|| state.as_str().to_owned());
            continue;
        }
        let cap = limit.min(left);
        if cap < 2 {
            tally.full(id, reasons::STAGE_BUDGET, json!({"left": left}));
            tally
                .out
                .ended
                .get_or_insert_with(|| reasons::STAGE_BUDGET.to_owned());
            continue;
        }
        let (scoped_job, scope) = job.scoped(cap);
        // bn-3w0b: the values of a macro step are bound again for the
        // reproduction (its earlier steps inside this finding's cap).
        let (target, found, _cap, _earlier_sent, initial) = match &stage.macro_link {
            None => (target, found, cap, 0, None),
            Some(link) => {
                match Box::pin(fresh_target(
                    cx,
                    engine,
                    &scoped_job,
                    stage,
                    link,
                    row,
                    &active,
                    target,
                    cap,
                ))
                .await
                {
                    Ok((target, found, cap, spent, initial)) => {
                        (target, found, cap, spent, Some(initial))
                    }
                    Err((reason, note, _spent, stop)) => {
                        let spent = scope.sent();
                        tally.out.sent += spent;
                        left = left.saturating_sub(spent);
                        tally.full(id, &reason, note);
                        if stop && reason != reasons::STAGE_BUDGET {
                            tally.out.ended.get_or_insert(reason);
                            break;
                        }
                        continue;
                    }
                }
            }
        };
        let earlier_sent = scope.sent();
        let cap = limit.min(left).saturating_sub(earlier_sent);
        if scope.denied() || cap < 1 {
            tally.out.sent += earlier_sent;
            left = left.saturating_sub(earlier_sent);
            tally.full(id, reasons::STAGE_BUDGET, json!({"sent": earlier_sent}));
            continue;
        }
        let judge = Judge::Keep(rule);
        let ceiling = cap - judge.samples();
        let fresh = stage
            .macro_link
            .as_ref()
            .zip(initial)
            .map(|(link, initial)| Fresh {
                engine,
                link,
                initial: Some(initial),
                evidence: Arc::new(active.clone()),
                point: row.point.as_ref().and_then(|point| {
                    active
                        .point(&point.id)
                        .map(|p| (point.id.clone(), p.value.as_bytes().to_vec()))
                }),
                budget: cap,
            });
        let mut done = Box::pin(run_with_fresh(
            cx,
            &env,
            &scoped_job,
            &target,
            &found,
            &judge,
            ceiling,
            fresh,
        ))
        .await;
        done.sent = scope.sent();
        tally.out.sent += done.sent;
        left = left.saturating_sub(done.sent);
        if scope.denied() {
            done.stop = Some(Stop::Refused(teapot_api::registry::CommandError::refused(
                reasons::STAGE_BUDGET,
                "the finding's request budget is spent",
            )));
        }
        if let Some(word) = ended_word(job, done.stop.as_ref()) {
            tally.out.ended.get_or_insert(word);
        }
        let ending = job.ending();
        match judged(
            ending.map(teapot_store::jobs::JobState::as_str),
            &done,
            &found,
        ) {
            Verdict::Full(reason, mut note) => {
                if let Some(map) = note.as_object_mut() {
                    map.insert("condition".to_owned(), json!(text));
                }
                tally.full(id, &reason, note);
            }
            Verdict::Minimised {
                flow,
                partial,
                mut note,
            } => {
                if let Some(map) = note.as_object_mut() {
                    map.insert("condition".to_owned(), json!(text));
                    map.insert("complete".to_owned(), json!(!partial));
                }
                tally.minimised(id, flow, partial, note);
            }
        }
    }
    let (out, taken) = tally.finish();
    write(cx, engine, taken).await;
    out
}

/// What [`fresh_target`] could not do: the reason the finding keeps its
/// full request, the note, the requests the earlier steps sent, and whether
/// the stage stops there (the job ended, or an earlier step failed).
type NotFresh = (String, Value, u64, bool);

/// bn-3w0b: the reproduction's target at a macro step: the earlier steps
/// run again (counted in the finding's cap, which must leave at least two
/// requests after them), step N is built with the fresh values and the
/// finding's value is written at its point. The target, its items, the cap
/// left and what the earlier steps sent.
#[allow(
    clippy::too_many_arguments,
    reason = "the stage's context, the finding and what was read of it"
)]
async fn fresh_target(
    cx: &Cx,
    engine: &Arc<EngineCtx>,
    job: &JobRef,
    stage: &Stage,
    link: &crate::scan::fresh::MacroLink,
    row: &FindingRow,
    evidence: &ActiveTarget,
    target: Target,
    cap: u64,
) -> Result<
    (
        Target,
        teapot_core::minimise::Items,
        u64,
        u64,
        Arc<ActiveTarget>,
    ),
    NotFresh,
> {
    let earlier = link.earlier_steps();
    if cap < earlier + 2 {
        return Err((
            reasons::STAGE_BUDGET.to_owned(),
            json!({"left": cap, "earlier_steps": earlier}),
            0,
            false,
        ));
    }
    let before = link.counts().earlier_sent;
    let fresh = link
        .refreshed(cx, engine, job, stage.session.as_ref())
        .await;
    let spent = link.counts().earlier_sent.saturating_sub(before);
    let fresh = match fresh {
        Ok(fresh) => fresh,
        Err(stop) => {
            // bn-wgw2: a build that is not the planned endpoint keeps this
            // finding whole (nothing sent to it, `endpoint-changed`); the
            // stage goes on. Any other stop ends it.
            let ends = !matches!(stop, crate::scan::fresh::LinkStop::Drifted(_));
            return Err((stop.reason(), json!({"earlier_sent": spent}), spent, ends));
        }
    };
    let (request, body) = match &row.point {
        None => (
            fresh.request.clone(),
            (!fresh.body.is_empty()).then(|| fresh.body.clone()),
        ),
        Some(point) => {
            // bn-1899: the finding's point, proved in the fresh build (the
            // same endpoint, raw name, occurrence and position); `why` says
            // which proof failed.
            let found = evidence.point(&point.id).map(|at| {
                link.same_point(evidence.side(), at, fresh.side())
                    .map(|now| (now, at.value.clone()))
            });
            let why = match &found {
                Some(Err(rebind)) => Some(rebind.reason),
                _ => None,
            };
            match found
                .and_then(Result::ok)
                .and_then(|(at, v)| fresh.with_value(at, v.as_bytes()))
            {
                Some(written) => written,
                None => {
                    return Err((
                        reasons::MACRO_POINT.to_owned(),
                        json!({"point": point.id, "earlier_sent": spent, "why": why}),
                        spent,
                        false,
                    ));
                }
            }
        }
    };
    let found = items(
        &request,
        body.as_deref().unwrap_or_default(),
        &item_options(engine, stage.session.as_ref()),
    );
    let target = Target {
        flow: target.flow,
        request,
        body,
        destination: fresh.destination.clone(),
        listed: target.listed,
    };
    Ok((target, found, cap - spent, spent, fresh))
}

/// Stores each finding's reproduction (one writer job, after the flows it
/// names are committed).
async fn write(_cx: &Cx, engine: &Arc<EngineCtx>, taken: Vec<Taken>) {
    if taken.is_empty() {
        return;
    }
    engine.sessions.committed().await;
    let done = engine.write(move |conn| {
        let mut failed = 0u64;
        for t in &taken {
            let repro = Repro {
                flow: t.flow,
                state: t.state,
                note: Some(&t.note),
            };
            if !matches!(store::set_repro(conn, t.id, &repro), Ok(true)) {
                failed += 1;
            }
        }
        failed
    });
    match done {
        Ok(0) => {}
        Ok(n) => tracing::warn!(failed = n, "the scan's reproductions were not all stored"),
        Err(e) => tracing::warn!(error = %e, "the scan's reproductions were not stored"),
    }
}

#[cfg(test)]
mod tests {
    use teapot_api::registry::CommandError;

    use super::*;
    use crate::minimise::Refusal;

    fn outcome(removed: &[usize]) -> RunOutcome {
        RunOutcome {
            sent: 4,
            kept: vec![0],
            removed: removed.to_vec(),
            minimised: Some(FlowId(9)),
            end: Some(End::Minimal),
            ..RunOutcome::default()
        }
    }

    fn full(v: &Verdict) -> Option<&str> {
        match v {
            Verdict::Full(reason, _) => Some(reason),
            Verdict::Minimised { .. } => None,
        }
    }

    fn partial(v: &Verdict) -> Option<bool> {
        match v {
            Verdict::Minimised { partial, .. } => Some(*partial),
            Verdict::Full(..) => None,
        }
    }

    #[test]
    fn a_run_that_ended_whole_is_minimised_and_a_ceiling_is_partial() {
        let items = teapot_core::minimise::Items::default();
        assert_eq!(
            partial(&judged(None, &outcome(&[1, 2]), &items)),
            Some(false)
        );
        // Nothing could go, and the search ended: the request is minimal.
        assert_eq!(partial(&judged(None, &outcome(&[]), &items)), Some(false));
        let mut ceiling = outcome(&[1]);
        ceiling.end = Some(End::Ceiling);
        assert_eq!(partial(&judged(None, &ceiling, &items)), Some(true));
        // A ceiling that took nothing out keeps the full request.
        let mut none = outcome(&[]);
        none.end = Some(End::Ceiling);
        assert_eq!(full(&judged(None, &none, &items)), Some(reasons::CEILING));
    }

    #[test]
    fn a_challenge_keeps_the_full_request_whatever_was_judged_before_it() {
        let items = teapot_core::minimise::Items::default();
        let mut done = outcome(&[1, 2]);
        done.end = None;
        done.stop = Some(Stop::Blocked {
            reason: "blocked",
            flow: None,
        });
        assert_eq!(full(&judged(None, &done, &items)), Some(reasons::BLOCKED));
        let mut refused = outcome(&[]);
        refused.refusal = Some(Refusal {
            reason: minimise_reasons::ORIGINAL_BLOCKED,
            message: String::new(),
            status: None,
        });
        assert_eq!(
            full(&judged(None, &refused, &items)),
            Some(reasons::BLOCKED)
        );
    }

    #[test]
    fn a_stop_keeps_what_was_judged_the_same_and_says_why() {
        let items = teapot_core::minimise::Items::default();
        let mut done = outcome(&[1]);
        done.end = None;
        done.stop = Some(Stop::Refused(CommandError::usage("ceiling-reached", "x")));
        // The job's own end names the word.
        let v = judged(Some("pass-stop"), &done, &items);
        assert_eq!(partial(&v), Some(true));
        // With nothing judged the same yet, the word is the job's end.
        let mut bare = outcome(&[]);
        bare.end = None;
        bare.stop = done.stop;
        assert_eq!(
            full(&judged(Some("pass-stop"), &bare, &items)),
            Some("pass-stop")
        );
        assert_eq!(
            full(&judged(None, &bare, &items)),
            Some("ceiling-reached"),
            "a refusal with the job still running is the refusal's own reason"
        );
    }

    #[test]
    fn an_original_that_no_longer_meets_the_condition_keeps_the_full_request() {
        let items = teapot_core::minimise::Items::default();
        let mut done = outcome(&[]);
        done.refusal = Some(Refusal {
            reason: minimise_reasons::KEEP_NOT_MATCHED,
            message: String::new(),
            status: Some(404),
        });
        assert_eq!(
            full(&judged(None, &done, &items)),
            Some(reasons::CONDITION_NOT_MET)
        );
    }
}
