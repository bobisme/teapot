//! `scan start --wait --baseline NAME --fail-on new` (plan 9.15): the
//! finished run judged against a saved baseline.
//!
//! Owner: bn-3ba1 (M6.5, notes/m6-5-layout.md). Types:
//! `teapot_api::commands::scan::ScanBaseline`; the exits are the module
//! docs of `teapot_api::commands::scan` ("CI baselines").
//!
//! # One comparison
//!
//! The baseline is read and sealed before the scan starts, as `baselines
//! diff` reads one ([`load`]), so an unknown or unreadable baseline is a
//! usage error and nothing is sent. After the end row, the run's own
//! baseline is made in memory the way `baselines save` makes one (the job's
//! [`run_of`] and its committed evidence read in one transaction,
//! [`assembled`]), and the two go through `baselines diff`'s one comparison,
//! [`diff`]. Nothing here compares an item: the verdict reads the diff's
//! counts, its differences and its coverage.
//!
//! # The verdict
//!
//! Three causes, each said when it holds, in this order:
//!
//! - `new-findings`: the diff counts a finding of B (this run) as new;
//! - `incomplete`: one or more of, in this order, `run-incomplete` (B did
//!   not complete), `baseline-not-retested` (the diff calls a finding of A
//!   unevaluated: B did not evaluate it comparably, for any reason; the
//!   allowance never covers one), `unevaluated-work` (more work items left
//!   unevaluated than `--allow-unevaluated` allows) and `unread` (B could
//!   not be read back);
//! - `incomparable`: the diff lists a difference between the runs.
//!
//! # Coverage, by work item
//!
//! The unit is the work item: a check at an endpoint and point (review
//! th-38zkag). B's planned items are taken from the plan the scan made
//! ([`Planned::of`], held by the command from before the job starts), never
//! inferred from rows. Each must end in a recorded outcome on a host B did
//! not see challenged: a row of a run that finished cleanly (with or without
//! a finding), or a row of a decision not to run it (`check-method`; `silent`
//! when the probe stage ran to its end and saw no reaction). An item with no
//! row, a row of a run that did not finish cleanly, or a row on a challenged
//! host is unevaluated. Each item A holds (a check A ran at an endpoint or
//! point) that B did not plan is unevaluated too (review th-3295kn): a
//! narrowed run uses up the allowance.

use std::collections::{BTreeMap, BTreeSet};

use teapot_api::commands::scan::{LISTED, ScanBaseline, ScanBaselineCoverage, reasons};
use teapot_api::registry::CommandError;
use teapot_core::run_baseline::diff::diff;
use teapot_core::run_baseline::{Limits, RunBaseline, Sealed};
use teapot_core::scan::ScanPlan;
use teapot_store::run_baselines::{self as store, Outcome, WorkOutcome};
use time::OffsetDateTime;

use super::baselines::{assembled, check_name, run_of, store_error};
use super::baselines_diff::sealed;
use super::findings::{reader, sql_error};
use super::projects::ProjectCtx;

/// Sub-causes of `incomplete`, in their order.
pub mod incomplete {
    /// B did not complete.
    pub const RUN_INCOMPLETE: &str = "run-incomplete";
    /// A finding of the baseline that B did not evaluate comparably.
    pub const BASELINE_NOT_RETESTED: &str = "baseline-not-retested";
    /// More unevaluated work items than allowed.
    pub const UNEVALUATED_WORK: &str = "unevaluated-work";
    /// B could not be read back.
    pub const UNREAD: &str = "unread";
}

/// A work item: the endpoint's shape key, the point ID (`None`: the
/// endpoint as a whole) and the check ID.
type Work = (String, Option<String>, String);

/// The work items B's scan planned, with each endpoint's origin.
pub(super) struct Planned {
    /// Every item the plan yields, counted as it yields them.
    items: u64,
    work: BTreeSet<Work>,
    origins: BTreeMap<String, String>,
}

impl Planned {
    /// The work of `plan`, the plan the job runs (empty when no active
    /// check runs: the plan is built without them).
    pub(super) fn of(plan: &ScanPlan) -> Self {
        Self::from_items(plan.work().map(|w| {
            let e = w.endpoint;
            (
                (
                    e.shape.as_str().to_owned(),
                    w.point.map(|p| p.id.as_str().to_owned()),
                    w.check.id.clone(),
                ),
                origin(&e.scheme, &e.host, e.port),
            )
        }))
    }

    /// The work items `items` yields, each with its endpoint's origin.
    fn from_items(items: impl IntoIterator<Item = (Work, String)>) -> Self {
        let mut planned = Self {
            items: 0,
            work: BTreeSet::new(),
            origins: BTreeMap::new(),
        };
        for (work, origin) in items {
            planned.items += 1;
            planned.origins.entry(work.0.clone()).or_insert(origin);
            planned.work.insert(work);
        }
        planned
    }
}

/// `scheme://host:port`, an IPv6 address in brackets, as a baseline holds
/// an origin.
fn origin(scheme: &str, host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// The baseline `name`, read and sealed: an unknown name, an invalid name
/// and a baseline that does not read back are usage errors (exit 1) with
/// the reasons `baselines diff` gives.
pub(super) fn load(ctx: &impl ProjectCtx, name: &str) -> Result<Sealed, CommandError> {
    check_name(name)?;
    let conn = reader(ctx)?;
    let tx = conn.unchecked_transaction().map_err(|e| sql_error(&e))?;
    sealed(&tx, name)
}

/// Scan `job`'s own baseline, in memory (what `baselines save` would
/// write), and every row of its work items, from one committed state of
/// the store.
fn read_back(
    ctx: &impl ProjectCtx,
    job: u64,
    at: OffsetDateTime,
) -> Result<(Sealed, Vec<WorkOutcome>), CommandError> {
    let limits = Limits::DEFAULT;
    let conn = reader(ctx)?;
    let tx = conn.unchecked_transaction().map_err(|e| sql_error(&e))?;
    let (row, evidence) = store::evidence(&tx, job, &limits)
        .map_err(|e| store_error(&e))?
        .ok_or_else(|| CommandError::system("no-such-job", format!("there is no job {job}")))?;
    let outcomes = store::outcomes(&tx, job, &limits).map_err(|e| store_error(&e))?;
    let run = run_of(&row)?;
    let sealed = assembled(&format!("job-{job}"), &row, run, evidence, at, &limits)?;
    Ok((sealed, outcomes))
}

/// Scan `job` judged against `baseline`, its plan `planned`, with `allowed`
/// unevaluated work items.
pub(super) fn judge(
    ctx: &impl ProjectCtx,
    job: u64,
    baseline: &Sealed,
    planned: &Planned,
    allowed: u64,
    at: OffsetDateTime,
) -> ScanBaseline {
    match read_back(ctx, job, at) {
        Ok((run, outcomes)) => verdict(baseline, &run, planned, &outcomes, allowed),
        Err(e) => unread(baseline, allowed, e.message()),
    }
}

/// What the rows of one work item say together: a run that did not finish
/// cleanly outweighs any other row.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    Clean,
    Decided,
    Unfinished,
}

/// The verdict on `run` against `baseline` (module docs).
pub(super) fn verdict(
    baseline: &Sealed,
    run: &Sealed,
    planned: &Planned,
    outcomes: &[WorkOutcome],
    allowed: u64,
) -> ScanBaseline {
    let diff = diff(baseline, run, LISTED);
    let mut seen: BTreeMap<Work, Seen> = BTreeMap::new();
    for o in outcomes {
        let now = match o.outcome {
            Outcome::Clean => Seen::Clean,
            Outcome::Decided(_) => Seen::Decided,
            Outcome::Unfinished => Seen::Unfinished,
        };
        let key = (o.shape_key.clone(), o.point_id.clone(), o.check.clone());
        seen.entry(key)
            .and_modify(|s| {
                if now == Seen::Unfinished {
                    *s = now;
                }
            })
            .or_insert(now);
    }
    let challenged = &run.baseline().run.challenged;
    let mut c = ScanBaselineCoverage {
        planned_work: planned.items,
        allowed,
        ..ScanBaselineCoverage::default()
    };
    for w in &planned.work {
        let on_challenged = planned
            .origins
            .get(&w.0)
            .is_none_or(|o| challenged.covers(o));
        match (on_challenged, seen.get(w)) {
            (true, _) => c.challenged_work += 1,
            (false, Some(Seen::Clean)) => c.evaluated_work += 1,
            (false, Some(Seen::Decided)) => {
                c.evaluated_work += 1;
                c.decided_work += 1;
            }
            (false, Some(Seen::Unfinished)) => c.unfinished_work += 1,
            (false, None) => c.no_outcome_work += 1,
        }
    }
    c.baseline_unplanned_work = held(baseline.baseline())
        .filter(|w| !planned.work.contains(w))
        .count() as u64;
    // Fail closed: two planned items under one key share their rows, so
    // only one of them counts as evaluated; and a plan that disagrees with
    // the work the job recorded counts the difference as unevaluated too.
    let recorded = run.baseline().run.planned.work;
    c.unevaluated = c.planned_work - c.evaluated_work
        + c.baseline_unplanned_work
        + planned.items.abs_diff(recorded);
    let not_retested = diff.counts.findings.unevaluated;
    let sub = [
        (!diff.b.complete, incomplete::RUN_INCOMPLETE),
        (not_retested > 0, incomplete::BASELINE_NOT_RETESTED),
        (c.unevaluated > allowed, incomplete::UNEVALUATED_WORK),
    ];
    let incomplete: Vec<String> = sub
        .iter()
        .filter(|(holds, _)| *holds)
        .map(|(_, word)| (*word).to_owned())
        .collect();
    let new_findings = diff.counts.findings.new;
    let causes = [
        (new_findings > 0, reasons::NEW_FINDINGS),
        (!incomplete.is_empty(), reasons::INCOMPLETE),
        (!diff.differences.is_empty(), reasons::INCOMPARABLE),
    ];
    let reason: Vec<String> = causes
        .iter()
        .filter(|(holds, _)| *holds)
        .map(|(_, word)| (*word).to_owned())
        .collect();
    ScanBaseline {
        name: baseline.baseline().name.clone(),
        passed: reason.is_empty(),
        reason,
        incomplete,
        new_findings,
        not_retested,
        coverage: c,
        unread: None,
        diff: Some(diff),
    }
}

/// Every work item `baseline` holds: each check it ran (cleanly or not) at
/// an endpoint as a whole or at a point.
fn held(baseline: &RunBaseline) -> impl Iterator<Item = Work> + '_ {
    baseline.endpoints.iter().flat_map(|e| {
        let at_endpoint = e
            .checks
            .iter()
            .chain(&e.unfinished)
            .map(|c| (e.key.clone(), None, c.clone()));
        let at_points = e.points.iter().flat_map(move |p| {
            p.checks
                .iter()
                .chain(&p.unfinished)
                .map(move |c| (e.key.clone(), Some(p.id.clone()), c.clone()))
        });
        at_endpoint.chain(at_points)
    })
}

/// A run that could not be read back: `incomplete`, never judged clean.
fn unread(baseline: &Sealed, allowed: u64, why: &str) -> ScanBaseline {
    ScanBaseline {
        name: baseline.baseline().name.clone(),
        passed: false,
        reason: vec![reasons::INCOMPLETE.to_owned()],
        incomplete: vec![incomplete::UNREAD.to_owned()],
        new_findings: 0,
        not_retested: 0,
        coverage: ScanBaselineCoverage {
            allowed,
            ..ScanBaselineCoverage::default()
        },
        unread: Some(why.to_owned()),
        diff: None,
    }
}

/// One line for each cause of `verdict` that holds, in its order: the
/// reason word and what it stands for here.
pub(super) fn causes(job: u64, verdict: &ScanBaseline) -> Vec<(&'static str, String)> {
    let name = &verdict.name;
    let c = &verdict.coverage;
    let mut out = Vec::new();
    for word in &verdict.reason {
        match word.as_str() {
            reasons::NEW_FINDINGS => out.push((
                reasons::NEW_FINDINGS,
                format!(
                    "scan {job}: {} finding(s) the baseline `{name}` does not hold (baseline.diff.findings, class new)",
                    verdict.new_findings
                ),
            )),
            reasons::INCOMPLETE => {
                let mut why = Vec::new();
                for sub in &verdict.incomplete {
                    match sub.as_str() {
                        incomplete::RUN_INCOMPLETE => {
                            if let Some(d) = &verdict.diff {
                                why.push(format!(
                                    "{sub}: it ended incomplete ({})",
                                    d.b.incomplete.as_deref().unwrap_or(&d.b.state)
                                ));
                            }
                        }
                        incomplete::BASELINE_NOT_RETESTED => why.push(format!(
                            "{sub}: {} finding(s) of the baseline this run did not evaluate \
                             comparably (baseline.diff.findings, class unevaluated, with why)",
                            verdict.not_retested
                        )),
                        incomplete::UNEVALUATED_WORK => why.push(format!(
                            "{sub}: {} work item(s) unevaluated, {} allowed by \
                             --allow-unevaluated: of {} planned, {} have no recorded outcome, \
                             {} did not finish cleanly and {} are on a challenged host; {} \
                             more the baseline holds were not planned",
                            c.unevaluated,
                            c.allowed,
                            c.planned_work,
                            c.no_outcome_work,
                            c.unfinished_work,
                            c.challenged_work,
                            c.baseline_unplanned_work
                        )),
                        _ => why.push(format!(
                            "{sub}: the run could not be read back to compare: {}",
                            verdict.unread.as_deref().unwrap_or("unknown")
                        )),
                    }
                }
                out.push((
                    reasons::INCOMPLETE,
                    format!(
                        "scan {job} cannot be judged against the baseline `{name}`: {}",
                        why.join("; ")
                    ),
                ));
            }
            reasons::INCOMPARABLE => {
                let list: Vec<&str> = verdict
                    .diff
                    .iter()
                    .flat_map(|d| d.differences.iter().map(|x| x.as_str()))
                    .collect();
                out.push((
                    reasons::INCOMPARABLE,
                    format!(
                        "scan {job} differs from the baseline `{name}` in: {} \
                         (baseline.diff.differences)",
                        list.join(", ")
                    ),
                ));
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests;
