//! The scan job.
//!
//! The command (`crate::commands::scan`) builds the plan
//! (`teapot_core::scan`) from history before a job exists (URL seeds come
//! from history; no implicit crawl) and hands it here as a [`ScanJob`]. The
//! job runs, in its own task on the engine runtime:
//!
//! 1. with `--passive`, the passive checks over the selected flows
//!    (`crate::checks::passive::replay`, findings under the scan's job id;
//!    sends nothing);
//! 2. per planned endpoint, in plan order: the probe stage
//!    (`super::probe::run`: the endpoint's baseline, then the harmless probes
//!    of each planned point, one job-wide marker set seeded from the
//!    engine's random source), then each work item (a check at a point, or
//!    at the endpoint) as one [`run_active`] under the scan job: its
//!    payloads go only where [`payloads_go`] says, never to an endpoint whose
//!    baseline was challenged, never with a method the check does not take;
//! 3. one `endpoint_tests` row (`scanned`) per work item run, per endpoint;
//! 4. the result: the [`ScanReport`] the job row stores, so a finished scan
//!    reads the same with or without an engine.
//!
//! Every request goes through `JobRef::admit` and the session sender (the
//! probe stage's `send_one`, the check context's `ctx:send`): there is no
//! other path to the network here. The job stops at the first sign that it
//! is over (`JobRef::ending`, an outcome that names the end, a probe stage
//! interrupted for good): nothing more is admitted, the rest of the plan is
//! counted as not run (`ended`), and the result says how far it got, never
//! `completed`.
//!
//! The reproductions of bn-zjj3 (`super::repro`) run last, in this job and
//! inside its budget: their requests are in the estimate's upper bound, and
//! the report's `reproductions` says what they did.
//!
//! [`Live`] holds the report of each running scan for `scan status` (no
//! flow is read for it).
//!
//! Owner: bn-8gw9 (M5, notes/m5-layout.md).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use asupersync::Cx;
use hallpass::stamp;
use serde_json::json;
use teapot_api::commands::crawl::ReasonCount;
use teapot_api::commands::scan::{
    CHECK_ERRORS_LISTED, LISTED, ScanCheckError, ScanEndpoint, ScanPassive, ScanProbe, ScanReport,
};
use teapot_core::filter::Filter;
use teapot_core::findings::{FindingState, Severity, TestKind};
use teapot_core::flow::FlowId;
use teapot_core::points::write::{Markers, Weave};
use teapot_core::points::{Point, PointId};
use teapot_core::scan::{BASELINE_REQUESTS, PlannedEndpoint, Profile, ScanPlan};
use teapot_core::session::SessionRef;
use teapot_lua::api::check::CheckReg;
use teapot_lua::api::check_ctx::GivenBaseline;
use teapot_lua::error::ErrorKind;
use teapot_lua::ops::JobError;
use teapot_store::findings::{self as store_findings, EndpointTest, FindingQuery};

use super::probe::{self, EndpointProbes, Env, StageCounts, payloads_go};
use crate::checks::passive::{MAX_REPLAY_FLOWS, ReplayReport, ReplayRequest, replay};
use crate::clock::Clock as _;
use crate::engine::EngineCtx;
use crate::jobs::{JobHandle, JobRef};
use crate::lua::ops::check::{ActiveRun, ActiveTarget, run_active};

/// The kind of a scan's job (`jobs.kind`).
pub const JOB_KIND: &str = teapot_api::commands::scan::JOB_KIND;

/// Work skipped because the probe saw nothing and the check needs a
/// reaction.
pub const SKIP_SILENT: &str = "silent";
/// Work skipped at a challenged endpoint or point.
pub const SKIP_BLOCKED: &str = "blocked";
/// Work skipped because the check does not take the endpoint's method.
pub const SKIP_CHECK_METHOD: &str = "check-method";
/// Work not run because the job ended first.
pub const SKIP_ENDED: &str = "ended";

/// One active check the scan runs: its registration and its script.
#[derive(Debug, Clone)]
pub struct ScanCheck {
    /// What the script registered.
    pub reg: CheckReg,
    /// The script's name.
    pub script: String,
}

/// Everything a scan job needs, decided before it starts (the command's
/// side, `crate::commands::scan`).
#[derive(Debug)]
pub struct ScanJob {
    /// The plan.
    pub plan: ScanPlan,
    /// Each planned endpoint's representative, by flow id.
    pub targets: BTreeMap<u64, Arc<ActiveTarget>>,
    /// The checks of the plan, by id.
    pub checks: BTreeMap<String, ScanCheck>,
    /// The session every send goes as.
    pub session: Option<SessionRef>,
    /// Run the active checks.
    pub active: bool,
    /// The passive checks over these flows (`--passive`).
    pub passive: Option<Filter>,
    // bn-zjj3:
    /// `[scan] repro-max`: requests one finding's reproduction may take.
    pub repro_max: u32,
    /// The report the job starts from (the plan's numbers in it).
    pub report: ScanReport,
    /// bn-3w0b: `--macro NAME --step N`: the one endpoint's macro link
    /// (also on its target); `None` for a scan of history.
    pub macro_link: Option<Arc<super::fresh::MacroLink>>,
}

// ---- The live reports ----------------------------------------------------------------

/// The live report of a running scan: what `scan status` reads while the
/// job runs.
#[derive(Debug, Clone)]
pub struct Live(Arc<Mutex<ScanReport>>);

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The running scans, by job id (ids are unique in the process).
static LIVE: Mutex<BTreeMap<u64, Live>> = Mutex::new(BTreeMap::new());

impl Live {
    /// A live report starting as `report`, listed under `job`.
    #[must_use]
    pub fn register(job: u64, report: ScanReport) -> Self {
        let live = Self(Arc::new(Mutex::new(report)));
        locked(&LIVE).insert(job, live.clone());
        live
    }

    /// The running scan of `job`, if it is listed.
    #[must_use]
    pub fn of(job: u64) -> Option<ScanReport> {
        locked(&LIVE).get(&job).map(Self::snapshot)
    }

    /// The report now.
    #[must_use]
    pub fn snapshot(&self) -> ScanReport {
        locked(&self.0).clone()
    }

    fn set(&self, report: &ScanReport) {
        locked(&self.0).clone_from(report);
    }

    /// Takes the scan off the table (its end row is written).
    pub fn unregister(job: u64) {
        locked(&LIVE).remove(&job);
    }
}

// ---- The job -------------------------------------------------------------------------

/// One work item, owned (the plan's `Work` borrows the plan).
#[derive(Debug, Clone)]
struct Item {
    point: Option<PointId>,
    check: String,
    gated: bool,
}

/// The work of each planned endpoint, in plan order.
fn work_by_endpoint(plan: &ScanPlan) -> Vec<Vec<Item>> {
    let mut out: Vec<Vec<Item>> = plan.endpoints.iter().map(|_| Vec::new()).collect();
    let index: BTreeMap<&str, usize> = plan
        .endpoints
        .iter()
        .enumerate()
        .map(|(i, e)| (e.shape.as_str(), i))
        .collect();
    for work in plan.work() {
        if let Some(slot) = index
            .get(work.endpoint.shape.as_str())
            .and_then(|&i| out.get_mut(i))
        {
            slot.push(Item {
                point: work.point.map(|p| p.id.clone()),
                check: work.check.id.clone(),
                gated: work.gated,
            });
        }
    }
    out
}

fn bump(counts: &mut Vec<ReasonCount>, reason: &str, by: u64) {
    if by == 0 {
        return;
    }
    if let Some(row) = counts.iter_mut().find(|r| r.reason == reason) {
        row.count += by;
    } else {
        counts.push(ReasonCount {
            reason: reason.to_owned(),
            count: by,
        });
    }
}

/// The probe stage's counts as the API has them.
#[must_use]
pub const fn probe_of(counts: &StageCounts) -> ScanProbe {
    ScanProbe {
        points: counts.points,
        reacted: counts.reacted,
        silent: counts.silent,
        blocked: counts.blocked,
        incomplete: counts.incomplete,
        skipped_silent: counts.skipped_silent,
        requests: counts.requests,
    }
}

/// The listed row of a planned endpoint.
#[must_use]
pub fn endpoint_row(endpoint: &PlannedEndpoint, work: u64) -> ScanEndpoint {
    let host = if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    ScanEndpoint {
        method: endpoint.method.clone(),
        origin: format!("{}://{host}:{}", endpoint.scheme, endpoint.port),
        template: endpoint.template.clone(),
        flow: endpoint.flow,
        points: endpoint.points.len() as u64,
        work,
        ran: 0,
        state: "planned".to_owned(),
    }
}

/// What the scan does at one endpoint and how far it got.
struct Progress {
    report: ScanReport,
    counts: StageCounts,
    blocked_hosts: BTreeSet<String>,
    over: bool,
    /// bn-3w0b: the macro link, for its counts and its failure.
    link: Option<Arc<super::fresh::MacroLink>>,
}

impl Progress {
    /// The job is over, or (bn-3w0b) an earlier macro step failed.
    fn stopped(&mut self, job: &JobRef) -> bool {
        if self.over
            || job.ending().is_some()
            || self.link.as_ref().is_some_and(|l| l.failure().is_some())
        {
            self.over = true;
        }
        self.over
    }
}

impl Progress {
    fn set_endpoint(&mut self, i: usize, state: &str, ran: u64) {
        if let Some(row) = self.report.endpoints.get_mut(i) {
            state.clone_into(&mut row.state);
            row.ran = ran;
        }
    }

    fn skip(&mut self, reason: &str, by: u64) {
        bump(&mut self.report.progress.work_skipped, reason, by);
    }

    /// The job's own numbers into the report.
    fn counters(&mut self, job: &JobRef) {
        if let Some(link) = &self.link {
            self.report.macro_run = Some(link.counts());
        }
        let c = job.counters();
        self.report.sent = c.sent;
        self.report.errors = c.errors;
        self.report.blocked = c.blocked;
        self.report.units = c.units;
        self.report.refused_total = c.refused;
        let (by_reason, _) = job.refusals();
        self.report.refused_by_reason = by_reason
            .into_iter()
            .map(|(reason, count)| ReasonCount { reason, count })
            .collect();
        self.report.probe = probe_of(&self.counts);
        self.report.blocked_hosts = self.blocked_hosts.iter().take(LISTED).cloned().collect();
    }
}

/// The probe's view of a planned endpoint's representative.
fn probe_endpoint<'a>(target: &'a ActiveTarget, listed: &'a str) -> probe::Endpoint<'a> {
    let stored_body = target
        .raw_body
        .as_deref()
        .or_else(|| (!target.body.is_empty()).then_some(target.body.as_slice()));
    probe::Endpoint {
        flow: target.flow.flow.id,
        request: &target.request,
        stored_body,
        body: &target.body,
        points: &target.points,
        destination: &target.destination,
        listed,
        fresh: None,
    }
}

/// bn-3w0b: a macro step's target as the checks get it: its last build (the
/// base flow set) with the link on it; any other target as it is.
fn macro_target(target: &Arc<ActiveTarget>) -> Arc<ActiveTarget> {
    let Some(link) = &target.macro_link else {
        return Arc::clone(target);
    };
    let Some(current) = link.current() else {
        return Arc::clone(target);
    };
    let mut t = (*current).clone();
    t.macro_link = Some(Arc::clone(link));
    Arc::new(t)
}

/// The scan's baseline of an endpoint, as a check's `ctx:baseline` gives it.
fn given_baseline(probes: &EndpointProbes) -> Option<GivenBaseline> {
    probes.base.as_ref().map(|b| GivenBaseline {
        baseline: Arc::new(b.baseline().clone()),
        flows: b.flows.iter().copied().map(FlowId).collect(),
        blocked: b.blocked,
    })
}

/// The seed of the job's marker set: the engine's random source.
fn seed() -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        // Markers only need to be unlikely in a page; a fixed seed is
        // still a valid set (and is logged).
        tracing::warn!("no random source for the scan's markers; a fixed seed is used");
        return 0x7465_6170_6f74_2121;
    }
    u64::from_le_bytes(bytes)
}

/// The passive checks over the selection (`--passive`): cancelled as soon
/// as the job is ending.
async fn run_passive(
    cx: &Cx,
    engine: &Arc<EngineCtx>,
    job: &JobRef,
    filter: Filter,
) -> Option<ScanPassive> {
    let cancel = AtomicBool::new(false);
    let request = ReplayRequest {
        filter,
        limit: MAX_REPLAY_FLOWS,
        job: Some(job.id().0),
    };
    let progress = |_: &ReplayReport| {
        if job.ending().is_some() {
            cancel.store(true, Ordering::Release);
        }
    };
    match replay(cx, engine, request, &cancel, progress).await {
        Ok(r) => {
            if !r.history.complete() && !r.cancelled {
                tracing::warn!(
                    job = job.id().0,
                    unreadable = r.history.unreadable,
                    stopped_pages = r.history.stopped_pages,
                    exhausted = r.history.exhausted,
                    "the scan's passive replay left history unchecked"
                );
            }
            if r.queue_skips > 0 {
                tracing::warn!(
                    job = job.id().0,
                    queue_skips = r.queue_skips,
                    partial_flows = r.partial_flows,
                    "the scan's passive replay skipped checks waiting for the Lua thread"
                );
            }
            Some(r.into())
        }
        Err(e) => {
            tracing::warn!(error = %e, job = job.id().0, "the scan's passive checks did not run");
            None
        }
    }
}

/// The findings this scan reported, from the store.
fn findings_of(engine: &EngineCtx, job: u64, report: &mut ScanReport) {
    let Ok(dir) = crate::commands::projects::existing(engine) else {
        return;
    };
    let Ok(conn) = teapot_store::open::open_read(&dir) else {
        return;
    };
    let rows = store_findings::list(
        &conn,
        &FindingQuery {
            job: Some(job),
            ..FindingQuery::default()
        },
    )
    .unwrap_or_default();
    let f = &mut report.findings;
    f.new = 0;
    f.ids.clear();
    f.by_severity = teapot_api::commands::findings::SeverityCounts::default();
    for row in &rows {
        if row.first_job == Some(job) {
            f.new += 1;
        }
        if f.ids.len() < LISTED {
            f.ids.push(row.id);
        }
        if row.state != FindingState::Open {
            continue;
        }
        let s = &mut f.by_severity;
        match row.severity {
            Severity::Critical => s.critical += 1,
            Severity::High => s.high += 1,
            Severity::Medium => s.medium += 1,
            Severity::Low => s.low += 1,
            Severity::Info => s.info += 1,
        }
    }
}

/// Whether the work at `endpoint` may go to the representative's method:
/// a check that names methods takes only those.
fn takes_method(reg: &CheckReg, method: &str) -> bool {
    reg.methods.is_empty() || reg.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
}

/// The scan in its job (module docs). Returns the final report; the caller
/// writes it as the job's result.
#[allow(
    clippy::too_many_lines,
    reason = "the stages in order, each a few lines, with the stop checks between them"
)]
pub async fn run_in_job(
    cx: &Cx,
    engine: &Arc<EngineCtx>,
    job: &JobRef,
    scan: ScanJob,
    live: &Live,
) -> ScanReport {
    let ScanJob {
        plan,
        targets,
        checks,
        session,
        active,
        passive,
        // bn-zjj3:
        repro_max,
        report,
        macro_link,
    } = scan;
    let mut p = Progress {
        report,
        counts: StageCounts::default(),
        blocked_hosts: BTreeSet::new(),
        over: false,
        link: macro_link.clone(),
    };
    if let Some(filter) = passive {
        "passive".clone_into(&mut p.report.stage);
        live.set(&p.report);
        p.report.passive = run_passive(cx, engine, job, filter).await;
        p.over = job.ending().is_some();
        findings_of(engine, job.id().0, &mut p.report);
        live.set(&p.report);
    }
    let work = if active {
        work_by_endpoint(&plan)
    } else {
        Vec::new()
    };
    let env = Env {
        sender: &engine.sessions,
        matcher: engine.challenges.matcher(),
        session: session.clone(),
    };
    let mut markers = Markers::new(seed(), Weave::Alone);
    let profile: Profile = plan.profile;
    let mut reported = 0u64;
    for (i, (endpoint, items)) in plan.endpoints.iter().zip(&work).enumerate() {
        if p.stopped(job) {
            p.skip(SKIP_ENDED, items.len() as u64);
            p.set_endpoint(i, "not-run", 0);
            continue;
        }
        let Some(target) = targets.get(&endpoint.flow) else {
            p.skip(SKIP_ENDED, items.len() as u64);
            p.set_endpoint(i, "not-run", 0);
            continue;
        };
        if items.is_empty() {
            p.report.progress.endpoints_done += 1;
            p.set_endpoint(i, "done", 0);
            continue;
        }
        "probing".clone_into(&mut p.report.stage);
        p.set_endpoint(i, "running", 0);
        live.set(&p.report);
        let listed = format!("{} {}", endpoint.method, endpoint.template);
        let wanted: Vec<&Point> = endpoint
            .points
            .iter()
            .filter_map(|pp| target.points.iter().find(|tp| tp.id == pp.id))
            .collect();
        let mut probe_target = probe_endpoint(target, &listed);
        probe_target.fresh = target
            .macro_link
            .as_deref()
            .map(|link| probe::Fresh { link, engine });
        let probes = probe::run(
            cx,
            &env,
            job,
            &probe_target,
            &wanted,
            BASELINE_REQUESTS,
            &mut markers,
        )
        .await;
        let gated_points: BTreeSet<&PointId> = items
            .iter()
            .filter(|w| w.gated)
            .filter_map(|w| w.point.as_ref())
            .collect();
        p.counts
            .add_endpoint(&probes, |id| gated_points.contains(id));
        if probes
            .interrupted
            .as_ref()
            .is_some_and(probe::Interrupted::ends_stage)
        {
            p.over = true;
        }
        // bn-3w0b: the checks start from the step as last built, its base
        // flow the first baseline sample (`ctx.flow`, each send's parent).
        let target = &macro_target(target);
        if let Some(row) = p.report.endpoints.get_mut(i)
            && let Some(base) = target.parent
            && target.macro_link.is_some()
        {
            row.flow = base.0;
        }
        let base_blocked = probes.base.as_ref().is_none_or(|b| b.blocked);
        let all_blocked = !probes.probes.is_empty() && probes.probes.iter().all(|pr| pr.blocked);
        let blocked = !p.over && (base_blocked || all_blocked);
        if blocked {
            p.report.progress.endpoints_blocked += 1;
        }
        let baseline = given_baseline(&probes);
        "checking".clone_into(&mut p.report.stage);
        p.counters(job);
        live.set(&p.report);
        let mut ran = 0u64;
        let mut tests = Vec::new();
        for item in items {
            if p.stopped(job) {
                p.skip(SKIP_ENDED, 1);
                continue;
            }
            let Some(check) = checks.get(&item.check) else {
                p.skip(SKIP_ENDED, 1);
                continue;
            };
            if job.host_stopped(&endpoint.host) {
                p.blocked_hosts.insert(endpoint.host.clone());
                p.skip(SKIP_BLOCKED, 1);
                continue;
            }
            let point_probe = item.point.as_ref().and_then(|id| probes.probe(id));
            if blocked || point_probe.is_some_and(|pr| pr.blocked) {
                p.skip(SKIP_BLOCKED, 1);
                continue;
            }
            if !takes_method(&check.reg, &endpoint.method) {
                p.skip(SKIP_CHECK_METHOD, 1);
                continue;
            }
            if !payloads_go(item.gated, point_probe) {
                let reason = if point_probe.is_some_and(probe::Probe::silent) {
                    SKIP_SILENT
                } else {
                    SKIP_ENDED
                };
                p.skip(reason, 1);
                continue;
            }
            let point = item
                .point
                .as_ref()
                .and_then(|id| target.points.iter().find(|tp| &tp.id == id))
                .cloned();
            let run = ActiveRun {
                job: job.clone(),
                session: session.clone(),
                script: check.script.clone(),
                check: check.reg.clone(),
                profile,
                target: Arc::clone(target),
                point,
                baseline: baseline.clone(),
                probe: point_probe.and_then(|pr| serde_json::to_value(pr).ok()),
            };
            // bn-3twn: a built-in check runs in Rust (`checks::authz`), not as a script.
            let outcome = if crate::checks::authz::is_builtin(check) {
                let named = &p.report.settings.sessions;
                match Box::pin(crate::checks::authz::run(cx, engine, &run, named)).await {
                    Ok(outcome) => outcome,
                    Err(reason) => {
                        p.skip(reason, 1);
                        continue;
                    }
                }
            } else {
                Box::pin(run_active(cx, engine, run)).await
            };
            ran += 1;
            p.report.progress.work_ran += 1;
            reported += outcome.findings.len() as u64;
            p.report.findings.reported = reported;
            if outcome.ended.is_some() {
                p.over = true;
            }
            // bn-2evr: a run that ends on an uncaught error, a refusal
            // (`not-in-check`) included, is a check error. The job's own end
            // (`ended`, a stop of the engine's) is not.
            let error = if outcome.ended.is_some() {
                None
            } else {
                check_error_word(&outcome.result)
            };
            if let Some(word) = &error {
                record_check_error(&mut p.report, &item.check, word);
                tracing::warn!(check = %item.check, reason = %word, "an active check's run ended on an error");
            }
            tests.push(EndpointTest {
                shape_key: endpoint.shape.as_str().to_owned(),
                point_id: item.point.as_ref().map(|id| id.as_str().to_owned()),
                kind: TestKind::Scanned,
                job: Some(job.id().0),
                flow: target.parent,
                detail: json!({
                    "check": item.check,
                    "sent": outcome.sent,
                    "refused": outcome.refused,
                    "findings": outcome.findings.len(),
                    "error": error,
                }),
                at: engine.clock.now_utc(),
            });
            p.set_endpoint(i, "running", ran);
            p.counters(job);
            live.set(&p.report);
        }
        if job.host_stopped(&endpoint.host) {
            p.blocked_hosts.insert(endpoint.host.clone());
        }
        for chunk in tests.chunks(store_findings::MAX_TESTS_PER_WRITE) {
            if let Err(e) = engine.findings.record_tests(cx, chunk.to_vec()).await {
                tracing::warn!(error = %e, job = job.id().0, "the scan's endpoint tests were not written");
            }
        }
        let state = if blocked {
            "blocked"
        } else if p.over {
            "partial"
        } else {
            "done"
        };
        if !p.over || blocked {
            p.report.progress.endpoints_done += 1;
        }
        p.set_endpoint(i, state, ran);
        findings_of(engine, job.id().0, &mut p.report);
        p.counters(job);
        live.set(&p.report);
    }
    // bn-zjj3: reproductions at scan end, inside this job's budget.
    // bn-3w0b: not after an earlier macro step failed (the scan stopped).
    let link_failed = p.link.as_ref().is_some_and(|l| l.failure().is_some());
    if active && !link_failed {
        "reproducing".clone_into(&mut p.report.stage);
        live.set(&p.report);
        let stage = super::repro::Stage {
            repro_max,
            work_ran: p.report.progress.work_ran,
            methods: plan.methods,
            session: session.clone(),
            macro_link: macro_link.clone(),
        };
        p.report.reproductions = super::repro::run_stage(cx, engine, job, &stage).await;
    }
    "done".clone_into(&mut p.report.stage);
    findings_of(engine, job.id().0, &mut p.report);
    p.counters(job);
    p.report
}

fn record_check_error(report: &mut ScanReport, check: &str, reason: &str) {
    report.progress.check_errors += 1;
    let details = &mut report.check_error_details;
    if let Some(row) = details
        .iter_mut()
        .find(|r| r.check == check && r.reason == reason)
    {
        row.runs += 1;
    } else if details.len() < CHECK_ERRORS_LISTED {
        details.push(ScanCheckError {
            check: check.to_owned(),
            reason: reason.to_owned(),
            runs: 1,
        });
    } else {
        report.check_errors_omitted += 1;
    }
}

/// bn-2evr: the reason word of a check run's uncaught error, `None` when the
/// run did not end on one. A Lua error gives its kind (`error`, `timeout`,
/// `instruction-limit`, ...), a refusal its reason (`not-in-check`). A
/// cancel, a full queue and a stop are the job's or the engine's end.
fn check_error_word(result: &teapot_lua::ops::JobResult) -> Option<String> {
    match result {
        Err(JobError::Script(e)) if e.kind != ErrorKind::Stopped => {
            Some(e.kind.as_str().to_owned())
        }
        Err(JobError::Refused(e)) => Some(e.reason.clone()),
        _ => None,
    }
}

/// The end of a report: its state, whether it is complete, and why not.
pub fn conclude(report: &mut ScanReport, state: &str) {
    state.clone_into(&mut report.state);
    let planned = report.plan.endpoints;
    let taken = report.progress.endpoints_done;
    let blocked = report.progress.endpoints_blocked;
    let incomplete = match state {
        "completed" if taken < planned && report.settings.active => Some("stopped".to_owned()),
        "completed" if blocked.saturating_mul(2) > planned && planned > 0 => {
            Some("blocked-endpoints".to_owned())
        }
        "completed" if report.settings.passive && report.passive.is_none() => {
            Some("passive-unavailable".to_owned())
        }
        "completed" if report.passive.is_some_and(|p| p.queue_skips > 0) => {
            Some("passive-queue-overload".to_owned())
        }
        "completed"
            if report
                .passive
                .and_then(|p| p.history)
                .is_some_and(|h| !h.complete()) =>
        {
            Some("passive-history".to_owned())
        }
        "completed" => None,
        "running" | "ending" => Some("running".to_owned()),
        other => Some(other.to_owned()),
    };
    report.complete = incomplete.is_none();
    report.incomplete = incomplete;
}

/// Ends the job with `report` as its result and takes the scan off the
/// live table: the end row first, so `scan status` always finds one.
///
/// `failure` (bn-3w0b): an earlier macro step that failed; the job then
/// ends `failed` with reason `earlier-step-failed`, unless a stop or a
/// budget ended it first.
pub fn end(
    engine: &EngineCtx,
    job: JobHandle,
    mut report: ScanReport,
    failure: Option<&teapot_api::registry::CommandError>,
) {
    let id = job.id().0;
    report.units_left = engine.allocator.left();
    report.ended = Some(stamp(engine.clock.now_utc()));
    let failed = failure.filter(|_| job.ending().is_none());
    let state = job.ending().map_or_else(
        || {
            if failed.is_some() {
                "failed".to_owned()
            } else {
                "completed".to_owned()
            }
        },
        |s| s.as_str().to_owned(),
    );
    conclude(&mut report, &state);
    if let Some(e) = failed {
        report.reason = Some(e.reason().to_owned());
    }
    // bn-37b2: the stored result holds the selection as the audit log
    // records a URL.
    report.selection.asked = teapot_api::registry::url_for_record(&report.selection.asked);
    let stored = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    let _ = match failed {
        Some(e) => job.fail(e.reason(), e.message(), stored),
        None => job.finish(stored),
    };
    Live::unregister(id);
}
