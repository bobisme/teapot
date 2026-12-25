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
//! 2. per planned endpoint, up to `[jobs] concurrency` of them at once, with
//!    their results applied in plan order (module docs, "Overlapped
//!    endpoints"): the probe stage (`super::probe::run`: the endpoint's
//!    baseline, then the harmless probes of each planned point, one marker
//!    table per endpoint, all using one scan seed and one shared ordinal
//!    sequence), then each work item (a check at a point, or at the endpoint)
//!    as one [`run_active`] under the scan job: its payloads go
//!    only where [`payloads_go`] says, never to an endpoint whose baseline
//!    was challenged, never with a method the check does not take;
//! 3. one `endpoint_tests` row (`scanned`) per work item run, per endpoint
//!    (bn-3bhm: a second-order check's row also says how many pages it read
//!    back, `readback`, and how many it left unread, `unread`; a row with
//!    `unread` above 0 is not a clean evaluation);
//! 4. the result: the [`ScanReport`] the job row stores, so a finished scan
//!    reads the same with or without an engine.
//!
//! # Overlapped endpoints (bn-1b46)
//!
//! A serial scan is one request per round trip, so a remote host answers a
//! scan at `1 / RTT` whatever `[jobs] rate` allows. The endpoints are run as
//! pipelines instead: [`pipeline_width`] of them at once, that is `[jobs]
//! concurrency` (`[jobs] max-concurrency` and the per-host limiter still
//! apply to every request, `jobs::lanes`), clamped to the Lua check state's
//! queue so a run is never refused for a full queue. Each pipeline is one
//! planned endpoint's probe stage and then its work items, in the plan's
//! order: **one pipeline per endpoint**, so a point's probes and its
//! payloads keep their order, and no two pipelines share an endpoint.
//!
//! Each pipeline is a task of the scan job ([`JobRef::spawn`]) and writes its
//! progress into its endpoint's slot ([`Slot`]) as it goes. The driver applies
//! the slots **in plan order** to the report, `endpoint_tests` and the live
//! report, so the report's rows, the skip counts, the probe counts and the
//! finding set are those of the serial run. The live report (`scan status`)
//! moves when a pipeline starts and when an endpoint's slot is applied, not
//! per work item as the serial runner did; the job's own counters (`sent`,
//! `units`) are live as always. At most `width` pipelines run and
//! at most `width` slots wait to be applied, so a scan of a thousand
//! endpoints has a bounded task count and a bounded buffer.
//!
//! What a stop makes different, stated:
//!
//! - A stop ends the job's region, and with it the pipelines running then (a
//!   `teapot stop` or a time budget; a request budget or the refusal cap
//!   ends the job at the next admission and cuts nothing). What a cancelled
//!   pipeline already put in its slot is applied: its runs, their
//!   `endpoint_tests` rows, its skips. The items it had not settled are
//!   counted `ended`, and its endpoint's state is `partial`.
//! - So up to `width` endpoints may be `partial` where the serial run had
//!   one `partial` and the rest `not-run`; the endpoints before them and the
//!   findings they reported are the same. A probe stage cancelled before it
//!   returned contributes no `probe` counts (`sent` and `units` are the job's
//!   counters, not the report's).
//! - The challenge bound scales with the width: `challenge::HostBlocks` stops
//!   a host after its third blocked answer in a row. At that moment at most
//!   `width - 1` requests are already admitted (each pipeline has one request
//!   in flight at most, and one host slot each), and they complete; every
//!   later `admit()` to the host is skipped (`host-blocked`), so the rest of
//!   the plan is not sent. A host that challenges from its first answer
//!   therefore sees at most `2 + width` blocked answers (`scan.rs` holds it),
//!   and the endpoints after it are `blocked`, not `not-run`. A challenge
//!   that starts part way through is looser: the pipelines in flight each
//!   finish the step they were on, and an unchallenged answer before the
//!   switch resets the count in a row. What stays bound is everything after
//!   the stop: no request reaches the host, and the plan's rest is `ended`.
//! - The timing lane is unchanged and still exclusive (`jobs::lanes`): a
//!   `ctx:timing` check takes its host's exclusive hold, which stops new turns
//!   on the host from every pipeline and drains the ones in flight before its
//!   probes go, so no other request of the scan overlaps them.
//!
//! Every request goes through `JobRef::admit` and the session sender (the
//! probe stage's `send_one`, the check context's `ctx:send`): there is no
//! other path to the network here. The job stops at the first sign that it
//! is over (`JobRef::ending`, an outcome that names the end, a probe stage
//! interrupted for good), and nothing more is admitted: the pipelines running
//! then are cut or see it, the rest of the plan is counted as not run
//! (`ended`), and the result says how far it got, never `completed`.
//!
//! The reproductions of bn-zjj3 (`super::repro`) run last, in this job and
//! inside its budget: their requests are in the estimate's upper bound, and
//! the report's `reproductions` says what they did.
//!
//! [`Live`] holds the report of each running scan for `scan status` (no
//! flow is read for it).
//!
//! Owner: bn-8gw9 (M5, notes/m5-layout.md); the overlapped endpoint
//! scheduler (the `Slot`s, the pipelines and the driver) is bn-1b46's.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

use crate::text::stamp;
use asupersync::Cx;
use asupersync::runtime::TaskHandle;
use serde_json::json;
use teapot_api::commands::crawl::ReasonCount;
use teapot_api::commands::scan::{
    CHECK_ERRORS_LISTED, LISTED, ScanCheckError, ScanEndpoint, ScanNotCleared, ScanNotTested,
    ScanPassive, ScanProbe, ScanReport, ScanTarget, ScanUnreachable,
};
use teapot_api::registry::CommandError;
use teapot_core::filter::Filter;
use teapot_core::findings::{FindingState, Severity, TestKind};
use teapot_core::flow::FlowId;
use teapot_core::points::write::{Markers, Ordinals, Weave};
use teapot_core::points::{Point, PointId};
use teapot_core::scan::{BASELINE_REQUESTS, PlannedEndpoint, Profile, ScanPlan};
use teapot_core::scope::OutOfScope;
use teapot_core::session::SessionRef;
use teapot_lua::api::check::CheckReg;
use teapot_lua::api::check_ctx::GivenBaseline;
use teapot_lua::error::ErrorKind;
use teapot_lua::ops::JobError;
use teapot_store::findings::{self as store_findings, EndpointTest, FindingQuery};

use super::probe::{self, EndpointProbes, Env, StageCounts, payloads_go};
use crate::challenge::Blocked;
use crate::checks::passive::{MAX_REPLAY_FLOWS, ReplayReport, ReplayRequest, replay};
use crate::clock::Clock as _;
use crate::engine::EngineCtx;
use crate::jobs::{HOST_BLOCKED, JobHandle, JobRef};
use crate::lua::ops::check::{ActiveOutcome, ActiveRun, ActiveTarget, OnFinding, run_active};
use crate::sessions::SessionSendError;
use crate::upstream::connector::RefusedFor;
use crate::upstream::egress::EGRESS_BLOCKED;

/// The kind of a scan's job (`jobs.kind`).
pub const JOB_KIND: &str = teapot_api::commands::scan::JOB_KIND;

/// Work skipped because the probe saw nothing and the check needs a
/// reaction.
pub const SKIP_SILENT: &str = "silent";
/// Work skipped at a challenged endpoint or point.
pub const SKIP_BLOCKED: &str = "blocked";
/// Work skipped because the check does not take the endpoint's method.
pub const SKIP_CHECK_METHOD: &str = "check-method";
/// Work not run because the target stopped answering connects (bn-3m6r).
pub const SKIP_UNREACHABLE: &str = "unreachable";
/// The selected upstream backend refused the probes of the endpoint or of the
/// point (bn-228o).
pub const SKIP_REFUSED: &str = "refused";
/// Work not run because the endpoint's own request, or the probe of its point,
/// brought no answer to judge by (bn-34b72, bn-3hyqs).
pub const SKIP_UNANSWERED: &str = "unanswered";
/// Work not run at a point whose probe left the scope: a segment of the path
/// that the scope names, say (bn-3hyqs). The scope is the operator's word, so
/// the scan did all it was allowed to.
pub const SKIP_OUT_OF_SCOPE: &str = OutOfScope::CODE;
/// Work not run because the job ended first.
pub const SKIP_ENDED: &str = "ended";
/// bn-wgw2: work not run because the macro step's fresh build goes to
/// another endpoint than the planned one, so not even the baseline could be
/// sent (`crate::scan::fresh::same_route`).
pub const SKIP_ENDPOINT_CHANGED: &str = "endpoint-changed";
/// bn-1899: work not run because the macro step's latest build has no
/// point that is the planned field (`crate::scan::fresh::same_point`: the
/// endpoint changed, the point is missing or it is another field).
pub const SKIP_POINT_CHANGED: &str = "point-changed";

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
    /// bn-3bhm: the pages its second-order checks read back (`scan start
    /// --stored`); `None` without them.
    pub readback: Option<Arc<super::readback::ReadbackSet>>,
    /// bn-283t: the most the end waits for the blind checks' points to be
    /// decided; `None`: the window, the storage delay and a margin
    /// (bn-76hd, `oob_blind::end_stage`).
    pub oob_wait: Option<std::time::Duration>,
    /// bn-76hd: how long after the first send a blind check's callback
    /// counts (`--oob-window`).
    pub oob_window: std::time::Duration,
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
        command: None,
        command_redacted: false,
        command_held: false,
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
    /// bn-2dm1e: the hosts of the endpoints whose state is `refused`.
    refused_hosts: BTreeSet<String>,
    /// bn-2dm1e: what the selected backend kept from the scan, by reason.
    untestable: Vec<Untestable>,
    /// bn-34b72: the challenged hosts, and whether a request with no payload
    /// was challenged there.
    challenged: BTreeMap<String, bool>,
    /// bn-3m6r: per target (`host:port`), what the scan left untested
    /// because it stopped answering connects.
    unreachable: BTreeMap<String, Untested>,
    over: bool,
    /// bn-3w0b: the macro link, for its counts and its failure.
    link: Option<Arc<super::fresh::MacroLink>>,
}

/// What one unreachable target cost the scan (bn-3m6r).
#[derive(Debug, Default)]
struct Untested {
    host: String,
    port: u16,
    endpoints: u64,
    checks: u64,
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
        // bn-36jp: the thorough command was set when the scan was planned.
        let command = self.report.probe.command.take();
        let command_redacted = self.report.probe.command_redacted;
        let command_held = self.report.probe.command_held;
        self.report.probe = ScanProbe {
            command,
            command_redacted,
            command_held,
            ..probe_of(&self.counts)
        };
        self.report.blocked_hosts = self.blocked_hosts.iter().take(LISTED).cloned().collect();
        self.report.refused_hosts = self.refused_hosts.iter().take(LISTED).cloned().collect();
        self.report.refused_hosts_omitted = self.refused_hosts.len().saturating_sub(LISTED) as u64;
        self.report.not_tested = self.untestable.iter().map(|row| row.row(c.sent)).collect();
        // bn-dmw5: the challenged hosts the job did not clear, and why.
        let (not_cleared, omitted) = job.challenged_not_cleared();
        let kept = not_cleared.len().min(LISTED);
        self.report.challenged_not_cleared_omitted =
            omitted.saturating_add((not_cleared.len() - kept) as u64);
        self.report.challenged_not_cleared = not_cleared
            .into_iter()
            .take(kept)
            .map(|row| ScanNotCleared {
                host: row.host,
                reason: row.reason,
            })
            .collect();
        // bn-3m6r: every target the job ever found down, with or without an
        // endpoint that recorded it (the failure that reaches the limit may
        // be the last send of the scan).
        let (ever, overflow) = job.unreachable_ever();
        let mut rows: BTreeMap<String, ScanUnreachable> = BTreeMap::new();
        for (key, n) in &self.unreachable {
            // bn-3rvui: a target with no count was skipped because the
            // job's tracker was full.
            let (failures, last_error) = job
                .connect_state(key)
                .unwrap_or_else(|| (0, crate::jobs::unreachable::TRACKER_FULL.to_owned()));
            rows.insert(
                key.clone(),
                ScanUnreachable {
                    host: n.host.clone(),
                    port: n.port,
                    failures: u64::from(failures),
                    last_error,
                    untested_endpoints: n.endpoints,
                    untested_checks: n.checks,
                },
            );
        }
        for down in ever {
            rows.entry(down.host.clone()).or_insert_with(|| {
                let (host, port) = crate::jobs::unreachable::split_key(&down.host);
                ScanUnreachable {
                    host,
                    port,
                    failures: u64::from(down.consecutive),
                    last_error: down.last_error.clone(),
                    untested_endpoints: 0,
                    untested_checks: 0,
                }
            });
        }
        let f = unreachable_fields(rows, overflow);
        self.report.unreachable = f.unreachable;
        self.report.unreachable_omitted = f.unreachable_omitted;
        self.report.unreachable_targets = f.unreachable_targets;
        self.report.unreachable_overflow = f.unreachable_overflow;
    }
}

/// The report's unreachable fields from every target the scan lost.
///
/// `LISTED` display rows, the searchable set bounded by
/// `MAX_TRACKED_HOSTS`, and `unreachable_overflow` set in the same step
/// as any loss: the tracker's own (`overflow`) or the cut of `rows` here,
/// so a host missing from both lists is never taken for unaffected.
#[must_use]
pub fn unreachable_fields(
    rows: BTreeMap<String, ScanUnreachable>,
    overflow: bool,
) -> UnreachableFields {
    let max = crate::jobs::unreachable::MAX_TRACKED_HOSTS;
    UnreachableFields {
        unreachable_overflow: overflow || rows.len() > max,
        unreachable_targets: rows
            .values()
            .take(max)
            .map(|r| ScanTarget {
                host: r.host.clone(),
                port: r.port,
            })
            .collect(),
        unreachable_omitted: rows.len().saturating_sub(LISTED) as u64,
        unreachable: rows.into_values().take(LISTED).collect(),
    }
}

/// The report's unreachable fields, see [`unreachable_fields`].
#[derive(Debug, Default, serde::Serialize)]
pub struct UnreachableFields {
    pub unreachable: Vec<ScanUnreachable>,
    pub unreachable_omitted: u64,
    pub unreachable_targets: Vec<ScanTarget>,
    pub unreachable_overflow: bool,
}

/// The probe stage was refused because the target is down (bn-3m6r).
const fn is_unreachable(why: &probe::Interrupted) -> bool {
    matches!(why, probe::Interrupted::TargetUnreachable { .. })
}

/// What the probe stage itself saw of a lost target (bn-3m6r): a baseline
/// that never connected, or a send the job skipped because it had found
/// the target down. It is read from the refusal, never from the job's
/// current state: what the endpoint's own sends met is what left it
/// untested.
pub(crate) fn target_lost(probes: &EndpointProbes) -> bool {
    let never_connected = probes.base.is_none()
        && matches!(
            &probes.interrupted,
            Some(probe::Interrupted::Refused { reason, .. }) if reason == crate::jobs::CONNECT_FAILED
        );
    never_connected
        || probes.interrupted.iter().any(is_unreachable)
        || probes
            .probes
            .iter()
            .any(|p| p.interrupted.as_ref().is_some_and(is_unreachable))
}

/// Why something of the plan was not tested: a row of `not_tested`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// The selected upstream backend refused it (bn-228o).
    Backend(RefusedFor),
    /// A challenge came instead of the answer, or the sandbox stopped the
    /// connect (bn-34b72).
    Blocked(Blocked),
    /// A request was written and got no whole answer: a timeout, a closed
    /// connection (bn-3hyqs).
    NoAnswer,
    /// Something else refused a request: the reason code (`connect-failed`,
    /// `session-paused`).
    Refused(String),
}

/// What one request, or several for the same reason, did not bring a run of a
/// check (bn-34b72, bn-3hyqs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loss {
    /// Why.
    pub why: Why,
    /// How many requests; 0 when only the host's stop met it.
    pub requests: u64,
    /// It was not sent: the job had stopped work on the host.
    pub stopped: bool,
    /// One of them was the endpoint's own request, with no payload.
    pub plain: bool,
}

impl Loss {
    /// One request.
    #[must_use]
    pub const fn one(why: Why, plain: bool) -> Self {
        Self {
            why,
            requests: 1,
            stopped: false,
            plain,
        }
    }

    /// A request that was not sent because the job had stopped work on its host:
    /// `stop` has who stopped it.
    #[must_use]
    pub fn host_stopped(stop: Option<Blocked>) -> Self {
        Self {
            why: Why::host_stopped(stop),
            requests: 0,
            stopped: true,
            plain: false,
        }
    }

    /// Adds it to `losses`: one for each reason, each vendor its own.
    pub fn add_to(self, losses: &mut Vec<Self>) {
        let Some(seen) = losses.iter_mut().find(|seen| seen.why.same(&self.why)) else {
            losses.push(self);
            return;
        };
        if let (Why::Backend(all), Why::Backend(why)) = (&mut seen.why, &self.why) {
            all.join(why);
        }
        seen.requests += self.requests;
        seen.stopped |= self.stopped;
        seen.plain |= self.plain;
    }
}

impl Why {
    /// Why `error` kept a request from being sent.
    #[must_use]
    pub fn of(error: &SessionSendError) -> Self {
        let backend = || error.backend_refusal().cloned().map(Self::Backend);
        let refused = || Self::Refused(CommandError::from(error).reason().to_owned());
        let blocked = error.blocked().map(Self::Blocked);
        blocked.or_else(backend).unwrap_or_else(refused)
    }

    /// The job had stopped work on the host, for what `stop` says.
    fn host_stopped(stop: Option<Blocked>) -> Self {
        stop.map_or_else(|| Self::Refused(HOST_BLOCKED.to_owned()), Self::Blocked)
    }

    /// The word of [`ScanNotTested::code`] and of an incomplete scan.
    const fn code(&self) -> &'static str {
        match self {
            Self::Backend(_) => "backend-refused",
            Self::Blocked(_) => "blocked-endpoints",
            Self::NoAnswer | Self::Refused(_) => "unanswered-endpoints",
        }
    }

    /// The word of work not run for it.
    const fn skipped(&self) -> &'static str {
        match self {
            Self::Backend(_) => SKIP_REFUSED,
            Self::Blocked(_) => SKIP_BLOCKED,
            Self::NoAnswer | Self::Refused(_) => SKIP_UNANSWERED,
        }
    }

    /// Whether `other` belongs in the same row.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Backend(a), Self::Backend(b)) => a.same(b),
            (
                Self::Blocked(Blocked::Challenge { vendor: a, .. }),
                Self::Blocked(Blocked::Challenge { vendor: b, .. }),
            ) => a == b,
            _ => self == other,
        }
    }
}

/// One thing left out of an endpoint: why, the point, and the check that did
/// not run in full there. No check: the point's (or the endpoint's) own probes.
#[derive(Debug)]
struct LeftOut {
    why: Why,
    point: Option<PointId>,
    check: Option<String>,
    /// Requests that were challenged in it, or got no answer.
    requests: u64,
    /// It was not sent: the job had stopped work on the host.
    stopped: bool,
}

/// What was left out of the scan for one reason: a row of `not_tested`.
struct Untestable {
    why: Why,
    requests: u64,
    stopped: bool,
    /// Endpoints of which nothing could be judged.
    whole: u64,
    /// Other endpoints, and their points.
    endpoints: u64,
    points: u64,
    /// Check runs, and their checks.
    runs: u64,
    checks: BTreeSet<String>,
}

impl Untestable {
    /// The row, of a scan that sent `sent` requests.
    fn row(&self, sent: u64) -> ScanNotTested {
        let requests = self.requests;
        let stopped = if self.stopped {
            ", and teapot stopped work on the host"
        } else {
            ""
        };
        let reason = match &self.why {
            Why::Backend(why) => why.to_string(),
            Why::Blocked(Blocked::Challenge { vendor, .. }) => {
                format!("{vendor} challenged {requests} of {sent} requests{stopped}")
            }
            Why::Blocked(Blocked::EgressBlocked) => {
                format!(
                    "the sandbox, started narrower than the pass, stopped the connection{stopped}"
                )
            }
            Why::NoAnswer => format!("{requests} of {sent} requests got no whole answer"),
            Why::Refused(reason) => format!("requests were refused ({reason})"),
        };
        ScanNotTested {
            code: self.why.code().to_owned(),
            reason,
            endpoints_untested: self.whole,
            endpoints: self.endpoints,
            points: self.points,
            runs: self.runs,
            checks: self.checks.iter().take(LISTED).cloned().collect(),
            checks_omitted: self.checks.len().saturating_sub(LISTED) as u64,
        }
    }
}

/// Adds what one endpoint noted to the scan's rows. `whole`: why nothing of it
/// could be judged, if so.
fn add_left_out(rows: &mut Vec<Untestable>, notes: Vec<LeftOut>, whole: Option<&Why>) {
    type Seen = (BTreeSet<PointId>, BTreeSet<(Option<PointId>, String)>);
    let mut seen: BTreeMap<usize, Seen> = BTreeMap::new();
    for note in notes {
        let at = rows.iter().position(|row| row.why.same(&note.why));
        let at = at.unwrap_or_else(|| {
            rows.push(Untestable {
                why: note.why.clone(),
                requests: 0,
                stopped: false,
                whole: 0,
                endpoints: 0,
                points: 0,
                runs: 0,
                checks: BTreeSet::new(),
            });
            rows.len() - 1
        });
        let row = &mut rows[at];
        if let (Why::Backend(all), Why::Backend(why)) = (&mut row.why, &note.why) {
            all.join(why);
        }
        row.requests += note.requests;
        row.stopped |= note.stopped;
        let (points, runs) = seen.entry(at).or_default();
        points.extend(note.point.clone());
        if let Some(check) = note.check {
            row.checks.insert(check.clone());
            runs.insert((note.point, check));
        }
    }
    for (at, (points, runs)) in seen {
        let row = &mut rows[at];
        row.runs += runs.len() as u64;
        if whole.is_some_and(|why| why.same(&row.why)) {
            row.whole += 1;
        } else {
            row.endpoints += 1;
            row.points += points.len() as u64;
        }
    }
}

/// Why the endpoint's own request brought nothing its checks can judge by.
/// `None` when it did, when the job ended, or when the target is down (that is
/// said elsewhere). `stop`: who stopped the job's work on the host.
pub(crate) fn nothing_to_judge(probes: &EndpointProbes, stop: Option<Blocked>) -> Option<Why> {
    if let Some(base) = &probes.base {
        let all = !probes.probes.is_empty() && probes.probes.iter().all(|p| p.blocked);
        let first = probes.probes.first().filter(|_| all);
        let by = base.blocked.clone();
        return by.or_else(|| first?.by.clone()).map(Why::Blocked);
    }
    why_stopped(probes.interrupted.as_ref()?, stop).ok()
}

/// Why a request of the probe stage brought nothing to judge by. `Err` when that
/// is said elsewhere, with the word of the work not run for it: the job is over,
/// or the target is down.
fn why_stopped(met: &probe::Interrupted, stop: Option<Blocked>) -> Result<Why, &'static str> {
    use probe::Interrupted as Met;
    Ok(match met {
        Met::Refused {
            backend: Some(why), ..
        } => Why::Backend(why.as_ref().clone()),
        Met::Refused {
            reason,
            backend: None,
        } if reason == EGRESS_BLOCKED => Why::Blocked(Blocked::EgressBlocked),
        Met::Refused {
            reason,
            backend: None,
        } => Why::Refused(reason.clone()),
        Met::HostBlocked => Why::host_stopped(stop),
        Met::Unknown => Why::NoAnswer,
        Met::Paused => Why::Refused("session-paused".to_owned()),
        Met::TargetUnreachable { .. } => return Err(SKIP_UNREACHABLE),
        Met::Ended { .. } => return Err(SKIP_ENDED),
    })
}

/// Why the probes of a point stopped early, if they did ([`why_stopped`]).
///
/// One end is the point's own: a probe that left the scope. The endpoint is in
/// it, and only the value the probe wrote is not.
fn cut_at(probe: &probe::Probe, stop: Option<&Blocked>) -> Option<Result<Why, &'static str>> {
    if let Some(by) = &probe.by {
        return Some(Ok(Why::Blocked(by.clone())));
    }
    let met = probe.interrupted.as_ref()?;
    if matches!(met, probe::Interrupted::Refused { reason, .. } if reason == OutOfScope::CODE) {
        return Some(Err(SKIP_OUT_OF_SCOPE));
    }
    Some(why_stopped(met, stop.cloned()))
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

/// bn-1899: the point of `target` (the checks' target, `macro_target`)
/// that is the planned point `id` of `planned`. Without a macro the two
/// are one request; with one, `crate::scan::fresh::same_point` decides,
/// and `Err` means the latest build has no such field.
fn run_point(
    planned: &ActiveTarget,
    target: &ActiveTarget,
    id: Option<&PointId>,
) -> Result<Option<Point>, ()> {
    let Some(id) = id else {
        return Ok(None);
    };
    let Some(link) = &planned.macro_link else {
        return Ok(target.points.iter().find(|p| &p.id == id).cloned());
    };
    let Some(point) = planned.points.iter().find(|p| &p.id == id) else {
        return Ok(None);
    };
    link.same_point(planned.side(), point, target.side())
        .map(|p| Some(p.clone()))
        .map_err(|_| ())
}

/// The scan's baseline of an endpoint, as a check's `ctx:baseline` gives it.
fn given_baseline(probes: &EndpointProbes) -> Option<GivenBaseline> {
    probes.base.as_ref().map(|b| GivenBaseline {
        baseline: Arc::new(b.baseline().clone()),
        flows: b.flows.iter().copied().map(FlowId).collect(),
        blocked: b.blocked.is_some(),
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
    f.doubtful.clear();
    f.by_severity = teapot_api::commands::findings::SeverityCounts::default();
    for row in &rows {
        if row.first_job == Some(job) {
            f.new += 1;
        }
        if f.ids.len() < LISTED {
            f.ids.push(row.id);
        }
        if row.doubt.is_some() && f.doubtful.len() < LISTED {
            f.doubtful.push(row.id);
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

// ---- Overlapped endpoints (bn-1b46) -------------------------------------------------

/// bn-1b46: how many endpoints a scan runs at once.
///
/// The job's per-host concurrency (`[jobs] concurrency`, the job's lane),
/// clamped to the Lua check state's queue
/// ([`teapot_lua::limits::Limits::check_queue`]: a run in flight holds one
/// queue slot, so the queue never refuses one of ours with
/// [`JobError::Unavailable`]) and to the endpoints there are. One at least.
fn pipeline_width(job: &JobRef, engine: &EngineCtx, endpoints: usize) -> usize {
    width_of(
        job.lane().concurrency,
        engine.lua.limits().check_queue,
        endpoints,
    )
}

/// [`pipeline_width`] from the numbers, so a test holds the clamp: the
/// job's concurrency, the Lua check queue, the endpoints.
const fn width_of(concurrency: u32, check_queue: usize, endpoints: usize) -> usize {
    let lane = if concurrency < 1 {
        1
    } else {
        concurrency as usize
    };
    let queue = if check_queue == 0 { 1 } else { check_queue };
    let most = if lane < queue { lane } else { queue };
    let most = if most < endpoints { most } else { endpoints };
    if most < 1 { 1 } else { most }
}

/// How far one endpoint's pipeline got (bn-1b46).
///
/// The pipeline writes here as it goes; the driver reads it when the
/// endpoint's turn comes in plan order. A pipeline cancelled with the job's
/// region (a stop) is dropped mid-future, so anything kept only in its local
/// variables would be lost: what it did is already here and is applied.
#[derive(Debug, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is one verdict the report has a field for"
)]
struct Slot {
    /// The probe stage's counts, once the stage returned.
    counts: StageCounts,
    /// Rows for `endpoint_tests`, in the order the runs ended.
    tests: Vec<RunTest>,
    /// bn-3ba1 (review th-38zkag): a row for each work item the scan
    /// decided not to run, with the decision (`skipped`: `check-method`, or
    /// `silent` when the probe stage ran to its end and saw no reaction).
    /// A recorded outcome, never an evaluation: the baselines reader leaves
    /// them out. A skip that decided nothing (blocked, ended, ...) has none.
    decided: Vec<EndpointTest>,
    /// Work items settled: run, or skipped with a reason.
    settled: u64,
    /// Items run.
    ran: u64,
    /// Every finding id a run reported here, in the order `ctx:report`
    /// persisted it (bn-1b46: `ActiveRun::on_finding`), so the ids the
    /// report lists are in plan order and a finding a cut run persisted is
    /// still counted.
    reported: Vec<i64>,
    /// Finding writer calls that are queued or claimed. A slot is never
    /// applied while this is non-zero.
    pending_writes: usize,
    /// The scheduler waiting for `pending_writes == 0`.
    writes_waker: Option<Waker>,
    /// The current run's lifecycle, used only to expose the deterministic
    /// claimed-writer barrier to integration tests.
    write_lifecycle: Option<OnFinding>,
    /// The run in flight, once it starts; `Some` at apply time means the job
    /// stopped and cut it before it returned (bn-1b46), so it gets its
    /// `endpoint_tests` row all the same.
    inflight: Option<Inflight>,
    /// The runs' parent flow (bn-3w0b: a macro step's base flow).
    parent: Option<u64>,
    /// Each run that ended on an uncaught error or a refusal (bn-2evr):
    /// its check id and the reason word, in the order the runs ended. The
    /// driver names them in plan order with bn-14rc's
    /// `record_check_error`, which takes exactly this pair.
    errors: Vec<(String, String)>,
    /// What was skipped and why, in the order the skips happened.
    skipped: Vec<(String, u64)>,
    /// The job ended inside this pipeline.
    over: bool,
    /// Why nothing of the endpoint could be judged, if so.
    whole: Option<Why>,
    /// bn-34b72: a request with no payload of the scan's was challenged.
    plain_challenged: bool,
    /// bn-3m6r: the endpoint's target stopped answering connects.
    unreachable: bool,
    /// bn-2dm1e: what was left out of it.
    left_out: Vec<LeftOut>,
    /// The job stopped work on the endpoint's host.
    host_blocked: bool,
    /// bn-3w0b: the row's flow, when the runs' parent is a macro step's.
    flow: Option<u64>,
    /// No target stands for the endpoint's flow: it is not run.
    not_run: bool,
    /// The pipeline reached its end (not cancelled).
    finished: bool,
    /// bn-3bhm: read-back pages the runs sent, pages they left unread, and
    /// runs that left any unread.
    readback: (u64, u64, u64),
}

/// The active check run in flight in a pipeline (bn-1b46): enough to write
/// its `endpoint_tests` row if a stop cuts it.
#[derive(Debug)]
struct Inflight {
    /// The registered check id.
    check: String,
    /// The point under test (`None`: the endpoint as a whole).
    point: Option<String>,
    /// Findings `ctx:report` persisted for this run so far.
    findings: Arc<AtomicU64>,
}

/// One completed run's row, with its writer-thread finding count read only
/// after the slot's lifecycle barrier.
#[derive(Debug)]
struct RunTest {
    row: EndpointTest,
    findings: Arc<AtomicU64>,
}

impl Slot {
    /// Counts `by` skips for `reason`, in the order the skips happened (the
    /// serial runner's `bump`).
    fn skip(&mut self, reason: &str, by: u64) {
        if by == 0 {
            return;
        }
        if let Some(row) = self.skipped.iter_mut().find(|(r, _)| r == reason) {
            row.1 += by;
        } else {
            self.skipped.push((reason.to_owned(), by));
        }
    }
}

/// bn-1b46: how long a scan waits for room in the Lua check state's queue
/// before running a check again, and how many times.
///
/// The pipeline width is clamped to `Limits::check_queue`, but the queue is
/// the engine's: a passive runner or another job can hold its slots, and a
/// run submitted then is refused (`JobError::Unavailable`). The scan waits
/// for room rather than losing the check; after these tries the refusal is
/// reported as a check error (`unavailable`), never silently dropped.
const QUEUE_ROOM_WAIT: std::time::Duration = std::time::Duration::from_millis(50);
/// See [`QUEUE_ROOM_WAIT`].
const QUEUE_ROOM_TRIES: u32 = 20;

fn queue_retry_decision(
    outcome: ActiveOutcome,
    tries: u32,
    over: impl FnOnce() -> bool,
) -> ControlFlow<ActiveOutcome> {
    // The watchdog can return Unavailable after accepting a run.
    // Only a submission refusal proves that the run had no side effects.
    if outcome.submission_refused
        && matches!(outcome.result, Err(JobError::Unavailable(_)))
        && tries < QUEUE_ROOM_TRIES
        && !over()
    {
        ControlFlow::Continue(())
    } else {
        ControlFlow::Break(outcome)
    }
}

/// One item settled as skipped in a pipeline's slot.
fn skip(slot: &Mutex<Slot>, reason: &str, by: u64) {
    let mut s = locked(slot);
    s.skip(reason, by);
    s.settled += by;
}

/// A built-in run refused before it sent anything: discard the run marker
/// and count only its documented skip. Keeping `inflight` would make
/// [`Scheduler::apply`] invent a cancelled run and a `cut` test row.
fn skip_unstarted(slot: &Mutex<Slot>, reason: &str) {
    let mut s = locked(slot);
    debug_assert_eq!(s.pending_writes, 0, "an unstarted run queued no finding");
    s.inflight = None;
    s.write_lifecycle = None;
    s.skip(reason, 1);
    s.settled += 1;
}

/// One endpoint's work as a task of the scan job (bn-1b46): its probe stage,
/// then each of its work items in the plan's order, exactly as the serial
/// runner did one endpoint at a time.
struct Pipeline {
    engine: Arc<EngineCtx>,
    job: JobRef,
    endpoint: PlannedEndpoint,
    items: Vec<Item>,
    target: Option<Arc<ActiveTarget>>,
    checks: Arc<BTreeMap<String, ScanCheck>>,
    session: Option<SessionRef>,
    /// `--sessions` names, for the built-in authorization check.
    named: Vec<String>,
    /// Their identities, derived once per scan (review cr-uxh733), then
    /// kept in step with each session (review cr-2htawl).
    identities: crate::checks::authz::ScanIdentities,
    profile: Profile,
    /// The scan's one token seed and one token-number sequence (bn-1b46):
    /// this endpoint's set has its own table and draws from the scan's
    /// numbers, so no token is issued twice in the scan.
    seed: u64,
    ordinals: Ordinals,
    slot: Arc<Mutex<Slot>>,
    /// bn-3bhm: the scan's read-back pages and cap.
    readback: Option<Arc<super::readback::ReadbackSet>>,
}

impl Pipeline {
    /// Whether the job is over for this pipeline: a stop, a budget, the
    /// pass's end, or (bn-3w0b) a failed earlier macro step.
    fn over(job: &JobRef, target: &ActiveTarget) -> bool {
        job.ending().is_some()
            || target
                .macro_link
                .as_ref()
                .is_some_and(|l| l.failure().is_some())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the serial runner's endpoint body, one pipeline at a time, with the slot writes"
    )]
    async fn run(self, cx: Cx) {
        let Self {
            engine,
            job,
            endpoint,
            items,
            target,
            checks,
            session,
            named,
            identities,
            profile,
            seed,
            ordinals,
            slot,
            readback,
        } = self;
        let Some(target) = target else {
            // The plan names a flow no target stands for: nothing to send.
            let all = u64::try_from(items.len()).unwrap_or(u64::MAX);
            {
                let mut s = locked(&slot);
                s.not_run = true;
                s.finished = true;
                s.skip(SKIP_ENDED, all);
                s.settled = all;
            }
            return;
        };
        if items.is_empty() {
            locked(&slot).finished = true;
            return;
        }
        let env = Env {
            sender: &engine.sessions,
            matcher: engine.challenges.matcher(),
            session: session.clone(),
        };
        let listed = format!("{} {}", endpoint.method, endpoint.template);
        let wanted: Vec<&Point> = endpoint
            .points
            .iter()
            .filter_map(|pp| target.points.iter().find(|tp| tp.id == pp.id))
            .collect();
        // bn-1b46: this endpoint's tokens: the scan's seed and the scan's
        // token numbers, its own table (module docs; `Ordinals`).
        let mut markers = Markers::sharing(seed, Weave::Alone, ordinals);
        let mut probe_target = probe_endpoint(&target, &listed);
        probe_target.fresh = target.macro_link.as_deref().map(|link| probe::Fresh {
            link,
            engine: &engine,
        });
        let probes = probe::run(
            &cx,
            &env,
            &job,
            &probe_target,
            &wanted,
            BASELINE_REQUESTS,
            &mut markers,
        )
        .await;
        let gated_points: BTreeSet<PointId> = items
            .iter()
            .filter(|w| w.gated)
            .filter_map(|w| w.point.clone())
            .collect();
        let mut counts = StageCounts::default();
        counts.add_endpoint(&probes, |id| gated_points.contains(id));
        let stage_over = probes
            .interrupted
            .as_ref()
            .is_some_and(probe::Interrupted::ends_stage);
        // bn-3m6r: a target that does not answer a connect is not a blocked
        // one: see `target_lost`.
        let never_connected = target_lost(&probes);
        // bn-wgw2: the baseline itself went to another endpoint than the
        // planned one (`MacroLink::target`): nothing was sent, and nothing
        // here is a challenge.
        let drifted = probes.base.is_none()
            && matches!(
                &probes.interrupted,
                Some(probe::Interrupted::Refused { reason, .. })
                    if reason == crate::scan::fresh::ENDPOINT_CHANGED
            );
        let unreachable = !stage_over
            && (never_connected
                || job
                    .unreachable_target(&endpoint.host, endpoint.port)
                    .is_some());
        let stop = job.stopped_host(&endpoint.host).map(|stop| stop.blocked);
        let whole = nothing_to_judge(&probes, stop.clone()).filter(|_| !stage_over && !unreachable);
        let mut left_out: Vec<LeftOut> = Vec::new();
        let mut note = |why: Why, point: Option<PointId>, answered: bool, stopped: bool| {
            left_out.push(LeftOut {
                requests: u64::from(answered || why == Why::NoAnswer),
                why,
                point,
                check: None,
                stopped,
            });
        };
        let host_stopped =
            |met: Option<&probe::Interrupted>| met == Some(&probe::Interrupted::HostBlocked);
        if let Some(why) = &whole {
            note(
                why.clone(),
                None,
                probes.base.as_ref().is_some_and(|b| b.blocked.is_some()),
                host_stopped(probes.interrupted.as_ref()),
            );
        }
        if !stage_over && !unreachable && probes.base.as_ref().is_some_and(|b| b.blocked.is_none())
        {
            for p in &probes.probes {
                if let Some(Ok(why)) = cut_at(p, stop.as_ref()) {
                    let stopped = host_stopped(p.interrupted.as_ref());
                    note(why, Some(p.point.clone()), p.by.is_some(), stopped);
                }
            }
        }
        {
            let mut s = locked(&slot);
            s.counts = counts;
            s.over = stage_over;
            s.unreachable = unreachable;
            s.left_out = left_out;
            s.plain_challenged = probes.base.as_ref().is_some_and(|b| b.blocked.is_some());
            // The backend sent some of it first: tested in part (bn-2dm1e).
            s.whole = whole
                .clone()
                .filter(|why| !matches!(why, Why::Backend(_)) || probes.sent == 0);
        }
        // bn-3w0b: the checks start from the step as last built, its base
        // flow the first baseline sample (`ctx.flow`, each send's parent).
        let planned = Arc::clone(&target);
        let target = &macro_target(&target);
        {
            let mut s = locked(&slot);
            s.parent = target.parent.map(|f| f.0);
            if target.macro_link.is_some()
                && let Some(base) = target.parent
            {
                s.flow = Some(base.0);
            }
        }
        let baseline = given_baseline(&probes);
        for item in &items {
            if Self::over(&job, target) {
                locked(&slot).over = true;
                break;
            }
            let Some(check) = checks.get(&item.check) else {
                skip(&slot, SKIP_ENDED, 1);
                continue;
            };
            if locked(&slot).unreachable
                || job
                    .unreachable_target(&endpoint.host, endpoint.port)
                    .is_some()
            {
                locked(&slot).unreachable = true;
                skip(&slot, SKIP_UNREACHABLE, 1);
                continue;
            }
            let leave_out = |why: Why, requests: u64, stopped: bool| {
                locked(&slot).left_out.push(LeftOut {
                    why,
                    point: item.point.clone(),
                    check: Some(item.check.clone()),
                    requests,
                    stopped,
                });
            };
            if job.host_stopped(&endpoint.host) {
                locked(&slot).host_blocked = true;
                if let Some(stop) = job.stopped_host(&endpoint.host) {
                    leave_out(Why::Blocked(stop.blocked), 0, true);
                }
                skip(&slot, SKIP_BLOCKED, 1);
                continue;
            }
            if drifted {
                skip(&slot, SKIP_ENDPOINT_CHANGED, 1);
                if let Some(why) = whole.clone() {
                    leave_out(why, 0, false);
                }
                continue;
            }
            let point_probe = item.point.as_ref().and_then(|id| probes.probe(id));
            let cut_here = point_probe.and_then(|p| cut_at(p, stop.as_ref()));
            // Nothing to judge by, or a challenge at the point.
            let lost = whole.clone().or_else(|| match &cut_here {
                Some(Ok(why @ Why::Blocked(_))) => Some(why.clone()),
                _ => None,
            });
            if let Some(why) = lost {
                skip(&slot, why.skipped(), 1);
                leave_out(why, 0, false);
                continue;
            }
            // bn-3ba1: the two skips that are a decision about this item
            // leave a row saying so.
            let decided = |reason: &str| EndpointTest {
                shape_key: endpoint.shape.as_str().to_owned(),
                point_id: item.point.as_ref().map(|id| id.as_str().to_owned()),
                kind: TestKind::Scanned,
                job: Some(job.id().0),
                flow: target.parent,
                detail: json!({"check": item.check, "skipped": reason}),
                at: engine.clock.now_utc(),
            };
            if !takes_method(&check.reg, &endpoint.method) {
                skip(&slot, SKIP_CHECK_METHOD, 1);
                locked(&slot).decided.push(decided(SKIP_CHECK_METHOD));
                continue;
            }
            if !payloads_go(item.gated, point_probe) {
                match cut_here {
                    Some(Ok(why)) => {
                        skip(&slot, why.skipped(), 1);
                        leave_out(why, 0, false);
                    }
                    Some(Err(word)) => skip(&slot, word, 1),
                    None if point_probe.is_some() => {
                        skip(&slot, SKIP_SILENT, 1);
                        locked(&slot).decided.push(decided(SKIP_SILENT));
                    }
                    // The stage never reached the point.
                    None => skip(&slot, SKIP_ENDED, 1),
                }
                continue;
            }
            // bn-1899: the run's point is the planned one, proved in the
            // step's latest build.
            let Ok(point) = run_point(&planned, target, item.point.as_ref()) else {
                skip(&slot, SKIP_POINT_CHANGED, 1);
                continue;
            };
            let run_findings = Arc::new(AtomicU64::new(0));
            {
                let mut s = locked(&slot);
                s.inflight = Some(Inflight {
                    check: item.check.clone(),
                    point: item.point.as_ref().map(|id| id.as_str().to_owned()),
                    findings: Arc::clone(&run_findings),
                });
            }
            let sink: OnFinding = {
                let started_slot = Arc::clone(&slot);
                let committed_slot = Arc::clone(&slot);
                let settled_slot = Arc::clone(&slot);
                let committed_findings = Arc::clone(&run_findings);
                crate::findings::FindingLifecycle::new(
                    Arc::new(move || {
                        locked(&started_slot).pending_writes += 1;
                    }),
                    Arc::new(move |id: i64| {
                        committed_findings.fetch_add(1, Ordering::Relaxed);
                        locked(&committed_slot).reported.push(id);
                    }),
                    Arc::new(move || {
                        let wake = {
                            let mut s = locked(&settled_slot);
                            s.pending_writes = s
                                .pending_writes
                                .checked_sub(1)
                                .expect("a started finding write settles once");
                            (s.pending_writes == 0)
                                .then(|| s.writes_waker.take())
                                .flatten()
                        };
                        if let Some(waker) = wake {
                            waker.wake();
                        }
                    }),
                )
            };
            locked(&slot).write_lifecycle = Some(sink.clone());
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
                on_finding: Some(sink),
                readback: readback.clone(),
            };
            // bn-3twn: a built-in check runs in Rust (`checks::authz`), not
            // as a script.
            let builtin = crate::checks::authz::is_builtin(check);
            let outcome = if builtin {
                match Box::pin(crate::checks::authz::run(
                    &cx,
                    &engine,
                    &run,
                    &named,
                    &identities,
                ))
                .await
                {
                    Ok(outcome) => outcome,
                    Err(reason) => {
                        // `authz::run` documents these as pre-send skips,
                        // not runs. Remove the marker installed for the
                        // cancellation-safe path before moving on.
                        skip_unstarted(&slot, reason);
                        continue;
                    }
                }
            } else {
                // bn-1b46: the check queue is the engine's, so another job's
                // runs can fill it; wait for room instead of losing the
                // check (`QUEUE_ROOM_WAIT`).
                let mut tries = 0;
                loop {
                    let outcome = Box::pin(run_active(&cx, &engine, run.clone())).await;
                    tries += 1;
                    if let ControlFlow::Break(outcome) =
                        queue_retry_decision(outcome, tries, || Self::over(&job, target))
                    {
                        break outcome;
                    }
                    asupersync::time::sleep(cx.now(), QUEUE_ROOM_WAIT).await;
                }
            };
            // bn-2dm1e, bn-34b72, bn-3hyqs: the check went on without an answer it
            // asked for, or says that it lacked what the cut probe would have
            // shown.
            for loss in &outcome.lost {
                leave_out(loss.why.clone(), loss.requests, loss.stopped);
                locked(&slot).plain_challenged |= loss.plain && matches!(loss.why, Why::Blocked(_));
            }
            let lacked = matches!(&outcome.result, Ok(v) if v["left_out"] == json!(true));
            if let Some(Ok(why)) = cut_here.filter(|_| lacked) {
                leave_out(why, 0, false);
            }
            let ended = outcome.ended.is_some();
            // bn-3m6r: a send of the run was skipped because the target is
            // down: the endpoint is untested, and this item with it, unless
            // the run had reported findings already.
            // The failure that reaches the limit may be the run's own last
            // send: no later admission is skipped, so ask the job (sticky).
            let down =
                outcome.target_down || job.ever_unreachable_target(&endpoint.host, endpoint.port);
            if down && !ended && outcome.findings.is_empty() {
                let mut s = locked(&slot);
                s.inflight = None;
                s.write_lifecycle = None;
                s.unreachable = true;
                s.skip(SKIP_UNREACHABLE, 1);
                s.settled += 1;
                drop(s);
                continue;
            }
            if down {
                locked(&slot).unreachable = true;
            }
            // bn-2evr: a run that ends on an uncaught error, a refusal
            // (`not-in-check`) included, is a check error. The job's own end
            // (`ended`, a stop of the engine's) is not.
            let error = if ended {
                None
            } else {
                check_error_word(&outcome.result)
            };
            if let Some(word) = &error {
                // bn-1b46: the pair is applied in plan order by the driver
                // (`record_check_error`, bn-14rc); this pipeline cannot
                // touch the report.
                tracing::warn!(check = %item.check, reason = %word, "an active check's run ended on an error");
            }
            if ended || Self::over(&job, target) {
                // The job cut this run. Keep `inflight` for Scheduler::apply
                // to make the cut row after every finding write settles;
                // a cooperatively returned cancellation is the same cut as
                // a future the region dropped before it returned.
                locked(&slot).over = true;
                break;
            }
            let mut detail = json!({
                "check": item.check,
                "sent": outcome.sent,
                "refused": outcome.refused,
                // Filled from the retained writer count after every
                // queued or claimed finding call settles.
                "findings": 0,
                "error": error,
            });
            // bn-34b72: it ran, and did not see all it needed: not a clean
            // evaluation, so a baseline does not call its finding gone.
            if lacked || !outcome.lost.is_empty() {
                detail["partial"] = json!(true);
            }
            // bn-3bhm: what a second-order check read back, and left unread
            // (`unread` above 0: not a clean evaluation).
            // bn-283t: a blind check's label, why it has none, and the sends
            // that carried it (a refusal or an unrecorded send is counted in
            // `refused` above: not a clean evaluation).
            if let Some(oob) = &outcome.oob {
                // bn-76hd: its path-fetch control, and why it was not sent.
                detail["oob"] = json!({
                    "label": oob.label,
                    "control": oob.labels.as_ref().map(|l| l.control.label.clone()),
                    "control_sent": oob.control_sent,
                    "control_refused": oob.control_refused,
                    "refused": oob.refused,
                    "sends": oob.sends,
                    "unrecorded": oob.unrecorded,
                });
            }
            if check.reg.stored {
                detail["readback"] = json!(outcome.readbacks);
                detail["unread"] = json!(outcome.unread);
                if !outcome.unread_reasons.is_empty() {
                    detail["unread_reasons"] = json!(outcome.unread_reasons);
                }
            }
            let test = EndpointTest {
                shape_key: endpoint.shape.as_str().to_owned(),
                point_id: item.point.as_ref().map(|id| id.as_str().to_owned()),
                kind: TestKind::Scanned,
                job: Some(job.id().0),
                flow: target.parent,
                detail,
                at: engine.clock.now_utc(),
            };
            let mut s = locked(&slot);
            if check.reg.stored {
                s.readback.0 += u64::from(outcome.readbacks);
                s.readback.1 += u64::from(outcome.unread);
                s.readback.2 += u64::from(outcome.unread > 0);
            }
            s.inflight = None;
            s.settled += 1;
            s.ran += 1;
            // bn-1b46: the run's findings were counted by its sink when the
            // writer committed them (script or built-in, `record_with`);
            // `outcome.findings` is the same ids, not a second count.
            if let Some(word) = error {
                s.errors.push((item.check.clone(), word));
            }
            s.tests.push(RunTest {
                row: test,
                findings: run_findings,
            });
        }
        if job.host_stopped(&endpoint.host) {
            locked(&slot).host_blocked = true;
        }
        if Self::over(&job, target) {
            locked(&slot).over = true;
        }
        locked(&slot).finished = true;
    }
}

/// The bounded endpoint scheduler (bn-1b46).
struct Scheduler<'a> {
    cx: &'a Cx,
    engine: &'a Arc<EngineCtx>,
    job: &'a JobRef,
    plan: &'a ScanPlan,
    /// Each endpoint's work items, in plan order.
    work: Vec<Vec<Item>>,
    checks: Arc<BTreeMap<String, ScanCheck>>,
    targets: &'a BTreeMap<u64, Arc<ActiveTarget>>,
    session: Option<SessionRef>,
    /// `--sessions` names, for the built-in authorization check.
    named: Vec<String>,
    /// Their identities, derived once per scan (review cr-uxh733), then
    /// kept in step with each session (review cr-2htawl).
    identities: crate::checks::authz::ScanIdentities,
    /// The job's one marker seed and one token-number sequence
    /// ([`Ordinals`]): each endpoint's set draws from it, so no token is
    /// issued twice in the scan.
    seed: u64,
    ordinals: Ordinals,
    /// Pipelines at once: [`pipeline_width`].
    width: usize,
    /// One slot per planned endpoint, in plan order.
    slots: Vec<Arc<Mutex<Slot>>>,
    /// The pipelines running now, by endpoint index.
    running: BTreeMap<usize, TaskHandle<()>>,
    /// bn-3bhm: the scan's read-back pages and cap.
    readback: Option<Arc<super::readback::ReadbackSet>>,
}

impl Scheduler<'_> {
    /// Runs every endpoint `width` at a time, in plan order, and applies each
    /// endpoint's slot when its turn comes: report order, the endpoint rows,
    /// `endpoint_tests` and the findings equal the serial run (module docs,
    /// "Overlapped endpoints").
    async fn run(&mut self, p: &mut Progress, reported: &mut u64, ids: &mut Vec<i64>, live: &Live) {
        let endpoints = self.plan.endpoints.len();
        let mut next_start = 0;
        let mut next_apply = 0;
        while next_apply < endpoints {
            // Start in plan order: at most `width` running and at most
            // `width` ahead of the slot to apply, so the buffer is bounded
            // and the accounting stays in plan order.
            while self.running.len() < self.width
                && next_start < endpoints
                && next_start < next_apply + self.width
                && !p.stopped(self.job)
            {
                let i = next_start;
                next_start += 1;
                self.starting(p, live, i);
                if let Some(pipeline) = self.spawn(i) {
                    // The job's region is closed (it is ending): run it here.
                    // Every send is refused at once anyway.
                    // Check Send here so the outer scan task doesn't have to
                    // prove it through the scheduler and the full probe stack.
                    let fallback: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
                        Box::pin(pipeline.run(self.cx.clone()));
                    fallback.await;
                }
            }
            if next_apply >= next_start {
                // Never started: the job ended first. Its work is not run.
                self.never_started(p, next_apply);
                next_apply += 1;
                continue;
            }
            if let Some(mut handle) = self.running.remove(&next_apply) {
                // A stop cancels the job's region, and the pipeline with it:
                // what it put in its slot is applied below all the same.
                let _ = handle.join(self.cx).await;
            }
            // `writer_wait` may return on cancellation while an already
            // dequeued writer call still owns its commit callback. Queue
            // withdrawal or that claimed call's commit/abort must settle
            // before this slot is snapshotted.
            self.writes_settled(next_apply).await;
            self.apply(p, reported, ids, live, next_apply).await;
            next_apply += 1;
        }
    }

    /// Wait without observing the cancelled scan Cx. The store bounds queue
    /// admission and writer stalls; once claimed, an atomic finding write
    /// must reach commit or abort before the scan can publish its result.
    async fn writes_settled(&self, i: usize) {
        let slot = Arc::clone(&self.slots[i]);
        std::future::poll_fn(move |cx| {
            let mut s = locked(&slot);
            if s.pending_writes == 0 {
                drop(s);
                Poll::Ready(())
            } else {
                s.writes_waker = Some(cx.waker().clone());
                let lifecycle = s.write_lifecycle.clone();
                drop(s);
                if let Some(lifecycle) = lifecycle {
                    lifecycle.barrier_waiting();
                }
                Poll::Pending
            }
        })
        .await;
    }

    /// The endpoint's row is running, and the live report says so.
    fn starting(&self, p: &mut Progress, live: &Live, i: usize) {
        if p.report.stage != "checking" {
            "probing".clone_into(&mut p.report.stage);
        }
        p.set_endpoint(i, "running", 0);
        p.counters(self.job);
        live.set(&p.report);
    }

    /// Spawns endpoint `i`'s pipeline in the job's region; `Some` when the
    /// region is closed and the caller must run it instead.
    fn spawn(&mut self, i: usize) -> Option<Pipeline> {
        let pipeline = self.pipeline(i);
        match self.job.spawn(move |cx| pipeline.run(cx)) {
            Ok(handle) => {
                self.running.insert(i, handle);
                None
            }
            Err(e) => {
                tracing::debug!(
                    error = %e,
                    "a scan pipeline runs on the scan's task, not in the job's region"
                );
                Some(self.pipeline(i))
            }
        }
    }

    /// Endpoint `i`'s pipeline, with what it needs cloned out of the plan.
    fn pipeline(&self, i: usize) -> Pipeline {
        let endpoint = &self.plan.endpoints[i];
        Pipeline {
            engine: Arc::clone(self.engine),
            job: self.job.clone(),
            endpoint: endpoint.clone(),
            items: self.work[i].clone(),
            target: self.targets.get(&endpoint.flow).cloned(),
            checks: Arc::clone(&self.checks),
            session: self.session.clone(),
            named: self.named.clone(),
            identities: Arc::clone(&self.identities),
            profile: self.plan.profile,
            seed: self.seed,
            ordinals: self.ordinals.clone(),
            slot: Arc::clone(&self.slots[i]),
            readback: self.readback.clone(),
        }
    }

    /// Endpoint `i` was never started (the job ended first): its work is not
    /// run, as the serial runner counted it.
    fn never_started(&self, p: &mut Progress, i: usize) {
        p.skip(
            SKIP_ENDED,
            u64::try_from(self.work[i].len()).unwrap_or(u64::MAX),
        );
        p.set_endpoint(i, "not-run", 0);
    }

    /// Applies endpoint `i`'s slot to the report, in plan order: the probe
    /// counts, the skips, the runs, `endpoint_tests`, the row and the live
    /// report.
    #[allow(
        clippy::too_many_lines,
        reason = "one endpoint's slot applied to every place it goes, top to bottom"
    )]
    async fn apply(
        &self,
        p: &mut Progress,
        reported: &mut u64,
        ids: &mut Vec<i64>,
        live: &Live,
        i: usize,
    ) {
        let endpoint = &self.plan.endpoints[i];
        let slot = Arc::clone(&self.slots[i]);
        let (
            counts,
            tests,
            mut settled,
            mut ran,
            reported_ids,
            errors,
            slot_over,
            slot_whole,
            plain_challenged,
            slot_unreachable,
            left_out,
            host_blocked,
            flow,
            parent,
            not_run,
            finished,
            skipped,
            inflight,
            decided,
            readback,
        ) = {
            let mut s = locked(&slot);
            (
                s.counts,
                std::mem::take(&mut s.tests),
                s.settled,
                s.ran,
                std::mem::take(&mut s.reported),
                std::mem::take(&mut s.errors),
                s.over,
                s.whole.take(),
                s.plain_challenged,
                s.unreachable,
                std::mem::take(&mut s.left_out),
                s.host_blocked,
                s.flow,
                s.parent,
                s.not_run,
                s.finished,
                std::mem::take(&mut s.skipped),
                s.inflight.take(),
                std::mem::take(&mut s.decided),
                std::mem::take(&mut s.readback),
            )
        };
        // bn-3bhm: the read-back totals, in plan order.
        if let Some(r) = p.report.readback.as_mut() {
            r.pages += readback.0;
            r.unread += readback.1;
            r.runs_unevaluated += readback.2;
        }
        let mut tests: Vec<EndpointTest> = tests
            .into_iter()
            .map(|mut test| {
                test.row.detail["findings"] = json!(test.findings.load(Ordering::Relaxed));
                test.row
            })
            .chain(decided)
            .collect();
        // bn-1b46: a run the stop cut ran all the same. Its findings were
        // counted as `ctx:report` persisted them, and it gets its
        // `endpoint_tests` row, so a finding is never without its run.
        if let Some(run) = inflight {
            tests.push(EndpointTest {
                shape_key: endpoint.shape.as_str().to_owned(),
                point_id: run.point,
                kind: TestKind::Scanned,
                job: Some(self.job.id().0),
                flow: parent.map(FlowId),
                detail: json!({
                    "check": run.check,
                    "cut": true,
                    "findings": run.findings.load(Ordering::Relaxed),
                }),
                at: self.engine.clock.now_utc(),
            });
            ran += 1;
            settled += 1;
        }
        // A pipeline the job's end cancelled is as much an end as a stop it
        // saw itself: its remaining items are counted as not run.
        let over = slot_over || !finished;
        if over {
            p.over = true;
        }
        p.counts.add_counts(&counts);
        for (reason, by) in &skipped {
            p.skip(reason, *by);
        }
        let unreachable = slot_unreachable && !not_run;
        let items = u64::try_from(self.work[i].len()).unwrap_or(u64::MAX);
        let left_out = if over || not_run || unreachable {
            Vec::new()
        } else {
            left_out
        };
        // bn-34b72: also blocked when the challenge came after the probes and
        // no check ran.
        let none_ran = ran == 0
            && items > 0
            && skipped
                .iter()
                .any(|(why, by)| why == SKIP_BLOCKED && *by == items);
        let whole = slot_whole.filter(|_| !left_out.is_empty()).or_else(|| {
            let met = left_out.iter().find(|n| matches!(n.why, Why::Blocked(_)));
            met.filter(|_| none_ran).map(|n| n.why.clone())
        });
        let partly = |code: &str| whole.is_none() && left_out.iter().any(|n| n.why.code() == code);
        let progress = &mut p.report.progress;
        progress.endpoints_partly_refused += u64::from(partly("backend-refused"));
        progress.endpoints_partly_blocked += u64::from(partly("blocked-endpoints"));
        let host = crate::jobs::lanes::canonical_host(&endpoint.host);
        match &whole {
            Some(Why::Backend(_)) => {
                progress.endpoints_refused += 1;
                p.refused_hosts.insert(host.clone());
            }
            Some(Why::Blocked(_)) => progress.endpoints_blocked += 1,
            Some(Why::NoAnswer | Why::Refused(_)) => progress.endpoints_unanswered += 1,
            None => {}
        }
        if left_out.iter().any(|n| n.why.code() == "blocked-endpoints") {
            *p.challenged.entry(host).or_default() |= plain_challenged;
        }
        let partial = !left_out.is_empty();
        add_left_out(&mut p.untestable, left_out, whole.as_ref());
        if unreachable {
            p.report.progress.endpoints_unreachable += 1;
            let key = crate::jobs::unreachable::target_key(&endpoint.host, endpoint.port);
            let row = p.unreachable.entry(key).or_insert_with(|| Untested {
                host: crate::jobs::lanes::canonical_host(&endpoint.host),
                port: endpoint.port,
                ..Untested::default()
            });
            row.endpoints += 1;
            row.checks += skipped
                .iter()
                .filter(|(reason, _)| reason == SKIP_UNREACHABLE)
                .map(|(_, by)| *by)
                .sum::<u64>();
        }
        p.skip(SKIP_ENDED, items.saturating_sub(settled));
        p.report.progress.work_ran += ran;
        // bn-14rc: each failed run is named (check id and reason), in plan
        // order, so its "first pairs in scan order" is the serial runner's.
        for (check, reason) in &errors {
            record_check_error(&mut p.report, check, reason);
        }
        *reported = reported.saturating_add(u64::try_from(reported_ids.len()).unwrap_or(u64::MAX));
        p.report.findings.reported = *reported;
        // bn-1b46: the report's finding ids in plan order (the store lists
        // them by row id, which is the order the writer committed them).
        for id in reported_ids {
            if ids.len() < LISTED && !ids.contains(&id) {
                ids.push(id);
            }
        }
        if let Some(row) = p.report.endpoints.get_mut(i)
            && let Some(flow) = flow
        {
            row.flow = flow;
        }
        if host_blocked {
            p.blocked_hosts.insert(endpoint.host.clone());
        }
        for chunk in tests.chunks(store_findings::MAX_TESTS_PER_WRITE) {
            if let Err(e) = self
                .engine
                .findings
                .record_tests(self.cx, chunk.to_vec())
                .await
            {
                tracing::warn!(error = %e, job = self.job.id().0, "the scan's endpoint tests were not written");
            }
        }
        if not_run {
            p.set_endpoint(i, "not-run", 0);
        } else {
            let state = match &whole {
                _ if unreachable => "unreachable",
                Some(Why::Blocked(_)) => "blocked",
                Some(Why::Backend(_)) => "refused",
                Some(Why::NoAnswer | Why::Refused(_)) => "unanswered",
                None if over || partial => "partial",
                None => "done",
            };
            if !unreachable && !over {
                p.report.progress.endpoints_done += 1;
            }
            p.set_endpoint(i, state, ran);
        }
        if ran > 0 {
            "checking".clone_into(&mut p.report.stage);
        }
        findings_of(self.engine, self.job.id().0, &mut p.report);
        p.report.findings.ids.clone_from(ids);
        p.counters(self.job);
        live.set(&p.report);
    }
}

/// bn-3gsw1: the scan's identity lane (`crate::oob_identity`): with a
/// probe, each send of the job that carries a label is bracketed, and the
/// report's oob part says `pending` until the end; with a named session
/// that declares none, it says `unchecked` (once). Nothing with no named
/// session.
fn plan_identity(
    engine: &EngineCtx,
    job: &JobRef,
    session: Option<&SessionRef>,
    report: &mut ScanReport,
) {
    use crate::oob_identity::{self as identity, Lane, Plan};
    use teapot_api::commands::scan::ScanOobIdentity;
    let part = match identity::plan(engine, session) {
        Plan::None => return,
        Plan::Unchecked(name) => ScanOobIdentity {
            session: name.to_string(),
            state: identity::UNCHECKED.to_owned(),
            ..ScanOobIdentity::default()
        },
        Plan::Probe(probe) => {
            let session = probe.session.to_string();
            crate::oob_blind::set_lane(job.id().0, Lane::new(probe));
            ScanOobIdentity {
                session,
                state: identity::PENDING.to_owned(),
                ..ScanOobIdentity::default()
            }
        }
    };
    if let Some(oob) = report.oob.as_mut() {
        oob.identity = Some(part);
    }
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
        readback,
        oob_wait,
        oob_window,
    } = scan;
    let mut p = Progress {
        report,
        counts: StageCounts::default(),
        blocked_hosts: BTreeSet::new(),
        refused_hosts: BTreeSet::new(),
        untestable: Vec::new(),
        challenged: BTreeMap::new(),
        unreachable: BTreeMap::new(),
        over: false,
        link: macro_link.clone(),
    };
    // bn-76hd: the labels the blind checks mint carry the scan's window.
    // bn-bpe4: the job's label cache lives as long as this run: the guard
    // drops it however the run ends (returns, its future is dropped, or a
    // panic unwinds).
    let labels = p.report.oob.as_mut().map(|oob| {
        oob.window_secs = oob_window.as_secs();
        crate::oob_blind::begin(job.id().0, oob_window)
    });
    // bn-3gsw1: the identity lane, before the scan's first send, when its
    // blind checks run (`crate::oob_identity`).
    if active
        && labels.is_some()
        && p.report
            .oob
            .as_ref()
            .is_some_and(|o| o.state != "not-configured")
    {
        plan_identity(engine, job, session.as_ref(), &mut p.report);
    }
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
    let mut reported = 0u64;
    // bn-1b46: the reported finding ids in plan order.
    let mut finding_ids: Vec<i64> = Vec::new();
    if active {
        // bn-1b46: the endpoints' pipelines, at most `width` at once, their
        // slots applied in plan order (module docs, "Overlapped endpoints").
        let mut sched = Scheduler {
            cx,
            engine,
            job,
            plan: &plan,
            work,
            checks: Arc::new(checks),
            targets: &targets,
            session: session.clone(),
            named: p.report.settings.sessions.clone(),
            identities: crate::checks::authz::ScanIdentities::default(),
            seed: seed(),
            ordinals: Ordinals::new(),
            width: pipeline_width(job, engine, plan.endpoints.len()),
            slots: plan
                .endpoints
                .iter()
                .map(|_| Arc::new(Mutex::new(Slot::default())))
                .collect(),
            running: BTreeMap::new(),
            readback,
        };
        sched
            .run(&mut p, &mut reported, &mut finding_ids, live)
            .await;
        p.report.findings.reported = reported;
        for (host, _) in p.challenged.iter().filter(|(_, plain)| !**plain) {
            job.only_tests_challenged(host);
        }
        // bn-1u5ys: the sessions whose tokens the shared token reader
        // refused, with its word: a partial identity is said, never clean.
        if let Some(identities) = sched.identities.get() {
            p.report.identity_refused = identities
                .refused()
                .into_iter()
                .map(
                    |(session, refusal)| teapot_api::commands::scan::ScanIdentityRefused {
                        session,
                        reason: refusal.reason().to_owned(),
                    },
                )
                .collect();
        }
    }
    // bn-283t: the blind checks' callbacks, after a bounded wait, judged
    // before the reproductions so their findings are the scan's.
    if let Some(labels) = labels.as_ref().filter(|_| {
        active
            && p.report
                .oob
                .as_ref()
                .is_some_and(|o| o.state != "not-configured")
    }) {
        "collecting".clone_into(&mut p.report.stage);
        live.set(&p.report);
        let mut oob = p.report.oob.take().unwrap_or_default();
        Box::pin(crate::oob_blind::end_stage(
            cx, engine, job, labels, oob_wait, &mut oob,
        ))
        .await;
        p.report.oob = Some(oob);
        live.set(&p.report);
    }
    drop(labels);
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
    if active {
        // bn-1b46: the scan's findings in plan order, then (past the list)
        // the reproductions' and anything else the store has for this job.
        let mut listed = finding_ids;
        for id in std::mem::take(&mut p.report.findings.ids) {
            if listed.len() >= LISTED {
                break;
            }
            if !listed.contains(&id) {
                listed.push(id);
            }
        }
        p.report.findings.ids = listed;
    }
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
/// `instruction-limit`, ...), a refusal its reason (`not-in-check`).
///
/// Unavailability is a check error whether the state refused submission
/// or the watchdog ended an accepted run. A cancel and a stop are the
/// job's or the engine's end, not a check error.
fn check_error_word(result: &teapot_lua::ops::JobResult) -> Option<String> {
    match result {
        Err(JobError::Script(e)) if e.kind != ErrorKind::Stopped => {
            Some(e.kind.as_str().to_owned())
        }
        Err(JobError::Refused(e)) => Some(e.reason.clone()),
        Err(JobError::Unavailable(_)) => Some("unavailable".to_owned()),
        _ => None,
    }
}

/// The end of a report: its state, whether it is complete, and why not.
pub fn conclude(report: &mut ScanReport, state: &str) {
    state.clone_into(&mut report.state);
    let planned = report.plan.endpoints;
    let taken = report.progress.endpoints_done;
    let progress = &report.progress;
    let skipped = |word: &str| {
        let mut rows = progress.work_skipped.iter();
        rows.any(|s| s.reason == word && s.count > 0)
    };
    // The rows say it, and so do the counters and the skipped work: a report
    // stored by an older version has rows with no code (all of them refusals of
    // the backend), or none at all (review th-2aeh2q of cr-39o2bp).
    let lost = |code: &str, skip: &str, counted: u64| {
        let row = |row: &ScanNotTested| {
            row.code == code || (row.code.is_empty() && code == "backend-refused")
        };
        report.not_tested.iter().any(row) || skipped(skip) || counted > 0
    };
    let refused = progress.endpoints_refused + progress.endpoints_partly_refused;
    let blocked = progress.endpoints_blocked + progress.endpoints_partly_blocked;
    let incomplete = match state {
        // bn-3m6r: a target that stopped answering is the first thing to
        // say: "stopped" would blame the operator.
        "completed"
            if !report.unreachable.is_empty()
                || !report.unreachable_targets.is_empty()
                || report.unreachable_overflow =>
        {
            Some("target-unreachable".to_owned())
        }
        // bn-228o, bn-34b72: what was left out shows, however little it is.
        "completed" if lost("backend-refused", SKIP_REFUSED, refused) => {
            Some("backend-refused".to_owned())
        }
        "completed" if lost("blocked-endpoints", SKIP_BLOCKED, blocked) => {
            Some("blocked-endpoints".to_owned())
        }
        "completed"
            if lost(
                "unanswered-endpoints",
                SKIP_UNANSWERED,
                progress.endpoints_unanswered,
            ) =>
        {
            Some("unanswered-endpoints".to_owned())
        }
        // bn-3hyqs: work not run "because the job ended" in a job that did not.
        "completed" if report.settings.active && (taken < planned || skipped(SKIP_ENDED)) => {
            Some("stopped".to_owned())
        }
        // bn-283t: labels were minted and their callbacks not collected.
        "completed"
            if report
                .oob
                .as_ref()
                .is_some_and(|o| o.labels > 0 && !o.polled) =>
        {
            Some(crate::oob_blind::UNPOLLED.to_owned())
        }
        // bn-76hd (review cr-34sc1y): a blind point whose window and
        // storage delay had not passed when the scan collected is not
        // decided, whether or not a callback came: a finding may still
        // come, so a gate on the scan must not pass it. A later poll that
        // decides it does not rewrite this: the stored result keeps its
        // count.
        "completed" if report.oob.as_ref().is_some_and(|o| o.undecided > 0) => {
            Some(crate::oob_blind::PENDING.to_owned())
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
    report.selection.asked = teapot_api::registry::filter_for_record(&report.selection.asked);
    let stored = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    let _ = match failed {
        Some(e) => job.fail(e.reason(), e.message(), stored),
        None => job.finish(stored),
    };
    Live::unregister(id);
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;

    use super::{
        ActiveOutcome, Blocked, EndpointProbes, JobError, LeftOut, PointId, QUEUE_ROOM_TRIES,
        RefusedFor, SKIP_ENDED, SKIP_OUT_OF_SCOPE, SKIP_UNREACHABLE, Why, add_left_out,
        check_error_word, cut_at, nothing_to_judge, queue_retry_decision, target_lost, width_of,
    };
    use crate::upstream::connector::RefusalReason;
    use teapot_core::flow::connection::UpstreamBackend;

    /// bn-34b72: what an endpoint's own request met says why nothing of it was
    /// judged: a challenge, the backend, or no answer. Never one for another.
    #[test]
    fn an_endpoint_with_nothing_to_judge_says_why() {
        use crate::scan::probe::Interrupted;
        let ended = |why: Interrupted| {
            let probes = EndpointProbes {
                flow: 1,
                baseline: None,
                probes: Vec::new(),
                sent: 0,
                interrupted: Some(why),
                base: None,
            };
            nothing_to_judge(&probes, Some(cloudflare("cf")))
        };
        let refused = |reason: &str, backend: Option<RefusedFor>| {
            ended(Interrupted::Refused {
                reason: reason.to_owned(),
                backend: backend.map(Box::new),
            })
        };
        let code = |why: Option<Why>| why.map(|why| why.code());
        assert_eq!(
            code(refused("backend-refused", Some(url("<")))),
            Some("backend-refused")
        );
        assert_eq!(
            code(refused("egress-blocked", None)),
            Some("blocked-endpoints")
        );
        // The endpoint's own request is what the scan was to test.
        for why in [
            refused("out-of-scope", None),
            refused("connect-failed", None),
            ended(Interrupted::Unknown),
            ended(Interrupted::Paused),
        ] {
            assert_eq!(code(why), Some("unanswered-endpoints"));
        }
        assert_eq!(
            code(ended(Interrupted::HostBlocked)),
            Some("blocked-endpoints")
        );
        let over = Interrupted::Ended {
            reason: "budget".to_owned(),
        };
        assert_eq!(ended(over), None);
    }

    /// bn-3hyqs: every way the probe of a point can stop has its word: a loss, or
    /// the word of the work not run where the reason is said elsewhere.
    #[test]
    fn a_point_whose_probe_stopped_says_why() {
        use crate::scan::probe::Interrupted;
        let point = serde_json::json!({
            "point": "p1:query:q", "location": "query", "class": "query", "reflects": [],
            "unescaped": [], "errors": false, "changes": false, "blocked": false, "sent": 1,
            "seen": [], "changed": [], "error_signs": [], "skipped": [], "flows": [],
        });
        let mut probe: crate::scan::probe::Probe = serde_json::from_value(point).expect("a probe");
        assert_eq!(cut_at(&probe, None), None);
        let refused = |reason: &str, backend: Option<RefusedFor>| Interrupted::Refused {
            reason: reason.to_owned(),
            backend: backend.map(Box::new),
        };
        let down = Interrupted::TargetUnreachable {
            host: "app.test".to_owned(),
            port: 80,
        };
        let over = Interrupted::Ended {
            reason: "budget".to_owned(),
        };
        for (met, word) in [
            (
                refused("backend-refused", Some(url("<"))),
                Ok("backend-refused"),
            ),
            (refused("egress-blocked", None), Ok("blocked-endpoints")),
            (refused("connect-failed", None), Ok("unanswered-endpoints")),
            (
                refused("endpoint-changed", None),
                Ok("unanswered-endpoints"),
            ),
            (Interrupted::Unknown, Ok("unanswered-endpoints")),
            (Interrupted::Paused, Ok("unanswered-endpoints")),
            (Interrupted::HostBlocked, Ok("blocked-endpoints")),
            (refused("out-of-scope", None), Err(SKIP_OUT_OF_SCOPE)),
            (down, Err(SKIP_UNREACHABLE)),
            (over, Err(SKIP_ENDED)),
        ] {
            probe.interrupted = Some(met.clone());
            let stop = cloudflare("cf");
            let said = cut_at(&probe, Some(&stop)).map(|said| said.map(|why| why.code()));
            assert_eq!(said, Some(word), "{met:?}");
        }
        // Nobody known stopped the host: still a loss.
        probe.interrupted = Some(Interrupted::HostBlocked);
        let said = cut_at(&probe, None).map(|said| said.map(|why| why.code()));
        assert_eq!(said, Some(Ok("unanswered-endpoints")));
    }

    fn cloudflare(signature: &str) -> Blocked {
        Blocked::Challenge {
            vendor: "cloudflare".to_owned(),
            signature: signature.to_owned(),
        }
    }

    fn url(chars: &str) -> RefusedFor {
        let reason = RefusalReason::url(&chars.chars().collect());
        RefusedFor::of(UpstreamBackend::Impersonate, &reason)
    }

    /// bn-2dm1e, bn-34b72: one row for a reason, whatever the characters or the
    /// signature; each point and each check run once.
    #[test]
    fn what_was_left_out_is_one_row_for_each_reason() {
        let point = |n: u8| -> Option<PointId> {
            serde_json::from_value(serde_json::json!(format!("p1:query:q{n}"))).ok()
        };
        let note =
            |why: &Why, point: Option<PointId>, check: Option<&str>, requests: u64| LeftOut {
                why: why.clone(),
                point,
                check: check.map(str::to_owned),
                requests,
                stopped: false,
            };
        let mut rows = Vec::new();
        let (a, b) = (Why::Backend(url("<>")), Why::Backend(url("\\")));
        let notes = vec![
            note(&a, point(1), None, 0),
            note(&a, point(1), Some("xss.reflected"), 0),
            note(&a, point(1), Some("xss.reflected"), 0),
            note(&b, point(2), Some("traversal.file"), 0),
        ];
        add_left_out(&mut rows, notes, None);
        let whole = Why::Backend(url("`"));
        add_left_out(&mut rows, vec![note(&whole, None, None, 0)], Some(&whole));
        let (c, d) = (Why::Blocked(cloudflare("a")), Why::Blocked(cloudflare("b")));
        let notes = vec![
            note(&c, point(1), Some("sqli.error"), 2),
            note(&d, point(1), Some("sqli.time"), 1),
        ];
        add_left_out(&mut rows, notes, None);
        let said: Vec<String> = rows.iter().map(|row| row.row(1100).describe(241)).collect();
        assert_eq!(
            said,
            [
                "the impersonate backend cannot send `<`, `>`, a backslash or a backquote in a URL, so 1 endpoint(s) were not tested, and 2 point(s) of 1 endpoint(s) were not fully tested (2 of 241 check runs lost or cut short: traversal.file, xss.reflected)",
                "cloudflare challenged 3 of 1100 requests, so 1 point(s) of 1 endpoint(s) were not fully tested (2 of 241 check runs lost or cut short: sqli.error, sqli.time)",
            ]
        );
    }

    /// bn-3m6r: an endpoint whose baseline the job refused while the target
    /// was down is lost for good: it is read from the refusal, not from the
    /// job's state (`conclude` then ends the scan `target-unreachable`,
    /// which the lab scan test checks end to end).
    #[test]
    fn an_endpoint_refused_while_the_target_was_down_stays_untested() {
        let refused = EndpointProbes {
            flow: 1,
            baseline: None,
            probes: Vec::new(),
            sent: 0,
            interrupted: Some(crate::scan::probe::Interrupted::TargetUnreachable {
                host: "app.test".to_owned(),
                port: 3000,
            }),
            base: None,
        };
        // No job state is read: nothing else says the target was down.
        assert!(target_lost(&refused));
        let blocked_host = EndpointProbes {
            interrupted: Some(crate::scan::probe::Interrupted::HostBlocked),
            ..refused
        };
        assert!(!target_lost(&blocked_host));
    }

    #[test]
    fn queue_room_retry_stops_at_the_first_accepted_run() {
        let refused = ActiveOutcome {
            lua_job: teapot_lua::ops::JobId(1),
            result: Err(JobError::Unavailable("the check queue is full".to_owned())),
            submission_refused: true,
            sent: 0,
            baselines: 0,
            refused: 0,
            findings: Vec::new(),
            ended: None,
            target_down: false,
            lost: Vec::new(),
            readbacks: 0,
            unread: 0,
            unread_reasons: Vec::new(),
            oob: None,
        };
        let accepted = ActiveOutcome {
            lua_job: teapot_lua::ops::JobId(2),
            result: Err(JobError::Unavailable("the check state ended".to_owned())),
            submission_refused: false,
            sent: 2,
            baselines: 1,
            refused: 1,
            findings: vec![42],
            ended: None,
            target_down: false,
            lost: Vec::new(),
            readbacks: 0,
            unread: 0,
            unread_reasons: Vec::new(),
            oob: None,
        };
        let mut completions = [refused.clone(), accepted.clone()].into_iter();
        let mut tries = 0;
        let settled = loop {
            let outcome = completions.next().expect("the accepted run ends the loop");
            tries += 1;
            if let ControlFlow::Break(outcome) = queue_retry_decision(outcome, tries, || false) {
                break outcome;
            }
        };
        assert_eq!(tries, 2, "queue pressure caused exactly one retry");
        assert_eq!(settled, accepted, "return the full accepted outcome");
        assert_eq!(
            queue_retry_decision(refused.clone(), QUEUE_ROOM_TRIES, || false),
            ControlFlow::Break(refused.clone())
        );
        assert_eq!(
            queue_retry_decision(refused.clone(), 1, || true),
            ControlFlow::Break(refused)
        );
    }

    /// bn-1b46: a check state that will not take the run is a check error,
    /// so the item is never counted as done without its check running; a
    /// cancel and a stop stay the job's own end.
    #[test]
    fn a_refused_check_queue_is_named_and_a_cancel_is_not_a_check_error() {
        let unavailable = Err(teapot_lua::ops::JobError::Unavailable(
            "the check queue is full".to_owned(),
        ));
        assert_eq!(
            check_error_word(&unavailable).as_deref(),
            Some("unavailable")
        );
        let cancelled = Err(teapot_lua::ops::JobError::Cancelled);
        assert_eq!(check_error_word(&cancelled), None);
        let ok: teapot_lua::ops::JobResult = Ok(serde_json::Value::Null);
        assert_eq!(check_error_word(&ok), None);
    }

    /// bn-1b46: one scan cannot use up the token numbers (the bijection
    /// holds 2^32 per seed): `MAX_FLOWS` endpoints, `MAX_POINTS` points each,
    /// three marker writes a point, and at most 64 numbers a write tries
    /// (`Markers::allocate`) — well under the bound even then.
    #[test]
    fn one_scan_draws_far_fewer_token_numbers_than_the_bijection_holds() {
        // A fresh macro can build each of the three probes twice: the first
        // send and one expiry retry (`probe::send_fresh`).
        let drawn = crate::commands::scan::MAX_FLOWS * teapot_core::points::MAX_POINTS * 6 * 64;
        assert!(u64::try_from(drawn).expect("fits") < 1 << 32, "{drawn}");
    }

    /// bn-1b46: the width is the job's concurrency, never past the Lua check
    /// state's queue (a run in flight holds one of its slots, so the queue
    /// never refuses one of ours) and never past the endpoints.
    #[test]
    fn the_pipeline_width_is_the_least_of_the_concurrency_the_queue_and_the_endpoints() {
        assert_eq!(width_of(4, 1_024, 10), 4);
        assert_eq!(width_of(4, 2, 10), 2, "the Lua queue binds");
        assert_eq!(width_of(4, 1_024, 2), 2, "the endpoints bind");
        assert_eq!(width_of(1, 1_024, 10), 1, "concurrency 1 is one pipeline");
        assert_eq!(width_of(32, 1_024, 1_000), 32);
        // Degenerate values still give one pipeline, never zero.
        assert_eq!(width_of(0, 0, 0), 1);
    }
}
