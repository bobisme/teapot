//! The health snapshot `proxy status --json` prints (bn-6vy reads it through
//! [`crate::engine::EngineCtx::health`]).
//!
//! One [`HealthSnapshot`] gathers, at one moment:
//!
//! - `connections`: the listener's counters (accepted, active, over the cap,
//!   how they ended);
//! - `counters`: [`super::counters::Counters`] (flows by outcome, upstream
//!   dials, failures and open connections, TLS handshakes, gate refusals,
//!   dropped notifications);
//! - `capture`: the store's capture state and the writer's numbers (queue
//!   depth in records and bytes, the age of the oldest uncommitted record,
//!   disk use against the budget), from `CaptureHandle::status`;
//! - `process`: worker threads, the reactor backend, live task counts from
//!   asupersync's task inspector, open file descriptors from `/proc/self/fd`;
//! - `log`: the log file, its size against its cap, dropped lines;
//! - `pending`: what later bones fill in (`null` until they do): the
//!   indexing backlog (bn-2r0), pass state (bn-3e1), the last playpen drop
//!   count (bn-wzw), hook latency (M3) and active jobs (M4).
//!
//! Every field is a number, a short code or a time: no flow data, no paths
//! of a request, nothing from a peer.
//!
//! Owner: bn-1du.

use asupersync::observability::TaskInspectorConfig;
use asupersync::runtime::RuntimeHandle;
use serde::Serialize;
use teapot_store::budget::{CaptureState, CaptureStatus};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::counters::CountersSnapshot;
use super::log::LogStatus;
use crate::listener::StatsSnapshot;
use crate::runtime::RuntimeReport;

/// Everything `proxy status --json` shows about the engine's health.
#[derive(Debug, Clone, Serialize)]
pub struct HealthSnapshot {
    /// When it was taken (RFC 3339, the engine's clock).
    pub at: String,
    /// Seconds since the engine started.
    pub uptime_secs: i64,
    /// Client connections.
    pub connections: StatsSnapshot,
    /// Flows, upstreams, TLS, the gate, notifications.
    pub counters: CountersSnapshot,
    /// Capture to the store.
    pub capture: CaptureSnapshot,
    /// The process and its runtime.
    pub process: ProcessSnapshot,
    /// Logging; `None` when the engine runs without a log (tests).
    pub log: Option<LogStatus>,
    /// Numbers other bones add.
    pub pending: Pending,
    /// The policy lock (bn-3p1); set by the engine, `None` in a bare
    /// snapshot.
    pub policy_lock: Option<crate::policy_lock::LockStatus>,
    /// `ignore-hosts`, pinned-client switches and suggestions (bn-1v0); set
    /// by the engine, `None` in a bare snapshot.
    pub passthrough: Option<crate::passthrough::PassthroughStatus>,
    /// The `teapot browser` sessions' own listeners and the browser's own
    /// requests they refused (bn-2bfz); set by the engine, `None` in a bare
    /// snapshot.
    pub browser: Option<crate::browser::listener::BrowserListenersStatus>,
    /// The stop path (bn-1ih): the latched pass stop, the generation, the
    /// originated work in flight and the last stops with their reasons;
    /// set by the engine, `None` in a bare snapshot.
    pub stop: Option<crate::stop::StopStatus>,
    /// The pass watch (bn-5kc): checks made and the last edit judged; set
    /// by the engine, `None` in a bare snapshot or with no pass.
    pub pass_watch: Option<crate::gate::watch::WatchStatus>,
    /// The request allocator (bn-ppz): the `requests` ceiling's units left,
    /// in hand and drawn; set by the engine, `None` in a bare snapshot and
    /// when the pass sets no `requests` ceiling.
    pub requests: Option<crate::allocator::RequestsStatus>,
    /// The gate (bn-1i1): the state, the pass, the window and the stop
    /// reason, for the TUI's pass line; set by the engine, `None` in a bare
    /// snapshot.
    pub gate: Option<crate::gate::status::GateStatus>,
    /// The project scripts this engine follows (`scripts trust --follow`,
    /// bn-1s43): each saved change is trusted and loaded until it stops.
    /// Empty when it follows none, and in a bare snapshot.
    pub scripts_following: Vec<String>,
    /// Per-script hook health (bn-30oe): calls, errors, limit hits,
    /// timeouts, busy, p95 round trip, and which scripts are disabled; set
    /// by the engine, `None` in a bare snapshot.
    pub scripts: Option<crate::lua::health::HealthReport>,
    /// Script sends the pass or the scope refused (bn-17me): the total
    /// since the engine started, the audit rows written for them, and the
    /// counts not written yet; set by the engine, `None` in a bare snapshot.
    pub script_refusals: Option<crate::lua::refusals::RefusalsStatus>,
    /// The jobs (bn-1woy): each running job's id, kind, counters, budgets
    /// and in-flight requests, and the jobs started and ended; set by the
    /// engine, `None` in a bare snapshot.
    pub jobs: Option<crate::jobs::JobsStatus>,
    /// The macro being recorded (`macros record`, bn-1752): its name, when
    /// it started, the last flow before the mark and the session; `None`
    /// when nothing records, and in a bare snapshot.
    pub macro_recording: Option<crate::macros::record::RecordingStatus>,
    // M5 (notes/m5-layout.md): one field per bone, under its own slot (and its
    // `None` in `new`). A new field changes the `proxy status` schema
    // snapshot: regenerate it.
    // bn-gmw9: the quarantined checks and lead rules, with the reason.
    /// Check and lead-rule health (bn-gmw9).
    ///
    /// The quarantine threshold and the checks (and lead rules) a passive
    /// call has run for, those failing too often in a row marked
    /// `quarantined` with the reason; set by the engine, `None` until a
    /// passive call has run, and in a bare snapshot.
    pub checks: Option<crate::lua::health::CheckHealthReport>,

    // bn-89xq: the findings count by severity (the TUI header).
    /// Open findings by severity (bn-89xq); set by the engine, `None` in a
    /// bare snapshot.
    pub findings: Option<crate::findings::FindingCounts>,
    // M6 (notes/m6-layout.md): status fields.
    // bn-24ce: Shared status fields and serialization defaults.
    /// Open downstream HTTP/2 connections.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_downstream_connections: Option<u64>,
    /// Open downstream HTTP/2 streams.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_downstream_streams: Option<u64>,
    /// Open upstream HTTP/2 connections.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_upstream_connections: Option<u64>,
    /// Open upstream HTTP/2 streams.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_upstream_streams: Option<u64>,
    /// WebSocket messages held for an operator decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_ws_messages: Option<u64>,
    /// Cached clearances, counted without values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clearances: Option<u64>,
    // bn-ksw5: Live downstream HTTP/2 connection and stream counts.
    // bn-1nh4: Live upstream HTTP/2 connection and stream counts.
    // bn-2f58: Paused WebSocket message count.
    // bn-1peh: Clearance count, without values.
}

/// Numbers whose source is not built yet; each is `null` until its bone
/// lands.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Pending {
    /// Bodies waiting for the full-text index (bn-2r0).
    pub index_backlog: Option<u64>,
    /// Pass state: `none`, `valid`, `stopped`, with what is left of the
    /// window and ceiling (bn-3e1).
    pub pass: Option<String>,
    /// The last playpen drop count (bn-wzw).
    pub playpen_last_drops: Option<u64>,
    /// Hook latency p95 in microseconds (M3): the largest p95 of any
    /// script, from `scripts` (bn-30oe).
    pub hook_latency_p95_us: Option<u64>,
    /// Active jobs (M4).
    pub active_jobs: Option<u64>,
    /// Flows not in the site map yet (bn-2de1): above the follower's
    /// watermark; `null` when the follower is not running.
    pub sitemap_backlog: Option<u64>,
    // M5 (notes/m5-layout.md): one field per bone, under its own slot.
    // bn-hga0: `passive_backlog`, flows above the passive follower's watermark.
    /// Flows the passive checks have not come to yet (bn-hga0); `null` when
    /// the follower is not running.
    pub passive_backlog: Option<u64>,
    /// Flows in scope that have not ended (bn-3k31k): the passive checks and lead
    /// rules judge what is still to come of each when it does, so what they
    /// found is not final; `null` when the follower is not running.
    pub passive_waiting: Option<u64>,
}

/// The process and its runtime.
#[derive(Debug, Clone, Serialize)]
pub struct ProcessSnapshot {
    /// Workers and the reactor backend.
    pub runtime: RuntimeReport,
    /// Live tasks; `None` when the runtime is gone.
    pub tasks: Option<TaskCounts>,
    /// Open file descriptors; `None` where `/proc/self/fd` cannot be read.
    pub open_fds: Option<u64>,
}

/// asupersync's task inspector summary, the part status shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TaskCounts {
    /// Every task the runtime knows.
    pub total: usize,
    /// Running.
    pub running: usize,
    /// Being cancelled.
    pub cancelling: usize,
}

/// The live task counts of `handle`'s runtime (cheap: spike 1).
#[must_use]
pub fn task_counts(handle: &RuntimeHandle) -> Option<TaskCounts> {
    let summary = handle
        .task_inspector(TaskInspectorConfig::default())?
        .summary();
    Some(TaskCounts {
        total: summary.total_tasks,
        running: summary.running,
        cancelling: summary.cancelling,
    })
}

/// Open file descriptors of this process, from `/proc/self/fd` (the entry
/// for the directory being read is not counted).
#[must_use]
pub fn open_fds() -> Option<u64> {
    let entries = std::fs::read_dir("/proc/self/fd").ok()?;
    let n = entries.flatten().count() as u64;
    Some(n.saturating_sub(1))
}

/// Capture as status shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureSnapshot {
    /// `capturing`, `capture-failed`, `resuming` or `stopped`.
    pub state: &'static str,
    /// While failed or resuming: why, as a stable code (`budget-store`,
    /// `disk-full`, ...).
    pub reason: Option<&'static str>,
    /// The same, in words.
    pub reason_text: Option<String>,
    /// Since when (RFC 3339).
    pub since: Option<String>,
    /// Bytes the store uses (last measurement).
    pub store_bytes: Option<u64>,
    /// Bytes free on its filesystem (last measurement).
    pub free_bytes: Option<u64>,
    /// The guard's estimate of the store's use: measurement plus commits since.
    pub estimated_store_bytes: u64,
    /// `budget.max-store-mib`, in bytes.
    pub max_store_bytes: u64,
    /// `budget.min-free-mib`, in bytes.
    pub min_free_bytes: u64,
    /// The limit being approached, while capturing (`store` or `free`).
    pub warning: Option<&'static str>,
    /// The last measurement failure.
    pub probe_error: Option<String>,
    /// The writer's numbers.
    pub writer: Option<WriterSnapshot>,
    /// Flows relayed without capture.
    pub flows_not_captured: u64,
    /// Blob collections run, paused and failed.
    pub gc_runs: u64,
    /// Collections paused by a backup.
    pub gc_paused: u64,
    /// Collections that failed.
    pub gc_errors: u64,
    /// Bytes collections freed.
    pub gc_bytes_freed: u64,
    /// Successful resumes.
    pub resumes: u64,
}

/// The store writer's numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WriterSnapshot {
    /// `running`, `stopping`, `stopped` or `failed`.
    pub state: &'static str,
    /// Records queued.
    pub queued_records: usize,
    /// Their bytes: the queue depth in bytes.
    pub queued_bytes: usize,
    /// The record bound.
    pub queue_records_limit: usize,
    /// The byte bound.
    pub queue_bytes_limit: usize,
    /// Age of the oldest uncommitted record in milliseconds: the commit lag.
    pub oldest_uncommitted_ms: Option<u64>,
    /// Records committed.
    pub committed_records: u64,
    /// Transactions committed.
    pub committed_batches: u64,
    /// Records rejected on their own.
    pub rejected_records: u64,
    /// Records refused because they would have changed a flow that had
    /// already ended (its status, sizes, time or state).
    pub refused_late_records: u64,
    /// Records discarded because the writer failed.
    pub discarded_records: u64,
    /// Sends that found the queue full (backpressure).
    pub full_events: u64,
    /// Busy retries.
    pub busy_retries: u64,
    /// The last commit, milliseconds.
    pub last_commit_ms: u64,
    /// The longest commit, milliseconds.
    pub max_commit_ms: u64,
    /// The `-wal` file's size when the writer last looked, in bytes.
    pub wal_bytes: u64,
    /// The stated WAL cap, in bytes (four times the restart threshold). Not
    /// a hard bound: a reader that holds one snapshot keeps the WAL growing
    /// until it ends (teapot-store `writer`, "Checkpoints", bn-1ppn).
    pub wal_cap_bytes: u64,
    /// `wal-over-cap` while `wal_bytes` is past the cap: some reader holds an
    /// old snapshot.
    pub wal_warning: Option<&'static str>,
    /// Restart checkpoints done.
    pub wal_restarts: u64,
    /// Restart checkpoints that were busy (tried again at the next batch).
    pub wal_restart_busy: u64,
    /// Of those, the ones that waited the whole bounded wait for a reader.
    pub wal_restart_expired: u64,
}

/// The warning code of a WAL past its cap.
pub const WAL_OVER_CAP: &str = "wal-over-cap";

/// [`WAL_OVER_CAP`] when `bytes` is past a known `cap`.
const fn wal_warning(bytes: u64, cap: u64) -> Option<&'static str> {
    if cap > 0 && bytes > cap {
        Some(WAL_OVER_CAP)
    } else {
        None
    }
}

impl WriterSnapshot {
    /// True while the WAL is past its stated cap.
    #[must_use]
    pub const fn wal_over_cap(&self) -> bool {
        self.wal_warning.is_some()
    }
}

fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339)
        .unwrap_or_else(|_| at.unix_timestamp().to_string())
}

impl From<&CaptureStatus> for CaptureSnapshot {
    fn from(status: &CaptureStatus) -> Self {
        let failure = match &status.state {
            CaptureState::CaptureFailed(f) | CaptureState::Resuming(f) => Some(f),
            CaptureState::Capturing | CaptureState::Stopped => None,
        };
        Self {
            state: status.state.as_str(),
            reason: failure.map(|f| f.reason.code()),
            reason_text: failure.map(|f| f.reason.to_string()),
            since: failure.map(|f| rfc3339(f.since)),
            store_bytes: status.usage.map(|u| u.store_bytes),
            free_bytes: status.usage.map(|u| u.free_bytes),
            estimated_store_bytes: status.estimate.store_bytes,
            max_store_bytes: status.budget.max_store,
            min_free_bytes: status.budget.min_free,
            warning: status
                .warning
                .as_ref()
                .map(teapot_store::budget::BudgetLimit::as_str),
            probe_error: status.probe_error.clone(),
            writer: status.writer.as_ref().map(|w| WriterSnapshot {
                state: w.state.as_str(),
                queued_records: w.queued_records,
                queued_bytes: w.queued_bytes,
                queue_records_limit: w.queue_records_limit,
                queue_bytes_limit: w.queue_bytes_limit,
                oldest_uncommitted_ms: w.oldest_uncommitted.map(millis),
                committed_records: w.committed_records,
                committed_batches: w.committed_batches,
                rejected_records: w.rejected_records,
                refused_late_records: w.refused_late_records,
                discarded_records: w.discarded_records,
                full_events: w.full_events,
                busy_retries: w.busy_retries,
                last_commit_ms: millis(w.last_commit),
                max_commit_ms: millis(w.max_commit),
                wal_bytes: w.wal_bytes,
                wal_cap_bytes: w.wal_cap,
                wal_warning: wal_warning(w.wal_bytes, w.wal_cap),
                wal_restarts: w.wal_restarts,
                wal_restart_busy: w.wal_restart_busy,
                wal_restart_expired: w.wal_restart_expired,
            }),
            flows_not_captured: status.flows_not_captured,
            gc_runs: status.gc.runs,
            gc_paused: status.gc.paused,
            gc_errors: status.gc.errors,
            gc_bytes_freed: status.gc.total.bytes_freed,
            resumes: status.resumes,
        }
    }
}

/// Everything a snapshot is built from.
#[derive(Debug, Clone)]
pub struct Sources<'a> {
    /// Now, from the engine's clock.
    pub now: OffsetDateTime,
    /// When the engine started.
    pub started_at: OffsetDateTime,
    /// The listener's counters.
    pub connections: StatsSnapshot,
    /// The health counters.
    pub counters: CountersSnapshot,
    /// The capture status.
    pub capture: &'a CaptureStatus,
    /// The runtime report.
    pub runtime: &'a RuntimeReport,
    /// Live task counts.
    pub tasks: Option<TaskCounts>,
    /// Logging.
    pub log: Option<LogStatus>,
}

impl HealthSnapshot {
    /// Builds a snapshot; [`open_fds`] is read here.
    #[must_use]
    pub fn new(sources: Sources<'_>) -> Self {
        Self {
            at: rfc3339(sources.now),
            uptime_secs: (sources.now - sources.started_at).whole_seconds(),
            connections: sources.connections,
            counters: sources.counters,
            capture: CaptureSnapshot::from(sources.capture),
            process: ProcessSnapshot {
                runtime: sources.runtime.clone(),
                tasks: sources.tasks,
                open_fds: open_fds(),
            },
            log: sources.log,
            pending: Pending::default(),
            policy_lock: None,
            passthrough: None,
            browser: None,
            stop: None,
            pass_watch: None,
            requests: None,
            gate: None,
            scripts_following: Vec::new(),
            scripts: None,
            script_refusals: None,
            jobs: None,
            macro_recording: None,
            // M5 (notes/m5-layout.md), as in the struct.
            // bn-gmw9.
            checks: None,
            // bn-89xq.
            findings: None,
            // M6 (notes/m6-layout.md): status defaults.
            // bn-24ce: Shared status fields and serialization defaults.
            h2_downstream_connections: None,
            h2_downstream_streams: None,
            h2_upstream_connections: None,
            h2_upstream_streams: None,
            paused_ws_messages: None,
            clearances: None,
            // bn-ksw5: Live downstream HTTP/2 connection and stream counts.
            // bn-1nh4: Live upstream HTTP/2 connection and stream counts.
            // bn-2f58: Paused WebSocket message count.
            // bn-1peh: Clearance count, without values.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_fds_counts_this_process() {
        // Standard input, output and error at least; exact counts are checked
        // in a process of their own (`tests/obs.rs`), since other tests open
        // files in parallel threads here.
        assert!(open_fds().expect("linux") >= 3);
    }

    #[test]
    fn a_wal_past_its_cap_is_warned_about() {
        assert_eq!(wal_warning(4 << 20, 4 << 20), None, "at the cap");
        assert_eq!(wal_warning((4 << 20) + 1, 4 << 20), Some(WAL_OVER_CAP));
        assert_eq!(wal_warning(1 << 30, 0), None, "no cap known");
    }
}
