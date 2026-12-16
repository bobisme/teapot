//! The findings recorder (plan 9.15): the one place a finding is written.
//!
//! It takes reports from active checks (`ctx:report`), passive checks,
//! `leads promote` and `flows race --once`; fills title, severity,
//! description and remediation from the check's registration
//! ([`CheckInfo`], plain data: the registry, bn-2324, builds one per
//! check); computes the fingerprint
//! (`teapot_core::findings::fingerprint`); merges through
//! `teapot_store::findings::record`; records `endpoint_tests`; and
//! publishes [`EngineEvent::FindingRecorded`] for the TUI header count.
//!
//! # One call, one transaction
//!
//! [`Recorder::record`] makes one `record` call on the store writer
//! (`CaptureHandle::run_on_writer`, as `crate::authz` does): the finding,
//! its evidence and its endpoint test are written together or not at all.
//! A job whose row its own thread has not written yet is refused by the
//! store ([`FindingError::JobNotRecorded`]); the recorder tries again
//! [`ATTEMPTS`] times in all, [`RETRY_WAIT`] apart on the engine clock, and
//! then returns [`RecordError::JobNotRecorded`]. Nothing is dropped
//! silently: every refusal is an error with a [`RecordError::reason`] word.
//!
//! # Credentials
//!
//! The store does no redaction; this module does it, for every text and
//! JSON value that comes from a check or a response: title, description,
//! remediation, host and template of the endpoint, the point's JSON, the
//! detail, and every evidence note (`clean`). A finding never stores a
//! session secret, only the session's name. Values are cut to the store's
//! bounds at a character boundary with a visible mark ([`clean::CUT_MARK`])
//! before the call, never relying on the store's refusal. A text is
//! scrubbed whole before it is cut, and one too long to scrub whole is
//! withheld whole ([`clean::kept`], bn-s7kt3). No error message
//! and no log line of this module holds a value.
//!
//! # Merging, and a check that becomes surer
//!
//! A re-found finding (same check, endpoint shape and point) is one row:
//! the first report keeps its text, severity and confidence (the store's
//! rule). **Severity never changes on a merge.** **Confidence is only
//! raised**: when a later report is more confident (a probe confirmed what
//! a first pass only suspected), [`Recorder::record`] raises the stored
//! confidence with `teapot_store::findings::raise_confidence`, an explicit
//! update that never lowers it ([`Outcome::confidence_raised`]). It is a
//! second statement after the transaction of `record`, on the same writer
//! job: a crash between them leaves the lower confidence, never a lost
//! finding, and the next report raises it. A dismissed finding stays
//! dismissed whatever its confidence.
//!
//! # Groups
//!
//! [`group_key`]: the check id alone for a host-wide finding (no point),
//! and `<check id>#<point name>` for a point. The same check on `/a?id=`
//! and `/b?id=` makes two findings (two fingerprints, one per endpoint
//! shape) in one group (`id`), and a header missing on every endpoint of a
//! host is one group with one finding per endpoint. `findings list --group`
//! reads it ([`teapot_store::findings::FindingQuery::group`]).
//!
//! # Counts
//!
//! The recorder keeps the number of open findings by severity
//! ([`FindingCounts`]) for `proxy status` and the TUI header: refreshed
//! inside the writer job of each record, and by [`Recorder::refresh_counts`]
//! (start-up, and any command that dismisses or reopens).
//!
//! Owner: bn-89xq (M5, notes/m5-layout.md).

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use serde::Serialize;
use serde_json::Value;
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, Finding, FindingSource, FindingState, PointRef,
    Severity, TestKind,
};
use teapot_core::points::Point;
use teapot_store::annotate::Connection;
use teapot_store::budget::{CaptureHandle, GcError};
use teapot_store::findings::{
    self as store, EndpointTest, FindingError, FindingQuery, MAX_ENDPOINT_TEXT,
    MAX_EVIDENCE_PER_REPORT, MAX_JSON, MAX_NAME, MAX_TEXT, MAX_TITLE, Recorded,
};

use time::OffsetDateTime;

use crate::capture::bus::{EngineEvent, EventBus};
use crate::clock::SharedClock;

pub mod clean;
pub mod source;

/// Tries of one write when the job's row is not there yet.
pub const ATTEMPTS: u32 = 8;

/// The wait between two tries, on the engine clock.
pub const RETRY_WAIT: Duration = Duration::from_millis(250);

/// Bytes of a point name kept in a group key.
const GROUP_NAME: usize = 200;

/// What the registry knows about a check.
///
/// Plain data (bn-2324 builds it from a registration), so the recorder does
/// not depend on the registry's types. It fills a report's title, severity,
/// description and remediation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckInfo {
    /// The check's id: `<family>.<name>`, lower-case ASCII, digits, `-`
    /// and `.`, at most 64 bytes.
    pub id: String,
    /// The check's title (one line).
    pub title: String,
    /// What is wrong, as the check declares it.
    pub description: String,
    /// How to fix it.
    pub remediation: String,
    /// The severity it declares.
    pub severity: Severity,
    /// The confidence it declares by default.
    pub confidence: Confidence,
    /// What kind of reporter it is (`passive`, `active`, `builtin`; a
    /// promoted lead reports as `lead`).
    pub source: FindingSource,
}

/// One report of a check, before it becomes a row. Everything text or JSON
/// here may hold hostile or secret content: the recorder redacts and cuts.
#[derive(Debug, Clone)]
pub struct CheckReport {
    /// The endpoint (its shape key is the fingerprint's second part).
    pub endpoint: Endpoint,
    /// The insertion point; `None` for the endpoint or host as a whole.
    pub point: Option<PointRef>,
    /// A severity other than the check's declared one (only the first
    /// report of a finding counts: a merge never changes it).
    pub severity: Option<Severity>,
    /// A confidence other than the check's default one.
    pub confidence: Option<Confidence>,
    /// A title of this report instead of the check's (a promoted lead's).
    pub title: Option<String>,
    /// A description of this report instead of the check's.
    pub description: Option<String>,
    /// What the check reports beyond the fixed fields (a JSON object; any
    /// other value is wrapped).
    pub detail: Value,
    /// The flows behind it. At most 64 are kept.
    pub evidence: Vec<Evidence>,
    /// The session it was found as, by name (never a value).
    pub session: Option<String>,
    /// The job it was found in; `None` for a passive check outside a job.
    pub job: Option<u64>,
    /// When set, an endpoint test of this kind is written with the finding
    /// (`scanned` for a scan's active check, `raced` for a race).
    pub tested: Option<TestKind>,
}

impl CheckReport {
    /// A report of `endpoint` with nothing else set.
    #[must_use]
    pub const fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            point: None,
            severity: None,
            confidence: None,
            title: None,
            description: None,
            detail: Value::Null,
            evidence: Vec::new(),
            session: None,
            job: None,
            tested: None,
        }
    }
}

/// What one [`Recorder::record`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    /// What the store did: the row, whether it is new, its state, counts.
    pub recorded: Recorded,
    /// The group the finding is in.
    pub group_key: Option<String>,
    /// True when this report raised the stored confidence.
    pub confidence_raised: bool,
    /// Evidence entries over the per-report bound and not sent.
    pub evidence_cut: usize,
    /// True when any text or JSON value was cut to a bound.
    pub text_cut: bool,
    /// Writes tried (1 when the job's row was there).
    pub attempts: u32,
}

/// Open findings by severity: what the TUI header shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct FindingCounts {
    /// `info`.
    pub info: u64,
    /// `low`.
    pub low: u64,
    /// `medium`.
    pub medium: u64,
    /// `high`.
    pub high: u64,
    /// `critical`.
    pub critical: u64,
}

impl FindingCounts {
    /// All open findings.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.info + self.low + self.medium + self.high + self.critical
    }

    /// The count of `severity`.
    #[must_use]
    pub const fn of(&self, severity: Severity) -> u64 {
        match severity {
            Severity::Info => self.info,
            Severity::Low => self.low,
            Severity::Medium => self.medium,
            Severity::High => self.high,
            Severity::Critical => self.critical,
        }
    }

    const fn set(&mut self, severity: Severity, n: u64) {
        match severity {
            Severity::Info => self.info = n,
            Severity::Low => self.low = n,
            Severity::Medium => self.medium = n,
            Severity::High => self.high = n,
            Severity::Critical => self.critical = n,
        }
    }
}

/// Why a write failed. No variant holds a value from a check or a flow.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// A field is not acceptable (empty, malformed id, too long to keep).
    /// Names the field, never its value.
    #[error("finding refused: {field} {problem}")]
    Invalid {
        /// The field.
        field: &'static str,
        /// What is wrong with it.
        problem: &'static str,
    },
    /// The job has no row after [`ATTEMPTS`] tries.
    #[error("job {job} has no row after {attempts} tries")]
    JobNotRecorded {
        /// The job id.
        job: u64,
        /// Tries made.
        attempts: u32,
    },
    /// Capture is off: the writer is not running.
    #[error("the store writer is not running")]
    WriterGone,
    /// The writer is busy with another job or did not answer in time.
    #[error("the store writer did not take the finding in time")]
    WriterBusy,
    /// The store refused or failed (the store's message names a field or a
    /// SQLite condition, never a value).
    #[error("the store failed: {0}")]
    Store(String),
}

impl RecordError {
    /// A short word for the error, for `reason` fields and logs.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Invalid { .. } => "invalid",
            Self::JobNotRecorded { .. } => "job-not-recorded",
            Self::WriterGone => "writer-gone",
            Self::WriterBusy => "writer-busy",
            Self::Store(_) => "store",
        }
    }
}

/// The recorder. Cheap to share (`Arc<Recorder>`); one per engine.
pub struct Recorder {
    writer: crate::capture::EvidenceWriter,
    clock: SharedClock,
    bus: EventBus,
    cleaner: clean::Cleaner,
    counts: Arc<Mutex<FindingCounts>>,
    /// One deterministic claimed-writer gate for integration tests.
    record_pause: Mutex<Option<OperationPause>>,
    /// One deterministic gate before Lua report admission, for integration tests.
    #[cfg(feature = "test-hooks")]
    report_pause: Mutex<Option<OperationPause>>,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder").finish_non_exhaustive()
    }
}

/// `<check id>` for a finding with no point, `<check id>#<point name>`
/// for one with. The name is cut to 200 bytes at a character boundary.
#[must_use]
pub fn group_key(check_id: &str, point: Option<&PointRef>) -> String {
    let name = point
        .and_then(|p| p.point.get("name"))
        .and_then(Value::as_str);
    match name {
        Some(name) if !name.is_empty() => {
            let (name, _) = clean::cut(name, GROUP_NAME);
            format!("{check_id}#{name}")
        }
        _ => check_id.to_owned(),
    }
}

/// A point as a finding stores it: its stable id and its JSON (never its
/// value: `Point` leaves it out of its JSON form).
#[must_use]
pub fn point_ref(point: &Point) -> PointRef {
    PointRef {
        id: point.id.as_str().to_owned(),
        point: serde_json::to_value(point).unwrap_or(Value::Null),
    }
}

fn valid_check_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
        })
}

const fn invalid(field: &'static str, problem: &'static str) -> RecordError {
    RecordError::Invalid { field, problem }
}

/// bn-25qzi: what a finding write runs in its own transaction after the
/// finding's row ([`Recorder::record_linked`]); `None` undoes the write.
pub(crate) type Then<T> =
    Arc<dyn Fn(&Connection, &store::Recorded) -> Result<Option<T>, FindingError> + Send + Sync>;

/// One write for the store writer, run again when the job's row is missing.
type WriteFn<R> = Arc<
    dyn Fn(&mut Connection) -> teapot_store::writer::WriterJobOutcome<Result<R, FindingError>>
        + Send
        + Sync,
>;

/// bn-1b46: one finding write's lifecycle, observed by an overlapped scan's
/// retained slot.
///
/// `started` runs before queueing, `committed` on the writer thread after the
/// transaction commits, and `settled` when the writer closure is dropped. A
/// cancelled queued call is withdrawn and settles as an abort; an already
/// dequeued call owns the closure until it commits or aborts.
#[derive(Clone)]
pub struct FindingLifecycle {
    started: Arc<dyn Fn() + Send + Sync>,
    committed: Arc<dyn Fn(i64) + Send + Sync>,
    settled: Arc<dyn Fn() + Send + Sync>,
    /// The deterministic integration-test gate this write belongs to.
    wait_probe: Arc<Mutex<Option<PauseGate>>>,
}

impl std::fmt::Debug for FindingLifecycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FindingLifecycle").finish_non_exhaustive()
    }
}

impl FindingLifecycle {
    /// One observer for the three write transitions.
    #[must_use]
    pub fn new(
        started: Arc<dyn Fn() + Send + Sync>,
        committed: Arc<dyn Fn(i64) + Send + Sync>,
        settled: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            started,
            committed,
            settled,
            wait_probe: Arc::default(),
        }
    }

    fn observe_pause(&self, pause: PauseGate) {
        *self
            .wait_probe
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(pause);
    }

    /// Signals that the scheduler reached this claimed write's barrier.
    pub(crate) fn barrier_waiting(&self) {
        let pause = self
            .wait_probe
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(pause) = pause {
            let (lock, ready) = &*pause;
            lock.lock().unwrap_or_else(PoisonError::into_inner).waiting = true;
            ready.notify_all();
        }
    }

    pub(crate) fn begin(self) -> FindingWrite {
        (self.started)();
        FindingWrite(self)
    }
}

/// Settles the started lifecycle if preparation aborts or the writer
/// releases its last reference to the closure.
pub(crate) struct FindingWrite(FindingLifecycle);

impl Drop for FindingWrite {
    fn drop(&mut self) {
        (self.0.settled)();
    }
}

#[derive(Debug, Default)]
struct PauseState {
    entered: bool,
    waiting: bool,
    released: bool,
    #[cfg(feature = "test-hooks")]
    report_admitted: Option<bool>,
}

type PauseGate = Arc<(Mutex<PauseState>, Condvar)>;

/// A deterministic integration-test gate for finding writes and reports.
/// Drop always releases it.
#[doc(hidden)]
pub struct RecordPause(PauseGate);

impl RecordPause {
    /// Wait until the operation has entered the gate.
    #[must_use]
    pub fn wait_entered(&self, timeout: Duration) -> bool {
        let (lock, ready) = &*self.0;
        let (state, _) = ready
            .wait_timeout_while(
                lock.lock().unwrap_or_else(PoisonError::into_inner),
                timeout,
                |state| !state.entered,
            )
            .unwrap_or_else(PoisonError::into_inner);
        let entered = state.entered;
        drop(state);
        entered
    }

    /// Wait until the scan scheduler is blocked on this claimed write.
    #[must_use]
    pub fn wait_barrier(&self, timeout: Duration) -> bool {
        let (lock, ready) = &*self.0;
        let (state, _) = ready
            .wait_timeout_while(
                lock.lock().unwrap_or_else(PoisonError::into_inner),
                timeout,
                |state| !state.waiting,
            )
            .unwrap_or_else(PoisonError::into_inner);
        let waiting = state.waiting;
        drop(state);
        waiting
    }

    /// Wait for a paused Lua report's admission decision after release.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn wait_report_admitted(&self, timeout: Duration) -> Option<bool> {
        let (lock, ready) = &*self.0;
        let (state, _) = ready
            .wait_timeout_while(
                lock.lock().unwrap_or_else(PoisonError::into_inner),
                timeout,
                |state| state.report_admitted.is_none(),
            )
            .unwrap_or_else(PoisonError::into_inner);
        state.report_admitted
    }

    /// Let the operation proceed.
    pub fn release(&self) {
        let (lock, ready) = &*self.0;
        lock.lock().unwrap_or_else(PoisonError::into_inner).released = true;
        ready.notify_all();
    }
}

impl Drop for RecordPause {
    fn drop(&mut self) {
        self.release();
    }
}

pub(crate) struct OperationPause(PauseGate);

impl OperationPause {
    fn enter(&self) {
        let (lock, ready) = &*self.0;
        let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
        state.entered = true;
        ready.notify_all();
        while !state.released {
            state = ready.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        drop(state);
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn report_admission(&self, admitted: bool) {
        let (lock, ready) = &*self.0;
        lock.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .report_admitted = Some(admitted);
        ready.notify_all();
    }
}

/// Refuses what cannot be kept: ids that are empty, malformed or too long.
fn validate(check: &CheckInfo, report: &CheckReport) -> Result<(), RecordError> {
    if !valid_check_id(&check.id) {
        return Err(invalid(
            "check id",
            "is not <family>.<name> of at most 64 bytes",
        ));
    }
    let e = &report.endpoint;
    if e.shape_key.is_empty() || e.shape_key.len() > MAX_ENDPOINT_TEXT {
        return Err(invalid("shape key", "is empty or too long"));
    }
    if e.scheme.is_empty() || e.scheme.len() > MAX_NAME || e.method.len() > MAX_NAME {
        return Err(invalid("scheme or method", "is empty or too long"));
    }
    if let Some(p) = &report.point
        && (p.id.is_empty() || p.id.len() > MAX_ENDPOINT_TEXT)
    {
        return Err(invalid("point id", "is empty or too long"));
    }
    if let Some(s) = &report.session
        && (s.is_empty() || s.len() > MAX_NAME)
    {
        return Err(invalid("session", "is empty or too long"));
    }
    Ok(())
}

/// A finding built for the store, and what building it cut.
struct Built {
    finding: Finding,
    tests: Vec<EndpointTest>,
    evidence_cut: usize,
    text_cut: bool,
}

impl Recorder {
    /// A recorder writing through `capture`, stamping rows with `clock`,
    /// announcing on `bus`.
    #[must_use]
    pub fn new(capture: CaptureHandle, clock: SharedClock, bus: EventBus) -> Self {
        Self {
            writer: crate::capture::EvidenceWriter::new(capture),
            clock,
            bus,
            cleaner: clean::Cleaner::standard(),
            counts: Arc::default(),
            record_pause: Mutex::default(),
            #[cfg(feature = "test-hooks")]
            report_pause: Mutex::default(),
        }
    }

    /// Pause the next finding writer call after dequeue and before commit.
    ///
    /// This is an integration-test synchronization point, not a timing hook.
    #[doc(hidden)]
    #[must_use]
    pub fn pause_next_record(&self) -> RecordPause {
        Self::pause(&self.record_pause)
    }

    /// Pause the next Lua report after lookup and before admission.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    #[must_use]
    pub fn pause_next_report_admission(&self) -> RecordPause {
        Self::pause(&self.report_pause)
    }

    fn pause(slot: &Mutex<Option<OperationPause>>) -> RecordPause {
        let shared = Arc::new((Mutex::new(PauseState::default()), Condvar::new()));
        let mut pause = slot.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(pause.is_none(), "only one pause per synchronization point");
        *pause = Some(OperationPause(Arc::clone(&shared)));
        drop(pause);
        RecordPause(shared)
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn pause_before_report_admission(&self) -> Option<OperationPause> {
        let pause = self
            .report_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        pause.enter();
        Some(pause)
    }

    /// Completes real store I/O at the virtual lab's calling thread, preserving
    /// the lab's timing for the retry policy.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_simulated_scheduler(mut self) -> Self {
        self.writer.use_simulated_scheduler();
        self
    }

    /// bn-bpe4: `value` as a finding's detail is written: sensitive keys
    /// masked, strings scrubbed, bounded ([`clean::Cleaner::object`]). For
    /// a part added to a stored detail later (a blind finding's kept
    /// interactions, `crate::oob_blind`).
    #[must_use]
    pub fn clean_detail(&self, value: &serde_json::Value) -> serde_json::Value {
        self.cleaner.object(value, MAX_JSON).0
    }

    /// bn-bpe4 (review th-zpzef8): `text` redacted whole by the rules every
    /// detail is cleaned with, nothing cut ([`clean::Cleaner::scrub`]).
    #[must_use]
    pub fn scrub_text(&self, text: &str) -> String {
        self.cleaner.scrub(text)
    }

    /// Open findings by severity, as of the last write or refresh.
    #[must_use]
    pub fn counts(&self) -> FindingCounts {
        *self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_counts(&self, counts: FindingCounts) {
        *self.counts.lock().unwrap_or_else(PoisonError::into_inner) = counts;
    }

    /// Reads the open counts from the store again (start-up; after a
    /// dismiss or a reopen).
    ///
    /// # Errors
    ///
    /// [`RecordError::WriterGone`] when capture is off, and the like.
    pub fn refresh_counts(&self) -> Result<FindingCounts, RecordError> {
        let counts = self
            .writer
            .capture
            .run_on_writer(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(open_counts(conn))
            })
            .map_err(|e| writer_error(&e))?
            .map_err(store_error)?;
        self.set_counts(counts);
        Ok(counts)
    }

    /// Updates the live count on the writer, even if the caller goes away.
    pub(crate) fn refresh_counts_from(
        &self,
        conn: &Connection,
    ) -> Result<FindingCounts, RecordError> {
        let counts = open_counts(conn).map_err(store_error)?;
        self.set_counts(counts);
        Ok(counts)
    }

    /// Records one report of `check`.
    ///
    /// # Errors
    ///
    /// [`RecordError`]; nothing is written on an error.
    pub async fn record(
        &self,
        cx: &Cx,
        check: &CheckInfo,
        report: CheckReport,
    ) -> Result<Outcome, RecordError> {
        self.record_with(cx, check, report, None).await
    }

    /// [`Recorder::record`], notifying `lifecycle` through the whole writer
    /// call (bn-1b46: a cancelled caller cannot outlive report application).
    ///
    /// # Errors
    ///
    /// [`RecordError`]; nothing is written on an error (`committed` is not
    /// called, but every `started` is paired with `settled`).
    pub async fn record_with(
        &self,
        cx: &Cx,
        check: &CheckInfo,
        report: CheckReport,
        lifecycle: Option<FindingLifecycle>,
    ) -> Result<Outcome, RecordError> {
        self.record_started(cx, check, report, lifecycle.map(FindingLifecycle::begin))
            .await
    }

    /// Records with a writer lifecycle already started by report admission.
    pub(crate) async fn record_started(
        &self,
        cx: &Cx,
        check: &CheckInfo,
        report: CheckReport,
        lifecycle: Option<FindingWrite>,
    ) -> Result<Outcome, RecordError> {
        let then: Then<()> = Arc::new(|_, _| Ok(Some(())));
        let (outcome, ()) = self
            .record_inner(cx, check, report, lifecycle, then)
            .await?
            .ok_or_else(|| store_error(FindingError::Invalid("a finding write undone".into())))?;
        Ok(outcome)
    }

    /// bn-25qzi: records one report of `check` and runs `then` in the same
    /// transaction, after the finding's row is written
    /// ([`store::record_then`]). `then` returning `None` undoes the write:
    /// nothing is recorded and this returns `None`.
    ///
    /// # Errors
    ///
    /// [`RecordError`]; nothing is written on an error.
    pub(crate) async fn record_linked<T: Send + 'static>(
        &self,
        cx: &Cx,
        check: &CheckInfo,
        report: CheckReport,
        then: Then<T>,
    ) -> Result<Option<(Outcome, T)>, RecordError> {
        self.record_inner(cx, check, report, None, then).await
    }

    async fn record_inner<T: Send + 'static>(
        &self,
        cx: &Cx,
        check: &CheckInfo,
        report: CheckReport,
        lifecycle: Option<FindingWrite>,
        then: Then<T>,
    ) -> Result<Option<(Outcome, T)>, RecordError> {
        let at = self.clock.now_utc();
        let job = report.job;
        let built = self.build(check, report, at)?;
        let group = built.finding.group_key.clone();
        let finding = Arc::new(built.finding);
        let f = Arc::clone(&finding);
        let tests = built.tests;
        let live_counts = self.counts.clone();
        let bus = self.bus.clone();
        let pause = self
            .record_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let (Some(pause), Some(lifecycle)) = (&pause, &lifecycle) {
            lifecycle.0.observe_pause(Arc::clone(&pause.0));
        }
        let write = Arc::new(move |conn: &mut Connection| {
            if let Some(pause) = &pause {
                pause.enter();
            }
            let report = store::Report {
                finding: &f,
                job,
                at,
            };
            let (recorded, linked) =
                match store::record_then(conn, &report, &tests, |c, r| then(c, r)) {
                    Ok(Some(done)) => done,
                    Ok(None) => {
                        return teapot_store::writer::WriterJobOutcome::no_flow_change(Ok(None));
                    }
                    Err(error) => {
                        return teapot_store::writer::WriterJobOutcome::no_flow_change(Err(error));
                    }
                };
            // bn-1b46: the row is committed: say so before anything else can
            // cancel the caller.
            if let Some(lifecycle) = &lifecycle {
                (lifecycle.0.committed)(recorded.id);
            }
            let changed = f
                .evidence
                .iter()
                .filter(|e| e.role == teapot_core::findings::EvidenceRole::Evidence)
                .filter_map(|e| e.flow)
                .collect();
            let result = (|| {
                let raised =
                    !recorded.new && store::raise_confidence(conn, recorded.id, f.confidence)?;
                let counts = open_counts(conn)?;
                *live_counts.lock().unwrap_or_else(PoisonError::into_inner) = counts;
                bus.publish_engine(EngineEvent::FindingRecorded {
                    id: recorded.id,
                    new: recorded.new,
                    severity: f.severity,
                    counts,
                });
                Ok(Some((recorded, raised, linked)))
            })();
            teapot_store::writer::WriterJobOutcome::changed(result, changed)
        });
        let (done, attempts) = self.write(cx, job, write).await?;
        let Some((recorded, raised, linked)) = done else {
            return Ok(None);
        };
        tracing::debug!(
            check = %finding.check_id,
            finding = recorded.id,
            new = recorded.new,
            raised,
            "finding recorded"
        );
        Ok(Some((
            Outcome {
                recorded,
                group_key: group,
                confidence_raised: raised,
                evidence_cut: built.evidence_cut,
                text_cut: built.text_cut,
                attempts,
            },
            linked,
        )))
    }

    /// Records endpoint tests alone: a scan that found nothing still
    /// tested the endpoint. Details are redacted. Returns how many were
    /// written.
    ///
    /// # Errors
    ///
    /// [`RecordError`]; nothing is written on an error.
    pub async fn record_tests(
        &self,
        cx: &Cx,
        mut tests: Vec<EndpointTest>,
    ) -> Result<usize, RecordError> {
        if tests.is_empty() {
            return Ok(0);
        }
        if tests.len() > store::MAX_TESTS_PER_WRITE {
            return Err(invalid("endpoint tests", "are over the bound of one write"));
        }
        for t in &mut tests {
            if t.shape_key.is_empty() || t.shape_key.len() > MAX_ENDPOINT_TEXT {
                return Err(invalid("shape key", "is empty or too long"));
            }
            t.detail = self.cleaner.object(&t.detail, MAX_JSON).0;
        }
        let job = tests.iter().find_map(|t| t.job);
        let tests = Arc::new(tests);
        let write = Arc::new(move |conn: &mut Connection| {
            teapot_store::writer::WriterJobOutcome::no_flow_change(store::record_tests(
                conn, &tests,
            ))
        });
        let (n, _) = self.write(cx, job, write).await?;
        Ok(n)
    }

    /// Runs `write` on the store writer, trying again while the job's row
    /// is missing. Returns its result and the tries made.
    async fn write<R: Send + 'static>(
        &self,
        cx: &Cx,
        job: Option<u64>,
        write: WriteFn<R>,
    ) -> Result<(R, u32), RecordError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let w = Arc::clone(&write);
            let done = self
                .writer
                .write(cx, move |conn| w(conn))
                .await
                .map_err(|e| writer_error(&e))?;
            match done {
                Ok(r) => return Ok((r, attempt)),
                Err(FindingError::JobNotRecorded(n)) => {
                    if attempt >= ATTEMPTS {
                        tracing::warn!(
                            reason = "job-not-recorded",
                            attempt,
                            "finding not recorded"
                        );
                        return Err(RecordError::JobNotRecorded {
                            job: job.unwrap_or(n),
                            attempts: attempt,
                        });
                    }
                    asupersync::time::sleep(cx.now(), RETRY_WAIT).await;
                }
                Err(e) => {
                    let e = store_error(e);
                    tracing::warn!(reason = e.reason(), "finding not recorded");
                    return Err(e);
                }
            }
        }
    }

    /// The finding and test rows for `report`, redacted and cut.
    fn build(
        &self,
        check: &CheckInfo,
        report: CheckReport,
        at: OffsetDateTime,
    ) -> Result<Built, RecordError> {
        validate(check, &report)?;
        let e = &report.endpoint;
        let mut text_cut = false;
        let mut text = |s: &str, max: usize| {
            let (t, cut) = self.cleaner.text(s, max);
            text_cut |= cut;
            t
        };
        let title = text(report.title.as_deref().unwrap_or(&check.title), MAX_TITLE)
            .replace(['\n', '\r'], " ");
        let title = if title.trim().is_empty() {
            check.id.clone()
        } else {
            title
        };
        let description = text(
            report.description.as_deref().unwrap_or(&check.description),
            MAX_TEXT,
        );
        let remediation = text(&check.remediation, MAX_TEXT);
        let endpoint = Endpoint {
            shape_key: e.shape_key.clone(),
            scheme: e.scheme.clone(),
            host: text(&e.host, MAX_ENDPOINT_TEXT),
            port: e.port,
            method: e.method.clone(),
            template: text(&e.template, MAX_ENDPOINT_TEXT),
        };
        let mut json_cut = false;
        let point = report.point.map(|p| {
            let (json, cut) = self.cleaner.point(&p.point, MAX_JSON);
            json_cut |= cut;
            PointRef {
                id: p.id,
                point: json,
            }
        });
        let (detail, cut) = self.cleaner.object(&report.detail, MAX_JSON);
        json_cut |= cut;
        let evidence_cut = report
            .evidence
            .len()
            .saturating_sub(MAX_EVIDENCE_PER_REPORT);
        let evidence: Vec<Evidence> = report
            .evidence
            .into_iter()
            .take(MAX_EVIDENCE_PER_REPORT)
            .map(|ev| {
                let (note, cut) = self.cleaner.object(&ev.note, MAX_JSON);
                json_cut |= cut;
                Evidence { note, ..ev }
            })
            .collect();
        let tests = report
            .tested
            .map(|kind| EndpointTest {
                shape_key: endpoint.shape_key.clone(),
                point_id: point.as_ref().map(|p| p.id.clone()),
                kind,
                job: report.job,
                flow: evidence
                    .iter()
                    .find(|ev| ev.role == EvidenceRole::Evidence)
                    .and_then(|ev| ev.flow),
                detail: serde_json::json!({ "check": check.id }),
                at,
            })
            .into_iter()
            .collect();
        let group_key = Some(group_key(&check.id, point.as_ref()));
        Ok(Built {
            finding: Finding {
                check_id: check.id.clone(),
                severity: report.severity.unwrap_or(check.severity),
                confidence: report.confidence.unwrap_or(check.confidence),
                source: check.source,
                endpoint,
                point,
                title,
                description,
                remediation,
                detail,
                group_key,
                session: report.session,
                evidence,
            },
            tests,
            evidence_cut,
            text_cut: text_cut || json_cut,
        })
    }
}

fn writer_error(e: &GcError) -> RecordError {
    match e {
        GcError::WriterGone => RecordError::WriterGone,
        GcError::Busy | GcError::Timeout => RecordError::WriterBusy,
        GcError::Blob(_) => RecordError::Store("the writer failed".to_owned()),
    }
}

fn store_error(e: FindingError) -> RecordError {
    match e {
        FindingError::JobNotRecorded(job) => RecordError::JobNotRecorded { job, attempts: 1 },
        other => RecordError::Store(other.to_string()),
    }
}

/// Open findings by severity.
fn open_counts(conn: &Connection) -> Result<FindingCounts, FindingError> {
    let mut counts = FindingCounts::default();
    for &severity in Severity::ALL {
        let n = store::count(
            conn,
            &FindingQuery {
                severities: &[severity],
                states: &[FindingState::Open],
                ..FindingQuery::default()
            },
        )?;
        counts.set(severity, n);
    }
    Ok(counts)
}
