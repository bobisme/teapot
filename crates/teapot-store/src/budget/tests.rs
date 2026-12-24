//! Supervisor tests at the boundary: rows read back through `open_read`,
//! senders released, blob files on disk, `verify` on the project. Disk
//! numbers come from injected probes; one test meets a real `SQLITE_FULL`
//! through `max_page_count`.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use teapot_core::flow::{
    Completeness, Delivery, Destination, FlowId, FlowState, Headers, HttpVersion, Origin,
    Provenance, RequestLine, Scheme, WireBytes,
};
use time::OffsetDateTime;

use super::*;
use crate::open::open_read;
use crate::project::Acquired;
use crate::queue::{SendError, TrySendError};
use crate::record::{
    BodyContent, BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record, StartLine,
};
use crate::verify::{VerifyOptions, verify};
use crate::writer::StoreBlobs;

const MIB: u64 = 1024 * 1024;
const MAX_STORE: u64 = 1024 * MIB;
const MIN_FREE: u64 = 64 * MIB;

/// Disk numbers the test sets.
#[derive(Debug)]
struct FakeProbes {
    store: AtomicU64,
    free: AtomicU64,
    broken: AtomicBool,
}

impl FakeProbes {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            store: AtomicU64::new(10 * MIB),
            free: AtomicU64::new(100 * 1024 * MIB),
            broken: AtomicBool::new(false),
        })
    }

    fn set(&self, store: u64, free: u64) {
        self.store.store(store, Ordering::Relaxed);
        self.free.store(free, Ordering::Relaxed);
    }

    fn healthy(&self) {
        self.set(10 * MIB, 100 * 1024 * MIB);
    }

    fn check(&self) -> io::Result<()> {
        if self.broken.load(Ordering::Relaxed) {
            Err(io::Error::other("probe broken"))
        } else {
            Ok(())
        }
    }
}

impl Probes for FakeProbes {
    fn store_bytes(&self, _: &ProjectDir) -> io::Result<u64> {
        self.check()?;
        Ok(self.store.load(Ordering::Relaxed))
    }
    fn free_bytes(&self, _: &ProjectDir) -> io::Result<u64> {
        self.check()?;
        Ok(self.free.load(Ordering::Relaxed))
    }
}

/// A clock the test moves.
struct TestClock(AtomicI64);

impl TestClock {
    fn at(&self) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(self.0.load(Ordering::Relaxed))
    }
}

struct Rig {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    acquired: Acquired,
    probes: Arc<FakeProbes>,
    clock: Arc<TestClock>,
    gate: GcGate,
}

fn rig() -> Rig {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    Rig {
        _tmp: tmp,
        dir,
        acquired,
        probes: FakeProbes::new(),
        clock: Arc::new(TestClock(AtomicI64::new(1_763_500_000))),
        gate: GcGate::new(),
    }
}

fn writer_config() -> WriterConfig {
    WriterConfig {
        batch_window: Duration::from_millis(5),
        checkpoint_interval: Duration::from_millis(20),
        stall_limit: Duration::from_secs(30),
        ..WriterConfig::default()
    }
}

fn budget() -> BudgetConfig {
    BudgetConfig {
        max_store: MAX_STORE,
        min_free: MIN_FREE,
        warn_percent: 90,
        // The tests tick by hand (`check_now`); the timer stays out of the way.
        check_interval: Duration::from_secs(600),
        gc_rows: 8,
        gc_interval: Duration::from_secs(3600),
    }
}

/// Bodies over 1 KiB are files, so collections remove files.
const BLOBS: BlobConfig = BlobConfig {
    inline_max: 1024,
    capture_limit: 20 * MIB,
};

impl Rig {
    fn parts(&self, writer: WriterConfig, budget: BudgetConfig) -> SupervisorParts {
        let clock = Arc::clone(&self.clock);
        SupervisorParts {
            dir: self.dir.clone(),
            writer,
            blobs: BLOBS,
            budget,
            probes: Arc::clone(&self.probes) as Arc<dyn Probes>,
            clock: Arc::new(move || clock.at()),
            gate: self.gate.clone(),
        }
    }

    fn start(&self) -> CaptureSupervisor {
        self.start_custom(writer_config(), budget())
    }

    fn start_custom(&self, writer: WriterConfig, budget: BudgetConfig) -> CaptureSupervisor {
        CaptureSupervisor::start(self.parts(writer, budget), &self.acquired.lock).expect("start")
    }

    fn reader(&self) -> Connection {
        open_read(&self.dir).expect("reader")
    }

    fn assert_consistent(&self) {
        let report = verify(&self.dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
        assert!(report.is_clean(), "{report:?}");
    }

    fn blob_files(&self) -> usize {
        let mut n = 0;
        for fanout in std::fs::read_dir(self.dir.blobs_dir()).expect("blobs") {
            let fanout = fanout.expect("entry").path();
            if fanout.is_dir() {
                n += std::fs::read_dir(fanout).expect("fanout").count();
            } else {
                n += 1;
            }
        }
        n
    }
}

fn start() -> FlowStart {
    FlowStart {
        http_version: None,
        h2_stream: None,
        origin: Origin::Proxy,
        provenance: Provenance::Relayed,
        parent: None,
        started_at: OffsetDateTime::UNIX_EPOCH,
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: "example.com".to_owned(),
            port: 443,
        }),
        connection: Box::default(),
    }
}

fn request_head(flow: FlowId) -> Record {
    let mut headers = Headers::default();
    headers.push("Host", "example.com");
    Record::Head(Box::new(MessageHead {
        flow,
        kind: MessageKind::Request,
        line: StartLine::Request(RequestLine {
            method: WireBytes::from("POST"),
            target: WireBytes::from("/upload"),
            version: HttpVersion::Http11,
        }),
        headers,
        raw_head: b"POST /upload HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        anomalies: Vec::new(),
        started_at: OffsetDateTime::UNIX_EPOCH,
        headers_done_at: None,
    }))
}

fn body(flow: FlowId, bytes: Vec<u8>) -> Record {
    let len = bytes.len() as u64;
    Record::Body(Box::new(BodyEnd {
        flow,
        kind: MessageKind::Request,
        content: BodyContent::Bytes(bytes),
        observed_len: Some(len),
        completeness: Completeness::Complete,
        delivery: Delivery::Buffered,
        done_at: None,
        trailers: None,
    }))
}

fn end(flow: FlowId) -> Record {
    Record::FlowEnd(FlowEnd {
        flow,
        state: FlowState::Complete,
        ended_at: OffsetDateTime::UNIX_EPOCH,
        error: None,
        tunnel: None,
    })
}

/// A whole flow whose request body is `bytes`: four records.
fn send_flow(tx: &Sender, bytes: Vec<u8>) -> FlowId {
    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");
    tx.send_blocking(body(id, bytes)).expect("body");
    tx.send_blocking(end(id)).expect("end");
    id
}

/// A 2 KiB body unique to `n`.
fn unique(n: u64) -> Vec<u8> {
    let mut bytes = vec![b'.'; 2048];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    bytes
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    // Hang guard only: slow CI runners need far longer than a developer machine.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect(sql)
}

fn committed(handle: &CaptureHandle) -> u64 {
    handle
        .status()
        .writer
        .map_or(0, |stats| stats.committed_records)
}

/// Deletes flows as `flows rm` would, so their bodies become unreferenced.
fn delete_flows(rig: &Rig, sql_where: &str) {
    let conn = Connection::open(rig.dir.db_path()).expect("raw open");
    conn.busy_timeout(Duration::from_secs(5)).expect("busy");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    conn.execute_batch(&format!("DELETE FROM flows WHERE {sql_where}"))
        .expect("delete");
}

fn blob_rows(rig: &Rig) -> i64 {
    count(&rig.reader(), "SELECT count(*) FROM blobs")
}

fn failure(state: &CaptureState) -> &CaptureFailure {
    state
        .failure()
        .unwrap_or_else(|| panic!("not failed: {state:?}"))
}

#[test]
fn every_transition_is_explicit() {
    let f = |n: i64| CaptureFailure {
        reason: FailReason::Panicked,
        since: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(n),
    };
    let capturing = CaptureState::Capturing;
    let failed = CaptureState::CaptureFailed(f(1));
    let resuming = CaptureState::Resuming(f(1));
    let stopped = CaptureState::Stopped;
    let events = [
        CaptureEvent::Failed(f(2)),
        CaptureEvent::ResumeBegin,
        CaptureEvent::ResumeDone,
        CaptureEvent::ResumeAborted,
        CaptureEvent::Stop,
    ];
    // Rows: states; columns: the events above. `None` is a BadTransition.
    let table: [(&CaptureState, [Option<CaptureState>; 5]); 4] = [
        (
            &capturing,
            [
                Some(CaptureState::CaptureFailed(f(2))),
                None,
                None,
                None,
                Some(CaptureState::Stopped),
            ],
        ),
        (
            &failed,
            [
                // The first failure is kept.
                Some(CaptureState::CaptureFailed(f(1))),
                Some(CaptureState::Resuming(f(1))),
                None,
                None,
                Some(CaptureState::Stopped),
            ],
        ),
        (
            &resuming,
            [
                None,
                None,
                Some(CaptureState::Capturing),
                Some(CaptureState::CaptureFailed(f(1))),
                Some(CaptureState::Stopped),
            ],
        ),
        (&stopped, [None, None, None, None, None]),
    ];
    for (state, expected) in table {
        for (event, want) in events.iter().zip(expected) {
            let got = state.next(event.clone());
            match want {
                Some(want) => assert_eq!(got, Ok(want), "{state:?} on {event:?}"),
                None => assert_eq!(
                    got,
                    Err(BadTransition {
                        from: state.as_str(),
                        event: event.as_str(),
                    }),
                    "{state:?} on {event:?}"
                ),
            }
        }
    }
    assert_eq!(
        [&capturing, &failed, &resuming, &stopped].map(CaptureState::as_str),
        ["capturing", "capture-failed", "resuming", "stopped"]
    );
}

#[test]
fn failure_reasons_have_stable_codes() {
    let cases = [
        (
            WriteError::Budget(BudgetLimit::Store { used: 2, max: 1 }),
            "budget-store",
        ),
        (
            WriteError::Budget(BudgetLimit::Free { free: 1, min: 2 }),
            "budget-free",
        ),
        (WriteError::DiskFull("x".to_owned()), "disk-full"),
        (WriteError::Stalled(Duration::from_secs(30)), "stalled"),
        (WriteError::Io("x".to_owned()), "io"),
        (WriteError::Constraint("x".to_owned()), "database"),
        (WriteError::Panicked, "panicked"),
    ];
    for (err, code) in cases {
        assert_eq!(FailReason::from(&err).code(), code, "{err}");
    }
    let text = FailReason::Budget(BudgetLimit::Free { free: 5, min: 9 }).to_string();
    assert!(text.contains("budget.min-free-mib"), "{text}");
}

#[test]
fn the_guard_admits_until_a_batch_would_reach_a_limit() {
    let guard = BudgetGuard::new(budget());
    guard.measured(Usage {
        store_bytes: MAX_STORE - 10 * MIB,
        free_bytes: 100 * 1024 * MIB,
    });
    guard.admit(MIB).expect("fits");
    // Counted twice: WAL and database.
    assert_eq!(guard.estimate().store_bytes, MAX_STORE - 8 * MIB);
    assert_eq!(
        guard.admit(4 * MIB),
        Err(BudgetLimit::Store {
            used: MAX_STORE,
            max: MAX_STORE
        })
    );
    assert_eq!(
        guard.estimate().store_bytes,
        MAX_STORE - 8 * MIB,
        "unchanged"
    );
    guard.admit(0).expect("nothing always fits");

    guard.measured(Usage {
        store_bytes: 0,
        free_bytes: MIN_FREE + MIB,
    });
    assert!(matches!(guard.admit(MIB), Err(BudgetLimit::Free { .. })));
}

/// The timer sees the budget reached while senders wait for room: capture
/// stops, the waiting sender is released at once, later flows relay
/// uncaptured and are counted, and the project stays consistent.
#[test]
fn budget_reached_on_the_timer_fails_capture_and_releases_senders() {
    let rig = rig();
    let sup = rig.start_custom(
        WriterConfig {
            queue_records: 8,
            ..writer_config()
        },
        budget(),
    );
    let handle = sup.handle();
    assert_eq!(handle.state(), CaptureState::Capturing);
    let tx = handle.sender().expect("capturing");
    send_flow(&tx, unique(1));
    wait_until("the first flow", || committed(&handle) == 4);

    // The writer cannot commit (another connection holds the write lock),
    // so the queue fills and a sender waits for room.
    let lock = Connection::open(rig.dir.db_path()).expect("raw");
    lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
    for _ in 0..8 {
        tx.try_start_flow(start()).expect("room");
    }
    let waiting = {
        let tx = tx.clone();
        std::thread::spawn(move || tx.start_flow_blocking(start()))
    };
    std::thread::sleep(Duration::from_millis(30));
    assert!(!waiting.is_finished(), "waits for room");

    rig.probes.set(10 * MIB, MIN_FREE - 1);
    let failed_at = Instant::now();
    let state = sup.check_now();
    let result = waiting.join().expect("join");
    // Hang guard only: the failure must release the sender, not leave it blocked.
    assert!(failed_at.elapsed() < Duration::from_secs(30));
    assert!(matches!(result, Err(SendError::Failed(..))), "{result:?}");
    let f = failure(&state);
    assert_eq!(
        f.reason,
        FailReason::Budget(BudgetLimit::Free {
            free: MIN_FREE - 1,
            min: MIN_FREE
        })
    );
    assert_eq!(f.since, rig.clock.at());
    assert!(matches!(
        tx.try_send(end(FlowId(1))),
        Err(TrySendError::Failed(..))
    ));

    // The failure stays: time passes, the disk looks fine again, and the
    // state still says why and since when.
    rig.clock.0.fetch_add(60, Ordering::Relaxed);
    rig.probes.healthy();
    let later = sup.check_now();
    assert_eq!(failure(&later), f);
    assert!(handle.sender().is_none());
    assert!(handle.sender().is_none());
    let status = handle.status();
    assert_eq!(status.flows_not_captured, 2);
    assert_eq!(status.state.as_str(), "capture-failed");
    assert_eq!(
        status.writer.expect("stats").discarded_records,
        8,
        "the queued records are discarded and counted"
    );

    drop(lock);
    drop(sup);
    assert_eq!(count(&rig.reader(), "SELECT count(*) FROM flows"), 1);
    rig.assert_consistent();
}

/// bn-hg6e: the budget fails capture while the writer holds a batch open
/// (a long batch window). The batch still commits, `commit_senders` names the
/// failed writer although capture hands out no sender, and its mark settles
/// only with the batch in the database (`CommitMark::settled`).
#[test]
fn a_failed_writer_still_commits_its_batch_and_is_named_by_commit_senders() {
    let rig = rig();
    let sup = rig.start_custom(
        WriterConfig {
            batch_window: Duration::from_secs(60),
            ..writer_config()
        },
        budget(),
    );
    let handle = sup.handle();
    let tx = handle.sender().expect("capturing");
    send_flow(&tx, unique(1));
    // The batch is open: the writer took the records and waits for more.
    wait_until("the writer to take the batch", || {
        handle
            .status()
            .writer
            .is_some_and(|w| w.queued_records == 0 && w.committed_records == 0)
    });
    let mark = tx.mark();

    // The writer fails from outside, as on the budget timer, but its guard
    // has measured nothing, so the open batch is still admitted.
    sup.inner
        .core()
        .writer
        .as_ref()
        .expect("writer")
        .fail_capture(WriteError::Budget(BudgetLimit::Free {
            free: MIN_FREE - 1,
            min: MIN_FREE,
        }));
    let state = handle.state();
    assert!(state.failure().is_some(), "{state:?}");
    assert!(handle.sender().is_none(), "capture refuses new flows");
    let senders = handle.commit_senders();
    assert_eq!(senders.len(), 1, "the failed writer is still named");

    wait_until("the mark to settle", || mark.settled());
    assert_eq!(
        count(&rig.reader(), "SELECT count(*) FROM flows"),
        1,
        "the flow was committed after the failure"
    );
    drop(sup);
    rig.assert_consistent();
}

/// A burst between two measurements: the guard refuses the batch before it
/// is written, the writer fails with the budget, and nothing of the batch
/// is in the project.
#[test]
fn the_guard_stops_a_large_batch_before_it_is_written() {
    let rig = rig();
    rig.probes.set(MAX_STORE - 3 * MIB, 100 * 1024 * MIB);
    let sup = rig.start();
    let handle = sup.handle();
    let tx = handle.sender().expect("capturing");
    send_flow(&tx, unique(1));
    wait_until("the small flow", || committed(&handle) == 4);

    let id = tx.start_flow_blocking(start()).expect("start");
    tx.send_blocking(request_head(id)).expect("head");
    let _ = tx.send_blocking(body(id, vec![7; 2 * 1024 * 1024]));
    wait_until("capture to fail", || {
        handle.state().as_str() == "capture-failed"
    });
    let state = handle.state();
    assert!(
        matches!(
            failure(&state).reason,
            FailReason::Budget(BudgetLimit::Store { max: MAX_STORE, .. })
        ),
        "{state:?}"
    );
    assert!(handle.sender().is_none());
    drop(sup);
    let reader = rig.reader();
    // The start and head may have committed in an earlier batch; the body
    // never did.
    assert!(count(&reader, "SELECT count(*) FROM flows") <= 2);
    assert_eq!(
        count(&reader, "SELECT count(*) FROM blobs WHERE size > 4096"),
        0
    );
    assert_eq!(rig.blob_files(), 1, "no file of the refused body is left");
    rig.assert_consistent();
}

#[test]
fn approaching_the_budget_warns_and_collects() {
    let rig = rig();
    let sup = rig.start();
    let handle = sup.handle();
    let tx = handle.sender().expect("capturing");
    for n in 0..3 {
        send_flow(&tx, unique(n));
    }
    wait_until("the flows", || committed(&handle) == 12);
    delete_flows(&rig, "id <= 2");

    rig.probes.set(MAX_STORE / 100 * 95, 100 * 1024 * MIB);
    assert_eq!(sup.check_now(), CaptureState::Capturing);
    let status = handle.status();
    assert_eq!(
        status.warning,
        Some(BudgetLimit::Store {
            used: MAX_STORE / 100 * 95,
            max: MAX_STORE
        })
    );
    // The warning asked for a collection; a later tick collects its answer.
    wait_until("the collection", || {
        let _ = sup.check_now();
        handle.status().gc.runs >= 1
    });
    assert_eq!(handle.status().gc.total.rows_deleted, 2);
    assert_eq!(blob_rows(&rig), 1);

    // Space again: the warning goes.
    rig.probes.healthy();
    let _ = sup.check_now();
    assert_eq!(handle.status().warning, None);

    rig.probes.set(10 * MIB, MIN_FREE * 2 - 1);
    let _ = sup.check_now();
    assert!(matches!(
        handle.status().warning,
        Some(BudgetLimit::Free { .. })
    ));
}

/// Space freed: resume refuses while still exhausted, then succeeds; the
/// flow left live becomes interrupted, IDs given out by the failed writer
/// are never given out again, and new flows are captured.
#[test]
fn resume_after_space_is_freed_continues_flow_ids_and_captures_again() {
    #[derive(Default)]
    struct Watch {
        resets: AtomicU64,
        flows: Mutex<Vec<FlowId>>,
    }
    impl crate::queue::CommitWatch for Watch {
        fn commits_changed(&self) {}
        fn flows_changed(&self, flows: &[FlowId]) {
            self.flows
                .lock()
                .expect("watch lock")
                .extend_from_slice(flows);
        }
        fn reset_required(&self) {
            self.resets.fetch_add(1, Ordering::Relaxed);
        }
    }
    let rig = rig();
    let sup = rig.start_custom(
        WriterConfig {
            queue_records: 8,
            ..writer_config()
        },
        budget(),
    );
    let handle = sup.handle();
    let watch = Arc::new(Watch::default());
    let commit_watch: Arc<dyn crate::queue::CommitWatch> = watch.clone();
    handle.watch_commits(&commit_watch);
    assert!(matches!(
        sup.resume(&rig.acquired.lock),
        Err(ResumeError::NotFailed("capturing"))
    ));
    let tx = handle.sender().expect("capturing");
    for n in 0..3 {
        send_flow(&tx, unique(n));
    }
    let live = tx.start_flow_blocking(start()).expect("live flow");
    assert_eq!(live, FlowId(4));
    wait_until("the flows", || committed(&handle) == 13);

    // IDs 5 and 6 are given out, then lost with the queue.
    let lock = Connection::open(rig.dir.db_path()).expect("raw");
    lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
    assert_eq!(tx.try_start_flow(start()).expect("queued"), FlowId(5));
    assert_eq!(tx.try_start_flow(start()).expect("queued"), FlowId(6));
    rig.probes.set(MAX_STORE, 100 * 1024 * MIB);
    let state = sup.check_now();
    let first = failure(&state).clone();
    drop(lock);

    // Still full: refused, and the failure is unchanged.
    rig.clock.0.fetch_add(10, Ordering::Relaxed);
    let err = sup.resume(&rig.acquired.lock).expect_err("still full");
    assert!(watch.resets.load(Ordering::Relaxed) >= 1);
    assert!(
        matches!(err, ResumeError::StillExhausted(BudgetLimit::Store { .. })),
        "{err}"
    );
    assert_eq!(handle.state(), CaptureState::CaptureFailed(first.clone()));
    assert!(handle.sender().is_none());

    // Space freed.
    rig.probes.healthy();
    let report = sup.resume(&rig.acquired.lock).expect("resume");
    assert_eq!(report.cleared, first);
    assert_eq!(report.last_flow_id, 6);
    // The refused resume already ran recovery (it runs before the
    // measurement, since the collection after it may free the space).
    assert_eq!(report.recovery.flows_interrupted, 0);
    assert_eq!(handle.state(), CaptureState::Capturing);
    assert_eq!(handle.status().resumes, 1);

    let reader = rig.reader();
    let state: String = reader
        .query_row("SELECT state FROM flows WHERE id = 4", [], |r| r.get(0))
        .expect("flow 4");
    assert_eq!(state, FlowState::Interrupted.as_str());

    // The old sender stays failed; a new one captures, after the lost IDs.
    assert!(matches!(
        tx.try_start_flow(start()),
        Err(TrySendError::Failed(..))
    ));
    let tx = handle.sender().expect("capturing again");
    let id = send_flow(&tx, unique(9));
    assert_eq!(id, FlowId(7));
    wait_until("the new flow", || committed(&handle) == 4);
    wait_until("the resumed writer notifies the existing watcher", || {
        watch.flows.lock().expect("watch lock").contains(&id)
    });
    assert_eq!(count(&reader, "SELECT count(*) FROM flows"), 5);
    assert_eq!(count(&reader, "SELECT max(id) FROM flows"), 7);
    assert!(sup.shutdown().expect("clean").is_some());
    rig.assert_consistent();
}

/// A real `SQLITE_FULL` (the database's page limit), which the budget did
/// not foresee: capture-failed with `disk-full`, a consistent project, and
/// resume captures again.
#[test]
fn a_real_full_database_is_capture_failed_and_resume_recovers() {
    let rig = rig();
    let first = Arc::new(AtomicBool::new(true));
    let starter: StartWriter = {
        let first = Arc::clone(&first);
        Box::new(move |dir, lock, supervision| {
            let conn = open::open_write(dir, lock)?;
            if first.swap(false, Ordering::Relaxed) {
                let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
                conn.pragma_update(None, "max_page_count", pages + 40)?;
            }
            let checkpoint = open::open_write(dir, lock)?;
            let blobs = BlobStore::open(dir, BLOBS).map_err(StartError::Blob)?;
            Writer::spawn_supervised(
                conn,
                checkpoint,
                writer_config(),
                StoreBlobs::new(blobs),
                supervision,
            )
        })
    };
    let sup = CaptureSupervisor::start_with(
        rig.parts(writer_config(), budget()),
        &rig.acquired.lock,
        starter,
    )
    .expect("start");
    let handle = sup.handle();
    let tx = handle.sender().expect("capturing");
    let mut n = 0_u64;
    loop {
        assert!(n < 10_000, "the database never filled");
        let Ok(id) = tx.start_flow_blocking(start()) else {
            break;
        };
        if tx.send_blocking(request_head(id)).is_err() {
            break;
        }
        // Inline bodies, so the pages fill.
        let mut bytes = vec![0_u8; 900];
        bytes[..8].copy_from_slice(&n.to_le_bytes());
        if tx.send_blocking(body(id, bytes)).is_err() || tx.send_blocking(end(id)).is_err() {
            break;
        }
        n += 1;
    }
    let state = handle.state();
    assert_eq!(failure(&state).reason.code(), "disk-full", "{state:?}");
    assert_eq!(failure(&state).since, rig.clock.at());
    assert!(handle.sender().is_none());

    let report = sup.resume(&rig.acquired.lock).expect("resume");
    assert!(report.last_flow_id > 0);
    let tx = handle.sender().expect("capturing again");
    let id = send_flow(&tx, unique(1));
    assert!(id.0 > report.last_flow_id);
    wait_until("the new flow", || committed(&handle) == 4);
    drop(sup);
    rig.assert_consistent();
}

#[test]
fn starting_over_budget_starts_capture_failed() {
    let rig = rig();
    rig.probes.set(10 * MIB, MIN_FREE);
    let sup = rig.start();
    let handle = sup.handle();
    let state = handle.state();
    assert_eq!(failure(&state).reason.code(), "budget-free");
    assert!(handle.sender().is_none());
    assert!(handle.status().writer.is_none());
    rig.probes.healthy();
    sup.resume(&rig.acquired.lock).expect("resume");
    let tx = handle.sender().expect("capturing");
    assert_eq!(send_flow(&tx, unique(1)), FlowId(1));
    assert!(sup.shutdown().expect("clean").is_some());
}

#[test]
fn a_failed_measurement_is_shown_and_does_not_stop_capture() {
    let rig = rig();
    let sup = rig.start();
    rig.probes.broken.store(true, Ordering::Relaxed);
    assert_eq!(sup.check_now(), CaptureState::Capturing);
    let status = sup.handle().status();
    assert_eq!(status.probe_error.as_deref(), Some("probe broken"));
    rig.probes.broken.store(false, Ordering::Relaxed);
    let _ = sup.check_now();
    assert_eq!(sup.handle().status().probe_error, None);
}

#[test]
fn system_probes_measure_a_real_store() {
    let rig = rig();
    let sup = rig.start();
    let tx = sup.handle().sender().expect("capturing");
    for n in 0..4 {
        send_flow(&tx, unique(n));
    }
    wait_until("the flows", || committed(&sup.handle()) == 16);
    let store = SystemProbes.store_bytes(&rig.dir).expect("store");
    let db = std::fs::metadata(rig.dir.db_path()).expect("db").len();
    assert!(store >= db + 4 * 2048, "{store} < {db} + blobs");
    assert!(SystemProbes.free_bytes(&rig.dir).expect("free") > 0);
}

/// Shared bodies stay while any flow refers to them; only unreferenced rows
/// and their files go.
#[test]
fn collection_removes_only_unreferenced_blobs() {
    let rig = rig();
    let sup = rig.start();
    let handle = sup.handle();
    let tx = handle.sender().expect("capturing");
    send_flow(&tx, unique(1)); // flow 1: deleted, body unique
    send_flow(&tx, unique(2)); // flow 2: deleted, body shared with 3
    send_flow(&tx, unique(2)); // flow 3: kept
    send_flow(&tx, unique(4)); // flow 4: kept
    wait_until("the flows", || committed(&handle) == 16);
    assert_eq!(blob_rows(&rig), 3);
    assert_eq!(rig.blob_files(), 3);

    delete_flows(&rig, "id IN (1, 2)");
    let outcome = sup.collect_garbage_now().expect("gc");
    assert!(
        matches!(outcome, GcOutcome::Collected(r) if r.rows_deleted == 1 && r.files_removed == 1),
        "{outcome:?}"
    );
    assert_eq!(blob_rows(&rig), 2);
    assert_eq!(rig.blob_files(), 2);
    let outcome = sup.collect_garbage_now().expect("gc");
    assert!(matches!(outcome, GcOutcome::Collected(r) if r.rows_deleted == 0));
    drop(sup);
    rig.assert_consistent();
}

#[test]
fn collection_never_runs_while_a_backup_holds_the_gate() {
    let rig = rig();
    let sup = rig.start();
    let handle = sup.handle();
    let tx = handle.sender().expect("capturing");
    send_flow(&tx, unique(1));
    wait_until("the flow", || committed(&handle) == 4);
    delete_flows(&rig, "id = 1");

    let pause = rig.gate.pause();
    assert!(matches!(
        sup.collect_garbage_now().expect("gc"),
        GcOutcome::Paused
    ));
    assert_eq!(blob_rows(&rig), 1);
    assert_eq!(rig.blob_files(), 1);
    // A scheduled collection is held off too.
    sup.note_deletions();
    std::thread::sleep(Duration::from_millis(50));
    let _ = sup.check_now();
    assert_eq!(blob_rows(&rig), 1);
    assert!(handle.status().gc.paused >= 1);

    drop(pause);
    assert!(matches!(
        sup.collect_garbage_now().expect("gc"),
        GcOutcome::Collected(r) if r.rows_deleted == 1
    ));
    assert_eq!(rig.blob_files(), 0);
}

#[test]
fn one_collection_is_bounded_and_the_scheduler_continues() {
    let rig = rig();
    let sup = rig.start();
    let handle = sup.handle();
    let tx = handle.sender().expect("capturing");
    for n in 0..20 {
        send_flow(&tx, unique(n));
    }
    wait_until("the flows", || committed(&handle) == 80);
    delete_flows(&rig, "1 = 1");

    let rows = |o: GcOutcome| match o {
        GcOutcome::Collected(r) => r.rows_deleted,
        other => panic!("{other:?}"),
    };
    assert_eq!(rows(sup.collect_garbage_now().expect("gc")), 8);
    assert_eq!(blob_rows(&rig), 12);

    // The monitor, told of deletions, collects the rest in bounded runs:
    // a full run asks for another.
    sup.note_deletions();
    wait_until("the scheduled collections", || {
        handle.status().gc.total.rows_deleted == 20
    });
    let gc = handle.status().gc;
    assert_eq!(gc.total.rows_deleted, 20);
    assert!(gc.runs >= 3, "{gc:?}");
}

/// Under steady load, a collection waits for the batch being written and
/// then holds the writer for at most one bounded run: no record waits for
/// its commit longer than [`COMMIT_DELAY_BOUND`].
#[test]
fn a_collection_does_not_delay_commits_beyond_the_bound() {
    /// Hang guard only (wall time is not a performance measure on a slow
    /// runner). What proves the bound is deterministic: every run deletes
    /// exactly `gc_rows` (256) rows, and commits go on around the runs.
    const COMMIT_DELAY_BOUND: Duration = Duration::from_secs(30);
    let rig = rig();
    let sup = rig.start_custom(
        writer_config(),
        BudgetConfig {
            gc_rows: 256,
            ..budget()
        },
    );
    let handle = sup.handle();
    let tx = handle.sender().expect("capturing");
    for n in 0..768 {
        send_flow(&tx, unique(n));
    }
    wait_until("the flows", || committed(&handle) == 768 * 4);
    delete_flows(&rig, "1 = 1");

    let stop = Arc::new(AtomicBool::new(false));
    let load = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut n = 1_000_000;
            while !stop.load(Ordering::Relaxed) {
                send_flow(&tx, unique(n));
                n += 1;
            }
        })
    };
    let worst = Arc::new(Mutex::new(Duration::ZERO));
    let sampler = {
        let (handle, stop, worst) = (handle.clone(), Arc::clone(&stop), Arc::clone(&worst));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(age) = handle.status().writer.and_then(|s| s.oldest_uncommitted) {
                    let mut w = worst.lock().expect("lock");
                    *w = (*w).max(age);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        })
    };
    std::thread::sleep(Duration::from_millis(50));
    let before = handle.status().writer.expect("stats").committed_batches;
    for _ in 0..3 {
        let outcome = sup.collect_garbage_now().expect("gc");
        assert!(matches!(outcome, GcOutcome::Collected(r) if r.rows_deleted == 256));
    }
    // The load is still running: commits must keep coming after the collections.
    wait_until("commits after the collections", || {
        handle
            .status()
            .writer
            .is_some_and(|s| s.committed_batches > before + 3)
    });
    stop.store(true, Ordering::Relaxed);
    load.join().expect("load");
    sampler.join().expect("sampler");

    let status = handle.status();
    assert!(
        status.writer.expect("stats").committed_batches > before + 3,
        "commits went on around the collections"
    );
    let worst = *worst.lock().expect("lock");
    assert!(
        worst < COMMIT_DELAY_BOUND,
        "a record waited {worst:?} for its commit"
    );
    assert!(status.gc.max_took < COMMIT_DELAY_BOUND, "{:?}", status.gc);
    assert_eq!(status.gc.total.rows_deleted, 768);
}

#[test]
fn a_collection_needs_a_running_writer() {
    let rig = rig();
    rig.probes.set(MAX_STORE, 100 * 1024 * MIB);
    let sup = rig.start();
    assert!(matches!(
        sup.collect_garbage_now(),
        Err(GcError::WriterGone)
    ));
}

const CLAIM_GUARD: Duration = Duration::from_secs(10);

fn submit_reply<R: Send + 'static>(
    capture: &CaptureHandle,
    work: impl FnOnce() -> R + Send + 'static,
) -> (ControlGuard, Receiver<R>) {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let job = crate::writer::WriterJob::no_flow_change(move |_, _| {
        let _ = tx.try_send(work());
    });
    let admission = capture
        .inner
        .core()
        .writer
        .as_ref()
        .expect("writer")
        .job_admission(job, false);
    (admission.wait(CLAIM_GUARD).expect("admitted"), rx)
}

#[test]
fn completion_deadline_withdraws_a_queued_job_and_releases_its_captures() {
    let rig = rig();
    let capture = rig.start();
    let handle = capture.handle();
    let (entered, started) = std::sync::mpsc::channel();
    let (release, held) = std::sync::mpsc::channel();
    let (_hold, holder) = submit_reply(&handle, move || {
        entered.send(()).expect("writer entered");
        held.recv_timeout(CLAIM_GUARD).expect("release writer");
    });
    started.recv_timeout(CLAIM_GUARD).expect("writer held");
    let (called, was_called) = std::sync::mpsc::channel();
    let (guard, reply) = submit_reply(&handle, move || {
        called.send(()).expect("job should have been withdrawn");
    });

    // Drive the deadline branch while the job is still queued.
    assert!(matches!(
        claimed_reply(&reply, guard),
        Err(GcError::Timeout)
    ));
    assert_eq!(was_called.try_recv(), Err(TryRecvError::Disconnected));
    release.send(()).expect("release writer");
    holder.recv_timeout(CLAIM_GUARD).expect("holder replied");
}

#[test]
fn completion_deadline_reaps_the_result_of_an_already_claimed_job() {
    let rig = rig();
    let capture = rig.start();
    let (entered, started) = std::sync::mpsc::channel();
    let (release, held) = std::sync::mpsc::channel();
    let (guard, reply) = submit_reply(&capture.handle(), move || {
        entered.send(()).expect("writer entered");
        held.recv_timeout(CLAIM_GUARD).expect("release claimed job");
        42
    });
    started
        .recv_timeout(CLAIM_GUARD)
        .expect("writer claimed job");
    std::thread::scope(|scope| {
        // Drive the same deadline branch after the queue has handed off
        // the job. The caller now needs the actual result.
        let caller = scope.spawn(move || claimed_reply(&reply, guard));
        release.send(()).expect("release writer");
        assert_eq!(caller.join().expect("caller").expect("claimed reply"), 42);
    });
}

/// bn-2025i: one look that finds the store lost, or one that cannot tell, is
/// nothing; two in a row that find it lost end capture for good.
#[test]
fn a_store_is_lost_only_after_two_looks_in_a_row() {
    let rig = rig();
    let sup = CaptureSupervisor::start(rig.parts(writer_config(), budget()), &rig.acquired.lock)
        .expect("start");
    let loss = StoreLoss {
        entry: "project.db",
        replaced: true,
    };
    let looks = |script: Vec<io::Result<Option<StoreLoss>>>| {
        let (seen, calls) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let count = script.len() as u64;
        let mut script = script.into_iter();
        let (looked, called) = (Arc::clone(&seen), Arc::clone(&calls));
        sup.handle().watch_store(
            move || {
                let answer = script.next().unwrap_or(Ok(None));
                looked.fetch_add(1, Ordering::SeqCst);
                answer
            },
            move |_| {
                called.fetch_add(1, Ordering::SeqCst);
            },
        );
        // One more than the script (the monitor looks too): the last answer
        // was acted on.
        while seen.load(Ordering::SeqCst) <= count && calls.load(Ordering::SeqCst) == 0 {
            sup.inner.look_at_store();
        }
        calls.load(Ordering::SeqCst)
    };
    let error = || Err(io::Error::other("stale"));
    let single = vec![
        Ok(Some(loss)),
        Ok(None),
        Ok(Some(loss)),
        error(),
        Ok(Some(loss)),
        Ok(None),
    ];
    assert_eq!(looks(single), 0);
    assert_eq!(looks(vec![error(), error(), error()]), 0);
    assert!(matches!(sup.handle().state(), CaptureState::Capturing));

    assert_eq!(looks(vec![Ok(Some(loss)), Ok(Some(loss))]), 1);
    let state = sup.handle().state();
    let reason = state.failure().map(|f| f.reason.code());
    assert_eq!(reason, Some("store-gone"));
    assert!(sup.resume(&rig.acquired.lock).is_err(), "it cannot resume");
}

/// bn-2025i: before the looks find a store replaced, bodies are neither
/// written to nor collected from the store that took its place.
#[test]
fn a_replacement_store_gets_no_blobs_and_loses_none() {
    let rig = rig();
    let sup = rig.start();
    let handle = sup.handle();
    let tx = handle.sender().expect("sender");
    send_flow(&tx, unique(1));
    wait_until("the first flow", || {
        rig.blob_files() == 1 && committed(&handle) == 4
    });
    delete_flows(&rig, "1 = 1");

    // The new store has the same blob file.
    let moved = rig.dir.root().join("moved");
    let copy = std::process::Command::new("cp")
        .arg("-a")
        .args([rig.dir.store(), &moved])
        .status();
    assert!(copy.expect("cp").success());
    let old = rig.dir.root().join("old");
    std::fs::rename(rig.dir.store(), &old).expect("take the store");
    std::fs::rename(&moved, rig.dir.store()).expect("put another there");

    send_flow(&tx, unique(2));
    wait_until("the second flow", || committed(&handle) == 8);
    drop(tx);
    sup.inner.core().gc_wanted = true;
    let fanouts = || std::fs::read_dir(old.join("blobs")).expect("blobs");
    let files = || {
        fanouts()
            .filter_map(|d| std::fs::read_dir(d.expect("entry").path()).ok())
            .map(Iterator::count)
            .sum::<usize>()
    };
    wait_until("the collection", || {
        let mut core = sup.inner.core();
        sup.inner.poll_gc(&mut core);
        sup.inner.schedule_gc(&mut core);
        drop(core);
        files() == 1
    });
    assert_eq!(rig.blob_files(), 1, "the new store has what it had");
    let first = blake3::hash(&unique(1)).to_hex();
    let kept = rig.dir.blobs_dir().join(&first[..2]).join(&first[2..]);
    assert!(kept.exists(), "the blob of the new store was collected");
    sup.shutdown().expect("shutdown");
}

/// bn-1bpsq: the drain of a stop shows as progress, so an engine whose disk
/// is only slow is not taken for a stuck one.
#[test]
fn the_drain_of_a_stop_is_progress() {
    let rig = rig();
    let supervisor = rig.start_custom(
        WriterConfig {
            // Nothing is committed before the stop.
            batch_window: Duration::from_secs(600),
            ..writer_config()
        },
        budget(),
    );
    let handle = supervisor.handle();
    let sender = handle.sender().expect("capturing");
    let before = crate::progress::steps();
    sender.start_flow_blocking(start()).expect("flow");
    drop(sender);
    supervisor.shutdown().expect("drained");
    assert!(crate::progress::steps() > before);
}
