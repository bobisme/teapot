//! Ends the process when the engine's own end is stuck (bn-1bpsq).
//!
//! The end waits for the disk in many places: rows, the store writer's last
//! commit, the log, the lock. On a file system that does not answer (a dead
//! network mount) such a wait never returns. A thread that touches no file
//! looks for progress from the moment an end is asked for. After
//! [`END_STALL`] without any it exits the process with
//! [`FORCED_EXIT_STATUS`]. Every step of the end is progress, and so is every
//! step on the disk (`teapot_store::progress`): a record, one body file
//! synced, a commit, a part of a backup or of a long query. A slow disk
//! therefore keeps its time. Only one call to the system that itself takes the whole limit looks
//! the same as a dead disk. The thread ends with the engine.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::clock::SystemClock;
use crate::engine::FORCED_EXIT_STATUS;

/// How long an end may go without progress.
pub const END_STALL: Duration = Duration::from_secs(300);

/// How long the reason may take to be written: standard error or the log may
/// be on the file system that does not answer.
const REASON_BOUND: Duration = Duration::from_secs(2);

/// The steps on the disk so far; any change is progress.
type Written = Box<dyn Fn() -> u64 + Send>;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Starts the watch; the engine's shutdown holds it. After the engine's end
/// it does nothing.
#[derive(Clone)]
pub struct EndArm(Arc<State>);

struct State {
    limit: Duration,
    /// Taken by the thread, or by the engine's end.
    written: Mutex<Option<Written>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    steps: AtomicU64,
    ended: Mutex<bool>,
    wake: Condvar,
}

impl std::fmt::Debug for EndArm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EndArm")
    }
}

impl EndArm {
    /// An end was asked for: starts the thread, once.
    pub fn arm(&self) {
        self.arm_with(exit_stuck);
    }

    fn arm_with(&self, stuck: impl FnOnce(Duration) + Send + 'static) {
        let mut thread = locked(&self.0.thread);
        let Some(written) = locked(&self.0.written).take() else {
            return;
        };
        let state = Arc::clone(&self.0);
        // Without the thread the end only has no bound, as before.
        *thread = std::thread::Builder::new()
            .name("teapot-end".to_owned())
            .spawn(move || {
                if state.watch(&written) {
                    stuck(state.limit);
                }
            })
            .ok();
    }
}

impl State {
    /// True when the end is stuck, false when the engine ended.
    fn watch(&self, written: &Written) -> bool {
        let every = (self.limit / 10).min(Duration::from_secs(1));
        let mark = || (self.steps.load(Ordering::Relaxed), written());
        let clock = SystemClock::shared();
        let mut stall = Stall::new(self.limit, clock.monotonic(), mark());
        let mut ended = locked(&self.ended);
        loop {
            if *ended {
                return false;
            }
            if stall.is_over(clock.monotonic(), mark()) {
                return true;
            }
            ended = self
                .wake
                .wait_timeout(ended, every)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// The time since the last progress.
struct Stall {
    limit: Duration,
    since: Duration,
    mark: (u64, u64),
}

impl Stall {
    const fn new(limit: Duration, now: Duration, mark: (u64, u64)) -> Self {
        Self {
            limit,
            since: now,
            mark,
        }
    }

    fn is_over(&mut self, now: Duration, mark: (u64, u64)) -> bool {
        if mark != self.mark {
            self.mark = mark;
            self.since = now;
        }
        now.saturating_sub(self.since) >= self.limit
    }
}

/// The engine's side: dropped when the engine has ended.
pub struct EndWatch(EndArm);

impl EndWatch {
    /// A watch that is not armed yet. `written` must not wait for a disk.
    pub fn new(limit: Duration, written: impl Fn() -> u64 + Send + 'static) -> Self {
        Self(EndArm(Arc::new(State {
            limit,
            written: Mutex::new(Some(Box::new(written))),
            thread: Mutex::new(None),
            steps: AtomicU64::new(0),
            ended: Mutex::new(false),
            wake: Condvar::new(),
        })))
    }

    /// What starts it.
    pub fn starter(&self) -> EndArm {
        self.0.clone()
    }

    /// A step of the end is done.
    pub fn step(&self) {
        self.0.0.steps.fetch_add(1, Ordering::Relaxed);
    }
}

impl Drop for EndWatch {
    fn drop(&mut self) {
        let state = &self.0.0;
        let thread = {
            let mut thread = locked(&state.thread);
            drop(locked(&state.written).take());
            thread.take()
        };
        *locked(&state.ended) = true;
        state.wake.notify_all();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

/// Runs `write`, which logs or prints, on a thread of its own and waits at
/// most two seconds for it.
///
/// The thread that logs or prints writes standard error itself, so where that
/// does not answer a plain call never returns (the log file has a writer of its
/// own, bn-2t1km). What asks for the end, or must still act during it, says
/// things through this, and only after it has acted.
pub fn say(write: impl FnOnce() + Send + 'static) {
    if let Some(done) = say_aside(write) {
        let _ = done.recv_timeout(REASON_BOUND);
    }
}

/// [`say`] right before the process exits: waits, within the same bound, until
/// the line is in the log file too.
pub fn say_last(write: impl FnOnce() + Send + 'static) {
    say(move || {
        write();
        let _ = crate::obs::log::flush_current(REASON_BOUND);
    });
}

/// [`say`] without any wait. What it gives ends once the line is written.
pub fn say_aside(write: impl FnOnce() + Send + 'static) -> Option<mpsc::Receiver<()>> {
    let log = tracing::dispatcher::get_default(Clone::clone);
    let (written, done) = mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("teapot-say".to_owned())
        .spawn(move || {
            let _written = written;
            tracing::dispatcher::with_default(&log, write);
        })
        .ok()
        .map(|_| done)
}

/// Exits the process, saying why if that can still be written.
fn exit_stuck(limit: Duration) {
    say_last(move || {
        let why = format!(
            "the engine could not end: nothing moved for {limit:?}, so the project's file system \
             probably does not answer. It exits now with status {FORCED_EXIT_STATUS}; captured \
             data that was not in the store yet is lost"
        );
        // The log first: its file has a writer of its own, while standard
        // error may hold this thread.
        tracing::error!("{why}");
        eprintln!("teapot: {why}");
    });
    std::process::exit(FORCED_EXIT_STATUS);
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::{
        BodyHash, FlowId, Headers, HttpVersion, Origin, Provenance, RequestLine, WireBytes,
    };
    use teapot_store::annotate::Connection;
    use teapot_store::blob::{BlobConfig, BlobStore};
    use teapot_store::progress::steps;
    use teapot_store::project::ProjectDir;
    use teapot_store::record::{BodyChunk, FlowStart, MessageHead, MessageKind, Record, StartLine};
    use teapot_store::writer::{
        BlobSink, BodyKey, SinkError, StoreBlobs, StoredBlob, Writer, WriterConfig,
    };

    use super::*;

    /// Hang guard only.
    const GUARD: Duration = Duration::from_secs(60);

    fn flow_start() -> FlowStart {
        FlowStart {
            http_version: None,
            h2_stream: None,
            origin: Origin::Proxy,
            provenance: Provenance::Relayed,
            parent: None,
            started_at: SystemClock::shared().now_utc(),
            destination: None,
            connection: Box::default(),
        }
    }

    fn request_head(flow: FlowId) -> Record {
        Record::Head(Box::new(MessageHead {
            flow,
            kind: MessageKind::Request,
            line: StartLine::Request(RequestLine {
                method: WireBytes::from("POST"),
                target: WireBytes::from("/"),
                version: HttpVersion::Http11,
            }),
            headers: Headers::default(),
            raw_head: b"POST / HTTP/1.1\r\n\r\n".to_vec(),
            anomalies: Vec::new(),
            started_at: SystemClock::shared().now_utc(),
            headers_done_at: None,
        }))
    }

    /// A slow disk: any progress, of the writer or of the end, starts the
    /// time anew.
    #[test]
    fn the_time_runs_from_the_last_progress() {
        let at = Duration::from_secs;
        let mut stall = Stall::new(Duration::from_secs(300), at(0), (0, 7));
        assert!(!stall.is_over(at(299), (0, 7)));
        assert!(!stall.is_over(at(301), (0, 8)), "a commit");
        assert!(!stall.is_over(at(600), (0, 8)));
        assert!(!stall.is_over(at(602), (1, 8)), "a step");
        assert!(!stall.is_over(at(901), (1, 8)));
        assert!(stall.is_over(at(902), (1, 8)));
    }

    /// The real sink, waiting at every piece of a body until the test lets it
    /// go on.
    struct SlowDisk {
        inner: StoreBlobs,
        at: mpsc::Sender<()>,
        go: mpsc::Receiver<()>,
    }

    impl BlobSink for SlowDisk {
        fn append(&mut self, key: BodyKey, bytes: &[u8]) -> Result<(), SinkError> {
            let _ = self.at.send(());
            let _ = self.go.recv_timeout(GUARD);
            self.inner.append(key, bytes)
        }
        fn finish(&mut self, key: BodyKey, interrupted: bool) -> Result<StoredBlob, SinkError> {
            self.inner.finish(key, interrupted)
        }
        fn put(&mut self, bytes: &[u8]) -> Result<StoredBlob, SinkError> {
            self.inner.put(bytes)
        }
        fn discard(&mut self, key: BodyKey) {
            self.inner.discard(key);
        }
        fn staged(&self) -> usize {
            self.inner.staged()
        }
        fn unstage(&mut self, keep: usize) {
            self.inner.unstage(keep);
        }
        fn staged_len(&self, hash: &BodyHash) -> Option<u64> {
            self.inner.staged_len(hash)
        }
        fn commit_rows(&mut self, conn: &Connection, at: i64) -> Result<(), SinkError> {
            self.inner.commit_rows(conn, at)
        }
    }

    /// One batch of the real writer, each record just under the limit: the
    /// batch takes nine times the limit and is not cut, one stuck record is.
    /// The time is the test's own, so a loaded machine changes nothing.
    #[test]
    fn a_batch_longer_than_the_limit_is_not_stuck_while_its_records_move() {
        const RECORDS: usize = 10;
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let (at, arrived) = mpsc::channel();
        let (release, go) = mpsc::channel();
        let sink = SlowDisk {
            inner: StoreBlobs::new(BlobStore::open(&dir, BlobConfig::default()).expect("blobs")),
            at,
            go,
        };
        let config = WriterConfig {
            // Everything is in one batch.
            batch_window: Duration::from_secs(600),
            ..WriterConfig::default()
        };
        let writer = Writer::start_with(&dir, &acquired.lock, config, sink).expect("writer");
        // Dropped before the writer, so a failure here does not hold it.
        let release = release;
        let sender = writer.sender();
        let flow = sender.start_flow_blocking(flow_start()).expect("flow");
        sender.send_blocking(request_head(flow)).expect("head");
        for _ in 0..RECORDS {
            let chunk = Record::BodyChunk(BodyChunk {
                flow,
                kind: MessageKind::Request,
                bytes: vec![7; 1024],
            });
            sender.send_blocking(chunk).expect("chunk");
        }

        let limit = Duration::from_secs(300);
        let mut now = Duration::ZERO;
        let mut stall = Stall::new(limit, now, (0, 0));
        for record in 1..=RECORDS {
            arrived.recv_timeout(GUARD).expect("the next record");
            now += limit * 9 / 10;
            assert!(!stall.is_over(now, (0, steps())), "cut at record {record}");
            assert_eq!(sender.stats().committed_batches, 0, "one batch");
            if record < RECORDS {
                release.send(()).expect("go on");
            }
        }
        assert!(now > limit * 8);
        assert!(stall.is_over(now + limit, (0, steps())), "a stuck record");
        release.send(()).expect("go on");
        writer.shutdown().expect("written");
    }

    #[test]
    fn a_stuck_end_is_told_once_and_an_ended_engine_never() {
        let (tx, rx) = mpsc::channel();
        let armed = |watch: &EndWatch| {
            let tx = tx.clone();
            watch
                .starter()
                .arm_with(move |limit| tx.send(limit).expect("send"));
        };
        let short = Duration::from_millis(20);
        let stuck = EndWatch::new(short, || 0);
        armed(&stuck);
        armed(&stuck);
        assert_eq!(rx.recv_timeout(Duration::from_secs(30)), Ok(short));
        drop(stuck);

        let normal = EndWatch::new(Duration::from_secs(600), || 0);
        armed(&normal);
        let late = normal.starter();
        // Joins the thread, long before its limit.
        drop(normal);
        assert!(locked(&late.0.thread).is_none());
        late.arm();
        assert!(locked(&late.0.thread).is_none(), "armed after the end");
        assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Empty));
    }
}
