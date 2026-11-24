//! Shared pieces of the durability tests: a seeded traffic plan whose bodies
//! the parent can recompute, a child process that captures it, and the checks
//! every crashed project must pass once recovered.
//!
//! A child is this test binary run again with `--exact <name> --ignored
//! --nocapture`: the entry points are `#[ignore]`d tests that do nothing
//! unless [`CHILD_DIR`] is set, so an ordinary run (even with
//! `--include-ignored`) skips them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use teapot_core::flow::{
    Completeness, Delivery, Destination, FlowId, FlowState, Headers, HttpVersion, Origin,
    Provenance, RequestLine, Scheme, StatusLine, WireBytes,
};
use teapot_store::blob::{BlobConfig, BlobStore, Verify};
use teapot_store::index::{self, Indexer, IndexerConfig};
use teapot_store::lock::EngineLock;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_store::queue::{CommitMark, MarkState, Sender};
use teapot_store::record::{
    BodyChunk, BodyContent, BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record,
    StartLine,
};
use teapot_store::recovery::{self, RecoveryReport};
use teapot_store::verify::{VerifyOptions, VerifyReport, verify};
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

/// Names the project directory of a child process.
pub const CHILD_DIR: &str = "TEAPOT_DURABILITY_DIR";
/// The traffic plan's seed in a child process.
pub const CHILD_SEED: &str = "TEAPOT_DURABILITY_SEED";

/// Hang guard for one child process: far above the second or so a child
/// needs, so a slow runner never trips it. Never an assertion on speed.
pub const CHILD_GUARD: Duration = Duration::from_secs(60);

/// Bodies above this are files: small enough that most planned bodies are
/// file-backed, so every crash has blob files in flight.
pub const BLOBS: BlobConfig = BlobConfig {
    inline_max: 4096,
    capture_limit: 1024 * 1024,
};

/// A short batch window, so a child commits often and a kill lands in every
/// phase of the writer's loop; streamed bodies kept as pieces from their
/// first commit (bn-2xer), so a kill leaves bodies in pieces too.
pub fn writer_config() -> WriterConfig {
    WriterConfig {
        batch_window: Duration::from_millis(3),
        checkpoint_interval: Duration::from_millis(15),
        stall_limit: Duration::from_secs(30),
        live_body_after: Duration::ZERO,
        ..WriterConfig::default()
    }
}

/// An indexer that looks for work often.
pub fn indexer_config() -> IndexerConfig {
    IndexerConfig {
        poll_interval: Duration::from_millis(5),
        ..IndexerConfig::default()
    }
}

/// `SplitMix64`: small, seedable, and the same on every machine.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// A generator for `seed`.
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next value.
    pub const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `0..n` (`n > 0`).
    pub const fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// What the plan does with flow `idx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// Buffered request and response bodies, then the end.
    Whole,
    /// The response body streamed in chunks, then the end.
    Streamed,
    /// Started and its request body streamed, never ended: live at a crash.
    LeftOpen,
}

/// The seeded traffic plan. Everything about flow `idx` is a function of the
/// seed and `idx`, and the request target is `/f/<idx>`, so the parent
/// recomputes what any stored flow must hold from the row alone.
#[derive(Debug, Clone, Copy)]
pub struct Plan {
    /// The seed.
    pub seed: u64,
}

impl Plan {
    const fn rng(self, idx: u64, salt: u64) -> Rng {
        Rng::new(self.seed.wrapping_mul(0x1000_0001) ^ idx.wrapping_mul(0x9e37) ^ salt)
    }

    /// The shape of flow `idx`.
    pub const fn shape(self, idx: u64) -> Shape {
        match self.rng(idx, 1).below(10) {
            0 => Shape::LeftOpen,
            1..=3 => Shape::Streamed,
            _ => Shape::Whole,
        }
    }

    /// The body of message `kind` of flow `idx`: sizes from empty to 40 KiB
    /// (most of them files), and one flow in four sharing a body with others
    /// (deduplication under the kill too).
    pub fn body(self, idx: u64, kind: MessageKind) -> Vec<u8> {
        let salt = if kind == MessageKind::Request { 2 } else { 3 };
        let mut rng = self.rng(idx, salt);
        let shared = rng.below(4) == 0;
        let len = match rng.below(6) {
            0 => 0,
            1 => 300,
            2 => 4096,
            3 => 4097,
            4 => 9000,
            _ => 40_000,
        };
        let key = if shared { 7 + salt } else { idx };
        let mut fill = Rng::new(key.wrapping_mul(31) ^ salt ^ self.seed);
        let mut bytes = Vec::with_capacity(len);
        while bytes.len() < len {
            bytes.extend_from_slice(&fill.next().to_le_bytes());
        }
        bytes.truncate(len);
        bytes
    }

    /// The flow index a stored request target names.
    pub fn index_of(target: &[u8]) -> Option<u64> {
        std::str::from_utf8(target.strip_prefix(b"/f/")?)
            .ok()?
            .parse()
            .ok()
    }
}

/// A fixed time: the records carry it, nothing reads the clock.
pub fn at(ms: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::milliseconds(1_763_500_000_000 + ms)
}

/// A flow start to `example.test`.
pub fn start() -> FlowStart {
    FlowStart {
        http_version: None,
        h2_stream: None,
        origin: Origin::Proxy,
        provenance: Provenance::Relayed,
        parent: None,
        started_at: at(0),
        destination: Some(Destination {
            scheme: Scheme::Http,
            host: "example.test".to_owned(),
            port: 80,
        }),
        connection: Box::default(),
    }
}

/// The request head of flow `idx` (`POST /f/<idx>`), with `extra` headers.
pub fn request_head(flow: FlowId, idx: u64, extra: &[(&str, &str)]) -> Record {
    let target = format!("/f/{idx}");
    let mut headers = Headers::default();
    headers.push("Host", "example.test");
    for (name, value) in extra {
        headers.push(*name, *value);
    }
    let mut raw_head = format!("POST {target} HTTP/1.1\r\n").into_bytes();
    for header in &headers {
        raw_head.extend_from_slice(header.name());
        raw_head.extend_from_slice(b": ");
        raw_head.extend_from_slice(header.value());
        raw_head.extend_from_slice(b"\r\n");
    }
    raw_head.extend_from_slice(b"\r\n");
    Record::Head(Box::new(MessageHead {
        flow,
        kind: MessageKind::Request,
        line: StartLine::Request(RequestLine {
            method: WireBytes::from("POST"),
            target: WireBytes::from(target.as_str()),
            version: HttpVersion::Http11,
        }),
        headers,
        raw_head,
        anomalies: Vec::new(),
        started_at: at(1),
        headers_done_at: Some(at(2)),
    }))
}

/// A `200 OK` response head.
pub fn response_head(flow: FlowId) -> Record {
    let mut headers = Headers::default();
    headers.push("Content-Type", "application/octet-stream");
    Record::Head(Box::new(MessageHead {
        flow,
        kind: MessageKind::Response,
        line: StartLine::Status(StatusLine {
            version: HttpVersion::Http11,
            status: 200,
            reason: WireBytes::from("OK"),
        }),
        headers,
        raw_head: b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec(),
        anomalies: Vec::new(),
        started_at: at(10),
        headers_done_at: Some(at(11)),
    }))
}

/// A buffered body.
pub fn buffered(flow: FlowId, kind: MessageKind, bytes: Vec<u8>) -> Record {
    let len = bytes.len() as u64;
    Record::Body(Box::new(BodyEnd {
        flow,
        kind,
        content: BodyContent::Bytes(bytes),
        observed_len: Some(len),
        completeness: Completeness::Complete,
        delivery: Delivery::Buffered,
        done_at: Some(at(20)),
        trailers: None,
    }))
}

/// The end of a streamed body whose chunks were sent.
pub fn streamed_end(flow: FlowId, kind: MessageKind, len: u64) -> Record {
    Record::Body(Box::new(BodyEnd {
        flow,
        kind,
        content: BodyContent::Chunks,
        observed_len: Some(len),
        completeness: Completeness::Complete,
        delivery: Delivery::Streamed { from: 0 },
        done_at: Some(at(20)),
        trailers: None,
    }))
}

/// The end of a flow.
pub fn end(flow: FlowId) -> Record {
    Record::FlowEnd(FlowEnd {
        flow,
        state: FlowState::Complete,
        ended_at: at(25),
        error: None,
        tunnel: None,
    })
}

/// Sends flow `idx` of `plan`. `None` when the writer refused a record (it
/// stopped or failed).
pub fn send_planned(tx: &Sender, plan: Plan, idx: u64) -> Option<FlowId> {
    let id = tx.start_flow_blocking(start()).ok()?;
    let send = |record| tx.send_blocking(record).ok();
    send(request_head(id, idx, &[]))?;
    let request = plan.body(idx, MessageKind::Request);
    let response = plan.body(idx, MessageKind::Response);
    match plan.shape(idx) {
        Shape::Whole => {
            send(buffered(id, MessageKind::Request, request))?;
            send(response_head(id))?;
            send(buffered(id, MessageKind::Response, response))?;
            send(end(id))?;
        }
        Shape::Streamed => {
            send(buffered(id, MessageKind::Request, request))?;
            send(response_head(id))?;
            let len = response.len() as u64;
            for chunk in response.chunks(3000) {
                send(Record::BodyChunk(BodyChunk {
                    flow: id,
                    kind: MessageKind::Response,
                    bytes: chunk.to_vec(),
                }))?;
            }
            send(streamed_end(id, MessageKind::Response, len))?;
            send(end(id))?;
        }
        Shape::LeftOpen => {
            for chunk in request.chunks(3000) {
                send(Record::BodyChunk(BodyChunk {
                    flow: id,
                    kind: MessageKind::Request,
                    bytes: chunk.to_vec(),
                }))?;
            }
        }
    }
    Some(id)
}

/// Prints `C <idx>` on stdout for every finished flow whose records are
/// committed, in order. The parent reads these lines: a flow it has seen
/// reported must survive any later crash whole.
#[derive(Default)]
pub struct Reporter {
    pending: VecDeque<(u64, CommitMark)>,
    /// Every flow reported so far.
    pub committed: BTreeSet<u64>,
    /// Print `C <idx>` lines (in a child process; libtest does not capture
    /// a locked stdout).
    print: bool,
}

impl Reporter {
    /// A reporter that also prints, for a child process.
    pub fn printing() -> Self {
        Self {
            print: true,
            ..Self::default()
        }
    }

    /// Watches flow `idx`, just sent.
    pub fn sent(&mut self, tx: &Sender, idx: u64, shape: Shape) {
        if shape != Shape::LeftOpen {
            self.pending.push_back((idx, tx.mark()));
        }
        self.report();
    }

    /// Waits until every watched flow is committed or lost: the marks of
    /// the last sends settle only when their batch commits.
    pub fn settle(&mut self) {
        let deadline = std::time::Instant::now() + CHILD_GUARD;
        loop {
            self.report();
            if self.pending.is_empty() {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "commit marks never settled"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    /// Reports what is committed now.
    pub fn report(&mut self) {
        let mut out = std::io::stdout().lock();
        while let Some((idx, mark)) = self.pending.front() {
            match mark.state() {
                MarkState::Pending => break,
                MarkState::Committed => {
                    if self.print {
                        writeln!(out, "C {idx}").expect("stdout");
                    }
                    self.committed.insert(*idx);
                }
                // Its writer failed first: never committed, never reported.
                MarkState::Lost => {}
            }
            self.pending.pop_front();
        }
        out.flush().expect("flush");
    }
}

/// The child process's capture loop: a writer and an indexer, as the engine
/// runs them, sending the plan from `first` until `last` (exclusive), each
/// committed flow reported. Returns the writer and indexer, still running.
pub fn capture(
    dir: &ProjectDir,
    lock: &EngineLock,
    plan: Plan,
    range: std::ops::Range<u64>,
    writer: Writer,
) -> (Writer, Indexer) {
    let tx = writer.sender();
    let indexer = Indexer::start(dir, lock, writer.sender(), indexer_config()).expect("indexer");
    let mut reporter = Reporter::printing();
    for idx in range {
        let Some(id) = send_planned(&tx, plan, idx) else {
            break;
        };
        reporter.sent(&tx, idx, plan.shape(idx));
        // Bursts of 20 flows, then a pause while the indexer catches up (at
        // most 300 ms), so a kill also lands while index batches are written.
        if idx % 20 == 19 {
            let until = Instant::now() + Duration::from_millis(300);
            while indexer.status().watermark < id.0 && Instant::now() < until {
                reporter.report();
                std::thread::sleep(Duration::from_millis(2));
            }
            reporter.report();
        }
    }
    reporter.report();
    (writer, indexer)
}

/// A child process of this test binary running the `#[ignore]`d test `name`
/// with `env`, its stdout piped.
pub fn spawn_child(name: &str, env: &[(&str, &std::ffi::OsStr)]) -> Child {
    let mut command = Command::new(std::env::current_exe().expect("test binary"));
    command
        .args([
            name,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        command.env(key, value);
    }
    command.spawn().expect("spawn child")
}

/// The lines a child prints, delivered as they come.
pub fn lines(child: &mut Child) -> mpsc::Receiver<String> {
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    rx
}

/// Reads the `C <idx>` lines of `rx` into `reported` until `want` of them
/// came, the child's output ended, or the hang guard. True when `want` came.
pub fn read_reports(
    rx: &mpsc::Receiver<String>,
    reported: &mut BTreeSet<u64>,
    want: usize,
) -> bool {
    let deadline = Instant::now() + CHILD_GUARD;
    while reported.len() < want {
        let Ok(line) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) else {
            return false;
        };
        if let Some(idx) = line.strip_prefix("C ").and_then(|n| n.trim().parse().ok()) {
            reported.insert(idx);
        }
    }
    true
}

/// Waits for `child` (it was killed or ends by itself), with the hang guard.
/// Returns the exit status and its stderr.
pub fn reap(mut child: Child) -> (std::process::ExitStatus, String) {
    let deadline = Instant::now() + CHILD_GUARD;
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err);
            }
            return (status, err);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the child did not end within {CHILD_GUARD:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Runs `sql` returning one integer.
pub fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect(sql)
}

/// A full verify of `dir`.
pub fn verify_all(dir: &ProjectDir) -> VerifyReport {
    verify(dir, &VerifyOptions::default(), &mut |_| {}).expect("verify runs")
}

/// Copies a project directory (no engine runs on it), keeping modes.
pub fn copy_dir(from: &Path, to: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("read") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        let meta = entry.path().symlink_metadata().expect("meta");
        if meta.is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copy");
        }
        std::fs::set_permissions(
            &target,
            std::fs::Permissions::from_mode(meta.permissions().mode()),
        )
        .expect("chmod");
    }
}

/// Every path under `root`, relative, sorted, with its mode bits.
pub fn tree(root: &Path) -> BTreeMap<PathBuf, u32> {
    use std::os::unix::fs::PermissionsExt as _;
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, u32>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            let rel = path.strip_prefix(root).expect("under root").to_owned();
            out.insert(rel, meta.permissions().mode());
            if meta.is_dir() {
                walk(root, &path, out);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Every entry of the project's store is owner-only: directories 0700,
/// regular files 0600, and nothing else (no link, socket or FIFO).
pub fn assert_private(dir: &ProjectDir) {
    for (path, mode) in tree(dir.store()) {
        let kind = mode & 0o170_000;
        let perms = mode & 0o7777;
        match kind {
            0o040_000 => assert_eq!(perms, 0o700, "{}", path.display()),
            0o100_000 => assert_eq!(perms, 0o600, "{}", path.display()),
            _ => panic!(
                "{} is neither a file nor a directory ({mode:o})",
                path.display()
            ),
        }
    }
}

/// What a crashed project held once recovered.
#[derive(Debug)]
pub struct Recovered {
    /// What recovery did.
    pub report: RecoveryReport,
    /// Flows in the database.
    pub flows: u64,
    /// The index watermark the crash left.
    pub watermark: u64,
}

/// Every check a crashed project must pass, in the engine's order: the lock
/// was released by the kernel; recovery runs (twice: it is idempotent);
/// `verify` is clean; every flow reported committed is there, complete and
/// whole, and every stored body is exactly what the plan sent; no row points
/// at a missing blob; the index watermark is consistent; the modes are
/// private. Then a restart: the indexer catches up exactly (every flow
/// indexed once, nothing waiting), a new flow takes the next ID, and a clean
/// stop empties the WAL.
pub fn assert_recovers(dir: &ProjectDir, plan: Plan, reported: &BTreeSet<u64>) -> Recovered {
    assert!(
        EngineLock::holder(&dir.lock_path())
            .expect("holder")
            .is_none(),
        "the kernel released the killed engine's lock"
    );
    let acquired = dir.acquire("recovery").expect("acquire after the crash");
    let report = recovery::recover(dir, &acquired.lock).expect("recover");
    let again = recovery::recover(dir, &acquired.lock).expect("recover again");
    assert!(again.is_clean(), "recovery is idempotent: {again:?}");
    assert_eq!(report.missing_files, 0, "{report:?}");
    assert_eq!(report.wrong_size_files, 0, "{report:?}");

    let found = verify_all(dir);
    assert!(found.is_clean(), "verify after recovery: {found:#?}");
    assert_eq!(found.stats.temp_files, 0);
    assert_private(dir);

    let conn = open::open_read(dir).expect("reader");
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM messages m LEFT JOIN blobs b ON b.hash = m.body_hash \
             WHERE m.body_hash IS NOT NULL AND b.hash IS NULL"
        ),
        0,
        "a message refers to a blob row that is not there"
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM flows WHERE state IN ('live', 'intercepted')"
        ),
        0
    );
    // bn-2xer: every body left in pieces is stored, and every flow recovery
    // ended says why.
    assert_eq!(count(&conn, "SELECT count(*) FROM body_pieces"), 0);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM flows WHERE state = 'interrupted' AND error IS NULL"
        ),
        0,
        "an interrupted flow without an error text"
    );
    let whole = check_bodies(dir, &conn, plan);
    for idx in reported {
        assert!(
            whole.contains(idx),
            "flow /f/{idx} was reported committed and is not there whole"
        );
    }
    let flows = u64::try_from(count(&conn, "SELECT count(*) FROM flows")).expect("count");
    let max_id =
        u64::try_from(count(&conn, "SELECT coalesce(max(id), 0) FROM flows")).expect("max");
    let watermark = assert_watermark(&conn, max_id);
    drop(conn);

    restart(dir, &acquired.lock, max_id);
    Recovered {
        report,
        flows,
        watermark,
    }
}

/// One message of a stored flow: flow id and state, message kind, request
/// target, body hash, captured length and completeness.
type BodyRow = (
    i64,
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<i64>,
    Option<String>,
);

/// Checks every stored body against the plan. Returns the indexes of the
/// flows that are complete with both bodies whole.
fn check_bodies(dir: &ProjectDir, conn: &Connection, plan: Plan) -> BTreeSet<u64> {
    let store = BlobStore::open(dir, BLOBS).expect("blobs");
    let mut stmt = conn
        .prepare(
            "SELECT f.id, f.state, m.kind, req.target, m.body_hash, m.body_captured, \
                    m.body_completeness \
             FROM flows f \
             JOIN messages req ON req.flow_id = f.id AND req.kind = 'request' \
             JOIN messages m ON m.flow_id = f.id \
             ORDER BY f.id, m.kind",
        )
        .expect("prepare");
    let rows: Vec<BodyRow> = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    let mut bodies: BTreeMap<u64, (String, u32)> = BTreeMap::new();
    for (id, state, kind, target, hash, captured, completeness) in rows {
        let idx = Plan::index_of(&target).unwrap_or_else(|| panic!("flow {id}: target {target:?}"));
        let entry = bodies.entry(idx).or_insert((state, 0));
        let Some(hash) = hash else { continue };
        let hash = teapot_core::flow::BodyHash(hash.try_into().expect("32 bytes"));
        let mut reader = store
            .open_blob(conn, &hash, Verify::Rehash)
            .unwrap_or_else(|e| panic!("flow {id} {kind}: {e}"));
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).expect("read blob");
        assert_eq!(
            i64::try_from(bytes.len()).ok(),
            captured,
            "flow {id} {kind}: captured length"
        );
        let message = if kind == "request" {
            MessageKind::Request
        } else {
            MessageKind::Response
        };
        let want = plan.body(idx, message);
        if completeness.as_deref() == Some("complete") {
            assert!(
                bytes == want,
                "flow {id} {kind}: the stored body is not the one sent"
            );
            entry.1 += 1;
        } else {
            assert!(
                want.starts_with(&bytes),
                "flow {id} {kind}: not a prefix of what was sent"
            );
        }
    }
    bodies
        .into_iter()
        .filter(|(_, (state, whole))| state == "complete" && *whole == 2)
        .map(|(idx, _)| idx)
        .collect()
}

/// The index after a crash: nothing indexed above the watermark, and every
/// flow at or below it either indexed once or waiting, never both, never
/// neither. Returns the watermark.
fn assert_watermark(conn: &Connection, max_id: u64) -> u64 {
    let watermark = index::watermark(conn).expect("watermark");
    assert!(
        watermark <= max_id,
        "watermark {watermark} above the newest flow {max_id}"
    );
    let ids = |sql: &str| -> BTreeSet<u64> {
        let mut stmt = conn.prepare(sql).expect(sql);
        stmt.query_map([], |r| r.get::<_, i64>(0))
            .expect(sql)
            .map(|id| u64::try_from(id.expect("row")).expect("positive"))
            .collect()
    };
    let indexed = ids("SELECT rowid FROM flow_text");
    let waiting = ids("SELECT flow_id FROM index_waiting");
    let flows = ids("SELECT id FROM flows");
    assert!(
        indexed.iter().all(|id| *id <= watermark),
        "indexed above the watermark {watermark}: {indexed:?}"
    );
    assert!(
        indexed.is_disjoint(&waiting),
        "a flow both indexed and waiting"
    );
    for id in flows.iter().filter(|id| **id <= watermark) {
        assert!(
            indexed.contains(id) || waiting.contains(id),
            "flow {id} is below the watermark {watermark} and neither indexed nor waiting"
        );
    }
    assert!(
        indexed.is_subset(&flows),
        "an index row for a flow that is not there"
    );
    watermark
}

/// Starts a writer and an indexer on the recovered project: the indexer
/// catches up (every flow indexed exactly once, nothing left waiting), a new
/// flow takes the ID after the newest, and a clean stop empties the WAL.
fn restart(dir: &ProjectDir, lock: &EngineLock, max_id: u64) {
    let writer = Writer::start(dir, lock, writer_config(), BLOBS).expect("restart the writer");
    let tx = writer.sender();
    let next = tx.start_flow_blocking(start()).expect("a new flow");
    assert_eq!(next, FlowId(max_id + 1), "a new flow takes the next ID");
    tx.send_blocking(request_head(next, u64::MAX, &[]))
        .expect("head");
    tx.send_blocking(end(next)).expect("end");
    let indexer = Indexer::start(dir, lock, writer.sender(), indexer_config()).expect("indexer");
    let deadline = Instant::now() + CHILD_GUARD;
    loop {
        let status = indexer.status();
        if status.caught_up() && status.watermark > max_id && status.backlog_flows == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the indexer never caught up: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    indexer.shutdown();
    let report = writer.shutdown().expect("clean stop");
    assert!(report.wal_truncated, "the WAL was not emptied");

    let conn = open::open_read(dir).expect("reader");
    let flows = count(&conn, "SELECT count(*) FROM flows");
    assert_eq!(
        count(&conn, "SELECT count(*) FROM flow_text"),
        flows,
        "every flow indexed once"
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM index_waiting"), 0);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM flows f LEFT JOIN flow_text t ON t.rowid = f.id WHERE t.rowid IS NULL"
        ),
        0
    );
    drop(conn);
    let wal = open::side_files(&dir.db_path())[0].clone();
    assert_eq!(
        std::fs::metadata(&wal).map_or(0, |m| m.len()),
        0,
        "WAL left with data"
    );
    let found = verify_all(dir);
    assert!(found.is_clean(), "verify after the restart: {found:#?}");
}
