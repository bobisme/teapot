//! Kill the writer between blob and row; reopen; verify (bn-3g8).
//!
//! Three kinds of crash of a child process that captures a seeded plan with
//! the engine's writer and indexer:
//!
//! - **A SIGKILL at a scripted moment**, over a seed loop: after the child
//!   has reported a seed-chosen number of committed flows. The child sends
//!   as fast as the writer takes records, so the kill lands wherever the
//!   writer happens to be: inside a batch, inside `make_durable`, between
//!   `COMMIT` and the checkpoint, inside a checkpoint.
//! - **A crash at each step of the commit**, through the blob store's fault
//!   hook and a wrapping blob sink: the hook aborts the process at the n-th
//!   pass of the step, so the crash lands exactly there in the real writer.
//! - **A second crash during recovery**: a recovery killed half-way through
//!   its sweep (observed: some planted orphans removed and some not), then
//!   recovered again, ends where an uninterrupted recovery of the same
//!   project ends.
//!
//! After each: the checks of `support::assert_recovers` (lock free, recovery
//! idempotent, verify clean, every reported flow whole, no row without its
//! blob, index watermark consistent, private modes, restart and clean WAL).
//!
//! Iterations: 16 kill seeds and 10 fault cases. Every kill point is a seed
//! choice in 1..=60 committed flows; 16 spread over that range, with the
//! child's own timing, put the kill in each writer phase several times (a
//! commit takes a few milliseconds against a 3 ms window). Every step of the
//! commit is covered exactly by the fault cases, which do not depend on
//! timing at all. About 2 s in all.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use teapot_core::flow::BodyHash;
use teapot_store::blob::{BlobStore, FaultPoint};
use teapot_store::project::ProjectDir;
use teapot_store::recovery;
use teapot_store::writer::{BlobSink, BodyKey, SinkError, StoreBlobs, StoredBlob, Writer};
use teapot_test_support::pipe::Line;

use crate::support::{
    BLOBS, CHILD_DIR, CHILD_GUARD, CHILD_SEED, Plan, assert_recovers, capture, lines, read_reports,
    reap, spawn_child, verify_all, writer_config,
};

/// Which step of the commit the child crashes at, and on which pass.
const CHILD_FAULT: &str = "TEAPOT_DURABILITY_FAULT";

/// Flows a child sends at most; it is killed long before.
const PLAN_FLOWS: u64 = 5_000;

/// The child process: captures the plan, reporting committed flows, until it
/// is killed (or crashes itself at [`CHILD_FAULT`]).
#[test]
#[ignore = "child process of the crash tests"]
fn child_capture() {
    let Some(root) = std::env::var_os(CHILD_DIR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let seed = std::env::var(CHILD_SEED)
        .expect("seed")
        .parse()
        .expect("number");
    // Reports start on a line of their own: libtest has printed the test name
    // without a newline.
    println!();
    let dir = ProjectDir::new(PathBuf::from(root));
    let acquired = dir.acquire("child").expect("acquire");
    recovery::recover(&dir, &acquired.lock).expect("recover");
    let mut store = BlobStore::open(&dir, BLOBS).expect("blobs");
    let fault = std::env::var(CHILD_FAULT).ok().map(|f| parse_fault(&f));
    let writer = match fault {
        Some((Step::Blob(point), pass)) => {
            let passes = AtomicU32::new(0);
            store.set_fault_hook(Arc::new(move |p| {
                if p == point && passes.fetch_add(1, Ordering::SeqCst) + 1 == pass {
                    std::process::abort();
                }
                false
            }));
            Writer::start_with(
                &dir,
                &acquired.lock,
                writer_config(),
                StoreBlobs::new(store),
            )
        }
        Some((Step::BeforeCommit, pass)) => Writer::start_with(
            &dir,
            &acquired.lock,
            writer_config(),
            AbortBeforeCommit {
                inner: StoreBlobs::new(store),
                seen: 0,
                pass,
            },
        ),
        None => Writer::start_with(
            &dir,
            &acquired.lock,
            writer_config(),
            StoreBlobs::new(store),
        ),
    }
    .expect("writer");
    let (_writer, _indexer) = capture(&dir, &acquired.lock, Plan { seed }, 0..PLAN_FLOWS, writer);
    // Hang guard: a parent that failed must not leave this process behind.
    std::thread::sleep(CHILD_GUARD);
}

/// A step of the commit.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// Inside `make_durable`.
    Blob(FaultPoint),
    /// Blob rows inserted in the open transaction, `COMMIT` not run.
    BeforeCommit,
}

fn parse_fault(text: &str) -> (Step, u32) {
    let (step, pass) = text.split_once(':').expect("step:pass");
    let step = match step {
        "before-file-sync" => Step::Blob(FaultPoint::BeforeFileSync),
        "before-rename" => Step::Blob(FaultPoint::BeforeRename),
        "before-dir-sync" => Step::Blob(FaultPoint::BeforeDirSync),
        "before-rows" => Step::Blob(FaultPoint::BeforeRows),
        "before-commit" => Step::BeforeCommit,
        other => panic!("unknown step {other}"),
    };
    (step, pass.parse().expect("pass"))
}

/// The real sink, crashing the process after its rows are inserted on the
/// `pass`-th commit: the transaction holds blob rows and message rows, and
/// `COMMIT` never comes.
struct AbortBeforeCommit {
    inner: StoreBlobs,
    seen: u32,
    pass: u32,
}

impl BlobSink for AbortBeforeCommit {
    fn append(&mut self, key: BodyKey, bytes: &[u8]) -> Result<(), SinkError> {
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
    fn commit_rows(&mut self, conn: &Connection, created_at: i64) -> Result<(), SinkError> {
        self.inner.commit_rows(conn, created_at)?;
        self.seen += 1;
        if self.seen == self.pass {
            std::process::abort();
        }
        Ok(())
    }
    fn blob_store(&mut self) -> Option<&mut BlobStore> {
        self.inner.blob_store()
    }
}

/// Runs one child to its crash. `kill_after`: SIGKILL once that many flows
/// were reported committed; `None`: the child crashes itself. Returns the
/// flows reported committed.
fn crash_once(
    root: &Path,
    seed: u64,
    kill_after: Option<usize>,
    fault: Option<&str>,
) -> BTreeSet<u64> {
    let seed_text = seed.to_string();
    let mut env: Vec<(&str, &OsStr)> = vec![
        (CHILD_DIR, root.as_os_str()),
        (CHILD_SEED, OsStr::new(&seed_text)),
    ];
    if let Some(fault) = fault {
        env.push((CHILD_FAULT, OsStr::new(fault)));
    }
    let mut child = spawn_child("crash::child_capture", &env);
    let rx = lines(&mut child);
    let mut reported = BTreeSet::new();
    if let Some(want) = kill_after {
        let reached = read_reports(&rx, &mut reported, want);
        child.kill().expect("SIGKILL");
        assert!(
            reached,
            "seed {seed}: the child never reported {want} flows"
        );
    }
    let (status, stderr) = reap(child);
    assert!(
        !status.success(),
        "seed {seed}: the child was meant to crash: {stderr}"
    );
    // Lines printed before the crash, still in the pipe.
    read_reports(&rx, &mut reported, usize::MAX);
    reported
}

/// Acceptance: kill the writer (between blob and row, and everywhere else)
/// and reopen: no dangling reference, every committed flow whole.
#[test]
fn a_sigkill_at_any_moment_of_capture_loses_nothing_committed() {
    let mut recovered_live = 0;
    let mut bodies_kept = 0;
    let mut removed_files = 0;
    let mut indexed = 0;
    for seed in 0..16_u64 {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        let kill_after = 1 + usize::try_from(seed * 37 % 60).expect("small");
        let reported = crash_once(&root, seed, Some(kill_after), None);
        assert!(reported.len() >= kill_after);
        let dir = ProjectDir::new(&root);
        let recovered = assert_recovers(&dir, Plan { seed }, &reported);
        assert!(recovered.flows >= reported.len() as u64);
        recovered_live += recovered.report.flows_interrupted;
        bodies_kept += recovered.report.bodies_kept;
        indexed += recovered.watermark;
        removed_files +=
            recovered.report.temp_files_removed + recovered.report.orphan_files_removed;
    }
    // Not vacuous: the kills left live flows and half-written files behind.
    assert!(recovered_live > 0, "no kill ever left a live flow");
    assert!(
        bodies_kept > 0,
        "no kill ever left a body in pieces (bn-2xer)"
    );
    assert!(
        removed_files > 0,
        "no kill ever left a temporary or orphan file"
    );
    assert!(indexed > 0, "the indexer never moved before a kill");
}

/// A crash at every step of the commit, on the first commit and on a later
/// one: before the temporary files are synced, before they are renamed,
/// before the directories are synced, before the blob rows, and with every
/// row inserted but no `COMMIT`.
///
/// bn-1upi: the three file steps (`before-file-sync`, `before-rename`,
/// `before-dir-sync`) are passed only by a commit that has blob files to
/// persist (`BlobStore::persist_files`); a commit whose bodies are all inline
/// or not yet sent goes straight to `before-rows` and commits. So "pass 1" of
/// a file step is the first commit *with files*, not the first commit: when
/// the child's sending thread is descheduled for longer than the 3 ms batch
/// window after a flow start (a loaded machine), an earlier commit holds that
/// flow's start and head and commits correctly, and recovery then finds that
/// flow (as interrupted). The product promise (`notes/plan.md`, "Write order") is that
/// the batch that crashed is lost and that no row points at a missing file;
/// it never promised that the crashed batch is the first commit. The test
/// used to assert "no flow at all" and failed about once in 20 runs with 8
/// copies pinned to one CPU. It now asserts exactly the promise: for a file
/// step, no file-backed blob row exists (every commit with files was the
/// crashed one, so none committed); for `before-rows` and `before-commit`,
/// which every commit passes, pass 1 is the first commit and nothing at all
/// is stored.
#[test]
fn a_crash_at_every_step_of_a_commit_loses_that_batch_only() {
    let steps = [
        "before-file-sync",
        "before-rename",
        "before-dir-sync",
        "before-rows",
        "before-commit",
    ];
    for (n, step) in steps.iter().enumerate() {
        for pass in [1, 4] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let root = tmp.path().join("p");
            let seed = 100 + n as u64;
            let fault = format!("{step}:{pass}");
            let reported = crash_once(&root, seed, None, Some(&fault));
            let dir = ProjectDir::new(&root);
            let recovered = assert_recovers(&dir, Plan { seed }, &reported);
            let file_step = matches!(
                *step,
                "before-file-sync" | "before-rename" | "before-dir-sync"
            );
            if pass == 1 && file_step {
                let conn = teapot_store::open::open_read(&dir).expect("reader");
                assert_eq!(
                    crate::support::count(&conn, "SELECT count(*) FROM blobs WHERE inline IS NULL"),
                    0,
                    "{fault}: the first batch with blob files is lost whole"
                );
            } else if pass == 1 {
                assert_eq!(recovered.flows, 0, "{fault}: the first batch is lost whole");
            } else {
                assert!(
                    recovered.flows > 0,
                    "{fault}: three batches committed first"
                );
            }
        }
    }
}

// --- A crash during recovery ---------------------------------------------

/// The recovery child: recovers the project, saying when it starts.
#[test]
#[ignore = "child process of a_crash_during_recovery_is_survived"]
fn child_recover() {
    let Some(root) = std::env::var_os(CHILD_DIR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let dir = ProjectDir::new(PathBuf::from(root));
    let acquired = dir.acquire("recovering").expect("acquire");
    // A line of its own: libtest has printed the test name without a newline.
    println!("\nRECOVERING");
    recovery::recover(&dir, &acquired.lock).expect("recover");
    println!("RECOVERED");
}

/// Orphan files planted for a recovery to sweep: enough that the sweep
/// takes some milliseconds, and empty, so they cost no space.
const ORPHANS: usize = 3_000;

/// Plants [`ORPHANS`] blob files that no row names, with the store's modes
/// (a crash between rename and commit leaves exactly such files).
fn plant_orphans(root: &Path) {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let blobs = ProjectDir::new(root).blobs_dir();
    for i in 0..ORPHANS {
        let hex = format!("{:064x}", 0xdead_0000_u64 + i as u64);
        let fanout = blobs.join(&hex[..2]);
        if !fanout.exists() {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&fanout)
                .expect("fanout");
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(fanout.join(&hex[2..]))
            .expect("orphan");
    }
}

fn orphans_left(root: &Path) -> usize {
    crate::support::tree(&ProjectDir::new(root).blobs_dir())
        .keys()
        .filter(|p| p.to_string_lossy().contains("dead"))
        .count()
}

/// The flows' states and the blob listing: what recovery decides.
fn outcome(root: &Path) -> (Vec<(i64, String)>, Vec<PathBuf>) {
    let dir = ProjectDir::new(root);
    let conn = teapot_store::open::open_read(&dir).expect("reader");
    let mut stmt = conn
        .prepare("SELECT id, state FROM flows ORDER BY id")
        .expect("prepare");
    let flows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    let files = crate::support::tree(&dir.blobs_dir()).into_keys().collect();
    (flows, files)
}

/// A recovery killed half-way through its sweep, then run again, ends where
/// an uninterrupted recovery of the same project ends, and the project
/// passes every check. The kill time adapts until a kill is seen to land
/// half-way (some orphans removed, some not); at most 24 tries.
#[test]
fn a_crash_during_recovery_is_survived() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // A crashed capture: live flows, temporary and orphan files, a WAL.
    let base = tmp.path().join("base");
    let seed = 7;
    let reported = crash_once(&base, seed, Some(30), None);
    plant_orphans(&base);
    // The reference: one uninterrupted recovery of a copy.
    let reference = tmp.path().join("reference");
    crate::support::copy_dir(&base, &reference);
    {
        let dir = ProjectDir::new(&reference);
        let acquired = dir.acquire("reference").expect("acquire");
        recovery::recover(&dir, &acquired.lock).expect("recover");
    }
    let want = outcome(&reference);

    let mut delay = Duration::from_millis(2);
    let mut half_way = None;
    for attempt in 0..24 {
        let root = tmp.path().join(format!("try-{attempt}"));
        crate::support::copy_dir(&base, &root);
        let mut child = spawn_child("crash::child_recover", &[(CHILD_DIR, root.as_os_str())]);
        let rx = lines(&mut child);
        let deadline = Instant::now() + CHILD_GUARD;
        let mut printed = Vec::new();
        loop {
            let Line::Text(line) = rx.recv_until(deadline) else {
                let (status, stderr) = reap(child);
                panic!("the recovery child did not start ({status}): {printed:?} {stderr}");
            };
            if line == "RECOVERING" {
                break;
            }
            printed.push(line);
        }
        std::thread::sleep(delay);
        child.kill().expect("SIGKILL");
        let _ = reap(child);
        let left = orphans_left(&root);
        if left == 0 {
            delay /= 2;
        } else if left == ORPHANS {
            delay = delay * 3 / 2 + Duration::from_micros(200);
        } else {
            half_way = Some((root, left));
            break;
        }
        std::fs::remove_dir_all(&root).expect("clean up the try");
    }
    let (root, left) = half_way.expect("no kill landed half-way through the sweep in 24 tries");
    assert!(left > 0 && left < ORPHANS);

    // Recover again, as the next engine start would.
    {
        let dir = ProjectDir::new(&root);
        let acquired = dir
            .acquire("again")
            .expect("acquire after the second crash");
        let report = recovery::recover(&dir, &acquired.lock).expect("recover");
        assert_eq!(report.orphan_files_removed, left as u64, "{report:?}");
    }
    assert_eq!(
        outcome(&root),
        want,
        "ends as an uninterrupted recovery ends"
    );
    assert!(verify_all(&ProjectDir::new(&root)).is_clean());
    assert_eq!(orphans_left(&root), 0);
    let recovered = assert_recovers(&ProjectDir::new(&root), Plan { seed }, &reported);
    assert!(recovered.flows >= reported.len() as u64);
}
