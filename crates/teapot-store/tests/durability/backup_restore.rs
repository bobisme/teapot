//! Back up during capture, restore, verify (bn-3g8).
//!
//! - A backup taken while the engine's supervisor captures and while flows
//!   are deleted under it: a collection asked for during the copy is paused
//!   by the shared gate, the backup holds every flow committed before it
//!   began, whole, and the restored copy passes every check a crashed
//!   project must pass (it recovers clean, verifies, indexes and captures
//!   on with the next flow ID).
//! - A backup killed at each of its stages (`database`, `blobs`, `files`,
//!   `done`): the source is unharmed and its lock free; the partial copy is
//!   owner-only and never verifies clean unless it holds every flow; a new
//!   backup then succeeds.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use teapot_store::backup::{self, GcGate};
use teapot_store::budget::{CaptureSupervisor, GcError, GcOutcome, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::lock::EngineLock;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_store::verify::{ProblemKind, VerifyError, VerifyOptions, verify};
use teapot_store::writer::Writer;
use teapot_test_support::pipe::Line;

use crate::support::{
    BLOBS, CHILD_DIR, CHILD_GUARD, Plan, Reporter, assert_private, assert_recovers, at, copy_dir,
    count, lines, reap, send_planned, spawn_child, verify_all, writer_config,
};

fn supervisor(dir: &ProjectDir, gate: &GcGate, lock: &EngineLock) -> CaptureSupervisor {
    CaptureSupervisor::start(
        SupervisorParts {
            dir: dir.clone(),
            writer: writer_config(),
            blobs: BLOBS,
            budget: BudgetConfig {
                min_free: 16 * 1024 * 1024,
                ..BudgetConfig::default()
            },
            probes: Arc::new(SystemProbes),
            clock: Arc::new(|| at(0)),
            gate: gate.clone(),
        },
        lock,
    )
    .expect("supervisor")
}

/// One collection, asked for again while the monitor's own is waiting.
fn collect(supervisor: &CaptureSupervisor) -> GcOutcome {
    let deadline = Instant::now() + CHILD_GUARD;
    loop {
        match supervisor.collect_garbage_now() {
            Err(GcError::Busy) => {
                assert!(Instant::now() < deadline, "a collection stayed waiting");
                std::thread::sleep(Duration::from_millis(2));
            }
            other => return other.expect("collection"),
        }
    }
}

/// Flows committed before the backup begins.
const BEFORE: u64 = 80;

#[test]
fn a_backup_during_capture_and_deletion_restores_whole() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path().join("p"));
    let plan = Plan { seed: 5 };
    let acquired = dir.acquire("engine").expect("acquire");
    let gate = GcGate::new();
    let supervisor = Arc::new(supervisor(&dir, &gate, &acquired.lock));
    let handle = supervisor.handle();

    let mut reporter = Reporter::default();
    for idx in 0..BEFORE {
        let tx = handle.sender().expect("capturing");
        send_planned(&tx, plan, idx).expect("send");
        reporter.sent(&tx, idx, plan.shape(idx));
    }
    let deadline = Instant::now() + CHILD_GUARD;
    while reporter.committed.len() < 70 {
        assert!(Instant::now() < deadline, "the first flows never committed");
        reporter.report();
        std::thread::sleep(Duration::from_millis(2));
    }
    let before: BTreeSet<u64> = reporter.committed.clone();

    // Capture goes on during the backup.
    let capturing = {
        std::thread::spawn(move || {
            let mut reporter = Reporter::default();
            for idx in BEFORE..BEFORE + 300 {
                let Some(tx) = handle.sender() else { break };
                if send_planned(&tx, plan, idx).is_none() {
                    break;
                }
                reporter.sent(&tx, idx, plan.shape(idx));
            }
            reporter.settle();
            reporter
        })
    };

    // Once the snapshot is taken, flows of the snapshot are deleted and a
    // collection is asked for: the gate holds it off until the copy is done.
    let dest = tmp.path().join("backup");
    let mut paused = None;
    let report = {
        let supervisor = Arc::clone(&supervisor);
        backup::backup(&dir, &dest, &gate, &mut |progress| {
            if progress.stage == "blobs" && paused.is_none() {
                let conn = Connection::open(dir.db_path()).expect("raw open");
                conn.busy_timeout(Duration::from_secs(30)).expect("busy");
                conn.pragma_update(None, "foreign_keys", true).expect("fk");
                let deleted = conn
                    .execute("DELETE FROM flows WHERE id <= 40", [])
                    .expect("delete");
                assert!(deleted > 0);
                supervisor.note_deletions();
                paused = Some(collect(&supervisor));
            }
        })
        .expect("backup")
    };
    assert_eq!(
        paused,
        Some(GcOutcome::Paused),
        "a collection ran during the backup"
    );
    assert!(report.blob_files > 0, "{report:?}");

    let after = capturing.join().expect("capture thread");
    assert!(
        !after.committed.is_empty(),
        "capture stopped during the backup"
    );
    // After the backup, the collection runs and the source still verifies.
    // The monitor may have collected first, so this one may find nothing
    // left; the source verifying clean below is the proof.
    match collect(&supervisor) {
        GcOutcome::Collected(_) => {}
        other => panic!("not collected: {other:?}"),
    }
    let supervisor = Arc::into_inner(supervisor).expect("one owner");
    supervisor.shutdown().expect("shutdown");
    drop(acquired);
    let found = verify_all(&dir);
    assert!(found.is_clean(), "the source after the backup: {found:#?}");

    // Restore: copy the backup elsewhere and run it as a project.
    let restored = tmp.path().join("restored");
    copy_dir(&dest, &restored);
    let restored = ProjectDir::new(&restored);
    assert_private(&restored);
    let conn = open::open_read(&restored).expect("reader");
    assert!(
        count(&conn, "SELECT count(*) FROM flows WHERE id <= 40") > 0,
        "the snapshot was taken before the deletion"
    );
    drop(conn);
    let recovered = assert_recovers(&restored, plan, &before);
    assert!(recovered.report.temp_files_removed == 0 && recovered.report.orphan_files_removed == 0);
}

// --- A backup killed at each stage -----------------------------------------

/// The stage the backup child stops at, waiting to be killed.
const CHILD_STAGE: &str = "TEAPOT_DURABILITY_STAGE";

#[test]
#[ignore = "child process of a_backup_killed_at_any_stage_never_passes_for_whole"]
fn child_backup() {
    let Some(root) = std::env::var_os(CHILD_DIR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    println!();
    let root = PathBuf::from(root);
    let stage = std::env::var(CHILD_STAGE).expect("stage");
    let dir = ProjectDir::new(root.join("p"));
    backup::backup_offline(&dir, &root.join("backup"), &mut |progress| {
        if progress.stage == stage {
            println!("AT {stage}");
            std::thread::sleep(CHILD_GUARD);
        }
    })
    .expect("backup");
    println!("AT end");
    std::thread::sleep(CHILD_GUARD);
}

#[test]
fn a_backup_killed_at_any_stage_never_passes_for_whole() {
    for stage in ["database", "blobs", "files", "done"] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path().join("p"));
        {
            let acquired = dir.acquire("populate").expect("acquire");
            let writer =
                Writer::start(&dir, &acquired.lock, writer_config(), BLOBS).expect("writer");
            let tx = writer.sender();
            for idx in 0..40 {
                send_planned(&tx, Plan { seed: 11 }, idx).expect("send");
            }
            writer.shutdown().expect("shutdown");
        }
        let flows = count(
            &open::open_read(&dir).expect("reader"),
            "SELECT count(*) FROM flows",
        );

        let mut child = spawn_child(
            "backup_restore::child_backup",
            &[
                (CHILD_DIR, tmp.path().as_os_str()),
                (CHILD_STAGE, std::ffi::OsStr::new(stage)),
            ],
        );
        let rx = lines(&mut child);
        let deadline = Instant::now() + CHILD_GUARD;
        loop {
            let Line::Text(line) = rx.recv_until(deadline) else {
                let (status, err) = reap(child);
                panic!("{stage}: the backup child never stopped ({status}): {err}");
            };
            if line.starts_with("AT ") {
                break;
            }
        }
        child.kill().expect("SIGKILL");
        reap(child);

        // The source: unharmed, its lock released by the kernel.
        assert!(
            EngineLock::holder(&dir.lock_path())
                .expect("holder")
                .is_none()
        );
        assert!(verify_all(&dir).is_clean(), "{stage}: the source");

        // The partial copy: private, and clean only if whole.
        let copy = ProjectDir::new(tmp.path().join("backup"));
        if copy.store().exists() {
            assert_private(&copy);
        }
        match verify(&copy, &VerifyOptions::default(), &mut |_| {}) {
            Ok(found) if found.is_clean() => {
                let held = count(
                    &open::open_read(&copy).expect("reader"),
                    "SELECT count(*) FROM flows",
                );
                assert_eq!(held, flows, "{stage}: a clean copy missing flows");
            }
            Ok(found) => {
                assert!(
                    found.count(ProblemKind::BlobMissing) > 0
                        || found.count(ProblemKind::Unreadable) > 0
                        || found.count(ProblemKind::Schema) > 0,
                    "{stage}: {found:#?}"
                );
            }
            Err(VerifyError::NotFound { .. }) => {}
            Err(e) => panic!("{stage}: {e}"),
        }
        if stage == "blobs" {
            let found = verify_all(&copy);
            assert!(
                found.count(ProblemKind::BlobMissing) > 0,
                "killed before any blob was copied: {found:#?}"
            );
        }
        if stage == "done" {
            assert!(verify_all(&copy).is_clean(), "a finished backup verifies");
        }

        // A new backup works.
        let again = tmp.path().join("again");
        backup::backup_offline(&dir, &again, &mut |_| {}).expect("a new backup");
        assert!(verify_all(&ProjectDir::new(&again)).is_clean());
    }
}
