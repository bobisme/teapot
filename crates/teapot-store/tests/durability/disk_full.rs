//! Injected disk-full: consistent project and a visible error (bn-3g8).
//!
//! # How the disk is filled without privileges
//!
//! No mount, quota or `sudo`: a child process lowers its own soft
//! `RLIMIT_FSIZE` (`setrlimit`, allowed to any process) with `SIGXFSZ`
//! ignored (set by `sh -c 'trap "" XFSZ; exec ...'`; an ignored disposition
//! survives `exec`). The kernel then refuses every write past the limit, on
//! every file the process writes: SQLite's database and WAL, blob files,
//! backups and exports. A write that crosses the limit is cut short and the
//! next one fails with `EFBIG`. SQLite reports a short write as
//! `SQLITE_FULL`, exactly as for `ENOSPC`; a write that starts past the limit
//! is `SQLITE_IOERR_WRITE`, and a blob file's `EFBIG` is an I/O error. So the
//! failures are real kernel refusals through the real code, but the errno is
//! `EFBIG`, not `ENOSPC`: the `ENOSPC`-specific mapping (`StorageFull` to
//! `disk-full` for a blob file) is not reached here, and is covered by the
//! writer's own unit test with SQLite's page limit. Raising the soft limit
//! again (up to the unchanged hard limit, also unprivileged) is "space
//! returns".
//!
//! One piece is injected: `statvfs` cannot see a per-process limit, so once
//! the writes fail, the budget's free-space probe ([`FullDisk`]) reports what
//! a full disk reports (no space) until space returns. The store's size is
//! measured for real.
//!
//! # What is asserted
//!
//! - Capture under a full disk stops cleanly in the plan's state:
//!   `capture-failed` with a `disk-full` or `io` reason, kept until resumed;
//!   new flows get no sender and are counted as relayed uncaptured; nothing
//!   committed is lost or damaged.
//! - `resume` while the disk is still full fails and leaves the state as it
//!   was (same reason, same time); once space returns it captures again,
//!   flow IDs continuing after the last one given out.
//! - A backup or an export to a full destination fails, leaves no file
//!   behind (a backup removes what it created, an export leaves an existing
//!   file untouched), and succeeds with private modes once space returns.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use teapot_core::flow::FlowId;
use teapot_store::backup::{self, GcGate};
use teapot_store::budget::{
    CaptureState, CaptureSupervisor, Probes, ResumeError, SupervisorParts, SystemProbes,
};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::export::{self, ExportItem, ExportOptions, Format};
use teapot_store::project::ProjectDir;
use teapot_store::query::FlowReader;
use teapot_store::recovery;
use teapot_store::writer::Writer;

use crate::support::{
    BLOBS, CHILD_DIR, Plan, Reporter, assert_private, assert_recovers, at, send_planned, tree,
    verify_all, writer_config,
};

/// Runs the `#[ignore]`d test `name` of this binary in a child process with
/// `SIGXFSZ` ignored, and returns its output once it passed.
fn run_limited(name: &str, dir: &Path) -> String {
    let out = teapot_test_support::command("sh", name)
        .args(["-c", "trap '' XFSZ; exec \"$0\" \"$@\""])
        .arg(teapot_test_support::test_binary())
        .args([
            name,
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_DIR, dir)
        .stdin(Stdio::null())
        .output()
        .expect("run the child");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{name} failed:\n{text}");
    assert!(text.contains("CHILD DONE"), "{name} did not run:\n{text}");
    text
}

fn child_dir() -> Option<PathBuf> {
    std::env::var_os(CHILD_DIR).map(PathBuf::from)
}

/// Lets this process write files up to `bytes` long ("the disk is full").
fn fill_disk_at(bytes: u64) {
    let hard = getrlimit(Resource::Fsize).maximum;
    setrlimit(
        Resource::Fsize,
        Rlimit {
            current: Some(bytes),
            maximum: hard,
        },
    )
    .expect("lower the soft file size limit");
}

/// Raises the soft limit back to the hard one ("space returns").
fn free_space() {
    let hard = getrlimit(Resource::Fsize).maximum;
    setrlimit(
        Resource::Fsize,
        Rlimit {
            current: hard,
            maximum: hard,
        },
    )
    .expect("raise the soft file size limit");
}

/// The real probes, except that free space reads as none while the disk is
/// "full" (see the module docs).
#[derive(Debug, Default)]
struct FullDisk {
    full: AtomicBool,
}

impl Probes for FullDisk {
    fn store_bytes(&self, dir: &ProjectDir) -> std::io::Result<u64> {
        SystemProbes.store_bytes(dir)
    }

    fn free_bytes(&self, dir: &ProjectDir) -> std::io::Result<u64> {
        if self.full.load(Ordering::SeqCst) {
            Ok(0)
        } else {
            SystemProbes.free_bytes(dir)
        }
    }
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

/// The child: capture until the disk is full, then resume.
#[test]
#[ignore = "child process of a_full_disk_stops_capture_cleanly_and_resume_captures_again"]
fn child_full_disk() {
    let Some(root) = child_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    teapot_test_support::exit_with_parent();
    println!();
    let dir = ProjectDir::new(root);
    let plan = Plan { seed: 42 };
    let acquired = dir.acquire("full-disk").expect("acquire");
    recovery::recover(&dir, &acquired.lock).expect("recover");
    let probes = Arc::new(FullDisk::default());
    let supervisor = CaptureSupervisor::start(
        SupervisorParts {
            dir: dir.clone(),
            writer: writer_config(),
            blobs: BLOBS,
            budget: BudgetConfig {
                min_free: 16 * 1024 * 1024,
                check_interval: Duration::from_millis(100),
                ..BudgetConfig::default()
            },
            probes: Arc::clone(&probes) as Arc<dyn Probes>,
            clock: Arc::new(|| at(0)),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("supervisor");
    let handle = supervisor.handle();

    // The disk fills 256 KiB past what the database and WAL hold now.
    let db = dir.db_path();
    let wal = teapot_store::open::side_files(&db)[0].clone();
    let limit = file_len(&db).max(file_len(&wal)) + 256 * 1024;
    fill_disk_at(limit);

    let mut reporter = Reporter::default();
    let mut idx = 0;
    let mut last_id = FlowId(0);
    let failure = loop {
        assert!(idx < 20_000, "the disk never filled");
        let state = handle.state();
        if let Some(failure) = state.failure() {
            break failure.clone();
        }
        // One sender per flow, as a connection takes it.
        if let Some(tx) = handle.sender()
            && let Some(id) = send_planned(&tx, plan, idx)
        {
            last_id = id;
            reporter.sent(&tx, idx, plan.shape(idx));
        }
        idx += 1;
    };
    reporter.report();
    probes.full.store(true, Ordering::SeqCst);
    let code = failure.reason.code();
    println!("capture failed at flow {idx}: {code}: {}", failure.reason);
    assert!(matches!(code, "disk-full" | "io"), "{failure:?}");
    assert!(
        !reporter.committed.is_empty(),
        "nothing was captured before the disk filled"
    );

    // The proxy keeps relaying: new flows get no sender and are counted.
    let before = handle.status().flows_not_captured;
    for _ in 0..5 {
        assert!(handle.sender().is_none());
    }
    assert_eq!(handle.status().flows_not_captured, before + 5);
    assert_eq!(handle.state(), CaptureState::CaptureFailed(failure.clone()));

    // Resume while the disk is still full: refused, state unchanged.
    let err = supervisor.resume(&acquired.lock).expect_err("still full");
    println!("resume while full: {err}");
    assert!(matches!(err, ResumeError::StillExhausted(_)), "{err:?}");
    assert_eq!(handle.state(), CaptureState::CaptureFailed(failure.clone()));

    // Space returns: capture resumes, IDs continue.
    free_space();
    probes.full.store(false, Ordering::SeqCst);
    let resumed = supervisor.resume(&acquired.lock).expect("resume");
    assert_eq!(resumed.cleared, failure);
    assert!(resumed.last_flow_id >= last_id.0, "{resumed:?}");
    assert_eq!(handle.state(), CaptureState::Capturing);
    let tx = handle.sender().expect("capturing again");
    let first = idx;
    for n in first..first + 30 {
        let id = send_planned(&tx, plan, n).expect("captured after the resume");
        assert!(id.0 > resumed.last_flow_id, "an ID given out twice: {id}");
        reporter.sent(&tx, n, plan.shape(n));
    }
    drop(tx);
    supervisor.shutdown().expect("clean shutdown");
    reporter.report();
    assert!(
        reporter.committed.iter().any(|n| *n >= first),
        "nothing captured after the resume"
    );
    drop(handle);
    drop(acquired);

    // Nothing committed was lost or damaged; the project is whole.
    let recovered = assert_recovers(&dir, plan, &reporter.committed);
    assert!(recovered.flows >= reporter.committed.len() as u64);
    println!("CHILD DONE");
}

#[test]
fn a_full_disk_stops_capture_cleanly_and_resume_captures_again() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    let out = run_limited("disk_full::child_full_disk", &root);
    assert!(out.contains("capture failed at flow"), "{out}");
    // Outside the child: the project verifies, and nothing is left beside it.
    let dir = ProjectDir::new(&root);
    assert!(verify_all(&dir).is_clean());
    assert_private(&dir);
    let top: BTreeSet<_> = std::fs::read_dir(tmp.path())
        .expect("read")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(top, BTreeSet::from([OsStr::new("p").to_owned()]));
}

// --- Backup and export to a full destination ------------------------------

/// A project of about 1.5 MiB: 60 planned flows, most bodies files.
fn populated(root: &Path) -> ProjectDir {
    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("populate").expect("acquire");
    let writer = Writer::start(&dir, &acquired.lock, writer_config(), BLOBS).expect("writer");
    let tx = writer.sender();
    let plan = Plan { seed: 9 };
    for idx in 0..60 {
        send_planned(&tx, plan, idx).expect("send");
    }
    writer.shutdown().expect("shutdown");
    dir
}

/// The HAR of every flow, rendered complete.
fn har(dir: &ProjectDir) -> Vec<u8> {
    let reader = FlowReader::open(dir).expect("reader");
    let mut flows = Vec::new();
    for id in 1.. {
        match reader.get(FlowId(id)).expect("get") {
            Some(flow) => flows.push(flow),
            None => break,
        }
    }
    let bodies: Vec<_> = flows
        .iter()
        .map(|f| export::load_bodies(&reader, f).expect("bodies"))
        .collect();
    let items: Vec<_> = flows
        .iter()
        .zip(&bodies)
        .map(|(flow, bodies)| ExportItem { flow, bodies })
        .collect();
    // Complete, not redacted: a redacted HAR masks the binary bodies whole
    // (bn-26rd, th-3jn7y9) and would not be larger than the space.
    let mut options = ExportOptions::for_format(Format::Har);
    options.redactor = None;
    export::render(Format::Har, &items, &options)
        .expect("render")
        .bytes
}

#[test]
#[ignore = "child process of backup_and_export_to_a_full_destination_fail_cleanly"]
fn child_full_destination() {
    let Some(root) = child_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    teapot_test_support::exit_with_parent();
    let dir = ProjectDir::new(root.join("p"));
    let out = root.join("out");
    let rendered = har(&dir);
    assert!(
        rendered.len() > 512 * 1024,
        "the HAR must be larger than the space"
    );

    fill_disk_at(256 * 1024);
    // A backup into a new directory: refused, and nothing is left.
    let fresh = out.join("fresh");
    let err = backup::backup_offline(&dir, &fresh, &mut |_| {}).expect_err("the disk is full");
    println!("backup to a full disk: {err}");
    assert!(!fresh.exists(), "a failed backup left {}", fresh.display());
    // Into an empty directory that exists: it stays, empty.
    let empty = out.join("empty");
    std::fs::create_dir(&empty).expect("mkdir");
    backup::backup_offline(&dir, &empty, &mut |_| {}).expect_err("the disk is full");
    assert_eq!(std::fs::read_dir(&empty).expect("read").count(), 0);
    // An export: no partial file, and an existing one stays as it was.
    let new_file = out.join("new.har");
    let err = export::write_private_file(&new_file, &rendered).expect_err("the disk is full");
    println!("export to a full disk: {err}");
    let old_file = out.join("old.har");
    std::fs::write(&old_file, b"the previous export").expect("old export");
    export::write_private_file(&old_file, &rendered).expect_err("the disk is full");
    assert_eq!(
        std::fs::read(&old_file).expect("read"),
        b"the previous export"
    );
    let left: Vec<_> = tree(&out).into_keys().collect();
    assert_eq!(
        left,
        [PathBuf::from("empty"), PathBuf::from("old.har")],
        "nothing but what was there before"
    );

    // Space returns: both work, owner-only.
    free_space();
    backup::backup_offline(&dir, &fresh, &mut |_| {}).expect("backup");
    let copy = ProjectDir::new(&fresh);
    let found = verify_all(&copy);
    assert!(found.is_clean(), "{found:#?}");
    assert_private(&copy);
    export::write_private_file(&new_file, &rendered).expect("export");
    assert_eq!(std::fs::read(&new_file).expect("read"), rendered);
    println!("CHILD DONE");
}

#[test]
fn backup_and_export_to_a_full_destination_fail_cleanly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    populated(&tmp.path().join("p"));
    std::fs::create_dir(tmp.path().join("out")).expect("out");
    run_limited("disk_full::child_full_destination", tmp.path());
    // The source is untouched. What teapot wrote is private and nothing
    // temporary is left; `empty` and `old.har` are the test's own.
    assert!(verify_all(&ProjectDir::new(tmp.path().join("p"))).is_clean());
    let out = tmp.path().join("out");
    for (path, mode) in tree(&out) {
        let name = path.to_string_lossy();
        assert!(!name.contains(".tmp-"), "temporary file left: {name}");
        if name == "empty" || name == "old.har" {
            continue;
        }
        let want = if out.join(&path).is_dir() {
            0o700
        } else {
            0o600
        };
        assert_eq!(mode & 0o777, want, "{name}: {mode:o}");
    }
    assert!(out.join("new.har").is_file());
}
