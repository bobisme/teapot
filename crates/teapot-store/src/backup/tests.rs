//! Tests of `projects backup`: consistent under a writer, blobs verified,
//! modes, refusals and the garbage-collection gate.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use super::*;
use crate::blob::BlobConfig;
use crate::blob::tests::{Fixture, insert_flow, pattern};
use crate::open::{open_read, open_write};
use crate::project::ProjectDir;
use crate::verify::{ProblemKind, VerifyOptions, verify};

fn config() -> BlobConfig {
    BlobConfig {
        inline_max: 16,
        capture_limit: 1 << 20,
    }
}

fn check(dir: &ProjectDir) -> crate::verify::VerifyReport {
    verify(dir, &VerifyOptions::default(), &mut |_| {}).expect("verify")
}

fn make_backup(fx: &Fixture, dest: &Path) -> BackupReport {
    backup(&fx.dir, dest, &GcGate::new(), &mut |_| {}).expect("backup")
}

fn populated() -> Fixture {
    let mut fx = Fixture::new(config());
    fx.commit_flow(b"tiny");
    for i in 0..4 {
        fx.commit_flow(&pattern(2000 + i * 10, i as u64 + 1));
    }
    fs::write(fx.dir.scripts_dir().join("check.lua"), b"-- a script").expect("script");
    fs::create_dir(fx.dir.macros_dir().join("sub")).expect("dir");
    fs::write(
        fx.dir.macros_dir().join("sub/login.toml"),
        b"name = 'login'",
    )
    .expect("macro");
    fx
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o7777
}

/// Every path under `root` (not following links) with its type and mode.
fn tree(root: &Path) -> Vec<(String, bool, u32)> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, bool, u32)>) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            let meta = fs::symlink_metadata(&path).expect("meta");
            let rel = path.strip_prefix(root).expect("rel").display().to_string();
            out.push((rel, meta.is_dir(), meta.permissions().mode() & 0o7777));
            if meta.is_dir() {
                walk(&path, root, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[test]
fn a_backup_restores_and_passes_verify() {
    let fx = populated();
    let dest = fx.tmp.path().join("backup");
    let mut stages = Vec::new();
    let report = backup(&fx.dir, &dest, &GcGate::new(), &mut |p| {
        stages.push(p.stage);
    })
    .expect("backup");

    assert_eq!(report.blob_files, 4);
    assert_eq!(report.inline_blobs, 1);
    assert_eq!(report.blob_bytes, 2000 + 2010 + 2020 + 2030);
    assert_eq!(report.other_files, 3, "config, script, macro");
    assert_eq!(report.skipped, 0);
    assert_eq!(stages.first(), Some(&"database"));
    assert_eq!(stages.last(), Some(&"done"));
    assert!(stages.contains(&"blobs"));

    let copy = ProjectDir::new(&dest);
    let verified = check(&copy);
    assert!(verified.is_clean(), "{verified:#?}");
    assert_eq!(verified.stats.blob_rows, 5);
    assert_eq!(verified.stats.bytes_rehashed, 4 + 2000 + 2010 + 2020 + 2030);

    // Same flows, same bodies, same config and files.
    let a: i64 = open_read(&fx.dir)
        .expect("open")
        .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
        .expect("count");
    let b: i64 = open_read(&copy)
        .expect("open")
        .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
        .expect("count");
    assert_eq!((a, b), (5, 5));
    assert_eq!(
        fs::read(copy.config_path()).expect("config"),
        fs::read(fx.dir.config_path()).expect("config")
    );
    assert_eq!(
        fs::read(copy.scripts_dir().join("check.lua")).expect("script"),
        b"-- a script"
    );
    assert_eq!(
        fs::read(copy.macros_dir().join("sub/login.toml")).expect("macro"),
        b"name = 'login'"
    );

    // The copy is a project: an engine can take it over and read every body.
    let acquired = copy.acquire("restore").expect("acquire");
    assert_eq!(
        acquired.id,
        crate::open::project_id(&open_read(&fx.dir).expect("open")).expect("id")
    );
    let conn = open_write(&copy, &acquired.lock).expect("open");
    let store = BlobStore::open(&copy, config()).expect("store");
    let hashes: Vec<Vec<u8>> = conn
        .prepare("SELECT hash FROM blobs")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(hashes.len(), 5);
    for key in hashes {
        let hash = BodyHash(key.try_into().expect("32"));
        store.open_blob(&conn, &hash, Verify::Rehash).expect("blob");
    }
}

#[test]
fn modes_and_contents_of_the_backup_are_private_and_minimal() {
    let fx = populated();
    let dest = fx.tmp.path().join("backup");
    make_backup(&fx, &dest);

    assert_eq!(mode(&dest), 0o700);
    for (path, is_dir, m) in tree(&dest) {
        assert_eq!(m, if is_dir { 0o700 } else { 0o600 }, "{path}");
        let name = path.rsplit('/').next().expect("name");
        assert!(!name.starts_with("tmp-"), "temporary file left: {path}");
        assert_ne!(name, "lock", "the engine lock is not part of a backup");
        assert!(!name.ends_with("-wal") && !name.ends_with("-shm"), "{path}");
    }
}

#[test]
fn an_existing_empty_destination_is_used() {
    let fx = populated();
    let dest = fx.tmp.path().join("empty");
    fs::create_dir(&dest).expect("dir");
    make_backup(&fx, &dest);
    assert!(check(&ProjectDir::new(&dest)).is_clean());
}

#[test]
fn a_backup_under_a_busy_writer_is_a_consistent_prefix_that_verifies() {
    let mut fx = populated();
    let dir = fx.dir.clone();
    let dests: Vec<_> = (0..3)
        .map(|i| fx.tmp.path().join(format!("backup-{i}")))
        .collect();
    let stop = AtomicBool::new(false);
    let written = AtomicU64::new(0);
    // The writer: its own connection, committing a blob file and its flow
    // together, as the engine's writer does, as fast as it can.
    let writer_conn = &mut fx.conn;
    let writer_store = &mut fx.store;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut i = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let bytes = pattern(300 + usize::try_from(i % 50).expect("small"), 1000 + i);
                let mut writer = writer_store.writer();
                writer.write(&bytes).expect("write");
                let pending = writer
                    .finish(crate::blob::BodyEnd::Complete)
                    .expect("finish");
                let captured = *pending.captured();
                let batch = writer_store.make_durable(vec![pending]).expect("durable");
                let tx = writer_conn.transaction().expect("tx");
                batch.insert(&tx, 1).expect("insert");
                insert_flow(&tx, &captured);
                tx.commit().expect("commit");
                i += 1;
                written.store(i, Ordering::Relaxed);
            }
        });
        while written.load(Ordering::Relaxed) < 30 {
            std::thread::sleep(Duration::from_millis(1));
        }
        for dest in &dests {
            backup(&dir, dest, &GcGate::new(), &mut |_| {}).expect("backup");
            // Let the writer get ahead between backups.
            let seen = written.load(Ordering::Relaxed);
            while written.load(Ordering::Relaxed) < seen + 10 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        stop.store(true, Ordering::Relaxed);
    });

    let total: i64 = fx
        .conn
        .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
        .expect("count");
    let mut previous = 0;
    for dest in &dests {
        let copy = ProjectDir::new(dest);
        let report = check(&copy);
        assert!(report.is_clean(), "{report:#?}");
        let conn = open_read(&copy).expect("open");
        let (count, max, min): (i64, i64, i64) = conn
            .query_row("SELECT count(*), max(id), min(id) FROM flows", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .expect("flows");
        // Ids are never reused, so a consistent prefix is exactly 1..=n.
        assert_eq!((min, max), (1, count), "not a prefix of the writes");
        assert!(count >= 30, "{count}");
        assert!(count <= total, "{count} > {total}");
        assert!(
            count > previous,
            "later backups hold more ({count} <= {previous})"
        );
        previous = count;
        // Every flow in the copy has its body, re-hashed by verify above.
        let bodies: i64 = conn
            .query_row(
                "SELECT count(*) FROM messages WHERE body_hash IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(bodies, count);
    }
}

#[test]
fn refused_destinations_create_nothing() {
    let fx = populated();
    let tmp = fx.tmp.path();
    let refuse = |dest: &Path| match backup(&fx.dir, dest, &GcGate::new(), &mut |_| {}) {
        Err(BackupError::Refused { reason, .. }) => reason,
        other => panic!("expected a refusal for {}: {other:?}", dest.display()),
    };

    // A symbolic link, to an empty directory even.
    let target = tmp.join("target");
    fs::create_dir(&target).expect("dir");
    symlink(&target, tmp.join("link")).expect("link");
    assert_eq!(refuse(&tmp.join("link")), Refusal::Symlink);
    assert_eq!(fs::read_dir(&target).expect("read").count(), 0);

    // A dangling link.
    symlink(tmp.join("nowhere"), tmp.join("dangling")).expect("link");
    assert_eq!(refuse(&tmp.join("dangling")), Refusal::Symlink);
    assert!(!tmp.join("nowhere").exists());

    // Not empty, and a file.
    let full = tmp.join("full");
    fs::create_dir(&full).expect("dir");
    fs::write(full.join("keep"), b"mine").expect("write");
    assert_eq!(refuse(&full), Refusal::NotEmpty);
    assert_eq!(fs::read(full.join("keep")).expect("keep"), b"mine");
    fs::write(tmp.join("file"), b"x").expect("write");
    assert_eq!(refuse(&tmp.join("file")), Refusal::NotEmpty);

    // Inside the project: the store, a new directory under the project, a
    // new directory reached through a link into the project.
    assert_eq!(refuse(fx.dir.store()), Refusal::NotEmpty);
    assert_eq!(
        refuse(&fx.dir.root().join("backup")),
        Refusal::InsideProject
    );
    assert!(!fx.dir.root().join("backup").exists());
    assert_eq!(
        refuse(&fx.dir.store().join("backup")),
        Refusal::InsideProject
    );
    symlink(fx.dir.root(), tmp.join("into")).expect("link");
    assert_eq!(
        refuse(&tmp.join("into").join("backup")),
        Refusal::InsideProject
    );
    assert!(!fx.dir.root().join("backup").exists());
    // An empty directory inside the project.
    let inner = fx.dir.scripts_dir().join("empty");
    fs::create_dir(&inner).expect("dir");
    assert_eq!(refuse(&inner), Refusal::InsideProject);

    // No parent.
    assert_eq!(refuse(&tmp.join("no/such/parent")), Refusal::NoParent);
    assert!(!tmp.join("no").exists());
}

#[test]
fn a_damaged_source_is_refused_and_leaves_nothing() {
    for damage in ["remove", "flip"] {
        let fx = populated();
        let victim: Vec<u8> = fx
            .conn
            .query_row(
                "SELECT hash FROM blobs WHERE inline IS NULL LIMIT 1",
                [],
                |r| r.get(0),
            )
            .expect("row");
        let path = fx.store.path_of(&BodyHash(victim.try_into().expect("32")));
        if damage == "remove" {
            fs::remove_file(&path).expect("remove");
        } else {
            let mut bytes = fs::read(&path).expect("read");
            bytes[7] ^= 0x10;
            fs::write(&path, bytes).expect("write");
        }
        let dest = fx.tmp.path().join("backup");
        let err = backup(&fx.dir, &dest, &GcGate::new(), &mut |_| {}).expect_err(damage);
        assert!(
            matches!(err, BackupError::SourceDamaged(_)),
            "{damage}: {err}"
        );
        assert!(!dest.exists(), "{damage}: a failed backup is removed");

        // Into an existing empty directory: emptied again.
        fs::create_dir(&dest).expect("dir");
        backup(&fx.dir, &dest, &GcGate::new(), &mut |_| {}).expect_err(damage);
        assert_eq!(fs::read_dir(&dest).expect("read").count(), 0, "{damage}");
    }
}

#[test]
fn links_in_scripts_are_skipped_not_followed() {
    let fx = populated();
    let secret = fx.tmp.path().join("secret");
    fs::write(&secret, b"outside").expect("write");
    symlink(&secret, fx.dir.scripts_dir().join("link.lua")).expect("link");
    let dest = fx.tmp.path().join("backup");
    let report = make_backup(&fx, &dest);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.skipped_sample, ["scripts/link.lua"]);
    assert!(
        !ProjectDir::new(&dest)
            .scripts_dir()
            .join("link.lua")
            .exists()
    );
}

#[test]
fn a_paused_gate_stops_collections_and_a_running_one_delays_the_pause() {
    let mut fx = populated();
    // Make a body unreferenced, so there is something to collect.
    fx.conn
        .execute_batch("DELETE FROM flows WHERE id = 2")
        .expect("delete");
    let gate = GcGate::new();

    let pause = gate.pause();
    assert!(gate.is_paused());
    let paused = gate
        .collect_garbage(&mut fx.store, &mut fx.conn, 100)
        .expect("gc");
    assert_eq!(paused, None, "no collection under a backup");
    assert_eq!(fx.blob_rows(), 5);
    drop(pause);
    assert!(!gate.is_paused());
    let done = gate
        .collect_garbage(&mut fx.store, &mut fx.conn, 100)
        .expect("gc")
        .expect("collected");
    assert_eq!(done.rows_deleted, 1);
    assert_eq!(done.files_removed, 1);

    // A pause waits for a collection that is running.
    let run = gate.try_collect().expect("idle");
    assert!(gate.try_collect().is_none(), "one collection at a time");
    let held = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _pause = gate.pause();
            held.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !held.load(Ordering::SeqCst),
            "the pause came in during a collection"
        );
        drop(run);
    });
    assert!(held.load(Ordering::SeqCst));
}

#[test]
fn a_backup_holds_the_gate_and_releases_it() {
    let fx = populated();
    let gate = GcGate::new();
    let mut during = None;
    backup(&fx.dir, &fx.tmp.path().join("backup"), &gate, &mut |p| {
        if p.stage == "blobs" {
            during = Some(gate.is_paused());
        }
    })
    .expect("backup");
    assert_eq!(during, Some(true));
    assert!(!gate.is_paused());

    // And on failure.
    let _ = backup(&fx.dir, fx.dir.root(), &gate, &mut |_| {});
    assert!(!gate.is_paused());
}

#[test]
fn an_offline_backup_needs_the_engine_lock() {
    let fx = populated();
    let dest = fx.tmp.path().join("backup");
    // The fixture's engine holds the lock.
    match backup_offline(&fx.dir, &dest, &mut |_| {}) {
        Err(BackupError::Lock(LockError::Held { .. })) => {}
        other => panic!("expected the lock to be held: {other:?}"),
    }
    assert!(!dest.exists());

    let Fixture {
        tmp,
        dir,
        acquired,
        conn,
        store,
    } = fx;
    drop((acquired, conn, store));
    let dest = tmp.path().join("backup");
    backup_offline(&dir, &dest, &mut |_| {}).expect("offline backup");
    assert!(check(&ProjectDir::new(&dest)).is_clean());
}

#[test]
fn verify_finds_what_a_backup_of_a_project_with_extra_files_does_not_copy() {
    // Files no row names are not referenced by the snapshot, so they are not
    // copied: the backup verifies clean even when the source does not.
    let fx = populated();
    let stray = fx.dir.blobs_dir().join("ff");
    fs::create_dir(&stray).expect("dir");
    fs::write(stray.join("0".repeat(62)), b"orphan").expect("write");
    assert_eq!(check(&fx.dir).count(ProblemKind::ExtraFile), 1);
    let dest = fx.tmp.path().join("backup");
    make_backup(&fx, &dest);
    assert!(check(&ProjectDir::new(&dest)).is_clean());
}

/// bn-1bpsq: the database is copied in parts, each a step, and a commit
/// between two parts neither restarts the copy nor shows in it. A check of
/// the project moves the counter too.
#[test]
fn the_database_is_copied_in_steps_from_one_point_in_time() {
    let mut fx = Fixture::new(BlobConfig {
        inline_max: 1 << 20,
        capture_limit: 1 << 20,
    });
    for seed in 0..12 {
        fx.commit_flow(&pattern(900_000, seed));
    }
    let (dir, dest) = (fx.dir.clone(), fx.tmp.path().join("backup"));
    let before = crate::progress::steps();
    let mut parts = Vec::new();
    let mut late = 100;
    backup(&dir, &dest, &GcGate::new(), &mut |p| {
        if p.stage == "database" && p.done > 0 {
            parts.push(p.done);
            fx.commit_flow(&pattern(900_000, late));
            late += 1;
        }
    })
    .expect("backup");
    assert!(parts.len() >= 2, "{parts:?}");
    assert!(parts.is_sorted_by(|a, b| a < b), "restarted: {parts:?}");
    assert!(crate::progress::steps() >= before + parts.len() as u64);

    let copy = ProjectDir::new(&dest);
    let flows = |dir: &ProjectDir| -> i64 {
        open_read(dir)
            .expect("open")
            .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
            .expect("count")
    };
    assert_eq!(flows(&copy), 12);
    assert!(flows(&dir) > 12);
    let before = crate::progress::steps();
    assert!(check(&copy).is_clean());
    assert!(crate::progress::steps() > before);
}
