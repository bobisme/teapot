//! Tests of `projects verify`: a clean project is clean, and each planted
//! problem is found with the right kind and count.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use super::*;
use crate::blob::tests::{Fixture, pattern};
use crate::blob::{BlobConfig, Captured};

/// File-backed above 16 bytes, so small test bodies are files.
fn config() -> BlobConfig {
    BlobConfig {
        inline_max: 16,
        capture_limit: 1 << 20,
    }
}

/// A project with two inline blobs and three file blobs, each with a flow.
struct World {
    fx: Fixture,
    files: Vec<(i64, Captured)>,
}

fn world() -> World {
    let mut fx = Fixture::new(config());
    fx.commit_flow(b"tiny");
    fx.commit_flow(b"");
    let files = (0..3)
        .map(|i| fx.commit_flow(&pattern(1000 + i * 100, i as u64 + 1)))
        .collect();
    World { fx, files }
}

/// Stops the engine side (closes the connection, releases the lock) and keeps
/// the directory alive.
fn stop(w: World) -> (tempfile::TempDir, ProjectDir) {
    let Fixture { tmp, dir, .. } = w.fx;
    (tmp, dir)
}

fn run(dir: &ProjectDir) -> VerifyReport {
    verify(dir, &VerifyOptions::default(), &mut |_| {}).expect("verify")
}

fn blob_path(w: &World, n: usize) -> PathBuf {
    w.fx.store.path_of(&w.files[n].1.hash)
}

/// Counts of the kinds that are not zero, as a sorted list.
fn kinds(report: &VerifyReport) -> Vec<(ProblemKind, u64)> {
    report.counts.iter().map(|(k, n)| (*k, *n)).collect()
}

#[test]
fn a_clean_project_is_clean_even_while_the_engine_holds_it() {
    let w = world();
    // The engine's connection and lock are still held: verify needs neither.
    let report = run(&w.fx.dir);
    assert!(report.is_clean(), "{report:#?}");
    assert_eq!(report.stats.blob_rows, 5);
    assert_eq!(report.stats.file_rows, 3);
    assert_eq!(report.stats.files_on_disk, 3);
    assert_eq!(report.stats.bytes_rehashed, 4 + 1000 + 1100 + 1200);
}

#[test]
fn a_flipped_byte_is_a_hash_mismatch_naming_the_flow() {
    let w = world();
    let path = blob_path(&w, 1);
    let mut bytes = fs::read(&path).expect("read");
    bytes[500] ^= 1;
    fs::write(&path, bytes).expect("write");

    let report = run(&w.fx.dir);
    assert_eq!(kinds(&report), [(ProblemKind::BlobHash, 1)]);
    let problem = &report.problems[0];
    assert_eq!(
        problem.hash.as_deref(),
        Some(w.files[1].1.hash.to_hex().as_str())
    );
    assert_eq!(problem.flow_ids, [w.files[1].0]);
}

#[test]
fn a_removed_blob_file_is_a_missing_blob_naming_the_flow() {
    let w = world();
    fs::remove_file(blob_path(&w, 0)).expect("remove");

    let report = run(&w.fx.dir);
    assert_eq!(kinds(&report), [(ProblemKind::BlobMissing, 1)]);
    assert_eq!(report.problems[0].flow_ids, [w.files[0].0]);
}

#[test]
fn a_truncated_blob_file_is_a_size_mismatch() {
    let w = world();
    let path = blob_path(&w, 2);
    let bytes = fs::read(&path).expect("read");
    fs::write(&path, &bytes[..bytes.len() - 1]).expect("write");

    assert_eq!(kinds(&run(&w.fx.dir)), [(ProblemKind::BlobSize, 1)]);
}

#[test]
fn a_file_with_no_row_is_an_extra_file() {
    let w = world();
    let stray = BodyHash(*blake3::hash(b"nobody refers to this").as_bytes());
    let path = w.fx.store.path_of(&stray);
    fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    fs::write(&path, b"nobody refers to this").expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
    fs::set_permissions(
        path.parent().expect("parent"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("mode");

    let report = run(&w.fx.dir);
    assert_eq!(kinds(&report), [(ProblemKind::ExtraFile, 1)]);
    assert_eq!(
        report.problems[0].hash.as_deref(),
        Some(stray.to_hex().as_str())
    );
}

#[test]
fn a_planted_trigger_is_a_schema_finding() {
    let w = world();
    w.fx.conn
        .execute_batch(
            "CREATE TRIGGER evil AFTER INSERT ON flows BEGIN \
             UPDATE flows SET note = 'x' WHERE id = new.id; END;",
        )
        .expect("trigger");

    let report = run(&w.fx.dir);
    assert_eq!(kinds(&report), [(ProblemKind::Schema, 1)]);
    assert!(report.problems[0].message.contains("evil"), "{report:?}");
}

#[test]
fn wrong_modes_are_found_on_files_and_directories() {
    let w = world();
    let file = blob_path(&w, 0);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("mode");
    let fanout = file.parent().expect("parent");
    fs::set_permissions(fanout, fs::Permissions::from_mode(0o755)).expect("mode");
    fs::set_permissions(w.fx.dir.config_path(), fs::Permissions::from_mode(0o640)).expect("mode");

    let report = run(&w.fx.dir);
    assert_eq!(kinds(&report), [(ProblemKind::WrongMode, 3)]);
    let blob = report
        .problems
        .iter()
        .find(|p| p.hash.is_some())
        .expect("the blob file");
    assert_eq!(blob.flow_ids, [w.files[0].0]);
}

#[test]
fn symbolic_links_are_reported_and_never_followed() {
    let w = world();
    let outside = tempfile::tempdir().expect("outside");
    fs::write(outside.path().join("secret"), b"top secret").expect("write");
    let blobs = w.fx.dir.blobs_dir();
    // A link where a fan-out directory belongs, one named like a blob, one
    // that is just a stray name.
    symlink(outside.path(), blobs.join("ee")).expect("link");
    symlink(outside.path().join("secret"), blobs.join("stray")).expect("link");
    // A blob file replaced by a link to a file with other bytes.
    let file = blob_path(&w, 0);
    fs::remove_file(&file).expect("remove");
    symlink(outside.path().join("secret"), &file).expect("link");

    let report = run(&w.fx.dir);
    // Two links in blobs/, one at the blob (seen by the row check and by the
    // directory walk).
    assert_eq!(kinds(&report), [(ProblemKind::Symlink, 4)], "{report:#?}");
}

#[test]
fn a_symlinked_database_is_reported_without_opening_it() {
    let w = world();
    // Close everything that has the database open, then swap it for a link.
    let (_tmp, dir) = stop(w);
    let db = dir.db_path();
    let real = dir.store().join("real.db");
    fs::rename(&db, &real).expect("rename");
    symlink(&real, &db).expect("link");

    let report = run(&dir);
    assert_eq!(report.count(ProblemKind::Symlink), 1, "{report:#?}");
    assert_eq!(report.stats.blob_rows, 0, "the link was not followed");
}

#[test]
fn a_database_that_is_not_a_database_is_unreadable_not_a_panic() {
    let w = world();
    let (_tmp, dir) = stop(w);
    fs::write(dir.db_path(), pattern(8192, 7)).expect("write");
    fs::remove_file(dir.store().join("project.db-wal")).ok();
    fs::remove_file(dir.store().join("project.db-shm")).ok();

    let report = run(&dir);
    assert!(report.count(ProblemKind::Unreadable) >= 1, "{report:#?}");
}

#[test]
fn damage_in_the_database_file_is_an_integrity_finding() {
    let w = world();
    let (_tmp, dir) = stop(w);
    // Overwrite a middle page of the (checkpointed) database.
    let db = dir.db_path();
    let mut bytes = fs::read(&db).expect("read");
    assert!(bytes.len() > 4096 * 4);
    for b in &mut bytes[4096 * 2..4096 * 3] {
        *b = 0xff;
    }
    fs::write(&db, bytes).expect("write");

    let report = run(&dir);
    assert!(!report.is_clean());
    assert!(
        report.count(ProblemKind::IntegrityCheck) + report.count(ProblemKind::Unreadable) >= 1,
        "{report:#?}"
    );
}

#[test]
fn counts_are_exact_and_offenders_are_bounded() {
    let w = world();
    let blobs = w.fx.dir.blobs_dir();
    for i in 0..40 {
        fs::write(blobs.join(format!("junk-{i}")), b"x").expect("write");
    }
    let report = verify(&w.fx.dir, &VerifyOptions { sample: 5 }, &mut |_| {}).expect("verify");
    assert_eq!(kinds(&report), [(ProblemKind::Stray, 40)]);
    assert_eq!(report.problems.len(), 5);
}

#[test]
fn temp_files_are_counted_not_reported() {
    let w = world();
    let name = format!("tmp-{}", "0123456789abcdef".repeat(2));
    fs::write(w.fx.dir.blobs_dir().join(name), b"half a body").expect("write");
    let report = run(&w.fx.dir);
    assert!(report.is_clean(), "{report:#?}");
    assert_eq!(report.stats.temp_files, 1);
}

#[test]
fn verify_changes_nothing() {
    let w = world();
    // Stop the engine side so no WAL is left to differ.
    let (_tmp, dir) = stop(w);
    let before = snapshot(dir.store());
    assert!(run(&dir).is_clean());
    let after = snapshot(dir.store());
    assert_eq!(before, after);
}

/// Every path under `root` with its length, mode and contents' hash.
fn snapshot(root: &Path) -> Vec<(String, u64, u32, String)> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, u64, u32, String)>) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            let meta = fs::symlink_metadata(&path).expect("meta");
            let rel = path.strip_prefix(root).expect("rel").display().to_string();
            if meta.is_dir() {
                out.push((rel, 0, meta.permissions().mode(), String::new()));
                walk(&path, root, out);
            } else {
                let hash = blake3::hash(&fs::read(&path).expect("read"))
                    .to_hex()
                    .to_string();
                out.push((rel, meta.len(), meta.permissions().mode(), hash));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[test]
fn a_missing_project_is_an_error_not_a_finding() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = ProjectDir::new(tmp.path().join("nothing"));
    let err = verify(&dir, &VerifyOptions::default(), &mut |_| {}).expect_err("no project");
    assert!(matches!(err, VerifyError::NotFound { .. }), "{err}");
}

#[test]
fn progress_names_its_stages() {
    let w = world();
    let mut stages = Vec::new();
    verify(&w.fx.dir, &VerifyOptions::default(), &mut |p| {
        stages.push(p.stage);
    })
    .expect("verify");
    assert_eq!(stages, ["layout", "database", "files", "done"]);
}
