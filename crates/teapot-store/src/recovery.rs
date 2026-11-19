//! Start-up recovery, run once under the engine lock before the writer starts
//! (plan 6.6).
//!
//! What a crash can leave, and what [`recover`] does with it:
//!
//! | Left behind | Cause | Action |
//! |---|---|---|
//! | Flows `live` or `intercepted` | The engine stopped mid-flow | Marked `interrupted` |
//! | `blobs/tmp-<32 hex>` | Stopped before a rename | Removed |
//! | A blob file with no row | Stopped between rename and commit, or after a garbage collection's commit | Removed |
//! | A blob file whose row is inline | The same bytes were stored inline (an older inline limit) | Removed: the row holds the bytes |
//! | A file-backed row with no file | Never by teapot's write order: a file deleted by hand, or a copied project missing files | Counted and reported; the row is kept, reads fail with `BlobError::Missing`, and capturing the same bytes again restores the file |
//! | A file of the wrong length for its row | Corruption | Counted and reported; never removed |
//!
//! A file that a row refers to is never removed. Anything under `blobs/`
//! whose name is not exactly a fan-out directory (2 hex digits), a blob file
//! (62 hex digits) or a temporary file, and anything that is a symbolic link
//! or not the expected type, is left alone and counted as ignored: a project
//! directory may come from someone else (plan 13).
//!
//! Garbage collection of rows nothing refers to is not done here
//! (`BlobStore::collect_garbage`, scheduled by `crate::budget`). The capture
//! supervisor also runs [`recover`] when it resumes a failed capture, after
//! the failed writer is joined and before the new one starts.
//!
//! The engine calls [`recover`] after `ProjectDir::acquire` and before
//! starting the writer thread (seam in `teapot-engine/src/engine.rs`, bn-1kw).
//!
//! Owner: bn-2qj.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension as _};
use teapot_core::flow::{BodyHash, FlowState};

use crate::blob::{self, BlobConfig, BlobError, BlobStore, FANOUT_DIGITS};
use crate::lock::EngineLock;
use crate::open::{self, OpenError};
use crate::project::ProjectDir;

/// At most this many hashes are listed in [`RecoveryReport::missing_sample`]
/// and [`RecoveryReport::wrong_size_sample`].
pub const SAMPLE_MAX: usize = 32;

/// What [`recover`] found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Flows that were `live` or `intercepted`, now `interrupted`.
    pub flows_interrupted: u64,
    /// Temporary files removed.
    pub temp_files_removed: u64,
    /// Blob files with no file-backed row, removed.
    pub orphan_files_removed: u64,
    /// File-backed rows whose file is missing or not a regular file.
    pub missing_files: u64,
    /// Up to [`SAMPLE_MAX`] of their hashes.
    pub missing_sample: Vec<BodyHash>,
    /// Files whose length differs from their row's size (kept).
    pub wrong_size_files: u64,
    /// Up to [`SAMPLE_MAX`] of their hashes.
    pub wrong_size_sample: Vec<BodyHash>,
    /// Entries under `blobs/` left alone: unexpected names, symbolic links,
    /// wrong types.
    pub ignored_entries: u64,
}

impl RecoveryReport {
    /// True when the store needed nothing and nothing is wrong.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.flows_interrupted == 0
            && self.temp_files_removed == 0
            && self.orphan_files_removed == 0
            && self.missing_files == 0
            && self.wrong_size_files == 0
            && self.ignored_entries == 0
    }
}

/// Recovery could not run.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    /// The database could not be opened for writing.
    #[error(transparent)]
    Open(#[from] OpenError),
    /// The blob directory is unusable.
    #[error(transparent)]
    Blob(#[from] BlobError),
    /// SQLite failed.
    #[error("recovery: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A file system operation failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> RecoveryError + '_ {
    move |source| RecoveryError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Runs start-up recovery. The held `lock` is the proof that no writer runs.
///
/// # Errors
///
/// Opening errors, SQLite errors, or I/O errors reading `blobs/` or removing a
/// file. Recovery is idempotent: running it again after a failure is safe.
pub fn recover(project: &ProjectDir, lock: &EngineLock) -> Result<RecoveryReport, RecoveryError> {
    let conn = open::open_write(project, lock)?;
    let store = BlobStore::open(project, BlobConfig::default())?;
    let mut report = RecoveryReport {
        flows_interrupted: interrupt_live_flows(&conn)?,
        ..RecoveryReport::default()
    };
    // No blobs/ means no files to sweep (BlobStore::open has refused anything
    // there but a directory).
    if store.dir().symlink_metadata().is_ok() {
        sweep_files(&conn, &store, &mut report)?;
    }
    count_missing(&conn, &store, &mut report)?;
    if !report.is_clean() {
        tracing::warn!(?report, "store recovery at start-up");
    }
    Ok(report)
}

/// Marks flows that were not final when the engine stopped as interrupted.
fn interrupt_live_flows(conn: &Connection) -> Result<u64, rusqlite::Error> {
    let changed = conn.execute(
        "UPDATE flows SET state = ?1 WHERE state IN (?2, ?3)",
        (
            FlowState::Interrupted.as_str(),
            FlowState::Live.as_str(),
            FlowState::Intercepted.as_str(),
        ),
    )?;
    Ok(changed as u64)
}

/// Removes temporary files and orphans, counts wrong sizes and ignored
/// entries.
fn sweep_files(
    conn: &Connection,
    store: &BlobStore,
    report: &mut RecoveryReport,
) -> Result<(), RecoveryError> {
    let top = store.dir();
    let mut lookup = conn.prepare("SELECT size, inline IS NULL FROM blobs WHERE hash = ?1")?;
    for entry in fs::read_dir(top).map_err(io_err(top))? {
        let entry = entry.map_err(io_err(top))?;
        // file_type() is the entry's own type: a symbolic link is a link.
        let kind = entry.file_type().map_err(io_err(&entry.path()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            report.ignored_entries += 1;
            continue;
        };
        if kind.is_file() && blob::is_temp_name(name) {
            let path = entry.path();
            fs::remove_file(&path).map_err(io_err(&path))?;
            report.temp_files_removed += 1;
        } else if kind.is_dir() && blob::is_hex(name, FANOUT_DIGITS) {
            sweep_fanout(&entry.path(), name, &mut lookup, report)?;
        } else {
            report.ignored_entries += 1;
        }
    }
    Ok(())
}

fn sweep_fanout(
    dir: &Path,
    fanout: &str,
    lookup: &mut rusqlite::Statement<'_>,
    report: &mut RecoveryReport,
) -> Result<(), RecoveryError> {
    for entry in fs::read_dir(dir).map_err(io_err(dir))? {
        let entry = entry.map_err(io_err(dir))?;
        let path = entry.path();
        let kind = entry.file_type().map_err(io_err(&path))?;
        let hash = entry
            .file_name()
            .to_str()
            .and_then(|name| blob::hash_from_names(fanout, name));
        let (Some(hash), true) = (hash, kind.is_file()) else {
            report.ignored_entries += 1;
            continue;
        };
        let row: Option<(i64, bool)> = lookup
            .query_row([&hash.0[..]], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if let Some((size, true)) = row {
            let len = entry.metadata().map_err(io_err(&path))?.len();
            if u64::try_from(size).ok() != Some(len) {
                report.wrong_size_files += 1;
                push_sample(&mut report.wrong_size_sample, hash);
            }
        } else {
            // No row, or the bytes are inline in the row: nothing refers to
            // this file.
            fs::remove_file(&path).map_err(io_err(&path))?;
            report.orphan_files_removed += 1;
        }
    }
    Ok(())
}

/// Counts file-backed rows whose file is not there as a regular file.
fn count_missing(
    conn: &Connection,
    store: &BlobStore,
    report: &mut RecoveryReport,
) -> Result<(), RecoveryError> {
    let mut stmt = conn.prepare("SELECT hash FROM blobs WHERE inline IS NULL")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let key: Vec<u8> = row.get(0)?;
        // The schema CHECKs 32 bytes; a hostile file could still differ, and
        // such a key names no path.
        let Ok(bytes) = <[u8; 32]>::try_from(key.as_slice()) else {
            report.missing_files += 1;
            continue;
        };
        let hash = BodyHash(bytes);
        let path = store.path_of(&hash);
        let present = path
            .parent()
            .is_some_and(|dir| dir.symlink_metadata().is_ok_and(|m| m.file_type().is_dir()))
            && path
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_file());
        if !present {
            report.missing_files += 1;
            push_sample(&mut report.missing_sample, hash);
        }
    }
    Ok(())
}

fn push_sample(sample: &mut Vec<BodyHash>, hash: BodyHash) {
    if sample.len() < SAMPLE_MAX {
        sample.push(hash);
    }
}

#[cfg(test)]
mod tests;
