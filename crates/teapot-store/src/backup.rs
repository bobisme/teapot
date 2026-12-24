//! `projects backup`: a consistent copy of a project, taken while the engine
//! may be running (plan 6.6).
//!
//! # What is copied
//!
//! The backup is a project directory, `<dest>/.teapot/`, that opens like any
//! other (`--project <dest>`), so restoring is copying it back or using it
//! where it is.
//!
//! | Item | How |
//! |---|---|
//! | `project.db` | SQLite's online backup API, one step, from a read-only connection: one read snapshot, however long it takes and whatever the engine commits meanwhile. The file is never copied. Afterwards the copy is put in `journal_mode = DELETE`, so it is one self-contained file. |
//! | blob files | every file-backed row of the *copied* database, each read through [`BlobStore::open_blob`] (links never followed, length checked), hashed while copying, and refused if the bytes are not the row's hash |
//! | `config.toml`, `scripts/`, `macros/` | regular files only; links and other types are skipped and counted |
//!
//! Not copied: the engine lock file (the copy is not locked by anyone), sockets,
//! and the CA private key. The CA is per install and lives outside the project
//! (plan 13: "mode 0600, generated per install, never exported except by `ca
//! export --with-key`"), so it is not in the source project either. The plan
//! says nothing more about backups and keys, and a backup is something people
//! hand to others, so nothing secret beyond what the database already holds
//! is added.
//!
//! # Write order and modes
//!
//! Every file is written to a temporary name inside the destination, synced,
//! and renamed into place; each directory is synced after its entries are in
//! place; the database is synced last. Directories are 0700 and files 0600 by
//! explicit `chmod`, so the umask never matters. A backup that fails is
//! removed (only what this call created).
//!
//! # Refused destinations
//!
//! [`Refusal`]: a destination that is a symbolic link, exists and is not an
//! empty directory, is the project directory or inside it (checked on
//! canonical paths, so a link into the project is caught too), or whose parent
//! does not exist.
//!
//! # Garbage collection
//!
//! Blob garbage collection must not run while a backup copies files: it could
//! remove a file the snapshot refers to. `BlobStore::collect_garbage` takes
//! `&mut BlobStore`, which serialises it with other writes of one store but
//! knows nothing of a backup, so the engine shares one [`GcGate`]:
//!
//! - The scheduler of garbage collection (bn-ndu) calls
//!   [`GcGate::collect_garbage`] instead of `BlobStore::collect_garbage`. It
//!   returns `Ok(None)` without collecting when a backup holds the gate, and
//!   otherwise holds the gate for the duration of the collection.
//! - The engine's `projects backup` handler calls [`backup`] with the same
//!   gate. [`backup`] takes a [`GcPause`] first, which waits for a running
//!   collection to finish, and keeps it until the last blob is copied.
//!
//! With no engine running, [`backup_offline`] takes the engine lock instead,
//! so no engine (and no collection or recovery) can start meanwhile; it fails
//! with [`LockError::Held`] when one is running, and the caller should then
//! ask the engine to do the backup.
//!
//! Long operations report [`Progress`] through the callback; nothing here
//! needs more than plain threads.
//!
//! Owner: bn-287.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use teapot_core::flow::BodyHash;

use crate::blob::{
    BlobConfig, BlobError, BlobStore, GcReport, Opened, Verify, open_no_follow, split_hex,
};
use crate::lock::{EngineLock, LockError};
use crate::open::{self, OpenError};
use crate::progress::step;
use crate::project::{ProjectDir, STORE_DIR};
use crate::verify::Progress;

/// The largest `config.toml`, script or macro file a backup copies; a larger
/// file is skipped and counted.
pub const FILE_COPY_MAX: u64 = 256 * 1024 * 1024;

/// How deep `scripts/` and `macros/` are followed.
const TREE_DEPTH_MAX: usize = 8;

/// Skipped paths named in a [`BackupReport`].
const SKIPPED_SAMPLE: usize = 20;

/// Retries and pause when the source stays busy.
const BUSY_RETRIES: u32 = 500;
const BUSY_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);

const COPY_BUFFER: usize = 64 * 1024;

/// How often blob progress is reported.
const PROGRESS_EVERY: u64 = 64;

/// Keeps blob garbage collection and backups apart. Cheap to clone; every
/// clone is the same gate.
#[derive(Debug, Clone, Default)]
pub struct GcGate {
    shared: Arc<GateShared>,
}

#[derive(Debug, Default)]
struct GateShared {
    state: Mutex<GateState>,
    idle: Condvar,
}

#[derive(Debug, Default)]
struct GateState {
    pauses: u32,
    collecting: bool,
}

impl GcGate {
    /// A new gate, open.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, GateState> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Stops collections from starting, waiting for one that is running to
    /// finish. Collections stay stopped until the guard is dropped; pauses
    /// nest (two backups hold two guards).
    pub fn pause(&self) -> GcPause {
        let mut state = self.state();
        while state.collecting {
            state = self
                .shared
                .idle
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.pauses += 1;
        drop(state);
        GcPause { gate: self.clone() }
    }

    /// Takes the right to collect, or `None` while a pause is held. Hold the
    /// returned guard for the whole collection.
    #[must_use]
    pub fn try_collect(&self) -> Option<GcRun> {
        let mut state = self.state();
        if state.pauses > 0 || state.collecting {
            return None;
        }
        state.collecting = true;
        drop(state);
        Some(GcRun { gate: self.clone() })
    }

    /// True while a backup holds the gate.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.state().pauses > 0
    }

    /// [`BlobStore::collect_garbage`], unless paused: `Ok(None)` then, and
    /// nothing is touched. The one call the scheduler of collections makes.
    ///
    /// # Errors
    ///
    /// As [`BlobStore::collect_garbage`].
    pub fn collect_garbage(
        &self,
        store: &mut BlobStore,
        conn: &mut Connection,
        max: u32,
    ) -> Result<Option<GcReport>, BlobError> {
        let Some(_run) = self.try_collect() else {
            return Ok(None);
        };
        store.collect_garbage(conn, max).map(Some)
    }
}

/// Collections are paused while this is alive. See [`GcGate::pause`].
#[derive(Debug)]
#[must_use = "collections resume when this is dropped"]
pub struct GcPause {
    gate: GcGate,
}

impl Drop for GcPause {
    fn drop(&mut self) {
        let mut state = self.gate.state();
        state.pauses = state.pauses.saturating_sub(1);
    }
}

/// A collection is running; backups wait for this to be dropped.
#[derive(Debug)]
#[must_use = "the gate is released when this is dropped"]
pub struct GcRun {
    gate: GcGate,
}

impl Drop for GcRun {
    fn drop(&mut self) {
        let mut state = self.gate.state();
        state.collecting = false;
        drop(state);
        self.gate.shared.idle.notify_all();
    }
}

/// Why a destination was refused. Nothing was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The destination is a symbolic link.
    #[error("the destination is a symbolic link")]
    Symlink,
    /// The destination exists and is not an empty directory.
    #[error("the destination exists and is not an empty directory")]
    NotEmpty,
    /// The destination is the project directory or inside it.
    #[error("the destination is inside the project directory")]
    InsideProject,
    /// The destination's parent directory does not exist.
    #[error("the destination's parent directory does not exist")]
    NoParent,
}

/// A backup failed. When this is returned, whatever the call created is gone.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// The destination was refused.
    #[error("refusing to back up into {}: {reason}", dest.display())]
    Refused {
        /// The destination.
        dest: PathBuf,
        /// Why.
        reason: Refusal,
    },
    /// The project could not be opened (missing, not a teapot project, or a
    /// schema that is not this build's).
    #[error(transparent)]
    Open(#[from] OpenError),
    /// [`backup_offline`] and an engine is running.
    #[error(transparent)]
    Lock(#[from] LockError),
    /// A blob the database refers to is missing or damaged in the source. The
    /// backup is refused rather than made incomplete; run `projects verify`.
    #[error("the project is damaged, so it cannot be backed up: {0}")]
    SourceDamaged(BlobError),
    /// SQLite failed.
    #[error("backup: {0}")]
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

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> BackupError + '_ {
    move |source| BackupError::Io {
        path: path.to_owned(),
        source,
    }
}

/// What a backup made.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BackupReport {
    /// The backup's project directory.
    pub dest: PathBuf,
    /// Size of the copied database.
    pub db_bytes: u64,
    /// Blob rows whose bytes are inline in the database.
    pub inline_blobs: u64,
    /// Blob files copied and verified.
    pub blob_files: u64,
    /// Bytes in those files.
    pub blob_bytes: u64,
    /// `config.toml`, scripts and macros copied.
    pub other_files: u64,
    /// Entries of `scripts/` and `macros/` not copied (links, special files,
    /// files over [`FILE_COPY_MAX`]).
    pub skipped: u64,
    /// The first few of those, relative to `.teapot/`.
    pub skipped_sample: Vec<String>,
}

/// Backs `project` up into `dest`, with the engine's gate. See the module
/// documentation.
///
/// # Errors
///
/// [`BackupError`]; nothing is left behind.
pub fn backup(
    project: &ProjectDir,
    dest: &Path,
    gate: &GcGate,
    progress: &mut dyn FnMut(&Progress),
) -> Result<BackupReport, BackupError> {
    let source = open::open_read(project)?;
    let created = check_destination(project, dest)?;
    let _pause = gate.pause();
    let result = run(project, &source, dest, created, progress);
    if result.is_err() {
        remove_partial(dest, created);
    }
    result
}

/// [`backup`] for a project with no engine: holds the engine lock for the
/// duration, so none can start, and uses a private gate.
///
/// # Errors
///
/// [`BackupError::Lock`] with [`LockError::Held`] when an engine runs (ask it
/// to do the backup); otherwise as [`backup`].
pub fn backup_offline(
    project: &ProjectDir,
    dest: &Path,
    progress: &mut dyn FnMut(&Progress),
) -> Result<BackupReport, BackupError> {
    let _lock = EngineLock::acquire(&project.lock_path(), "backup")?;
    backup(project, dest, &GcGate::new(), progress)
}

/// Whether the destination was created by this call.
type Created = bool;

/// Checks the destination before anything is created.
fn check_destination(project: &ProjectDir, dest: &Path) -> Result<Created, BackupError> {
    let refuse = |reason| BackupError::Refused {
        dest: dest.to_owned(),
        reason,
    };
    let canonical = match dest.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => return Err(refuse(Refusal::Symlink)),
        Ok(meta) => {
            if !meta.file_type().is_dir()
                || fs::read_dir(dest).map_err(io_err(dest))?.next().is_some()
            {
                return Err(refuse(Refusal::NotEmpty));
            }
            (fs::canonicalize(dest).map_err(io_err(dest)), false)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let name = dest.file_name().ok_or_else(|| refuse(Refusal::NoParent))?;
            let parent = fs::canonicalize(parent).map_err(|_| refuse(Refusal::NoParent))?;
            (Ok(parent.join(name)), true)
        }
        Err(e) => return Err(io_err(dest)(e)),
    };
    let (canonical, created) = canonical;
    let canonical = canonical?;
    let root = fs::canonicalize(project.root()).map_err(io_err(project.root()))?;
    if canonical.starts_with(&root) {
        return Err(refuse(Refusal::InsideProject));
    }
    Ok(created)
}

/// Removes what a failed backup created.
fn remove_partial(dest: &Path, created: Created) {
    let _ = if created {
        fs::remove_dir_all(dest)
    } else {
        fs::remove_dir_all(dest.join(STORE_DIR))
    };
}

fn run(
    project: &ProjectDir,
    source: &Connection,
    dest: &Path,
    created: Created,
    progress: &mut dyn FnMut(&Progress),
) -> Result<BackupReport, BackupError> {
    if created {
        make_dir(dest)?;
    }
    let out = ProjectDir::new(dest);
    let mut report = BackupReport {
        dest: dest.to_owned(),
        ..BackupReport::default()
    };
    for dir in [
        out.store().to_owned(),
        out.blobs_dir(),
        out.scripts_dir(),
        out.macros_dir(),
    ] {
        make_dir(&dir)?;
    }

    progress(&Progress {
        stage: "database",
        done: 0,
        total: None,
    });
    let target = out.db_path();
    let copy = snapshot_database(source, &target, progress)?;
    report.db_bytes = fs::metadata(&target).map_err(io_err(&target))?.len();

    copy_blobs(project, &out, &copy, &mut report, progress)?;
    // Nothing reads the database again: close it before the final sync.
    drop(copy);
    File::open(&target)
        .and_then(|f| f.sync_all())
        .map_err(io_err(&target))?;

    progress(&Progress {
        stage: "files",
        done: 0,
        total: None,
    });
    let mut skipped = Skipped::default();
    if copy_file(
        &project.config_path(),
        &out.config_path(),
        None,
        &mut skipped,
    )? {
        report.other_files += 1;
    }
    for (from, to) in [
        (project.scripts_dir(), out.scripts_dir()),
        (project.macros_dir(), out.macros_dir()),
    ] {
        report.other_files += copy_tree(&from, &to, 0, &mut skipped)?;
    }
    report.skipped = skipped.count;
    report.skipped_sample = skipped
        .sample
        .iter()
        .map(|p| {
            p.strip_prefix(project.store())
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned()
        })
        .collect();

    sync_dir(out.store())?;
    sync_dir(dest)?;
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_dir(parent)?;
    }
    progress(&Progress {
        stage: "done",
        done: report.blob_files,
        total: Some(report.blob_files),
    });
    Ok(report)
}

/// Pages of the database copied in one step (4 MiB of 4 KiB pages).
const PAGES_PER_STEP: std::ffi::c_int = 1024;

/// Runs SQLite's online backup into a new file at `target` (mode 0600) and
/// returns the connection to the copy, in rollback-journal mode.
fn snapshot_database(
    source: &Connection,
    target: &Path,
    progress: &mut dyn FnMut(&Progress),
) -> Result<Connection, BackupError> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)
        .map_err(io_err(target))?;
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(io_err(target))?;
    drop(file);
    let mut dst = Connection::open_with_flags(
        target,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    dst.busy_timeout(open::BUSY_TIMEOUT)?;
    crate::open::count_steps(&mut dst)?;
    {
        // One read snapshot of the source is held for the whole copy, so the
        // engine's commits cannot restart it, and the result is one point in
        // time. Writers are not blocked (WAL).
        let snapshot = source.unchecked_transaction()?;
        snapshot.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))?;
        let backup = Backup::new(&snapshot, &mut dst)?;
        let mut busy = 0;
        loop {
            match backup.step(PAGES_PER_STEP)? {
                StepResult::Done => break,
                StepResult::More => {
                    busy = 0;
                    step();
                    let copied = backup.progress();
                    let pages = |n| u64::try_from(n).unwrap_or(0);
                    progress(&Progress {
                        stage: "database",
                        done: pages(copied.pagecount - copied.remaining),
                        total: Some(pages(copied.pagecount)),
                    });
                }
                // The source's own busy timeout has already waited; look
                // again for a while before giving up.
                StepResult::Busy | StepResult::Locked => {
                    busy += 1;
                    if busy > BUSY_RETRIES {
                        return Err(BackupError::Sqlite(rusqlite::Error::SqliteFailure(
                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                            Some("the project database stayed busy".to_owned()),
                        )));
                    }
                    std::thread::sleep(BUSY_PAUSE);
                }
                _ => {}
            }
        }
    }
    let mode: String = dst.pragma_update_and_check(None, "journal_mode", "DELETE", |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(BackupError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
            Some(format!("the copy would not leave WAL mode ({mode})")),
        )));
    }
    Ok(dst)
}

/// Copies every file-backed blob the copied database names.
fn copy_blobs(
    project: &ProjectDir,
    out: &ProjectDir,
    snapshot: &Connection,
    report: &mut BackupReport,
    progress: &mut dyn FnMut(&Progress),
) -> Result<(), BackupError> {
    let source =
        BlobStore::open(project, BlobConfig::default()).map_err(BackupError::SourceDamaged)?;
    let count = |sql: &str| -> Result<u64, BackupError> {
        let n: i64 = snapshot.query_row(sql, [], |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    };
    report.inline_blobs = count("SELECT count(*) FROM blobs WHERE inline IS NOT NULL")?;
    let total = count("SELECT count(*) FROM blobs WHERE inline IS NULL")?;
    progress(&Progress {
        stage: "blobs",
        done: 0,
        total: Some(total),
    });

    let blobs = out.blobs_dir();
    let mut fanouts = BTreeSet::new();
    let mut stmt = snapshot.prepare("SELECT hash FROM blobs WHERE inline IS NULL")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let key: Vec<u8> = row.get(0)?;
        let hash = BodyHash(<[u8; 32]>::try_from(key.as_slice()).map_err(|_| {
            BackupError::SourceDamaged(BlobError::Corrupt {
                hash: BodyHash([0; 32]),
                corruption: crate::blob::Corruption::BadKey(key.len()),
            })
        })?);
        // Reads through the copy's row (same as the snapshot's): no link is
        // followed and the length is checked.
        let reader = source
            .open_blob(snapshot, &hash, Verify::Length)
            .map_err(BackupError::SourceDamaged)?;
        let (fanout, file) = split_hex(&hash);
        let fanout_dir = blobs.join(&fanout);
        if fanouts.insert(fanout) {
            make_dir(&fanout_dir)?;
        }
        let len = reader.len();
        copy_stream(reader, &blobs, &fanout_dir.join(file), Some(&hash))?;
        report.blob_files += 1;
        report.blob_bytes += len;
        if report.blob_files.is_multiple_of(PROGRESS_EVERY) {
            progress(&Progress {
                stage: "blobs",
                done: report.blob_files,
                total: Some(total),
            });
        }
    }
    for fanout in &fanouts {
        sync_dir(&blobs.join(fanout))?;
    }
    sync_dir(&blobs)?;
    Ok(())
}

/// Writes everything `reader` yields to `target` (mode 0600), through a
/// temporary file in `temp_dir`: synced, then renamed. With `expect`, the
/// bytes must hash to it or nothing is renamed into place.
fn copy_stream(
    mut reader: impl Read,
    temp_dir: &Path,
    target: &Path,
    expect: Option<&BodyHash>,
) -> Result<u64, BackupError> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| BackupError::Io {
        path: temp_dir.to_owned(),
        source: io::Error::other(e.to_string()),
    })?;
    let mut name = String::from("tmp-");
    for byte in random {
        let _ = write!(name, "{byte:02x}");
    }
    let temp = temp_dir.join(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(io_err(&temp))?;
    let copied = (|| -> Result<u64, BackupError> {
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(io_err(&temp))?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; COPY_BUFFER];
        let mut total = 0u64;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(if expect.is_some() {
                        BackupError::SourceDamaged(BlobError::Io {
                            path: target.to_owned(),
                            source,
                        })
                    } else {
                        io_err(target)(source)
                    });
                }
            };
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n]).map_err(io_err(&temp))?;
            step();
            total += n as u64;
        }
        if let Some(hash) = expect {
            let found = BodyHash(*hasher.finalize().as_bytes());
            if found != *hash {
                return Err(BackupError::SourceDamaged(BlobError::Corrupt {
                    hash: *hash,
                    corruption: crate::blob::Corruption::Hash { found },
                }));
            }
        }
        file.sync_all().map_err(io_err(&temp))?;
        step();
        fs::rename(&temp, target).map_err(io_err(target))?;
        Ok(total)
    })();
    if copied.is_err() {
        let _ = fs::remove_file(&temp);
    }
    copied
}

/// Entries not copied.
#[derive(Debug, Default)]
struct Skipped {
    count: u64,
    sample: Vec<PathBuf>,
}

impl Skipped {
    fn add(&mut self, path: &Path) {
        self.count += 1;
        if self.sample.len() < SKIPPED_SAMPLE {
            self.sample.push(path.to_owned());
        }
    }
}

/// Copies one regular file, never following a link. `false` when there was
/// nothing to copy (missing, or skipped and counted).
fn copy_file(
    from: &Path,
    to: &Path,
    expect: Option<&BodyHash>,
    skipped: &mut Skipped,
) -> Result<bool, BackupError> {
    match open_no_follow(from) {
        Ok(Opened::File(file, meta)) => {
            if meta.len() > FILE_COPY_MAX {
                skipped.add(from);
                return Ok(false);
            }
            let temp_dir = to.parent().unwrap_or_else(|| Path::new("."));
            copy_stream(file.take(FILE_COPY_MAX), temp_dir, to, expect)?;
            Ok(true)
        }
        Ok(Opened::Missing) => Ok(false),
        Ok(Opened::NotRegular) => {
            skipped.add(from);
            Ok(false)
        }
        Err(e) => Err(io_err(from)(e)),
    }
}

/// Copies the regular files of the directory `from` into `to` (which exists),
/// and its sub-directories down to [`TREE_DEPTH_MAX`]. Returns files copied.
fn copy_tree(
    from: &Path,
    to: &Path,
    depth: usize,
    skipped: &mut Skipped,
) -> Result<u64, BackupError> {
    match from.symlink_metadata() {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            skipped.add(from);
            return Ok(0);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(io_err(from)(e)),
    }
    let mut copied = 0;
    for entry in fs::read_dir(from).map_err(io_err(from))? {
        let entry = entry.map_err(io_err(from))?;
        let path = entry.path();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().map_err(io_err(&path))?;
        if kind.is_dir() && depth < TREE_DEPTH_MAX {
            make_dir(&target)?;
            copied += copy_tree(&path, &target, depth + 1, skipped)?;
        } else if kind.is_file() {
            copied += u64::from(copy_file(&path, &target, None, skipped)?);
        } else {
            skipped.add(&path);
        }
    }
    sync_dir(to)?;
    Ok(copied)
}

/// Creates a directory, mode exactly 0700.
fn make_dir(path: &Path) -> Result<(), BackupError> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        // Created by this call just before (the store directories of a
        // destination that existed and was empty).
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = path.symlink_metadata().map_err(io_err(path))?;
            if !meta.file_type().is_dir() {
                return Err(io_err(path)(e));
            }
        }
        Err(e) => return Err(io_err(path)(e)),
    }
    fs::set_permissions(path, Permissions::from_mode(0o700)).map_err(io_err(path))
}

fn sync_dir(dir: &Path) -> Result<(), BackupError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_err(dir))
}

#[cfg(test)]
mod tests;
