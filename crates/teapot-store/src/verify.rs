//! `projects verify`: check that a project, or a backup, is whole, without
//! changing it (plan 6.6).
//!
//! [`verify`] needs no engine and takes no lock: it opens the database
//! read-only and only reads files. What it checks:
//!
//! | Check | [`ProblemKind`] |
//! |---|---|
//! | SQLite `integrity_check` | `integrity_check` |
//! | SQLite `foreign_key_check` (every `body_hash`, `payload_hash` and chain hash names a row) | `foreign_key` |
//! | the schema is exactly this build's, so no planted trigger or view ([`crate::schema::check`]) | `schema` |
//! | every clearance row is bounded, canonical and parseable without exposing its values | `clearance` |
//! | every `blobs` row re-hashed ([`Verify::Rehash`]): inline bytes, or the file | `blob_hash`, `blob_size`, `blob_missing`, `blob_bad` |
//! | a file under `blobs/` that no file-backed row names | `extra_file` |
//! | a link, or anything that is not a regular file or directory, where the layout wants one | `symlink`, `stray` |
//! | modes: directories 0700, files 0600 | `wrong_mode` |
//! | the database cannot be read at all | `unreadable` |
//!
//! `blobs/tmp-<32 hex>` files are what a crash leaves before recovery; they
//! are counted in [`Stats::temp_files`] and are not a problem.
//!
//! # The report
//!
//! [`VerifyReport`] has an exact count per kind and at most
//! [`VerifyOptions::sample`] offenders per kind, each with the hash, the path
//! relative to `.teapot/` and the ids of up to five flows that refer to the
//! blob. Memory use is bounded by that sample, whatever the project holds.
//! [`VerifyReport::is_clean`] is the gate: the command handler answers exit 3
//! (`Reply::fail_gate`) when it is false, and exit 2 when [`verify`] returns
//! an error (the project could not be examined at all). A damaged project is
//! a finding, not an error.
//!
//! # Hostile directories
//!
//! A project may come from someone else (plan 13). The database is opened
//! with the same hardening as every other connection (`trusted_schema` off,
//! defensive, `cell_size_check`, `query_only`); nothing is loaded or run from
//! the directory. Links are never followed: every entry is classified with
//! `lstat` semantics, and blob files are opened through
//! [`BlobStore::open_blob`], which refuses links. Paths under `blobs/` are
//! built from hashes, never from text in the database. Inline rows over 16
//! MiB are reported, not loaded.
//!
//! # Writes nothing
//!
//! Verify creates, changes and removes nothing in the project. One caveat that
//! is SQLite's: a WAL database that still has a `-wal` file (an engine is
//! running, or crashed) is opened normally, and SQLite then refreshes the
//! `-shm` index file beside it. A WAL database with no `-wal` file is opened
//! `immutable`, which writes nothing and also works from read-only media.
//!
//! # With an engine running
//!
//! Verify is safe, but a project that is changing can show transient
//! findings: a blob file renamed into place whose row has not committed yet
//! is an `extra_file`, and a blob deleted by garbage collection between the
//! row scan and the read is `blob_missing`. Verify a stopped project or a
//! backup for a final answer.
//!
//! Owner: bn-287.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _};
use serde::Serialize;
use teapot_core::flow::BodyHash;

use crate::blob::{
    BlobConfig, BlobError, BlobStore, Corruption, Verify, hash_from_names, is_hex, is_temp_name,
};
use crate::open::{BUSY_TIMEOUT, side_files};
use crate::project::ProjectDir;
use crate::schema;

/// Offenders kept per kind unless [`VerifyOptions::sample`] says otherwise.
pub const DEFAULT_SAMPLE: usize = 20;

/// Flow ids listed for one offending blob.
pub const FLOW_IDS_MAX: usize = 5;

/// `PRAGMA integrity_check(N)` stops after this many messages.
const INTEGRITY_LIMIT: u32 = 1000;

/// How often progress is reported while scanning rows.
const PROGRESS_EVERY: u64 = 1024;

/// What one finding is about. The `as_str` names are the stable `kind` values
/// of the JSON report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProblemKind {
    /// SQLite's `integrity_check` said something other than `ok`.
    IntegrityCheck,
    /// A row refers to a row that is not there.
    ForeignKey,
    /// The schema is not this build's (version, or an unexpected object).
    Schema,
    /// A clearance row has an invalid host, credential shape, time or egress.
    Clearance,
    /// The database or a query on it failed.
    Unreadable,
    /// A blob's bytes hash to something other than its key.
    BlobHash,
    /// A blob's length is not its row's `size`.
    BlobSize,
    /// A file-backed row whose file is not there.
    BlobMissing,
    /// A blob row that cannot be checked: a bad key, an oversized inline
    /// value, or an I/O error reading the file.
    BlobBad,
    /// A file under `blobs/` that no file-backed row names.
    ExtraFile,
    /// A symbolic link where a file or directory belongs.
    Symlink,
    /// An entry that does not belong, or has the wrong type.
    Stray,
    /// A mode other than 0700 for a directory or 0600 for a file.
    WrongMode,
}

impl ProblemKind {
    /// The stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntegrityCheck => "integrity_check",
            Self::ForeignKey => "foreign_key",
            Self::Schema => "schema",
            Self::Clearance => "clearance",
            Self::Unreadable => "unreadable",
            Self::BlobHash => "blob_hash",
            Self::BlobSize => "blob_size",
            Self::BlobMissing => "blob_missing",
            Self::BlobBad => "blob_bad",
            Self::ExtraFile => "extra_file",
            Self::Symlink => "symlink",
            Self::Stray => "stray",
            Self::WrongMode => "wrong_mode",
        }
    }
}

/// One offender.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problem {
    /// What is wrong.
    pub kind: ProblemKind,
    /// Human-readable detail.
    pub message: String,
    /// The blob hash, in hex, when the finding is about one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// The path, relative to `.teapot/`, when the finding is about one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Ids of flows that refer to the blob or row (at most [`FLOW_IDS_MAX`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flow_ids: Vec<i64>,
}

/// What was looked at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    /// Rows in `blobs`.
    pub blob_rows: u64,
    /// Of those, stored as files.
    pub file_rows: u64,
    /// Regular files found under `blobs/<xx>/`.
    pub files_on_disk: u64,
    /// Bytes read and hashed.
    pub bytes_rehashed: u64,
    /// `blobs/tmp-*` files (not a problem; recovery removes them).
    pub temp_files: u64,
}

/// The result of [`verify`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    /// How many findings of each kind; kinds with none are absent.
    pub counts: BTreeMap<ProblemKind, u64>,
    /// The first offenders of each kind, in discovery order.
    pub problems: Vec<Problem>,
    /// What was looked at.
    pub stats: Stats,
}

impl VerifyReport {
    /// True when nothing was found.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.counts.is_empty()
    }

    /// The number of findings of `kind`.
    #[must_use]
    pub fn count(&self, kind: ProblemKind) -> u64 {
        self.counts.get(&kind).copied().unwrap_or(0)
    }

    /// The number of findings of all kinds.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.counts.values().sum()
    }
}

/// Settings for [`verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Offenders kept per kind. Counts are always exact.
    pub sample: usize,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            sample: DEFAULT_SAMPLE,
        }
    }
}

/// A stage of a long operation, for the streaming item mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Progress {
    /// The stage: `layout`, `database`, `blobs`, `files` or `done`.
    pub stage: &'static str,
    /// Units finished in this stage.
    pub done: u64,
    /// Units in this stage, when known.
    pub total: Option<u64>,
}

/// The project could not be examined at all (exit 2). Damage in a project that
/// can be examined is a [`VerifyReport`] finding.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// There is no `.teapot/` here.
    #[error("no teapot project at {} (create one with `teapot projects init`)", path.display())]
    NotFound {
        /// The project directory.
        path: PathBuf,
    },
    /// A file system call failed in a way that stops the check.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> VerifyError + '_ {
    move |source| VerifyError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Checks `project` and returns what it found. Changes nothing.
///
/// # Errors
///
/// [`VerifyError::NotFound`] when there is no `.teapot/`, and
/// [`VerifyError::Io`] when the store directory itself cannot be examined.
pub fn verify(
    project: &ProjectDir,
    options: &VerifyOptions,
    progress: &mut dyn FnMut(&Progress),
) -> Result<VerifyReport, VerifyError> {
    let store = project.store();
    match store.symlink_metadata() {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(meta) if meta.file_type().is_symlink() => {
            let mut run = Run::new(project, *options);
            run.add(
                ProblemKind::Symlink,
                ".teapot is a symbolic link; it is not followed",
                Some(store),
                None,
            );
            return Ok(run.report);
        }
        Ok(_) => {
            return Err(VerifyError::NotFound {
                path: project.root().to_owned(),
            });
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(VerifyError::NotFound {
                path: project.root().to_owned(),
            });
        }
        Err(e) => return Err(io_error(store)(e)),
    }

    let mut run = Run::new(project, *options);
    progress(&Progress {
        stage: "layout",
        done: 0,
        total: None,
    });
    run.check_layout();

    progress(&Progress {
        stage: "database",
        done: 0,
        total: None,
    });
    let conn = run.open_database();
    if let Some(conn) = &conn {
        run.check_database(conn, progress);
    }

    progress(&Progress {
        stage: "files",
        done: 0,
        total: None,
    });
    run.check_blob_files(conn.as_ref());
    progress(&Progress {
        stage: "done",
        done: run.report.stats.blob_rows,
        total: Some(run.report.stats.blob_rows),
    });
    Ok(run.report)
}

/// State of one [`verify`] call.
struct Run<'a> {
    project: &'a ProjectDir,
    sample: usize,
    report: VerifyReport,
}

impl<'a> Run<'a> {
    fn new(project: &'a ProjectDir, options: VerifyOptions) -> Self {
        Self {
            project,
            sample: options.sample,
            report: VerifyReport::default(),
        }
    }

    /// Counts a finding and keeps it when its kind is under the sample.
    fn add(
        &mut self,
        kind: ProblemKind,
        message: &str,
        path: Option<&Path>,
        hash: Option<&BodyHash>,
    ) {
        self.add_with_flows(kind, message, path, hash, Vec::new());
    }

    fn add_with_flows(
        &mut self,
        kind: ProblemKind,
        message: &str,
        path: Option<&Path>,
        hash: Option<&BodyHash>,
        flow_ids: Vec<i64>,
    ) {
        let count = self.report.counts.entry(kind).or_insert(0);
        *count += 1;
        if usize::try_from(*count).unwrap_or(usize::MAX) > self.sample {
            return;
        }
        let store = self.project.store();
        self.report.problems.push(Problem {
            kind,
            message: message.to_owned(),
            hash: hash.map(BodyHash::to_hex),
            path: path.map(|p| {
                p.strip_prefix(store)
                    .unwrap_or(p)
                    .to_string_lossy()
                    .into_owned()
            }),
            flow_ids,
        });
    }

    /// Modes and types of the fixed layout. Never follows a link.
    fn check_layout(&mut self) {
        let p = self.project;
        let dirs = [
            p.store().to_owned(),
            p.blobs_dir(),
            p.scripts_dir(),
            p.macros_dir(),
        ];
        let db = p.db_path();
        let [wal, shm] = side_files(&db);
        let files = [db, wal, shm, p.config_path(), p.lock_path()];
        for dir in dirs {
            self.check_entry(&dir, true);
        }
        for file in files {
            self.check_entry(&file, false);
        }
    }

    /// Checks one path that should be a directory or a regular file with the
    /// private mode. A missing path is not a finding here.
    fn check_entry(&mut self, path: &Path, want_dir: bool) {
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                self.add(
                    ProblemKind::Unreadable,
                    &format!("cannot examine: {e}"),
                    Some(path),
                    None,
                );
                return;
            }
        };
        let kind = meta.file_type();
        if kind.is_symlink() {
            self.add(
                ProblemKind::Symlink,
                "is a symbolic link; it is not followed",
                Some(path),
                None,
            );
            return;
        }
        let right_type = if want_dir {
            kind.is_dir()
        } else {
            kind.is_file()
        };
        if !right_type {
            self.add(
                ProblemKind::Stray,
                if want_dir {
                    "is not a directory"
                } else {
                    "is not a regular file"
                },
                Some(path),
                None,
            );
            return;
        }
        self.check_mode(path, &meta, want_dir, None);
    }

    /// Whether a finding of `kind` would still be kept in the sample.
    fn keeps(&self, kind: ProblemKind) -> bool {
        usize::try_from(self.report.count(kind)).unwrap_or(usize::MAX) < self.sample
    }

    /// Checks a mode. `blob` is the blob the path holds, with a connection to
    /// look up the flows that use it.
    fn check_mode(
        &mut self,
        path: &Path,
        meta: &fs::Metadata,
        is_dir: bool,
        blob: Option<(Option<&Connection>, &BodyHash)>,
    ) {
        let want = if is_dir { 0o700 } else { 0o600 };
        let mode = meta.permissions().mode() & 0o7777;
        if mode != want {
            let flows = match blob {
                Some((Some(conn), hash)) if self.keeps(ProblemKind::WrongMode) => {
                    flows_referring(conn, hash)
                }
                _ => Vec::new(),
            };
            self.add_with_flows(
                ProblemKind::WrongMode,
                &format!("mode is {mode:04o}, expected {want:04o}"),
                Some(path),
                blob.map(|(_, h)| h),
                flows,
            );
        }
    }

    /// Opens the database read-only with the usual hardening, but without the
    /// schema check, so that a bad schema is a finding and the other checks
    /// still run. `None` when it cannot be opened (the finding is recorded).
    fn open_database(&mut self) -> Option<Connection> {
        let db = self.project.db_path();
        match db.symlink_metadata() {
            Ok(meta) if meta.file_type().is_file() => {}
            // A link or a wrong type was reported by the layout check; a
            // missing database is reported here.
            Ok(_) => return None,
            Err(e) => {
                self.add(
                    ProblemKind::Unreadable,
                    &format!("project.db: {e}"),
                    Some(&db),
                    None,
                );
                return None;
            }
        }
        for side in side_files(&db) {
            if side
                .symlink_metadata()
                .is_ok_and(|m| !m.file_type().is_file())
            {
                return None;
            }
        }
        // A WAL database with no `-wal` file is not open anywhere (an engine
        // keeps the file while it runs), and a normal read-only open would
        // still create `-wal` and `-shm` beside it. Open that case immutable,
        // so verify writes nothing at all. With a `-wal` present the normal
        // read-only open is needed to see what is committed in it.
        let [wal, _] = side_files(&db);
        let no_wal = wal
            .symlink_metadata()
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
        let opened = if no_wal {
            Connection::open_with_flags(
                immutable_uri(&db),
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_URI,
            )
        } else {
            Connection::open_with_flags(
                &db,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
        }
        .and_then(|conn| {
            conn.busy_timeout(BUSY_TIMEOUT)?;
            conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
            conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
            conn.pragma_update(None, "trusted_schema", false)?;
            conn.pragma_update(None, "cell_size_check", true)?;
            conn.pragma_update(None, "query_only", true)?;
            Ok(conn)
        });
        match opened {
            Ok(conn) => Some(conn),
            Err(e) => {
                self.add(
                    ProblemKind::Unreadable,
                    &format!("cannot open project.db: {e}"),
                    Some(&db),
                    None,
                );
                None
            }
        }
    }

    /// Integrity, foreign keys, schema and every blob row, in one read
    /// transaction so they describe one state of the database.
    fn check_database(&mut self, conn: &Connection, progress: &mut dyn FnMut(&Progress)) {
        // A deferred transaction: the first read below takes the snapshot.
        let tx = match conn.unchecked_transaction() {
            Ok(tx) => tx,
            Err(e) => {
                self.unreadable("begin", &e);
                return;
            }
        };
        self.check_integrity(conn);
        let schema_ok = match schema::check(conn) {
            Ok(()) => true,
            Err(e) => {
                self.add(ProblemKind::Schema, &e.to_string(), None, None);
                false
            }
        };
        self.check_foreign_keys(conn);
        // The blob checks read teapot's tables; on a foreign or older schema
        // they would only repeat the schema finding.
        if schema_ok {
            match crate::clearances::verify(conn) {
                Ok(problems) => {
                    for problem in problems {
                        self.add(ProblemKind::Clearance, &problem, None, None);
                    }
                }
                Err(error) => self.unreadable("clearances", &error),
            }
            self.check_blob_rows(conn, progress);
        }
        drop(tx);
    }

    fn unreadable(&mut self, what: &str, e: &rusqlite::Error) {
        self.add(ProblemKind::Unreadable, &format!("{what}: {e}"), None, None);
    }

    fn check_integrity(&mut self, conn: &Connection) {
        let result = (|| -> rusqlite::Result<Vec<String>> {
            let mut stmt = conn.prepare(&format!("PRAGMA integrity_check({INTEGRITY_LIMIT})"))?;
            let mut rows = stmt.query([])?;
            let mut messages = Vec::new();
            while let Some(row) = rows.next()? {
                let text: String = row.get(0)?;
                if text != "ok" {
                    messages.push(text);
                }
            }
            Ok(messages)
        })();
        match result {
            Ok(messages) => {
                for text in messages {
                    self.add(ProblemKind::IntegrityCheck, &text, None, None);
                }
            }
            Err(e) => self.unreadable("integrity_check", &e),
        }
    }

    fn check_foreign_keys(&mut self, conn: &Connection) {
        let result = (|| -> rusqlite::Result<()> {
            let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let table: String = row.get(0)?;
                let rowid: Option<i64> = row.get(1)?;
                let parent: String = row.get(2)?;
                let flows = match rowid {
                    Some(id) if self.keeps(ProblemKind::ForeignKey) => fk_flows(conn, &table, id),
                    _ => Vec::new(),
                };
                self.add_with_flows(
                    ProblemKind::ForeignKey,
                    &format!("a row of {table} refers to a missing row of {parent}"),
                    None,
                    None,
                    flows,
                );
            }
            Ok(())
        })();
        if let Err(e) = result {
            self.unreadable("foreign_key_check", &e);
        }
    }

    /// Re-hashes every `blobs` row.
    fn check_blob_rows(&mut self, conn: &Connection, progress: &mut dyn FnMut(&Progress)) {
        let store = match BlobStore::open(self.project, BlobConfig::default()) {
            Ok(store) => store,
            Err(e) => {
                self.add(
                    ProblemKind::Symlink,
                    &e.to_string(),
                    Some(&self.project.blobs_dir()),
                    None,
                );
                return;
            }
        };
        let total: Option<u64> = conn
            .query_row("SELECT count(*) FROM blobs", [], |r| r.get::<_, i64>(0))
            .ok()
            .and_then(|n| u64::try_from(n).ok());
        let result = (|| -> rusqlite::Result<()> {
            let mut stmt = conn.prepare("SELECT hash, size, inline IS NULL FROM blobs")?;
            let mut rows = stmt.query([])?;
            let mut seen = 0u64;
            while let Some(row) = rows.next()? {
                let key: Vec<u8> = row.get(0)?;
                let size: i64 = row.get(1)?;
                let is_file: bool = row.get(2)?;
                self.report.stats.blob_rows += 1;
                self.report.stats.file_rows += u64::from(is_file);
                self.check_blob(conn, &store, &key, size, is_file);
                seen += 1;
                if seen.is_multiple_of(PROGRESS_EVERY) {
                    progress(&Progress {
                        stage: "blobs",
                        done: seen,
                        total,
                    });
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            self.unreadable("blobs", &e);
        }
    }

    fn check_blob(
        &mut self,
        conn: &Connection,
        store: &BlobStore,
        key: &[u8],
        size: i64,
        is_file: bool,
    ) {
        let Ok(bytes) = <[u8; 32]>::try_from(key) else {
            self.add(
                ProblemKind::BlobBad,
                &format!("a blob row's key is {} bytes, not 32", key.len()),
                None,
                None,
            );
            return;
        };
        let hash = BodyHash(bytes);
        let path = store.path_of(&hash);
        match store.open_blob(conn, &hash, Verify::Rehash) {
            Ok(reader) => {
                self.report.stats.bytes_rehashed += reader.len();
            }
            Err(error) => {
                let (kind, message) = match &error {
                    BlobError::Missing { .. } => (
                        ProblemKind::BlobMissing,
                        "the row says the bytes are a file, and the file is missing".to_owned(),
                    ),
                    BlobError::Corrupt { corruption, .. } => match corruption {
                        Corruption::Hash { .. } => {
                            self.report.stats.bytes_rehashed += u64::try_from(size).unwrap_or(0);
                            (ProblemKind::BlobHash, corruption.to_string())
                        }
                        Corruption::Size { .. } => (ProblemKind::BlobSize, corruption.to_string()),
                        Corruption::InlineTooLarge(_) | Corruption::BadKey(_) => {
                            (ProblemKind::BlobBad, corruption.to_string())
                        }
                    },
                    BlobError::NotRegular { .. } => (
                        ProblemKind::Symlink,
                        "is not a regular file (a link is never followed)".to_owned(),
                    ),
                    other => (ProblemKind::BlobBad, other.to_string()),
                };
                let flows = if self.keeps(kind) {
                    flows_referring(conn, &hash)
                } else {
                    Vec::new()
                };
                let path = is_file.then_some(path.as_path());
                self.add_with_flows(kind, &message, path, Some(&hash), flows);
            }
        }
    }

    /// Walks `blobs/` for files no row names, links, strays and modes.
    fn check_blob_files(&mut self, conn: Option<&Connection>) {
        let blobs = self.project.blobs_dir();
        match blobs.symlink_metadata() {
            Ok(meta) if meta.file_type().is_dir() => {}
            // Missing, or a link or wrong type already reported.
            _ => return,
        }
        let entries = match fs::read_dir(&blobs) {
            Ok(entries) => entries,
            Err(e) => {
                self.add(
                    ProblemKind::Unreadable,
                    &format!("cannot list blobs/: {e}"),
                    Some(&blobs),
                    None,
                );
                return;
            }
        };
        for entry in entries {
            let Ok(entry) = entry else {
                self.add(
                    ProblemKind::Unreadable,
                    "cannot read a blobs/ entry",
                    Some(&blobs),
                    None,
                );
                continue;
            };
            let path = entry.path();
            let name = entry.file_name();
            let Ok(file_type) = entry.file_type() else {
                self.add(
                    ProblemKind::Unreadable,
                    "cannot examine entry",
                    Some(&path),
                    None,
                );
                continue;
            };
            let name = name.to_str();
            if file_type.is_symlink() {
                self.add(
                    ProblemKind::Symlink,
                    "is a symbolic link; it is not followed",
                    Some(&path),
                    None,
                );
            } else if name.is_some_and(|n| is_hex(n, 2)) && file_type.is_dir() {
                if let Ok(meta) = entry.metadata() {
                    self.check_mode(&path, &meta, true, None);
                }
                self.check_fanout(conn, &path, name.unwrap_or_default());
            } else if file_type.is_file() && name.is_some_and(is_temp_name) {
                self.report.stats.temp_files += 1;
            } else {
                self.add(
                    ProblemKind::Stray,
                    "is not part of the blob layout",
                    Some(&path),
                    None,
                );
            }
        }
    }

    fn check_fanout(&mut self, conn: Option<&Connection>, dir: &Path, fanout: &str) {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => {
                self.add(
                    ProblemKind::Unreadable,
                    &format!("cannot list: {e}"),
                    Some(dir),
                    None,
                );
                return;
            }
        };
        // Looks at the database as it is now, not at the verify snapshot, so
        // a blob committed since is not reported as extra.
        let mut lookup = conn.and_then(|c| {
            c.prepare("SELECT inline IS NULL FROM blobs WHERE hash = ?1")
                .ok()
        });
        for entry in entries {
            let Ok(entry) = entry else {
                self.add(
                    ProblemKind::Unreadable,
                    "cannot read an entry",
                    Some(dir),
                    None,
                );
                continue;
            };
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                self.add(
                    ProblemKind::Unreadable,
                    "cannot examine entry",
                    Some(&path),
                    None,
                );
                continue;
            };
            if file_type.is_symlink() {
                self.add(
                    ProblemKind::Symlink,
                    "is a symbolic link; it is not followed",
                    Some(&path),
                    None,
                );
                continue;
            }
            let name = entry.file_name();
            let hash = name.to_str().and_then(|n| hash_from_names(fanout, n));
            let (true, Some(hash)) = (file_type.is_file(), hash) else {
                self.add(
                    ProblemKind::Stray,
                    "is not part of the blob layout",
                    Some(&path),
                    None,
                );
                continue;
            };
            self.report.stats.files_on_disk += 1;
            if let Ok(meta) = entry.metadata() {
                self.check_mode(&path, &meta, false, Some((conn, &hash)));
            }
            let Some(lookup) = lookup.as_mut() else {
                continue;
            };
            match lookup
                .query_row([&hash.0[..]], |r| r.get::<_, bool>(0))
                .optional()
            {
                Ok(Some(true)) => {}
                Ok(Some(false)) => self.add(
                    ProblemKind::ExtraFile,
                    "the row for this hash is inline; the file is not used",
                    Some(&path),
                    Some(&hash),
                ),
                Ok(None) => self.add(
                    ProblemKind::ExtraFile,
                    "no row refers to this file",
                    Some(&path),
                    Some(&hash),
                ),
                Err(e) => self.unreadable("blob lookup", &e),
            }
        }
    }
}

/// `file:` URI for `path` with `immutable=1`, percent-encoded.
fn immutable_uri(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt as _;
    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~') {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri.push_str("?immutable=1");
    uri
}

/// Flow ids that refer to `hash` as a body, a WebSocket payload or a chain.
fn flows_referring(conn: &Connection, hash: &BodyHash) -> Vec<i64> {
    let sql = "SELECT flow_id FROM messages WHERE body_hash = ?1 \
               UNION SELECT flow_id FROM ws_messages WHERE payload_hash = ?1 \
               UNION SELECT flow_id FROM ws_messages WHERE received_hash = ?1 \
               UNION SELECT id FROM flows WHERE server_chain_hash = ?1 \
               ORDER BY 1 LIMIT ?2";
    let run = || -> rusqlite::Result<Vec<i64>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(
            rusqlite::params![&hash.0[..], i64::try_from(FLOW_IDS_MAX).unwrap_or(5)],
            |r| r.get(0),
        )?;
        rows.collect()
    };
    run().unwrap_or_default()
}

/// The flow a violating row belongs to, for the tables that have one.
fn fk_flows(conn: &Connection, table: &str, rowid: i64) -> Vec<i64> {
    let sql = match table {
        "messages" => "SELECT flow_id FROM messages WHERE rowid = ?1",
        "flows" => "SELECT id FROM flows WHERE id = ?1",
        _ => return Vec::new(),
    };
    conn.query_row(sql, [rowid], |r| r.get(0))
        .optional()
        .ok()
        .flatten()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests;
