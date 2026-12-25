//! Opening connections: read-write for the engine (the writer, the indexer),
//! read-only with or without an engine.
//!
//! | Function | Needs | Used by |
//! |---|---|---|
//! | [`open_write`] | the held [`EngineLock`] | the writer thread (bn-2m6), the indexer (bn-2r0), recovery (bn-2qj) |
//! | [`open_read`] | nothing | queries in the engine and CLI commands with no engine (bn-55p), export, verify |
//!
//! Neither creates or migrates anything: [`crate::project::ProjectDir::acquire`]
//! does that once under the lock. Both check that the schema is exactly this
//! build's ([`crate::schema::check`]).
//!
//! Pragmas, on every connection:
//!
//! - `busy_timeout` 5 s, so a reader waits out a checkpoint rather than
//!   failing.
//! - `foreign_keys = ON`.
//! - Hostile-file hardening, because a project directory may come from someone
//!   else (plan 13): `trusted_schema = OFF` (functions with side effects cannot
//!   run from the schema), `SQLITE_DBCONFIG_DEFENSIVE` (no writable schema, no
//!   shadow-table writes from SQL), `cell_size_check = ON` (detect corrupt
//!   b-tree pages before using them), and the schema check above.
//!
//! Write connections add `journal_mode = WAL` and `synchronous = NORMAL`;
//! read connections are opened `SQLITE_OPEN_READ_ONLY` and set
//! `query_only = ON`. Readers keep transactions short (plan 5.4): that is the
//! callers' rule, not something a connection can enforce.
//!
//! Owner: bn-2my.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};

use crate::lock::EngineLock;
use crate::project::{ProjectDir, ProjectId};
use crate::schema::{self, SchemaError};

/// How long a connection waits on a lock held by another connection.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// A connection could not be opened.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The project has no database.
    #[error("no teapot project at {} (create one with `teapot projects init`)", path.display())]
    NotFound {
        /// The project directory.
        path: PathBuf,
    },
    /// The database or one of its side files is a symlink or not a regular
    /// file.
    #[error("{} is not a regular file; refusing to open it", path.display())]
    NotAFile {
        /// The file.
        path: PathBuf,
    },
    /// The lock passed to [`open_write`] is not this project's.
    #[error("the engine lock passed in is for another project")]
    WrongLock,
    /// The journal mode could not be set to WAL.
    #[error("cannot put the project database in WAL mode (it reports {0:?})")]
    NotWal(String),
    /// The schema is not this build's.
    #[error(transparent)]
    Schema(#[from] SchemaError),
    /// SQLite failed.
    #[error("project database: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// The database's `-wal` and `-shm` side files.
#[must_use]
pub fn side_files(db: &Path) -> [PathBuf; 2] {
    let with = |suffix: &str| {
        let mut name = db.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    [with("-wal"), with("-shm")]
}

/// A read-write connection for the engine. Requires the held engine lock of
/// the same project as proof that this process is the engine.
///
/// # Errors
///
/// [`OpenError::WrongLock`], [`OpenError::NotFound`] before the project was
/// created, [`OpenError::Schema`] when the schema is not this build's, and
/// SQLite errors.
pub fn open_write(dir: &ProjectDir, lock: &EngineLock) -> Result<Connection, OpenError> {
    if lock.path() != dir.lock_path() {
        return Err(OpenError::WrongLock);
    }
    let conn = open_write_unchecked(dir)?;
    schema::check(&conn)?;
    Ok(conn)
}

/// A read-only connection. Takes no lock and needs no engine: this is how a
/// copied or stopped project is inspected (plan 5.1, 13). Sees what the engine
/// has committed, including what is still in the WAL.
///
/// # Errors
///
/// [`OpenError::NotFound`] when the project has no database,
/// [`OpenError::Schema`] when it is from another teapot version or not
/// teapot's, and SQLite errors.
pub fn open_read(dir: &ProjectDir) -> Result<Connection, OpenError> {
    open_read_with_busy_timeout(dir, BUSY_TIMEOUT)
}

/// A read-only connection for discovery, which owns its own retry deadline.
///
/// # Errors
/// As [`open_read`]. An SQLite lock returns immediately.
pub fn open_read_now(dir: &ProjectDir) -> Result<Connection, OpenError> {
    open_read_with_busy_timeout(dir, Duration::ZERO)
}

fn open_read_with_busy_timeout(
    dir: &ProjectDir,
    busy_timeout: Duration,
) -> Result<Connection, OpenError> {
    let db = checked_db(dir)?;
    let mut conn = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    harden(&mut conn, busy_timeout)?;
    conn.pragma_update(None, "query_only", true)?;
    schema::check(&conn)?;
    Ok(conn)
}

/// bn-3rgp: the project ID, read without writing anything beside the
/// database, for a command that promises to change nothing (`doctor`).
///
/// With no `-wal` file (no engine has the database open: an engine keeps
/// it while it runs, and a clean stop removes it), the database is opened
/// `immutable`, which writes nothing. With one, `None`: reading what is
/// committed in a WAL needs an ordinary open, and SQLite then creates or
/// refreshes the `-shm` file beside it. That is an engine running, or one
/// that stopped without its last checkpoint (a crash, a copied project).
/// The caller asks a running engine, or says it could not look.
///
/// # Errors
///
/// As [`open_read`] and [`project_id`].
pub fn project_id_quietly(dir: &ProjectDir) -> Result<Option<ProjectId>, OpenError> {
    let db = checked_db(dir)?;
    let [wal, _] = side_files(&db);
    // Anything but "no such file" (a WAL, or a doubt) is not looked into.
    if !wal
        .symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    let mut conn = Connection::open_with_flags(
        immutable_uri(&db),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )?;
    harden(&mut conn, BUSY_TIMEOUT)?;
    conn.pragma_update(None, "query_only", true)?;
    schema::check(&conn)?;
    project_id(&conn).map(Some)
}

/// `file:` URI for `path` with `immutable=1`, percent-encoded.
pub(crate) fn immutable_uri(path: &Path) -> String {
    use std::fmt::Write as _;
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

/// The project ID stored in the database.
///
/// # Errors
///
/// SQLite errors, or [`SchemaError::Unexpected`] when the row is missing or
/// malformed.
pub fn project_id(conn: &Connection) -> Result<ProjectId, OpenError> {
    let text: String = conn
        .query_row("SELECT id FROM project WHERE singleton = 1", [], |r| {
            r.get(0)
        })
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => OpenError::Schema(SchemaError::Unexpected {
                detail: "no project row".to_owned(),
            }),
            e => OpenError::Sqlite(e),
        })?;
    text.parse().map_err(|_| {
        OpenError::Schema(SchemaError::Unexpected {
            detail: "malformed project ID".to_owned(),
        })
    })
}

/// A write connection with pragmas set but no schema check, for start-up
/// before migration.
pub(crate) fn open_write_unchecked(dir: &ProjectDir) -> Result<Connection, OpenError> {
    let db = checked_db(dir)?;
    let mut conn = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    harden(&mut conn, BUSY_TIMEOUT)?;
    let mode: String = conn.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(OpenError::NotWal(mode));
    }
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(conn)
}

/// The database path, after checking it and any side files are regular files.
fn checked_db(dir: &ProjectDir) -> Result<PathBuf, OpenError> {
    let db = dir.db_path();
    match db.symlink_metadata() {
        Err(_) => {
            return Err(OpenError::NotFound {
                path: dir.root().to_owned(),
            });
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(OpenError::NotAFile { path: db });
        }
        Ok(_) => {}
    }
    for side in side_files(&db) {
        if let Ok(meta) = side.symlink_metadata()
            && !meta.file_type().is_file()
        {
            return Err(OpenError::NotAFile { path: side });
        }
    }
    Ok(db)
}

/// The schema version the project's database has now, whatever it is, for
/// one that another process may be upgrading. `None` when it cannot be read.
#[must_use]
pub fn stored_version(dir: &ProjectDir) -> Option<u32> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(dir.db_path(), flags).ok()?;
    crate::schema::version(&conn).ok()
}

/// Settings every connection gets.
fn harden(conn: &mut Connection, busy_timeout: Duration) -> Result<(), rusqlite::Error> {
    conn.busy_timeout(busy_timeout)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.pragma_update(None, "trusted_schema", false)?;
    conn.pragma_update(None, "cell_size_check", true)?;
    conn.pragma_update(None, "foreign_keys", true)?;
    count_steps(conn)
}

/// Long statements on `conn` count as steps ([`crate::progress`]).
pub(crate) fn count_steps(conn: &mut Connection) -> Result<(), rusqlite::Error> {
    conn.progress_handler(
        crate::progress::SQL_OPS,
        Some(|| {
            crate::progress::step();
            false
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn pragma(conn: &Connection, name: &str) -> String {
        conn.pragma_query_value(None, name, |r| r.get::<_, rusqlite::types::Value>(0))
            .map(|v| format!("{v:?}"))
            .expect("pragma")
    }

    #[test]
    fn write_connection_pragmas() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("e").expect("acquire");
        let conn = open_write(&dir, &acquired.lock).expect("open");
        assert_eq!(pragma(&conn, "journal_mode"), "Text(\"wal\")");
        assert_eq!(pragma(&conn, "synchronous"), "Integer(1)");
        assert_eq!(pragma(&conn, "foreign_keys"), "Integer(1)");
        assert_eq!(pragma(&conn, "trusted_schema"), "Integer(0)");
        assert_eq!(pragma(&conn, "cell_size_check"), "Integer(1)");
        assert_eq!(pragma(&conn, "busy_timeout"), "Integer(5000)");
        assert!(
            conn.db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
                .expect("defensive")
        );
        assert_eq!(project_id(&conn).expect("id"), acquired.id);
    }

    #[test]
    fn write_needs_this_projects_lock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = ProjectDir::new(tmp.path().join("a"));
        let b = ProjectDir::new(tmp.path().join("b"));
        let lock_a = a.acquire("a").expect("a");
        let _lock_b = b.acquire("b").expect("b");
        assert!(matches!(
            open_write(&b, &lock_a.lock),
            Err(OpenError::WrongLock)
        ));
    }

    #[test]
    fn the_quiet_project_id_read_writes_nothing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("e").expect("acquire");
        let id = acquired.id;
        drop(acquired);
        let [wal, shm] = side_files(&dir.db_path());
        for side in [&wal, &shm] {
            let _ = fs::remove_file(side);
        }
        assert_eq!(project_id_quietly(&dir).expect("id"), Some(id));
        assert!(!wal.exists() && !shm.exists(), "a side file was made");
        // A stale WAL with no SHM (a crash, a copied project): not opened,
        // so no SHM is made. The control: an ordinary open makes one.
        fs::write(&wal, b"").expect("wal");
        assert_eq!(project_id_quietly(&dir).expect("with a WAL"), None);
        assert!(!shm.exists(), "the quiet read made a SHM");
        drop(open_read(&dir).expect("read"));
        assert!(shm.exists(), "control: an ordinary read-only open makes it");
    }

    #[test]
    fn read_only_open_works_with_no_engine() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("e").expect("acquire");
        {
            let conn = open_write(&dir, &acquired.lock).expect("open");
            conn.execute(
                "INSERT INTO flows (state, origin, provenance, started_at) VALUES ('complete', 'proxy', 'relayed', 1)",
                [],
            )
            .expect("insert");
        }
        let id = acquired.id;
        drop(acquired);
        assert_eq!(
            crate::lock::EngineLock::holder(&dir.lock_path()).expect("holder"),
            None
        );

        let conn = open_read(&dir).expect("read-only");
        let flows: i64 = conn
            .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
            .expect("count");
        assert_eq!(flows, 1);
        assert_eq!(project_id(&conn).expect("id"), id);
        let discovery = open_read_now(&dir).expect("open for discovery");
        assert_eq!(pragma(&discovery, "busy_timeout"), "Integer(0)");
        assert_eq!(project_id(&discovery).expect("discovery id"), id);
        assert!(
            conn.execute("DELETE FROM flows", []).is_err(),
            "read-only connection wrote"
        );
        // Opening read-only took no lock: an engine can still start.
        let engine = dir.acquire("e2").expect("engine starts");
        drop(engine);
        // Side files, if SQLite made any, are 0600 too.
        for side in side_files(&dir.db_path()) {
            if let Ok(meta) = fs::metadata(&side) {
                assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            }
        }
    }

    #[test]
    fn read_only_sees_uncheckpointed_wal_while_engine_runs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("e").expect("acquire");
        let writer = open_write(&dir, &acquired.lock).expect("open");
        writer
            .pragma_update(None, "wal_autocheckpoint", 0)
            .expect("no checkpoint");
        writer
            .execute(
                "INSERT INTO flows (state, origin, provenance, started_at) VALUES ('live', 'proxy', 'relayed', 1)",
                [],
            )
            .expect("insert");
        let reader = open_read(&dir).expect("reader");
        let flows: i64 = reader
            .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
            .expect("count");
        assert_eq!(flows, 1);
    }

    #[test]
    fn missing_project_is_not_found() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path().join("nothing"));
        assert!(matches!(open_read(&dir), Err(OpenError::NotFound { .. })));
        // And opening read-only created nothing.
        assert!(!dir.store().exists());
    }

    #[test]
    fn hostile_trigger_is_refused_on_read() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        drop(dir.acquire("e").expect("acquire"));
        {
            let conn = Connection::open(dir.db_path()).expect("raw open");
            conn.execute_batch(
                "CREATE VIEW innocent AS SELECT * FROM flows; \
                 CREATE TRIGGER t AFTER INSERT ON events BEGIN DELETE FROM flows; END;",
            )
            .expect("plant");
        }
        let err = open_read(&dir).expect_err("refused");
        assert!(
            matches!(err, OpenError::Schema(SchemaError::Unexpected { .. })),
            "{err}"
        );
        let err = dir.acquire("e").expect_err("refused");
        assert!(
            matches!(
                err,
                crate::project::ProjectError::Schema(SchemaError::Unexpected { .. })
            ),
            "{err}"
        );
    }

    #[test]
    fn not_a_database_is_an_error_not_a_panic() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        fs::create_dir(dir.store()).expect("mkdir");
        fs::write(dir.db_path(), vec![0x5a; 8192]).expect("write");
        assert!(open_read(&dir).is_err());
        assert!(dir.acquire("e").is_err());
    }

    /// bn-1bpsq: a long statement moves the counter while it runs.
    #[test]
    fn a_long_statement_counts_steps() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        drop(dir.acquire("test").expect("acquire"));
        let conn = open_read(&dir).expect("open");
        let before = crate::progress::steps();
        let n: i64 = conn
            .query_row(
                "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 100000) \
                 SELECT count(*) FROM c",
                [],
                |r| r.get(0),
            )
            .expect("query");
        assert_eq!(n, 100_000);
        assert!(crate::progress::steps() >= before + 100);
    }
}
