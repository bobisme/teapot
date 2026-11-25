//! Project lookup and creation.
//!
//! A project is a directory with a `.teapot/` store in it (plan 6.6):
//!
//! ```text
//! <project>/.teapot/      0700
//!   project.db            0600  SQLite, WAL; -wal and -shm get the same mode
//!   blobs/                0700  bodies over the inline limit (bn-2qj)
//!   config.toml           0600  what a person declares, no secrets
//!   scripts/              0700  project Lua scripts
//!   macros/               0700  macro definitions
//!   lock                  0600  the engine lock (crate::lock)
//! ```
//!
//! Lookup ([`locate`]): `--project <dir>`, else the nearest `.teapot/` walking
//! up from the working directory, else the default scratch project
//! (`teapot_core::dirs::default_project_dir`). `--project` takes the project
//! directory or its `.teapot/` directory.
//!
//! Creation and engine start-up are one call, [`ProjectDir::acquire`]: it takes
//! the engine lock, creates whatever part of the layout is missing, migrates
//! the database and returns the lock with the project ID. Read-only access
//! needs none of this: `crate::open::open_read`.
//!
//! Modes are set explicitly: directories with `DirBuilder::mode(0o700)` and
//! files with `OpenOptions::mode(0o600)`, then tightened with `chmod` when an
//! existing one is wider, so the process umask never matters. SQLite creates
//! `-wal` and `-shm` with the database file's own mode, so they are 0600 too.
//! Symbolic links are refused for the store and every file in it, and a
//! `.teapot/` owned by another user is never used: a project directory may
//! come from someone else (plan 13).
//!
//! Owner: bn-2my.

use std::fmt;
use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{self, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use teapot_core::dirs::{self, DirsError, Env};

use crate::lock::{EngineLock, LockError};
use crate::open::{self, OpenError};
use crate::schema::{self, Migrated, SchemaError};

/// Name of the store directory inside a project.
pub const STORE_DIR: &str = ".teapot";

/// What `config.toml` holds when a project is created.
const CONFIG_TEMPLATE: &str = "\
# teapot project settings: what you declare, never secrets.
# Change them with `teapot config set`, or edit this file and run
# `teapot config reload`.
";

/// A project's location. Only paths: nothing is checked or created until
/// [`ProjectDir::acquire`] or `crate::open::open_read`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectDir {
    root: PathBuf,
    store: PathBuf,
}

impl ProjectDir {
    /// The project at `path`: the project directory, or its `.teapot/`
    /// directory (as `--project` accepts either).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        if path.file_name().is_some_and(|name| name == STORE_DIR)
            && let Some(parent) = path.parent()
        {
            return Self {
                root: parent.to_owned(),
                store: path,
            };
        }
        Self {
            store: path.join(STORE_DIR),
            root: path,
        }
    }

    /// The project directory (the one holding `.teapot/`).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The `.teapot/` store directory.
    #[must_use]
    pub fn store(&self) -> &Path {
        &self.store
    }

    /// `.teapot/project.db`.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.store.join("project.db")
    }

    /// `.teapot/blobs/`.
    #[must_use]
    pub fn blobs_dir(&self) -> PathBuf {
        self.store.join("blobs")
    }

    /// `.teapot/config.toml`.
    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.store.join("config.toml")
    }

    /// `.teapot/scripts/`.
    #[must_use]
    pub fn scripts_dir(&self) -> PathBuf {
        self.store.join("scripts")
    }

    /// `.teapot/macros/`.
    #[must_use]
    pub fn macros_dir(&self) -> PathBuf {
        self.store.join("macros")
    }

    /// `.teapot/lock`.
    #[must_use]
    pub fn lock_path(&self) -> PathBuf {
        self.store.join("lock")
    }

    /// True when the project has a database, that is, it was created.
    #[must_use]
    pub fn exists(&self) -> bool {
        self.db_path().symlink_metadata().is_ok()
    }

    /// Starts the engine's hold on the project: takes the engine lock
    /// (creating `.teapot/` and the lock file first if needed), creates every
    /// missing part of the layout with its mode, tightens modes that are
    /// wider, migrates the database and creates the project ID on first use.
    ///
    /// The returned lock must be kept for the engine's life; open connections
    /// with `crate::open::open_write`. `teapot projects init` calls this and
    /// drops the lock.
    ///
    /// # Errors
    ///
    /// [`ProjectError::Lock`] when another engine holds the project (with the
    /// holder's pid and instance ID), [`ProjectError::NotOwned`] or
    /// [`ProjectError::NotADirectory`] for a store that is not safely ours, and
    /// I/O, SQLite or schema errors.
    pub fn acquire(&self, instance: &str) -> Result<Acquired, ProjectError> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.root)
            .map_err(|e| io_error(&self.root, e))?;
        if self.store.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            check_owned(&self.store)?;
        }
        make_private_dir(&self.store)?;
        let lock = EngineLock::acquire(&self.lock_path(), instance)?;

        for dir in [self.blobs_dir(), self.scripts_dir(), self.macros_dir()] {
            make_private_dir(&dir)?;
        }
        make_private_file(&self.config_path(), CONFIG_TEMPLATE.as_bytes())?;
        let db = self.db_path();
        let created = db.symlink_metadata().is_err();
        make_private_file(&db, b"")?;
        for side in open::side_files(&db) {
            if side.symlink_metadata().is_ok() {
                make_private_file(&side, b"")?;
            }
        }

        let mut conn = open::open_write_unchecked(self)?;
        let migrated = schema::migrate(&mut conn)?;
        schema::check(&conn)?;
        let id = ensure_project_row(&conn)?;
        drop(conn);
        Ok(Acquired {
            lock,
            id,
            created,
            migrated,
        })
    }
}

/// What [`ProjectDir::acquire`] returns: the held lock and what start-up did.
#[derive(Debug)]
pub struct Acquired {
    /// The engine lock; dropping it releases the project.
    pub lock: EngineLock,
    /// The project ID.
    pub id: ProjectId,
    /// True when the database did not exist before this call.
    pub created: bool,
    /// Schema versions before and after.
    pub migrated: Migrated,
}

/// How [`locate`] found the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// From `--project`.
    Explicit,
    /// The nearest `.teapot/` at or above the working directory.
    Ancestor,
    /// Nothing else applied: the default scratch project.
    Default,
}

/// A located project and how it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    /// Where it is.
    pub dir: ProjectDir,
    /// How it was found.
    pub found: Found,
}

/// Finds the project to use.
///
/// `explicit` (`--project`) if given, else the nearest `.teapot/` directory
/// at or above `cwd`, else the default scratch project under the data
/// directory from `env`. Reads the file system but creates nothing; the
/// project found may not exist yet (`ProjectDir::exists`).
///
/// A relative `explicit` path is taken relative to `cwd`.
///
/// # Errors
///
/// [`ProjectError::NotOwned`] when the nearest `.teapot/` belongs to another
/// user (a shared directory such as `/tmp` could otherwise plant one), and
/// [`ProjectError::Dirs`] when the default is needed and no data directory can
/// be found.
pub fn locate(explicit: Option<&Path>, cwd: &Path, env: &Env) -> Result<Located, ProjectError> {
    if let Some(path) = explicit {
        return Ok(Located {
            dir: ProjectDir::new(cwd.join(path)),
            found: Found::Explicit,
        });
    }
    for dir in cwd.ancestors() {
        let store = dir.join(STORE_DIR);
        if store.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            check_owned(&store)?;
            return Ok(Located {
                dir: ProjectDir::new(dir),
                found: Found::Ancestor,
            });
        }
    }
    Ok(Located {
        dir: ProjectDir::new(dirs::default_project_dir(env)?),
        found: Found::Default,
    })
}

/// A project's random ID: 16 bytes, written as 32 lower-case hex digits.
/// Created with the project and stored in its database; names its control
/// socket directory (bn-2rt), keys script approvals (plan 13).
///
/// Parsing accepts only that exact form, so an ID read from a project made by
/// someone else is always safe to use in a path.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProjectId([u8; 16]);

impl ProjectId {
    /// A new random ID from the operating system's generator.
    ///
    /// # Errors
    ///
    /// [`ProjectError::Random`] when the generator fails.
    pub fn generate() -> Result<Self, ProjectError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| ProjectError::Random(e.to_string()))?;
        Ok(Self(bytes))
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for ProjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for ProjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProjectId({self})")
    }
}

/// Text that is not 32 lower-case hex digits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a project ID is 32 lower-case hex digits")]
pub struct BadProjectId;

impl FromStr for ProjectId {
    type Err = BadProjectId;

    fn from_str(text: &str) -> Result<Self, BadProjectId> {
        let digits = text.as_bytes();
        if digits.len() != 32 {
            return Err(BadProjectId);
        }
        let (pairs, _) = digits.as_chunks::<2>();
        let mut out = [0u8; 16];
        for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
            let high = nibble(high).ok_or(BadProjectId)?;
            let low = nibble(low).ok_or(BadProjectId)?;
            *byte = high << 4 | low;
        }
        Ok(Self(out))
    }
}

const fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// A project could not be found, created or started.
#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    /// No user data directory for the default project.
    #[error(transparent)]
    Dirs(#[from] DirsError),
    /// The engine lock is held by another engine, or failed.
    #[error(transparent)]
    Lock(#[from] LockError),
    /// The database could not be opened.
    #[error(transparent)]
    Open(#[from] OpenError),
    /// Migration or schema check failed.
    #[error(transparent)]
    Schema(#[from] SchemaError),
    /// The store directory belongs to another user.
    #[error("{} belongs to user {owner}, not to you (user {me}); refusing to use it", path.display())]
    NotOwned {
        /// The directory.
        path: PathBuf,
        /// Its owner's uid.
        owner: u32,
        /// This process's uid.
        me: u32,
    },
    /// A path that must be a directory (not a symlink) is something else.
    #[error("{} is not a directory", path.display())]
    NotADirectory {
        /// The path.
        path: PathBuf,
    },
    /// A path that must be a regular file (not a symlink) is something else.
    #[error("{} is not a regular file", path.display())]
    NotAFile {
        /// The path.
        path: PathBuf,
    },
    /// The database's project row holds something that is not a project ID.
    #[error("the project database has a malformed project ID")]
    BadId,
    /// The random generator failed.
    #[error("cannot generate a project ID: {0}")]
    Random(String),
    /// A file system operation failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
}

fn io_error(path: &Path, source: io::Error) -> ProjectError {
    ProjectError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Fails unless `path` is owned by this process's user.
fn check_owned(path: &Path) -> Result<(), ProjectError> {
    let meta = path.symlink_metadata().map_err(|e| io_error(path, e))?;
    let me = rustix::process::getuid().as_raw();
    if meta.uid() == me {
        Ok(())
    } else {
        Err(ProjectError::NotOwned {
            path: path.to_owned(),
            owner: meta.uid(),
            me,
        })
    }
}

/// Creates `path` as a 0700 directory, or checks the existing one is a real
/// directory and removes any group and other permission bits.
fn make_private_dir(path: &Path) -> Result<(), ProjectError> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_error(path, e)),
    }
    let meta = path.symlink_metadata().map_err(|e| io_error(path, e))?;
    if !meta.file_type().is_dir() {
        return Err(ProjectError::NotADirectory {
            path: path.to_owned(),
        });
    }
    restrict(path, meta.permissions().mode(), 0o700)
}

/// Creates `path` as a 0600 file holding `contents`, or checks the existing
/// one is a regular file and removes any group and other permission bits.
fn make_private_file(path: &Path, contents: &[u8]) -> Result<(), ProjectError> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(contents)
                .and_then(|()| file.sync_all())
                .map_err(|e| io_error(path, e))?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_error(path, e)),
    }
    let meta = path.symlink_metadata().map_err(|e| io_error(path, e))?;
    if !meta.file_type().is_file() {
        return Err(ProjectError::NotAFile {
            path: path.to_owned(),
        });
    }
    restrict(path, meta.permissions().mode(), 0o600)
}

/// Sets `path` to exactly `want` when its permission bits differ.
fn restrict(path: &Path, mode: u32, want: u32) -> Result<(), ProjectError> {
    if mode & 0o7777 == want {
        return Ok(());
    }
    std::fs::set_permissions(path, Permissions::from_mode(want)).map_err(|e| io_error(path, e))
}

/// Reads the project ID, creating the row with a new random ID on first use.
fn ensure_project_row(conn: &rusqlite::Connection) -> Result<ProjectId, ProjectError> {
    let existing: Option<String> = conn
        .query_row("SELECT id FROM project WHERE singleton = 1", [], |r| {
            r.get(0)
        })
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })
        .map_err(OpenError::from)?;
    if let Some(text) = existing {
        return text.parse().map_err(|_| ProjectError::BadId);
    }
    let id = ProjectId::generate()?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp_nanos();
    let now = i64::try_from(now).unwrap_or(i64::MAX);
    conn.execute(
        "INSERT INTO project (singleton, id, created_at) VALUES (1, ?1, ?2)",
        (id.to_string(), now),
    )
    .map_err(OpenError::from)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn project_id_text_form() {
        let id = ProjectId::generate().expect("id");
        let text = id.to_string();
        assert_eq!(text.len(), 32);
        assert_eq!(text.parse::<ProjectId>(), Ok(id));
        assert_ne!(ProjectId::generate().expect("id"), id);
        for bad in [
            "",
            "0123456789ABCDEF0123456789abcdef",
            "../../../../../../../../../../etc",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
        ] {
            assert_eq!(bad.parse::<ProjectId>(), Err(BadProjectId), "{bad}");
        }
    }

    #[test]
    fn new_accepts_root_or_store() {
        let a = ProjectDir::new("/w/p");
        let b = ProjectDir::new("/w/p/.teapot");
        assert_eq!(a, b);
        assert_eq!(a.root(), Path::new("/w/p"));
        assert_eq!(a.store(), Path::new("/w/p/.teapot"));
        assert_eq!(a.lock_path(), Path::new("/w/p/.teapot/lock"));
    }

    #[test]
    fn lookup_order() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path();
        let env = Env::new().with("XDG_DATA_HOME", base.join("data"));
        let deep = base.join("repo/src/deep");
        fs::create_dir_all(&deep).expect("mkdir");

        // Nothing above: the default scratch project.
        let found = locate(None, &deep, &env).expect("locate");
        assert_eq!(found.found, Found::Default);
        assert_eq!(found.dir.root(), base.join("data/teapot/projects/default"));

        // A .teapot/ above the working directory wins over the default.
        fs::create_dir(base.join("repo/.teapot")).expect("mkdir");
        let found = locate(None, &deep, &env).expect("locate");
        assert_eq!(found.found, Found::Ancestor);
        assert_eq!(found.dir.root(), base.join("repo"));

        // The nearest one wins.
        fs::create_dir(base.join("repo/src/.teapot")).expect("mkdir");
        let found = locate(None, &deep, &env).expect("locate");
        assert_eq!(found.dir.root(), base.join("repo/src"));

        // --project wins over everything, relative to the working directory.
        let found = locate(Some(Path::new("../../other")), &deep, &env).expect("locate");
        assert_eq!(found.found, Found::Explicit);
        assert_eq!(found.dir.root(), deep.join("../../other"));
    }

    #[test]
    fn fresh_project_has_the_documented_layout_and_modes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path().join("new/project"));
        assert!(!dir.exists());
        let acquired = dir.acquire("engine-1").expect("acquire");
        assert!(acquired.created);
        assert_eq!(
            acquired.migrated,
            Migrated {
                from: 0,
                to: schema::LATEST
            }
        );
        assert!(dir.exists());

        assert_eq!(mode(dir.store()), 0o700);
        for sub in [dir.blobs_dir(), dir.scripts_dir(), dir.macros_dir()] {
            assert!(sub.is_dir());
            assert_eq!(mode(&sub), 0o700, "{}", sub.display());
        }
        for file in [dir.db_path(), dir.config_path(), dir.lock_path()] {
            assert!(file.symlink_metadata().expect("meta").is_file());
            assert_eq!(mode(&file), 0o600, "{}", file.display());
        }
        let mut names: Vec<String> = fs::read_dir(dir.store())
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with("project.db-"))
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "blobs",
                "config.toml",
                "lock",
                "macros",
                "project.db",
                "scripts"
            ]
        );
        let config = fs::read_to_string(dir.config_path()).expect("config");
        assert!(config.contains("no secrets") || config.contains("never secrets"));

        // Writes create -wal and -shm, also 0600.
        let conn = open::open_write(&dir, &acquired.lock).expect("open");
        conn.execute(
            "INSERT INTO events (at, command, client, destructive, confirmation, exit_code) VALUES (1, 'x', 'cli', 1, 'none', 0)",
            [],
        )
        .expect("insert");
        for side in open::side_files(&dir.db_path()) {
            assert!(side.exists(), "{}", side.display());
            assert_eq!(mode(&side), 0o600, "{}", side.display());
        }
        drop(conn);

        // The ID is stored and stays the same on the next start.
        let id = acquired.id;
        drop(acquired);
        let again = dir.acquire("engine-2").expect("again");
        assert!(!again.created);
        assert_eq!(again.id, id);
        assert_eq!(
            again.migrated,
            Migrated {
                from: schema::LATEST,
                to: schema::LATEST
            }
        );
    }

    #[test]
    fn second_engine_fails_on_the_lock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let first = dir.acquire("one").expect("first");
        let err = dir.acquire("two").expect_err("second");
        match &err {
            ProjectError::Lock(LockError::Held {
                holder: Some(holder),
                ..
            }) => {
                assert_eq!(holder.instance, "one");
                assert_eq!(holder.pid, std::process::id());
            }
            other => panic!("unexpected: {other}"),
        }
        assert!(err.to_string().contains("instance one"));
        drop(first);
        dir.acquire("two").expect("after release");
    }

    #[test]
    fn wide_modes_are_tightened() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        drop(dir.acquire("one").expect("create"));
        fs::set_permissions(dir.store(), Permissions::from_mode(0o755)).expect("chmod");
        fs::set_permissions(dir.config_path(), Permissions::from_mode(0o644)).expect("chmod");
        fs::set_permissions(dir.db_path(), Permissions::from_mode(0o666)).expect("chmod");
        drop(dir.acquire("two").expect("open"));
        assert_eq!(mode(dir.store()), 0o700);
        assert_eq!(mode(&dir.config_path()), 0o600);
        assert_eq!(mode(&dir.db_path()), 0o600);
    }

    #[test]
    fn symlinked_database_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path().join("p"));
        fs::create_dir_all(dir.store()).expect("mkdir");
        let victim = tmp.path().join("victim");
        fs::write(&victim, b"precious").expect("write");
        std::os::unix::fs::symlink(&victim, dir.db_path()).expect("symlink");
        let err = dir.acquire("x").expect_err("refused");
        assert!(matches!(err, ProjectError::NotAFile { .. }), "{err}");
        assert_eq!(fs::read(&victim).expect("read"), b"precious");
    }

    #[test]
    fn symlinked_store_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).expect("mkdir");
        let root = tmp.path().join("p");
        fs::create_dir(&root).expect("mkdir");
        std::os::unix::fs::symlink(&elsewhere, root.join(STORE_DIR)).expect("symlink");
        let err = ProjectDir::new(&root).acquire("x").expect_err("refused");
        assert!(matches!(err, ProjectError::NotADirectory { .. }), "{err}");
    }

    #[test]
    fn foreign_store_is_refused_when_found_upward() {
        // The root owner can be an overflow UID in a user namespace.
        let owner = fs::symlink_metadata("/").expect("root metadata").uid();
        let me = rustix::process::getuid().as_raw();
        if owner == me {
            return;
        }
        let err = check_owned(Path::new("/")).expect_err("not ours");
        assert!(
            matches!(err, ProjectError::NotOwned { owner: got, me: who, .. } if got == owner && who == me),
            "{err}"
        );
    }
}
