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
use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::os::unix::io::{AsRawFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use teapot_core::dirs::{self, DirsError, Env};

use crate::blob::{BlobConfig, BlobStore};
use crate::budget::{Probes as _, SystemProbes};
use crate::config::Config;
use crate::config::budget::Budget;
use crate::lock::{EngineLock, HELD_RETRIES, HELD_RETRY_DELAY, LockError};
use crate::open::{self, OpenError};
use crate::schema::{self, Migrated, SchemaError, Space};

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

    /// bn-3n727: whether something holds the lock on the project directory
    /// itself. [`ProjectDir::acquire`] takes it with the engine lock, and it
    /// outlives the loss of the lock file or of all of `.teapot/`.
    ///
    /// It never waits. It tests by taking a shared lock for an instant, which
    /// `acquire` looks past (as for [`EngineLock::holder`]).
    ///
    /// A missing directory is not held. Nor is one on a file system without
    /// `flock`: an engine must take this very lock to run, so none can run
    /// there.
    ///
    /// # Errors
    ///
    /// [`LockError::Io`] when it cannot be told, as for a directory this user
    /// cannot read: an engine may have opened it before its mode changed.
    pub fn root_held(&self) -> Result<bool, LockError> {
        let probe = || {
            // `O_DIRECTORY`: a FIFO here must not make this wait.
            let root = directory_options().open(&self.root)?;
            match root.try_lock_shared() {
                Ok(()) => root.unlock().map(|()| false),
                Err(TryLockError::WouldBlock) => Ok(true),
                Err(TryLockError::Error(e)) => Err(e),
            }
        };
        match probe() {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(false)
            }
            held => held.map_err(|source| LockError::Io {
                path: self.root.clone(),
                source,
            }),
        }
    }

    /// Takes the project for a command that writes while no engine runs,
    /// `who` with this process's pid in its record ([`Holder::command`]).
    ///
    /// bn-292ew: the returned lock holds the project directory's lock too, as
    /// an engine's does, so no engine starts beside the command when its lock
    /// file is taken away. Nothing of the layout is made.
    ///
    /// # Errors
    ///
    /// [`LockError::Held`] when something holds either lock; otherwise as
    /// [`EngineLock::acquire`] and [`ProjectDir::root_held`].
    ///
    /// [`Holder::command`]: crate::lock::Holder::command
    pub fn lock_offline(&self, who: &str) -> Result<EngineLock, LockError> {
        self.refuse_held()?;
        let instance = format!("{who}-{}", std::process::id());
        let lock = EngineLock::acquire(&self.lock_path(), &instance)?;
        let held = || LockError::Held {
            path: self.lock_path(),
            holder: None,
        };
        let failed = |source| LockError::Io {
            path: self.root.clone(),
            source,
        };
        let root = directory_options().open(&self.root).map_err(failed)?;
        match lock_root(&root, || std::thread::sleep(HELD_RETRY_DELAY)) {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(held()),
            Err(TryLockError::Error(e)) => return Err(failed(e)),
        }
        // Another lock file may have come in its place before that.
        if !lock.matches_path(&self.lock_path())? {
            return Err(held());
        }
        Ok(lock.with_locked_root(Arc::new(root)))
    }

    /// [`ProjectDir::lock_offline`] of the directories that are open as `root`
    /// and `store`, whatever this project's path names by now: both locks, the
    /// lock file's and the project directory's, are taken through these
    /// handles, so they are the ones an engine in these very directories holds
    /// (review cr-1novcc, th-2zyfay). Errors name this project's path.
    ///
    /// # Errors
    ///
    /// As [`ProjectDir::lock_offline`].
    pub fn lock_offline_held(
        &self,
        root: BorrowedFd<'_>,
        store: BorrowedFd<'_>,
        who: &str,
    ) -> Result<EngineLock, LockError> {
        let by_handle = |fd: BorrowedFd<'_>| format!("/proc/self/fd/{}", fd.as_raw_fd()).into();
        let held = Self {
            root: by_handle(root),
            store: by_handle(store),
        };
        (held.lock_offline(who)).map_err(|e| e.named(self.lock_path()))
    }

    /// Refuses a project directory that something holds, before anything is
    /// made in it: a lock file made in a store that is being removed, or
    /// beside an engine that lost its own, would name the wrong holder.
    fn refuse_held(&self) -> Result<(), LockError> {
        for _ in 0..HELD_RETRIES {
            if !self.root_held()? {
                return Ok(());
            }
            std::thread::sleep(HELD_RETRY_DELAY);
        }
        if !self.root_held()? {
            return Ok(());
        }
        Err(LockError::Held {
            path: self.lock_path(),
            holder: EngineLock::holder(&self.lock_path()).ok().flatten(),
        })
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
        self.acquire_reporting(instance, &|_| {})
    }

    /// [`ProjectDir::acquire`], telling `progress` what an upgrade of the
    /// store is doing: each migration as it begins, and how far the rebuild
    /// of the body text index (version 24) has got.
    ///
    /// # Errors
    ///
    /// As [`ProjectDir::acquire`].
    pub fn acquire_reporting(
        &self,
        instance: &str,
        progress: &dyn Fn(schema::Progress),
    ) -> Result<Acquired, ProjectError> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.root)
            .map_err(|e| io_error(&self.root, e))?;
        if self.store.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            check_owned(&self.store)?;
        }
        // bn-2025i: also for an engine whose store was taken away: leave no
        // new store with only a lock file in it.
        self.refuse_held()?;
        make_private_dir(&self.store)?;
        let lock = EngineLock::acquire(&self.lock_path(), instance)?;
        let root_dir = open_directory_following(&self.root)?;
        let place = Place::of(&root_dir).map_err(|e| io_error(&self.root, e))?;
        let store_dir = open_directory(&self.store)?;
        if !lock.matches_path(&self.lock_path())?
            || !lock.matches_path(&fd_path(&store_dir).join("lock"))?
        {
            return Err(ProjectError::WrongLock {
                expected: self.lock_path(),
                actual: lock.path().to_owned(),
            });
        }
        let (lock, root_dir) = lock_namespace(lock, root_dir, &self.root)?;
        let anchored = Self {
            root: fd_path(&root_dir),
            store: fd_path(&store_dir),
        };
        let (id, created, migrated) = anchored.initialize_store(progress)?;
        Ok(Acquired {
            lock,
            id,
            created,
            migrated,
            root_dir,
            place,
            store_dir,
        })
    }

    /// Opens an existing project without mutating it and retains the exact
    /// root and store directory inodes that were inspected.
    ///
    /// This is the first half of destructive maintenance. Callers may inspect
    /// [`InspectedProject::anchored`] before passing the value to
    /// [`ProjectDir::acquire_inspected`].
    ///
    /// # Errors
    ///
    /// Returns the same ownership, layout, and read-only database errors as
    /// opening an existing project normally.
    pub fn inspect_existing(&self) -> Result<InspectedProject, ProjectError> {
        let root_dir = open_directory(&self.root)?;
        let place = Place::of(&root_dir).map_err(|e| io_error(&self.root, e))?;
        let root = fd_path(&root_dir);
        let store_dir = open_directory(&root.join(STORE_DIR))?;
        let anchored = Self {
            root,
            store: fd_path(&store_dir),
        };
        check_owned_file(&store_dir, &self.store)?;
        let conn = open::open_read(&anchored)?;
        let id = open::project_id(&conn)?;
        drop(conn);
        Ok(InspectedProject {
            id,
            root_dir,
            place,
            store_dir,
        })
    }

    /// Acquires the exact root and store handles returned by
    /// [`ProjectDir::inspect_existing`].
    ///
    /// The ordinary pathname is verified before any mutation. The engine lock,
    /// layout initialization, and migrations are then reached only through the
    /// retained directory descriptors, so a later pathname swap cannot mutate
    /// a replacement project.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectError::Changed`] if the live pathname no longer names
    /// the inspected root and store, plus the normal lock and initialization
    /// errors from [`ProjectDir::acquire`].
    pub fn acquire_inspected(
        &self,
        inspected: InspectedProject,
        instance: &str,
    ) -> Result<Acquired, ProjectError> {
        if !same_directory(&inspected.root_dir, &self.root)?
            || !same_directory(&inspected.store_dir, &self.store)?
        {
            return Err(ProjectError::Changed {
                path: self.root.clone(),
            });
        }
        let anchored = inspected.anchored();
        let lock = EngineLock::acquire_named(&anchored.lock_path(), &self.lock_path(), instance)?;
        if !lock.matches_path(&anchored.lock_path())? {
            return Err(ProjectError::WrongLock {
                expected: self.lock_path(),
                actual: lock.path().to_owned(),
            });
        }
        let (lock, root_dir) = lock_namespace(lock, inspected.root_dir, &self.root)?;
        let (id, created, migrated) = anchored.initialize_store(&|_| {})?;
        if id != inspected.id {
            return Err(ProjectError::Changed {
                path: self.db_path(),
            });
        }
        let acquired = Acquired {
            lock,
            id,
            created,
            migrated,
            root_dir,
            place: inspected.place,
            store_dir: inspected.store_dir,
        };
        self.validate_acquired(&acquired)?;
        Ok(acquired)
    }

    /// This project expressed through the directory handles in `acquired`.
    ///
    /// The returned `/proc/self/fd` paths keep later configuration and marker
    /// writes on the inodes that were locked, even if another process renames
    /// or replaces the ordinary project pathname. The current pathname must
    /// still name those same root, store, and lock inodes.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectError::WrongLock`] if any namespace component changed.
    pub fn anchored(&self, acquired: &Acquired) -> Result<Self, ProjectError> {
        self.validate_acquired(acquired)?;
        Ok(Self {
            root: fd_path(&acquired.root_dir),
            store: fd_path(&acquired.store_dir),
        })
    }

    /// Recreates this project's store while retaining its engine lock.
    ///
    /// The lock file itself is never unlinked: callers therefore retain
    /// exclusive ownership of the project from the last byte of the old
    /// store through the first byte of the new one. Files in the project root
    /// are not touched.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectError::WrongLock`] unless `acquired` belongs to this
    /// project, or the same layout, migration, and schema errors as
    /// [`ProjectDir::acquire`]. A failed reset may leave a partial store, but
    /// it never creates an unlocked interval during the reset.
    pub fn reinitialize(&self, acquired: Acquired) -> Result<Acquired, ProjectError> {
        self.reinitialize_with(acquired, || Ok(()))
    }

    fn reinitialize_with(
        &self,
        acquired: Acquired,
        before_delete: impl FnOnce() -> Result<(), ProjectError>,
    ) -> Result<Acquired, ProjectError> {
        let anchored_store = fd_path(&acquired.store_dir);
        self.validate_acquired(&acquired)?;
        before_delete()?;
        let entries = std::fs::read_dir(&anchored_store)
            .map_err(|e| io_error(&anchored_store, e))?
            .map(|entry| entry.map_err(|e| io_error(&anchored_store, e)))
            .collect::<Result<Vec<_>, _>>()?;
        // Refuse before deleting anything if the held lock was renamed. The
        // root-directory namespace lock also prevents a normal project
        // acquisition from using any replacement `lock` while this reset owns
        // the root.
        for entry in &entries {
            let path = entry.path();
            if acquired.lock.matches_path(&path)? && entry.file_name() != "lock" {
                return Err(ProjectError::Changed { path });
            }
        }
        self.validate_acquired(&acquired)?;
        let Acquired {
            lock,
            root_dir,
            place,
            store_dir,
            ..
        } = acquired;
        for entry in entries {
            if entry.file_name() == "lock" {
                continue;
            }
            let path = entry.path();
            if lock.matches_path(&path)? {
                return Err(ProjectError::Changed { path });
            }
            let kind = entry.file_type().map_err(|e| io_error(&path, e))?;
            if kind.is_dir() && !kind.is_symlink() {
                std::fs::remove_dir_all(&path).map_err(|e| io_error(&path, e))?;
            } else {
                std::fs::remove_file(&path).map_err(|e| io_error(&path, e))?;
            }
        }
        let anchored = Self {
            root: self.root.clone(),
            store: anchored_store,
        };
        let (id, created, migrated) = anchored.initialize_store(&|_| {})?;
        let reset = Acquired {
            lock,
            id,
            created,
            migrated,
            root_dir,
            place,
            store_dir,
        };
        self.validate_acquired(&reset)?;
        Ok(reset)
    }

    fn validate_acquired(&self, acquired: &Acquired) -> Result<(), ProjectError> {
        if acquired.lock.path() != self.lock_path()
            || !same_directory(&acquired.root_dir, &self.root)?
            || !same_directory(&acquired.store_dir, &self.store)?
            || !acquired.lock.matches_path(&self.lock_path())?
            || !acquired
                .lock
                .matches_path(&fd_path(&acquired.store_dir).join("lock"))?
        {
            return Err(ProjectError::WrongLock {
                expected: self.lock_path(),
                actual: acquired.lock.path().to_owned(),
            });
        }
        Ok(())
    }

    fn initialize_store(
        &self,
        progress: &dyn Fn(schema::Progress),
    ) -> Result<(ProjectId, bool, Migrated), ProjectError> {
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
        let migrated = self.migrate(&mut conn, progress)?;
        schema::check(&conn)?;
        let id = ensure_project_row(&conn)?;
        drop(conn);
        Ok((id, created, migrated))
    }

    /// Migrates under the held engine lock. A project older than a version
    /// that rebuilds from blobs (24, the body text index) gets the blob store
    /// and its disk budget: the budget from `config.toml` (refused with
    /// [`ProjectError::Config`] when the file does not load), the disk
    /// measured now. After such a rebuild the WAL, which held the whole new
    /// index, is checkpointed and truncated.
    fn migrate(
        &self,
        conn: &mut rusqlite::Connection,
        progress: &dyn Fn(schema::Progress),
    ) -> Result<Migrated, ProjectError> {
        const REBUILDS_FROM_BLOBS: u32 = 24;
        let found = schema::version(conn)?;
        if found == 0 {
            return Ok(schema::migrate(conn)?);
        }
        if found >= REBUILDS_FROM_BLOBS {
            let context = schema::Context {
                progress: Some(progress),
                ..schema::Context::default()
            };
            return Ok(schema::migrate_with(conn, &context)?);
        }
        let blobs = BlobStore::open(self, BlobConfig::default())
            .map_err(|e| io_error(&self.blobs_dir(), io::Error::other(e.to_string())))?;
        // The operator's budget or no migration: a `config.toml` that does
        // not load must never relax the guard to the defaults (review
        // cr-3jumwt). A missing file is the defaults, as everywhere.
        let budget = Config::load(&self.config_path())
            .map_err(|e| e.to_string())
            .and_then(|config| config.section::<Budget>().map_err(|e| e.to_string()))
            .and_then(|budget| budget.resolve().map_err(|e| e.to_string()))
            .map_err(|detail| ProjectError::Config {
                path: self.config_path(),
                detail,
            })?;
        let space = Space {
            store_bytes: SystemProbes
                .store_bytes(self)
                .map_err(|e| io_error(self.store(), e))?,
            free_bytes: SystemProbes
                .free_bytes(self)
                .map_err(|e| io_error(self.store(), e))?,
            max_store: budget.max_store,
            min_free: budget.min_free,
        };
        let context = schema::Context {
            blobs: Some(&blobs),
            space: Some(space),
            progress: Some(progress),
        };
        let migrated = schema::migrate_with(conn, &context)?;
        progress(schema::Progress::Checkpoint);
        if migrated.to >= REBUILDS_FROM_BLOBS
            && let Err(err) = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            })
        {
            tracing::warn!(error = %err, "checkpoint after the schema upgrade failed");
        }
        Ok(migrated)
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
    /// The project-root inode paired with `store_dir`.
    root_dir: Arc<File>,
    /// Where the project root was when it was opened.
    place: Place,
    /// The store inode held across destructive maintenance.
    store_dir: File,
}

/// The store an engine opened, to see whether it is still in place.
///
/// bn-2025i: `.teapot/` and `project.db` by device and inode, looked up
/// through the project directory's own handle, so a moved project is the same.
#[derive(Debug, Clone)]
pub struct StoreWatch {
    root: Arc<File>,
    store: Arc<File>,
    place: Place,
    /// Each entry's path under the root, and what it was when opened.
    opened: [(&'static str, FileId); 2],
}

type FileId = (rustix::fs::Dev, u64);

/// Where a project directory was when it was opened.
///
/// It is read right after the open, before the store is touched: a migration
/// takes long enough for the project to be moved meanwhile. After a move
/// between the open and this look it is the wrong place, so an engine's start
/// ends when it is not true any more ([`StoreWatch::still_in_place`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    /// The directory it was in.
    parent: FileId,
    /// The kernel's name of it.
    path: PathBuf,
}

impl Place {
    fn of(root: &File) -> io::Result<Self> {
        Ok(Self {
            parent: file_id(root, "..")?,
            path: std::fs::read_link(fd_path(root))?,
        })
    }
}

/// How a store was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLoss {
    /// What, under the project directory.
    pub entry: &'static str,
    /// Something else is in its place.
    pub replaced: bool,
}

impl std::fmt::Display for StoreLoss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let how = if self.replaced { "replaced" } else { "removed" };
        write!(f, "{} was {how} while it was in use", self.entry)
    }
}

impl StoreWatch {
    fn new(root: &Arc<File>, place: &Place, store: &File) -> io::Result<Self> {
        let id = |entry| file_id(root, entry).map(|id| (entry, id));
        Ok(Self {
            root: Arc::clone(root),
            store: Arc::new(store.try_clone()?),
            place: place.clone(),
            opened: [id(STORE_DIR)?, id(".teapot/project.db")?],
        })
    }

    /// The project through the handles this holds: the same project and store
    /// wherever they were moved, whatever is at their old path now. What an
    /// engine or a launcher writes or removes at its end goes through this.
    /// Its paths are good only while this, or a clone of it, lives.
    #[must_use]
    pub fn held(&self) -> ProjectDir {
        ProjectDir {
            root: fd_path(&self.root),
            store: fd_path(&self.store),
        }
    }

    /// Where the project directory was when it was opened, without links.
    #[must_use]
    pub fn opened_at(&self) -> &Path {
        &self.place.path
    }

    /// Whether `path`, whose parent has no links, is the place the project
    /// directory was opened at: the same name in the same directory, whatever
    /// is there now and whatever mount shows that directory.
    ///
    /// # Errors
    ///
    /// The parent of `path` cannot be examined.
    pub fn is_place(&self, path: &Path) -> io::Result<bool> {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Ok(false);
        };
        if self.place.path.file_name() != Some(name) {
            return Ok(false);
        }
        let dir = rustix::fs::stat(dir)?;
        Ok((dir.st_dev, dir.st_ino) == self.place.parent)
    }

    /// Whether the project directory is where it was when it was opened: under
    /// the same name for the kernel, in the same directory. It blocks as long
    /// as the file system does.
    ///
    /// # Errors
    ///
    /// When it cannot be told.
    pub fn still_in_place(&self) -> io::Result<bool> {
        Ok(Place::of(&self.root)? == self.place)
    }

    /// Whether `path` names the project directory this holds. It blocks as
    /// long as the file system does.
    ///
    /// # Errors
    ///
    /// When it cannot be told, as when nothing is there.
    pub fn is_at(&self, path: &Path) -> io::Result<bool> {
        use std::os::unix::fs::MetadataExt as _;
        let (named, held) = (std::fs::metadata(path)?, self.root.metadata()?);
        Ok((named.dev(), named.ino()) == (held.dev(), held.ino()))
    }

    /// Where the project directory is now, when `path` does not name it any
    /// more: something else is there, or nothing (bn-1922t). `None` while it
    /// does, and when nothing is there because the store is lost, which
    /// [`Self::look`] tells. The answer is the kernel's text and may name
    /// nothing (a deleted directory): [`Self::is_at`] tells. It blocks as
    /// long as the file system does.
    ///
    /// # Errors
    ///
    /// When it cannot be told; that is not a move.
    pub fn moved_from(&self, path: &Path) -> io::Result<Option<PathBuf>> {
        match self.is_at(path) {
            Ok(true) => return Ok(None),
            Ok(false) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                if self.look()?.is_some() {
                    return Ok(None);
                }
            }
            Err(e) => return Err(e),
        }
        std::fs::read_link(fd_path(&self.root)).map(Some)
    }

    /// Whether the store is lost. It blocks as long as the file system does.
    ///
    /// # Errors
    ///
    /// When it cannot be told; that is not a loss.
    pub fn look(&self) -> io::Result<Option<StoreLoss>> {
        for (entry, opened) in self.opened {
            let replaced = match file_id(&self.root, entry) {
                Ok(found) if found == opened => continue,
                Ok(_) => true,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    false
                }
                Err(e) => return Err(e),
            };
            return Ok(Some(StoreLoss { entry, replaced }));
        }
        Ok(None)
    }
}

fn file_id(root: &File, entry: &str) -> io::Result<FileId> {
    let stat = rustix::fs::statat(root, entry, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
    Ok((stat.st_dev, stat.st_ino))
}

impl Acquired {
    /// A watch on the store this opened.
    ///
    /// # Errors
    ///
    /// When it cannot be examined.
    pub fn store_watch(&self) -> Result<StoreWatch, ProjectError> {
        StoreWatch::new(&self.root_dir, &self.place, &self.store_dir)
            .map_err(|e| io_error(Path::new(STORE_DIR), e))
    }

    /// The metadata of the project directory this holds locked, whatever its
    /// path names by now.
    ///
    /// # Errors
    ///
    /// When it cannot be read.
    pub fn root_metadata(&self) -> io::Result<std::fs::Metadata> {
        self.root_dir.metadata()
    }
}

/// A non-mutating inspection of one exact existing project namespace.
#[derive(Debug)]
pub struct InspectedProject {
    /// The project ID read through `store_dir`.
    pub id: ProjectId,
    root_dir: File,
    place: Place,
    store_dir: File,
}

impl InspectedProject {
    /// The inspected project expressed through its retained directory handles.
    #[must_use]
    pub fn anchored(&self) -> ProjectDir {
        ProjectDir {
            root: fd_path(&self.root_dir),
            store: fd_path(&self.store_dir),
        }
    }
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
    /// A held engine lock belongs to another project.
    #[error(
        "engine lock {} does not belong to project lock {}",
        actual.display(),
        expected.display()
    )]
    WrongLock {
        /// The lock path required by this project.
        expected: PathBuf,
        /// The lock path supplied by the caller.
        actual: PathBuf,
    },
    /// A pathname stopped naming the project inode that was inspected.
    #[error("{} changed while the project was being acquired", path.display())]
    Changed {
        /// The path whose identity changed.
        path: PathBuf,
    },
    /// The random generator failed.
    #[error("cannot generate a project ID: {0}")]
    Random(String),
    /// `config.toml` does not load, and a schema upgrade needs its disk
    /// budget. Nothing was changed.
    #[error(
        "{}: {detail}; the project database needs a schema upgrade checked against this file's [budget], so nothing was changed. Fix the file, then start again",
        path.display()
    )]
    Config {
        /// The file.
        path: PathBuf,
        /// Why it does not load.
        detail: String,
    },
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

fn lock_namespace(
    lock: EngineLock,
    root: File,
    path: &Path,
) -> Result<(EngineLock, Arc<File>), ProjectError> {
    match lock_root(&root, || std::thread::sleep(HELD_RETRY_DELAY)) {
        Ok(()) => {
            let root = Arc::new(root);
            Ok((lock.with_locked_root(Arc::clone(&root)), root))
        }
        Err(TryLockError::WouldBlock) => Err(ProjectError::Lock(LockError::Held {
            path: lock.path().to_owned(),
            holder: None,
        })),
        Err(TryLockError::Error(error)) => Err(io_error(path, error)),
    }
}

/// Takes the lock on the project directory. bn-3n727: a held one is looked
/// at again, as [`EngineLock::acquire`] does, with `pause` between looks: a
/// probe ([`ProjectDir::root_held`]) holds it for an instant.
fn lock_root(root: &File, mut pause: impl FnMut()) -> Result<(), TryLockError> {
    for _ in 0..HELD_RETRIES {
        match root.try_lock() {
            Err(TryLockError::WouldBlock) => pause(),
            done => return done,
        }
    }
    root.try_lock()
}

fn open_directory(path: &Path) -> Result<File, ProjectError> {
    let flags = (rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC)
        .bits()
        .cast_signed();
    OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|e| io_error(path, e))
}

fn open_directory_following(path: &Path) -> Result<File, ProjectError> {
    directory_options()
        .open(path)
        .map_err(|e| io_error(path, e))
}

/// Opens a directory only, following a link to it.
fn directory_options() -> OpenOptions {
    let flags = (rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC)
        .bits()
        .cast_signed();
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(flags);
    options
}

/// `dir` by its handle: good while `dir` is open.
#[must_use]
pub fn fd_path(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn same_directory(dir: &File, path: &Path) -> Result<bool, ProjectError> {
    let named = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_error(path, e)),
    };
    if !named.file_type().is_dir() || named.file_type().is_symlink() {
        return Ok(false);
    }
    let held = dir.metadata().map_err(|e| io_error(path, e))?;
    Ok((named.dev(), named.ino()) == (held.dev(), held.ino()))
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

fn check_owned_file(file: &File, path: &Path) -> Result<(), ProjectError> {
    let meta = file.metadata().map_err(|e| io_error(path, e))?;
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

    /// bn-1922t: a path that names the held directory, through a link too, is
    /// no move; nor is one that cannot be examined, or a deleted project.
    #[test]
    fn a_moved_project_is_told_from_one_that_cannot_be_examined() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path().canonicalize().expect("path");
        let parent = base.join("parent");
        let (root, link, moved) = (parent.join("p"), base.join("link"), base.join("moved"));
        fs::create_dir_all(&root).expect("dir");
        std::os::unix::fs::symlink(&root, &link).expect("link");
        let held = ProjectDir::new(&root).acquire("engine").expect("acquire");
        let watch = held.store_watch().expect("watch");
        let from = |path: &Path| watch.moved_from(path);
        assert_eq!(from(&root).expect("in place"), None);
        assert_eq!(from(&link).expect("by a link"), None);

        let mode = |mode| fs::set_permissions(&parent, fs::Permissions::from_mode(mode));
        mode(0o000).expect("chmod");
        let hidden = from(&root);
        mode(0o700).expect("chmod");
        hidden.expect_err("it cannot be told");

        fs::rename(&root, &moved).expect("move");
        assert_eq!(from(&root).expect("nothing there"), Some(moved.clone()));
        fs::create_dir(&root).expect("another");
        assert_eq!(from(&root).expect("another there"), Some(moved.clone()));
        fs::remove_dir(&root).expect("remove");
        fs::remove_dir_all(&moved).expect("remove");
        assert_eq!(from(&root).expect("deleted"), None);
        // With another at the old path the kernel's text names nothing.
        fs::create_dir(&root).expect("another");
        let gone = from(&root).expect("another there").expect("a text");
        watch.is_at(&gone).expect_err("it is deleted");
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

    /// bn-292ew: an engine that lost its lock file still keeps an offline
    /// writer out, and the writer leaves nothing locked.
    #[test]
    fn an_offline_writer_is_kept_out_by_an_engine_without_its_lock_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path().join("p"));
        let engine = dir.acquire("engine").expect("acquire");
        std::fs::remove_file(dir.lock_path()).expect("the lock file");
        for _ in 0..2 {
            let refused = dir.lock_offline("test").expect_err("an engine runs");
            assert!(
                matches!(refused, LockError::Held { holder: None, .. }),
                "{refused}"
            );
        }
        drop(engine);
        let lock = dir.lock_offline("test").expect("free");
        assert_eq!(
            lock.holder_info().instance,
            format!("test-{}", std::process::id())
        );
        assert!(dir.acquire("engine").is_err(), "none starts meanwhile");
    }

    /// bn-292ew (review cr-3ru8im, th-1kbpn6): an offline writer keeps the
    /// project for as long as it works, whatever becomes of its lock file, and
    /// nothing is made in the store it may be removing.
    #[test]
    fn an_offline_writer_keeps_the_project_without_its_lock_file() {
        for replaced in [false, true] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let dir = ProjectDir::new(tmp.path().join("p"));
            drop(dir.acquire("engine").expect("a project"));
            let writer = dir.lock_offline("import").expect("free");
            fs::remove_file(dir.lock_path()).expect("unlink");
            if replaced {
                fs::write(dir.lock_path(), "").expect("another lock file");
            }
            let engine = dir.acquire("engine").expect_err("an engine beside it");
            assert!(
                matches!(engine, ProjectError::Lock(LockError::Held { .. })),
                "{engine}"
            );
            let other = dir.lock_offline("flows").expect_err("a second writer");
            assert!(matches!(other, LockError::Held { .. }), "{other}");
            assert!(dir.root_held().expect("held"));
            assert_eq!(dir.lock_path().exists(), replaced, "a lock file was made");
            drop(writer);
            assert!(!dir.root_held().expect("free"));
            dir.acquire("engine").expect("after the writer");
        }
    }

    /// bn-292ew: who holds the project is said as what it is.
    #[test]
    fn a_held_project_names_a_command_or_an_engine() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path().join("p"));
        let engine = dir.acquire("3f9c-1").expect("a project");
        let said = |dir: &ProjectDir| dir.lock_offline("flows").expect_err("held").to_string();
        assert!(said(&dir).contains("teapot engine is running"));
        drop(engine);
        let writer = dir.lock_offline("api-import").expect("free");
        let words = said(&dir);
        let pid = std::process::id();
        assert!(
            words.contains(&format!("command (api-import, pid {pid})")),
            "{words}"
        );
        assert!(words.contains("no engine runs"), "{words}");
        let start = dir.acquire("engine").expect_err("held").to_string();
        assert_eq!(start, words);
        drop(writer);
    }

    /// bn-292ew: two that only look do not take each other for a holder.
    #[test]
    fn probes_of_the_root_lock_do_not_see_each_other() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let probe = File::open(tmp.path()).expect("probe");
        probe.lock_shared().expect("a probe's lock");
        assert!(!ProjectDir::new(tmp.path()).root_held().expect("free"));
    }

    /// bn-3n727: a probe that holds the directory lock as an engine starts
    /// does not fail the start; a lock that stays is reported.
    #[test]
    fn a_probe_of_the_root_lock_does_not_fail_a_start() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = File::open(tmp.path()).expect("root");
        let probe = File::open(tmp.path()).expect("probe");
        probe.lock_shared().expect("the probe's lock");
        let mut looks = 0;
        lock_root(&root, || {
            looks += 1;
            if looks == 3 {
                probe.unlock().expect("the probe ends");
            }
        })
        .expect("the start takes the lock");
        assert_eq!(looks, 3);

        let other = File::open(tmp.path()).expect("other");
        let mut looks = 0;
        let held = lock_root(&other, || looks += 1);
        assert!(matches!(held, Err(TryLockError::WouldBlock)), "{held:?}");
        assert_eq!(looks, HELD_RETRIES);
    }

    /// bn-3n727: the lock on the directory says that a project is held, with
    /// and without its lock file.
    #[test]
    fn the_root_lock_outlives_the_lock_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        assert!(!dir.root_held().expect("free"));
        let held = dir.acquire("one").expect("acquire");
        assert!(dir.root_held().expect("held"));
        fs::remove_dir_all(dir.store()).expect("remove .teapot");
        assert!(dir.root_held().expect("still held"));
        drop(held);
        assert!(!dir.root_held().expect("free again"));
        assert!(
            !ProjectDir::new(tmp.path().join("no"))
                .root_held()
                .expect("missing")
        );
    }

    /// bn-3n727 (review cr-12iult): a directory that cannot be looked at is
    /// not reported as free, and one that is no directory is not waited on.
    #[test]
    fn a_root_that_cannot_be_probed_is_an_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        fs::create_dir(&root).expect("root");
        let dir = ProjectDir::new(&root);
        let mode = |mode| fs::set_permissions(&root, fs::Permissions::from_mode(mode));
        mode(0o300).expect("chmod");
        let unreadable = dir.root_held();
        mode(0o700).expect("chmod");
        assert!(
            matches!(&unreadable, Err(LockError::Io { source, .. })
                if source.kind() == io::ErrorKind::PermissionDenied),
            "{unreadable:?}"
        );
        assert!(!dir.root_held().expect("free"));
        let file = tmp.path().join("file");
        fs::write(&file, "").expect("file");
        assert!(ProjectDir::new(file).root_held().is_err());
    }

    /// bn-2025i: gone and replaced are told apart from what cannot be told,
    /// and a moved project is still the same store.
    #[test]
    fn the_store_watch_knows_what_was_opened() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        let dir = ProjectDir::new(&root);
        let watch = dir
            .acquire("one")
            .expect("acquire")
            .store_watch()
            .expect("watch");
        assert_eq!(watch.look().expect("look"), None);
        let moved = tmp.path().join("moved");
        fs::rename(&root, &moved).expect("move");
        assert_eq!(watch.look().expect("look"), None);
        fs::set_permissions(&moved, fs::Permissions::from_mode(0o600)).expect("chmod");
        let untold = watch.look();
        fs::set_permissions(&moved, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert!(untold.is_err(), "{untold:?}");

        let said = || watch.look().expect("look").map(|loss| loss.to_string());
        let db = moved.join(".teapot/project.db");
        fs::rename(&db, tmp.path().join("db")).expect("take");
        assert_eq!(
            said().as_deref(),
            Some(".teapot/project.db was removed while it was in use")
        );
        fs::write(&db, "").expect("another");
        assert_eq!(
            said().as_deref(),
            Some(".teapot/project.db was replaced while it was in use")
        );
        fs::rename(moved.join(".teapot"), tmp.path().join("store")).expect("take");
        assert_eq!(
            said().as_deref(),
            Some(".teapot was removed while it was in use")
        );
    }

    /// bn-2025i: a start refused by an engine whose store was taken away
    /// leaves no new store behind.
    #[test]
    fn a_refused_start_makes_no_store() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path().join("p"));
        let _held = dir.acquire("one").expect("acquire");
        fs::rename(dir.store(), tmp.path().join("moved")).expect("take");
        assert!(matches!(
            dir.acquire("two"),
            Err(ProjectError::Lock(LockError::Held { holder: None, .. }))
        ));
        assert!(!dir.store().exists());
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
    fn dropping_the_engines_lock_releases_the_project_with_its_root_still_open() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("engine").expect("initial acquisition");
        // The engine moves just the lock into its control state. The
        // acquired root handle can still be open when control is dropped.
        let engine_lock = acquired.lock;
        let namespace_probe = open_directory(dir.root()).expect("open root");
        assert!(matches!(
            namespace_probe.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        drop(engine_lock);
        assert_eq!(
            EngineLock::holder(&dir.lock_path()).expect("check engine"),
            None
        );
        let next = dir
            .acquire("writer")
            .expect("project is available after the engine releases its lock");
        assert_eq!(next.id, acquired.id);
        assert!(same_directory(&acquired.root_dir, dir.root()).expect("original root still open"));
    }

    #[test]
    fn reinitialize_replaces_the_store_without_releasing_its_lock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("reset-owner").expect("first");
        let old_id = acquired.id;
        fs::write(dir.store().join("old"), b"old").expect("old store file");
        fs::write(dir.root().join("notes.txt"), b"keep").expect("root file");

        let reset = dir.reinitialize(acquired).expect("reinitialize");

        assert_ne!(reset.id, old_id);
        assert!(!dir.store().join("old").exists());
        assert_eq!(
            fs::read(dir.root().join("notes.txt")).expect("root file"),
            b"keep"
        );
        dir.acquire("contender")
            .expect_err("reset owner retains the engine lock");
        drop(reset);
        dir.acquire("after-reset").expect("released after reset");
    }

    #[test]
    fn reinitialize_refuses_another_projects_lock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let one = ProjectDir::new(tmp.path().join("one"));
        let two = ProjectDir::new(tmp.path().join("two"));
        let acquired = one.acquire("one").expect("first project");

        let error = two
            .reinitialize(acquired)
            .expect_err("foreign lock refused");

        assert!(matches!(error, ProjectError::WrongLock { .. }), "{error}");
        assert!(!two.exists());
    }

    #[test]
    fn reinitialize_refuses_a_replaced_project_root_without_touching_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("project");
        let moved = tmp.path().join("original");
        let dir = ProjectDir::new(&root);
        let acquired = dir.acquire("reset-owner").expect("acquire");
        fs::rename(&root, &moved).expect("move original root");
        fs::create_dir_all(dir.store()).expect("replacement store");
        fs::write(dir.store().join("replacement"), b"keep").expect("replacement data");

        let error = dir
            .reinitialize(acquired)
            .expect_err("replaced root refused");

        assert!(matches!(error, ProjectError::WrongLock { .. }), "{error}");
        assert_eq!(
            fs::read(dir.store().join("replacement")).expect("replacement retained"),
            b"keep"
        );
        assert!(ProjectDir::new(&moved).exists(), "original store retained");
    }

    #[test]
    fn reinitialize_refuses_a_replaced_store_without_touching_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("reset-owner").expect("acquire");
        let moved = dir.root().join(".teapot-original");
        fs::rename(dir.store(), &moved).expect("move original store");
        fs::create_dir(dir.store()).expect("replacement store");
        fs::write(dir.store().join("replacement"), b"keep").expect("replacement data");

        let error = dir
            .reinitialize(acquired)
            .expect_err("replaced store refused");

        assert!(matches!(error, ProjectError::WrongLock { .. }), "{error}");
        assert_eq!(
            fs::read(dir.store().join("replacement")).expect("replacement retained"),
            b"keep"
        );
        assert!(moved.join("project.db").exists(), "original store retained");
    }

    #[test]
    fn reinitialize_refuses_a_replaced_lock_inode_without_touching_store() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("reset-owner").expect("acquire");
        fs::write(dir.store().join("keep"), b"store data").expect("store data");
        fs::rename(dir.lock_path(), dir.store().join("lock-original")).expect("move lock");
        fs::write(dir.lock_path(), b"replacement").expect("replacement lock");

        let error = dir
            .reinitialize(acquired)
            .expect_err("replaced lock refused");

        assert!(matches!(error, ProjectError::WrongLock { .. }), "{error}");
        assert_eq!(
            fs::read(dir.store().join("keep")).expect("store retained"),
            b"store data"
        );
        assert_eq!(
            fs::read(dir.lock_path()).expect("replacement lock retained"),
            b"replacement"
        );
    }

    #[test]
    fn reinitialize_refuses_a_mid_delete_lock_rename_and_excludes_a_contender() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("reset-owner").expect("acquire");
        fs::write(dir.store().join("keep"), b"store data").expect("store data");
        let renamed = dir.store().join("lock-old");

        let error = dir
            .reinitialize_with(acquired, || {
                fs::rename(dir.lock_path(), &renamed)
                    .map_err(|e| io_error(dir.lock_path().as_path(), e))?;
                fs::write(dir.lock_path(), b"replacement")
                    .map_err(|e| io_error(dir.lock_path().as_path(), e))?;
                let contender = dir
                    .acquire("contender")
                    .expect_err("root namespace reservation excludes contender");
                assert!(
                    matches!(contender, ProjectError::Lock(LockError::Held { .. })),
                    "{contender}"
                );
                Ok(())
            })
            .expect_err("renamed held lock refused");

        assert!(matches!(error, ProjectError::Changed { .. }), "{error}");
        assert!(renamed.is_file(), "held lock inode was not unlinked");
        assert_eq!(
            fs::read(dir.store().join("keep")).expect("store retained"),
            b"store data"
        );
        dir.acquire("after-reset-error")
            .expect("namespace reservation released with failed reset");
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
        // `/` must be another user's: not so as root, or in a user namespace
        // where the test user owns it (the facility's probe).
        if !teapot_test_support::facility::has(teapot_test_support::facility::Facility::NotRoot) {
            return;
        }
        // skip-guard: test data, after the facility check: the error names both owners
        let owner = fs::symlink_metadata("/").expect("root metadata").uid();
        // skip-guard: test data, after the facility check: the error names both owners
        let me = rustix::process::getuid().as_raw();
        let err = check_owned(Path::new("/")).expect_err("not ours");
        assert!(
            matches!(err, ProjectError::NotOwned { owner: got, me: who, .. } if got == owner && who == me),
            "{err}"
        );
    }
}
