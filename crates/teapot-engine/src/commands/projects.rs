//! `projects` handlers, and the audit sink for commands that run in the CLI
//! process with no engine.
//!
//! Owner: bn-lxs.
//!
//! The work is in plain functions over a [`ProjectDir`], so the engine's own
//! handlers (when the engine context exists, bn-1kw) call the same code:
//!
//! - `backup`: with an engine running the ENGINE performs it, holding its
//!   shared [`GcGate`] ([`backup_project`] with `Some(gate)`), so blob garbage
//!   collection cannot remove a file the snapshot refers to. Offline it is
//!   `backup_offline`, which holds the engine lock instead. // bn-1kw: the
//!   `Handler<Engine>` impl calls [`backup_project`] with the engine's gate.
//! - `verify` reads read-only and takes no lock, so it is the same everywhere.
//! - `init`, `remove` take the engine lock themselves and fail when an engine
//!   holds it (the CLI would have sent them to the engine).
//!
//! # Audit
//!
//! The registry's [`AuditLog`] needs a sink. [`ProjectAudit`] is the sink for
//! the offline registry: for each audited command it takes the engine lock for
//! the length of one INSERT, writes the `events` row (`teapot_store::audit`)
//! and releases it. It does not hold the lock for the whole command, because
//! `backup` and `remove` take the lock themselves and the lock is not
//! re-entrant. The engine registry's sink (a row through the writer thread) is
//! bn-1kw's. Not recorded: a command that leaves no project to write to
//! (`projects remove` deletes the log with the project; a failed `init`).

use std::fs;
use std::future::{Future, ready};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use teapot_api::registry::{ArgClass, CommandLine};
use teapot_api::socket::discovery::DiscoveryConfig;

use teapot_api::commands::projects::{
    ProjectBackup, ProjectEntry, ProjectInfo, ProjectInit, ProjectRemoved, ProjectsBackup,
    ProjectsBackupArgs, ProjectsInit, ProjectsInitArgs, ProjectsList, ProjectsRemove,
    ProjectsRemoveArgs, ProjectsShow, ProjectsVerify, ProjectsVerifyArgs, VerifyProblem,
    VerifyResult,
};
use teapot_api::registry::{
    AuditError, AuditRecord, AuditSink, CommandError, Handler, NoArgs, Reply,
};
use teapot_core::dirs::{self, Env};
use teapot_store::audit::{self, Event};
use teapot_store::backup::{self, BackupError, GcGate};
use teapot_store::budget::CaptureHandle;
use teapot_store::lock::{EngineLock, LockError};
use teapot_store::open::{self, OpenError};
use teapot_store::project::{Found, Located, ProjectDir, ProjectError, STORE_DIR};
use teapot_store::record::{AuditEvent, Record};
use teapot_store::schema;
use teapot_store::verify::{self, VerifyError, VerifyOptions};

use super::Offline;
use crate::browser::profile::HeldDir;
use crate::engine::EngineCtx;

/// The most projects `projects list` reads: a user's data directory is not
/// expected to hold more, and a hostile one must not make the command run on.
const LIST_MAX: usize = 256;

/// What the `projects` and `config` handlers need from the context they run
/// in: the CLI's own process ([`Offline`]) or a running engine
/// ([`EngineCtx`]).
pub trait ProjectCtx: Sync {
    /// The project directory `--project` named, or for an engine the project
    /// it runs. `None`: look it up from the working directory.
    fn explicit(&self) -> Option<&Path>;

    /// The engine's shared gate with blob collection, when an engine runs the
    /// command; `None` when the process holds the engine lock itself.
    fn gate(&self) -> Option<&GcGate> {
        None
    }

    /// Whether a relative path argument means something. An engine's working
    /// directory is not the caller's.
    fn relative_paths_ok(&self) -> bool {
        true
    }

    /// Whether the command runs inside a running engine, which reads
    /// `config.toml` only at start-up.
    fn engine_running(&self) -> bool {
        false
    }

    /// The listener mode a running engine runs in (bn-f05w8: `--mode` may
    /// differ from `config.toml`), or `None` without an engine.
    fn running_mode(&self) -> Option<&teapot_core::mode::Mode> {
        None
    }

    /// The scope a running engine enforces (bn-3hf), or `None` for a process
    /// that holds no engine: `config.toml`'s `[[scope]]` is then the scope.
    fn scope_in_force(&self) -> Option<std::sync::Arc<teapot_core::scope::Scope>> {
        None
    }

    /// The running engine's pass-through decisions (bn-zir9: `flows list`
    /// advises hosts switched to pass-through), or `None` without an engine.
    fn passthrough(&self) -> Option<&crate::passthrough::Passthrough> {
        None
    }
}

impl ProjectCtx for Offline {
    fn explicit(&self) -> Option<&Path> {
        self.project.as_deref()
    }
}

impl ProjectCtx for EngineCtx {
    fn explicit(&self) -> Option<&Path> {
        Some(self.project.root())
    }

    fn gate(&self) -> Option<&GcGate> {
        Some(&self.gc_gate)
    }

    fn relative_paths_ok(&self) -> bool {
        false
    }

    fn engine_running(&self) -> bool {
        true
    }

    fn running_mode(&self) -> Option<&teapot_core::mode::Mode> {
        Some(&self.mode)
    }

    fn scope_in_force(&self) -> Option<std::sync::Arc<teapot_core::scope::Scope>> {
        Some(self.scope.current())
    }

    fn passthrough(&self) -> Option<&crate::passthrough::Passthrough> {
        Some(self.interception.passthrough())
    }
}

/// A path argument, checked: an engine takes absolute paths only.
fn path_arg(ctx: &impl ProjectCtx, arg: &str) -> Result<PathBuf, CommandError> {
    let path = Path::new(arg);
    if !ctx.relative_paths_ok() && !path.is_absolute() {
        return Err(CommandError::usage(
            "absolute-path-needed",
            format!("`{arg}` is relative, and the engine runs in another directory"),
        )
        .with_fix(CommandLine::with_classed(
            "teapot {} <absolute path>",
            &[(ArgClass::Filter, &"projects backup")],
        )));
    }
    Ok(cwd()?.join(path))
}

// ---- Locating -----------------------------------------------------------------

/// The process environment as the directory lookup wants it.
fn process_env() -> Env {
    std::env::vars_os().collect()
}

fn cwd() -> Result<PathBuf, CommandError> {
    std::env::current_dir().map_err(|e| {
        CommandError::system(
            "no-working-directory",
            format!("cannot read the working directory: {e}"),
        )
        .with_fix("teapot projects show --project <dir>")
    })
}

/// The project a command in this context uses: `--project`, the nearest
/// `.teapot/`, or the default scratch project.
///
/// # Errors
///
/// Exit 4 for a `.teapot/` owned by someone else, exit 2 when the working
/// directory or the user data directory cannot be found.
pub(crate) fn located(ctx: &impl ProjectCtx) -> Result<Located, CommandError> {
    teapot_store::project::locate(ctx.explicit(), &cwd()?, &process_env()).map_err(project_error)
}

/// bn-339l: whether the project in use is the default one in the user's
/// data directory, which a person's working directory does not lead to, for
/// a one-clause explanation. bn-20av: the `--project` a printed command
/// then needs is added by the CLI, for every command it prints
/// (`crates/teapot/src/printed.rs`), not here.
pub(crate) fn default_in_use(ctx: &impl ProjectCtx) -> bool {
    let Ok(found) = located(ctx) else {
        return false;
    };
    let default = dirs::default_project_dir(&process_env()).ok();
    found.found == Found::Default || default.is_some_and(|d| d.as_path() == found.dir.root())
}

/// A [`ProjectError`] as a command error.
pub(crate) fn project_error(error: ProjectError) -> CommandError {
    match error {
        ProjectError::NotOwned { .. } => {
            CommandError::refused("project-not-owned", error.to_string())
                .with_fix("teapot projects init --project <your own directory>")
        }
        ProjectError::Lock(lock) => lock_error(&lock),
        other => CommandError::system("project-error", other.to_string()),
    }
}

/// The error of a command that could not take the project.
pub(super) fn lock_error(error: &LockError) -> CommandError {
    match error {
        LockError::Held {
            holder: Some(holder),
            ..
        } if holder.command().is_some() => CommandError::system(PROJECT_BUSY, error.to_string()),
        LockError::Held { .. } => {
            CommandError::system("engine-running", error.to_string()).with_fix("teapot proxy stop")
        }
        other => CommandError::system("engine-lock", other.to_string()),
    }
}

/// bn-292ew: a teapot command writes to the project, and no engine runs.
pub const PROJECT_BUSY: &str = "project-busy";

fn no_project(dir: &ProjectDir) -> CommandError {
    CommandError::usage(
        "no-project",
        format!("there is no teapot project at {}", dir.root().display()),
    )
    .with_fix(CommandLine::with_classed(
        "teapot projects init {}",
        &[(ArgClass::Filter, &dir.root().display())],
    ))
}

/// The project that must already exist.
pub(crate) fn existing(ctx: &impl ProjectCtx) -> Result<ProjectDir, CommandError> {
    let found = located(ctx)?;
    if found.dir.exists() {
        Ok(found.dir)
    } else {
        Err(no_project(&found.dir))
    }
}

fn open_error(error: &OpenError, dir: &ProjectDir) -> CommandError {
    match error {
        OpenError::NotFound { .. } => no_project(dir),
        other => CommandError::system("project-unreadable", other.to_string())
            .with_fix("teapot projects verify"),
    }
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

// ---- init ---------------------------------------------------------------------

fn init(
    ctx: &impl ProjectCtx,
    args: &ProjectsInitArgs,
) -> Result<Reply<ProjectInit>, CommandError> {
    if let Some(dir) = &args.dir {
        path_arg(ctx, dir)?;
    }
    let root = init_target(ctx.explicit(), args.dir.as_deref(), &cwd()?);
    let dir = ProjectDir::new(root);
    let existed = dir.exists();
    let store = text(dir.store());
    if args.dry_run {
        let (id, schema_version) = if existed {
            read_id_and_version(&dir).unwrap_or((None, None))
        } else {
            (None, None)
        };
        return Ok(Reply::new(ProjectInit {
            id,
            path: text(dir.root()),
            store,
            created: !existed,
            schema_version,
            dry_run: true,
        })
        .next("teapot projects init"));
    }
    let acquired = dir
        .acquire(&format!("init-{}", std::process::id()))
        .map_err(project_error)?;
    let root = text(dir.root());
    let mut reply = Reply::new(ProjectInit {
        id: Some(acquired.id.to_string()),
        path: root.clone(),
        store,
        created: acquired.created,
        schema_version: Some(acquired.migrated.to),
        dry_run: false,
    });
    if !acquired.created {
        reply = reply.advise(teapot_api::registry::Advice::new(
            teapot_api::registry::AdviceLevel::Info,
            "already-initialised",
            format!("a project already exists at {root}; nothing was changed"),
        ));
    }
    if (args.dir.is_some() || ctx.explicit().is_some())
        && let Err(error) = remember_project(&dir, &acquired.id.to_string())
    {
        reply = reply.advise(teapot_api::registry::Advice::new(
            teapot_api::registry::AdviceLevel::Warn,
            "project-index-unavailable",
            format!(
                "The project is ready. It could not be registered for projects list ({error})."
            ),
        ));
    }
    Ok(reply.next(CommandLine::with_classed(
        "teapot projects show --project {}",
        &[(ArgClass::Filter, &root)],
    )))
}

/// Where `init` creates the project: the argument, else `--project`, else
/// the working directory. Relative paths are taken from the working directory.
fn init_target(explicit: Option<&Path>, dir: Option<&str>, cwd: &Path) -> PathBuf {
    let chosen = dir.map(Path::new).or(explicit);
    let path = chosen.map_or_else(|| cwd.to_owned(), |p| cwd.join(p));
    // `--project` may name the `.teapot/` directory itself (store lookup rule).
    if path.file_name().is_some_and(|n| n == STORE_DIR) {
        path.parent().map_or_else(|| path.clone(), Path::to_owned)
    } else {
        path
    }
}

fn read_id_and_version(dir: &ProjectDir) -> Result<(Option<String>, Option<u32>), CommandError> {
    let conn = open::open_read(dir).map_err(|e| open_error(&e, dir))?;
    let id = open::project_id(&conn)
        .map_err(|e| open_error(&e, dir))?
        .to_string();
    let version = schema::version(&conn).ok();
    Ok((Some(id), version))
}

// ---- list ---------------------------------------------------------------------

fn entry(dir: &ProjectDir, current: bool) -> ProjectEntry {
    let (id, problem) = match read_id_and_version(dir) {
        Ok((id, _)) => (id, None),
        Err(e) => (None, Some(e.message().to_owned())),
    };
    ProjectEntry {
        id,
        path: text(dir.root()),
        current,
        problem,
    }
}

/// What holds `dir`, when something does and no engine of it answers.
fn unreached(dir: &ProjectDir) -> Option<String> {
    let config = DiscoveryConfig {
        start_grace: std::time::Duration::ZERO,
        ..DiscoveryConfig::default()
    };
    let why = match super::proxy::project_holder(dir, &process_env(), &config, None) {
        Ok(None) => return None,
        Ok(Some(holder)) => match super::proxy::busy_with(dir, &holder) {
            Some(why) => why,
            None => {
                return Some(format!(
                    "an engine (pid {}, instance {}) holds this project, but it does not answer",
                    holder.pid, holder.instance
                ));
            }
        },
        Err(why) => why,
    };
    Some(why.message().to_owned())
}

fn list(ctx: &impl ProjectCtx) -> Result<Reply<Vec<ProjectEntry>>, CommandError> {
    let current = located(ctx)?.dir;
    let current_path =
        fs::canonicalize(current.root()).unwrap_or_else(|_| current.root().to_owned());
    let mut entries = Vec::new();
    // A held directory is a project whose store went away under its engine.
    if current.exists() || current.root_held().unwrap_or(false) {
        let mut entry = entry(&current, true);
        if !ctx.engine_running() {
            entry.problem = unreached(&current).or(entry.problem);
        }
        entries.push(entry);
    }
    if let Ok(data) = dirs::data_dir(&process_env()) {
        let projects = project_children(&data.join("projects"));
        let demos = project_children(&data).filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix("demo-"))
                .is_some_and(|suffix| suffix.parse::<u64>().is_ok())
                && super::demo::is_demo(&ProjectDir::new(path.clone()))
        });
        let mut names: Vec<_> = projects
            .chain(demos)
            .chain(remembered_projects(&data))
            .collect();
        names.sort_unstable();
        let mut seen = std::collections::HashSet::from([current_path]);
        for path in names.into_iter().take(LIST_MAX) {
            let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.insert(canonical) {
                entries.push(entry(&ProjectDir::new(path), false));
            }
        }
    }
    let empty = entries.is_empty();
    let reply = Reply::new(entries);
    Ok(if empty {
        reply.next("teapot projects init")
    } else {
        reply.next("teapot projects show")
    })
}

fn remember_project(project: &ProjectDir, id: &str) -> std::io::Result<()> {
    let Ok(data) = dirs::data_dir(&process_env()) else {
        return Ok(());
    };
    let root = fs::canonicalize(project.root())?;
    if root.starts_with(data.join("projects")) {
        return Ok(());
    }
    let index = data.join("known-projects");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&index)?;
    let mut record = tempfile::NamedTempFile::new_in(&index)?;
    serde_json::to_writer(&mut record, &root)?;
    record.persist(index.join(format!("{id}.json")))?;
    Ok(())
}

fn remembered_projects(data: &Path) -> impl Iterator<Item = PathBuf> + use<> {
    fs::read_dir(data.join("known-projects"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .take(LIST_MAX)
        .filter_map(|file| {
            let entry = file.path();
            let id = entry.file_stem()?.to_str()?;
            let metadata = entry.symlink_metadata().ok()?;
            if !metadata.is_file() || metadata.len() > 16_384 {
                return None;
            }
            let path: PathBuf = serde_json::from_slice(&fs::read(&entry).ok()?).ok()?;
            if !path.is_absolute() {
                return None;
            }
            let project = ProjectDir::new(path.clone());
            let (found, _) = read_id_and_version(&project).ok()?;
            (found.as_deref() == Some(id)).then_some(path)
        })
}

fn project_children(parent: &Path) -> impl Iterator<Item = PathBuf> + use<> {
    fs::read_dir(parent)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.symlink_metadata().is_ok_and(|m| m.is_dir())
                && path
                    .join(STORE_DIR)
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_dir())
        })
}

// ---- show ---------------------------------------------------------------------

fn file_len(path: &Path) -> u64 {
    path.symlink_metadata()
        .ok()
        .filter(|m| m.file_type().is_file())
        .map_or(0, |m| m.len())
}

/// Regular files directly under `blobs/<xx>/`, and their total size. Links
/// are not followed.
fn blob_sizes(dir: &ProjectDir) -> (u64, u64) {
    let (mut files, mut bytes) = (0, 0);
    let Ok(top) = fs::read_dir(dir.blobs_dir()) else {
        return (0, 0);
    };
    for shard in top.filter_map(Result::ok) {
        if !shard.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(inner) = fs::read_dir(shard.path()) else {
            continue;
        };
        for file in inner.filter_map(Result::ok) {
            if let Ok(meta) = file.metadata().and_then(|_| file.path().symlink_metadata())
                && meta.file_type().is_file()
            {
                files += 1;
                bytes += meta.len();
            }
        }
    }
    (files, bytes)
}

const fn found_name(found: Found) -> &'static str {
    match found {
        Found::Explicit => "explicit",
        Found::Ancestor => "ancestor",
        Found::Default => "default",
    }
}

fn show(ctx: &impl ProjectCtx) -> Result<Reply<ProjectInfo>, CommandError> {
    let Located { dir, found } = located(ctx)?;
    let mut info = ProjectInfo {
        id: None,
        path: text(dir.root()),
        found: found_name(found).to_owned(),
        exists: dir.exists(),
        schema_version: None,
        latest_schema: schema::LATEST,
        config: text(&dir.config_path()),
        // bn-3n727: the engine that answers is the one that runs, though its
        // lock file may be gone.
        engine_pid: if ctx.engine_running() {
            Some(std::process::id())
        } else {
            EngineLock::holder(&dir.lock_path())
                .ok()
                .flatten()
                .filter(|h| h.command().is_none())
                .map(|h| h.pid)
        },
        flows: 0,
        db_bytes: 0,
        wal_bytes: 0,
        blob_files: 0,
        blob_bytes: 0,
    };
    if !info.exists {
        let init = CommandLine::with_classed(
            "teapot projects init {}",
            &[(ArgClass::Filter, &dir.root().display())],
        );
        return Ok(Reply::new(info).next(init));
    }
    let conn = open::open_read(&dir).map_err(|e| open_error(&e, &dir))?;
    info.id = Some(
        open::project_id(&conn)
            .map_err(|e| open_error(&e, &dir))?
            .to_string(),
    );
    info.schema_version = schema::version(&conn).ok();
    info.flows = conn
        .query_row("SELECT count(*) FROM flows", [], |r| r.get::<_, i64>(0))
        .ok()
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0);
    let [wal, _shm] = open::side_files(&dir.db_path());
    info.db_bytes = file_len(&dir.db_path());
    info.wal_bytes = file_len(&wal);
    (info.blob_files, info.blob_bytes) = blob_sizes(&dir);
    Ok(Reply::new(info).next("teapot projects verify"))
}

// ---- remove -------------------------------------------------------------------

#[cfg(test)]
thread_local! {
    /// Runs once in [`remove`] when the store is open and checked, before its
    /// locks are taken (th-2zyfay: the swap tests).
    static AFTER_OPEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

fn remove(
    ctx: &impl ProjectCtx,
    args: &ProjectsRemoveArgs,
) -> Result<Reply<ProjectRemoved>, CommandError> {
    let dir = existing(ctx)?;
    let store = dir.store();
    let meta = store
        .symlink_metadata()
        .map_err(|e| CommandError::system("project-error", format!("{}: {e}", store.display())))?;
    if !meta.file_type().is_dir() {
        return Err(CommandError::refused(
            "not-a-project-directory",
            format!("{} is not a directory; not removing it", store.display()),
        ));
    }
    let failed = |e: std::io::Error| {
        CommandError::system("remove-failed", format!("{}: {e}", store.display()))
    };
    let owned_by = |owner: u32| {
        if owner == rustix::process::getuid().as_raw() {
            return Ok(());
        }
        Err(CommandError::refused(
            "project-not-owned",
            format!(
                "{} belongs to another user; not removing it",
                store.display()
            ),
        ))
    };
    owned_by(meta.uid())?;
    let held = HeldDir::open(store).map_err(failed)?;
    owned_by(held.owner().map_err(failed)?)?;
    #[cfg(test)]
    AFTER_OPEN.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    let id = read_id_and_version(&dir).ok().and_then(|(id, _)| id);
    let result = ProjectRemoved {
        path: text(dir.root()),
        id,
        dry_run: args.dry_run,
    };
    if args.dry_run {
        return Ok(Reply::new(result).next("teapot projects remove --yes"));
    }
    // bn-1922t: an engine runs in the project it is asked to remove, so it
    // never removes one, whatever its path names by now.
    if ctx.engine_running() {
        return Err(lock_error(&LockError::Held {
            holder: EngineLock::holder(&dir.lock_path()).ok().flatten(),
            path: dir.lock_path(),
        }));
    }
    // Held while the directory goes, so no engine can start in it meanwhile.
    // Both locks are reached through the held directories: the path may name
    // another project by now, whose locks say nothing of this one.
    let (root, held_store) = held.handles();
    let _lock = (dir.lock_offline_held(root, held_store, "remove")).map_err(|e| lock_error(&e))?;
    // And the project that was asked for is this one.
    if !held.in_place(store).map_err(failed)? {
        return Err(failed(std::io::Error::other(
            "another directory came in its place; not removing it",
        )));
    }
    held.remove().map_err(failed)?;
    Ok(Reply::new(result).next("teapot projects init"))
}

// ---- backup -------------------------------------------------------------------

/// Backs `project` up into `dest`.
///
/// `Some(gate)` is the engine's shared [`GcGate`]: the engine performs the
/// backup while it runs. `None` is the offline path, which holds the engine
/// lock instead and fails when an engine runs.
///
/// # Errors
///
/// A refused destination is exit 1 with the fix; a damaged project or a held
/// lock is exit 2.
pub fn backup_project(
    project: &ProjectDir,
    dest: &Path,
    gate: Option<&GcGate>,
) -> Result<Reply<ProjectBackup>, CommandError> {
    let mut quiet = |_: &_| {};
    let report = match gate {
        Some(gate) => backup::backup(project, dest, gate, &mut quiet),
        None => backup::backup_offline(project, dest, &mut quiet),
    }
    .map_err(|e| backup_error(&e, project))?;
    let next = CommandLine::with_classed(
        "teapot projects verify --project {}",
        &[(ArgClass::Filter, &report.dest.display())],
    );
    Ok(Reply::new(ProjectBackup {
        dest: text(&report.dest),
        db_bytes: report.db_bytes,
        inline_blobs: report.inline_blobs,
        blob_files: report.blob_files,
        blob_bytes: report.blob_bytes,
        other_files: report.other_files,
        skipped: report.skipped,
    })
    .next(next))
}

fn backup_error(error: &BackupError, project: &ProjectDir) -> CommandError {
    match error {
        BackupError::Refused { .. } => CommandError::usage("backup-refused", error.to_string())
            .with_fix("teapot projects backup <new-or-empty-directory-outside-the-project>"),
        BackupError::Open(open_err) => open_error(open_err, project),
        BackupError::Lock(lock) => lock_error(lock),
        BackupError::SourceDamaged(_) => CommandError::system("project-damaged", error.to_string())
            .with_fix("teapot projects verify"),
        other => CommandError::system("backup-failed", other.to_string()),
    }
}

fn backup_command(
    ctx: &impl ProjectCtx,
    args: &ProjectsBackupArgs,
) -> Result<Reply<ProjectBackup>, CommandError> {
    let ((Some(dest), None) | (None, Some(dest))) = (args.dest.as_deref(), args.output.as_deref())
    else {
        return Err(CommandError::usage(
            "backup-destination",
            "give one backup directory as DEST or --output DIR",
        ));
    };
    let dir = existing(ctx)?;
    let dest = path_arg(ctx, dest)?;
    backup_project(&dir, &dest, ctx.gate())
}

// ---- verify -------------------------------------------------------------------

/// Verifies `project`: the report, with exit 3 when it is not clean.
///
/// # Errors
///
/// Exit 1 when there is no project, exit 2 when it cannot be examined at all.
pub fn verify_project(
    project: &ProjectDir,
    sample: Option<usize>,
) -> Result<Reply<VerifyResult>, CommandError> {
    let mut options = VerifyOptions::default();
    if let Some(sample) = sample {
        options.sample = sample;
    }
    let report = verify::verify(project, &options, &mut |_| {}).map_err(|e| match e {
        VerifyError::NotFound { .. } => no_project(project),
        VerifyError::Io { .. } => CommandError::system("verify-failed", e.to_string()),
    })?;
    let result = VerifyResult {
        clean: report.is_clean(),
        counts: report
            .counts
            .iter()
            .map(|(kind, n)| (kind.as_str().to_owned(), *n))
            .collect(),
        problems: report
            .problems
            .iter()
            .map(|p| VerifyProblem {
                kind: p.kind.as_str().to_owned(),
                message: p.message.clone(),
                hash: p.hash.clone(),
                path: p.path.clone(),
                flow_ids: p.flow_ids.clone(),
            })
            .collect(),
        blob_rows: report.stats.blob_rows,
        file_rows: report.stats.file_rows,
        files_on_disk: report.stats.files_on_disk,
        bytes_rehashed: report.stats.bytes_rehashed,
        temp_files: report.stats.temp_files,
    };
    let total = report.total();
    let reply = Reply::new(result);
    Ok(if report.is_clean() {
        reply
    } else {
        reply.fail_gate(
            "project-damaged",
            format!("{total} problem(s) found; the project is not whole"),
        )
    })
}

/// Stamps out the six `Handler` impls for a context type: the orphan rule
/// allows them only for a concrete type, so `Offline` and the engine's
/// context each get them from here.
macro_rules! projects_handlers {
    ($ctx:ty) => {
        impl Handler<$ctx> for ProjectsInit {
            fn run(
                ctx: &$ctx,
                args: ProjectsInitArgs,
            ) -> impl Future<Output = Result<Reply<ProjectInit>, CommandError>> + Send {
                ready(init(ctx, &args))
            }
        }
        impl Handler<$ctx> for ProjectsList {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<Vec<ProjectEntry>>, CommandError>> + Send {
                ready(list(ctx))
            }
        }
        impl Handler<$ctx> for ProjectsShow {
            fn run(
                ctx: &$ctx,
                _args: NoArgs,
            ) -> impl Future<Output = Result<Reply<ProjectInfo>, CommandError>> + Send {
                ready(show(ctx))
            }
        }
        impl Handler<$ctx> for ProjectsRemove {
            fn run(
                ctx: &$ctx,
                args: ProjectsRemoveArgs,
            ) -> impl Future<Output = Result<Reply<ProjectRemoved>, CommandError>> + Send {
                ready(remove(ctx, &args))
            }
        }
        impl Handler<$ctx> for ProjectsBackup {
            fn run(
                ctx: &$ctx,
                args: ProjectsBackupArgs,
            ) -> impl Future<Output = Result<Reply<ProjectBackup>, CommandError>> + Send {
                ready(backup_command(ctx, &args))
            }
        }
        impl Handler<$ctx> for ProjectsVerify {
            fn run(
                ctx: &$ctx,
                args: ProjectsVerifyArgs,
            ) -> impl Future<Output = Result<Reply<VerifyResult>, CommandError>> + Send {
                ready(located(ctx).and_then(|found| verify_project(&found.dir, args.sample)))
            }
        }
    };
}

projects_handlers!(Offline);
projects_handlers!(EngineCtx);

// ---- audit --------------------------------------------------------------------

/// The audit sink of the offline registry: one `events` row per audited
/// command, written under the engine lock (see the module documentation).
#[derive(Debug, Clone, Default)]
pub struct ProjectAudit {
    project: Option<PathBuf>,
}

impl ProjectAudit {
    /// A sink for the project that `--project` names, or the one found from
    /// the working directory.
    #[must_use]
    pub const fn new(project: Option<PathBuf>) -> Self {
        Self { project }
    }

    /// The project a record belongs to: `projects.init` audits the project it
    /// created, wherever that is; everything else audits the project in use.
    fn target(&self, record: &AuditRecord) -> Result<ProjectDir, AuditError> {
        let fail = |m: String| AuditError(m);
        let cwd = std::env::current_dir().map_err(|e| fail(e.to_string()))?;
        if record.command == "projects.init" {
            let dir = record.args.get("dir").and_then(|v| v.as_str());
            return Ok(ProjectDir::new(init_target(
                self.project.as_deref(),
                dir,
                &cwd,
            )));
        }
        teapot_store::project::locate(self.project.as_deref(), &cwd, &process_env())
            .map(|l| l.dir)
            .map_err(|e| fail(e.to_string()))
    }
}

impl AuditSink for ProjectAudit {
    fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        let fail = |m: String| AuditError(m);
        let dir = self.target(record)?;
        if !dir.exists() {
            return Err(fail(format!(
                "no project at {} to record in",
                dir.root().display()
            )));
        }
        let lock = dir.lock_offline("audit").map_err(|e| fail(e.to_string()))?;
        let conn = open::open_write(&dir, &lock).map_err(|e| fail(e.to_string()))?;
        audit::insert(&conn, &event_of(record)).map_err(|e| fail(e.to_string()))?;
        Ok(())
    }
}

/// The audit sink of the running engine.
///
/// Rows go to the store's writer thread as [`Record::Audit`], so the engine, which already holds the project lock,
/// opens nothing. When capture is off (the disk budget, a failed writer) the
/// row cannot be written; [`AuditLog`](teapot_api::registry::AuditLog) counts
/// it as a failed write.
#[derive(Debug, Clone)]
pub struct EngineAudit {
    capture: CaptureHandle,
}

impl EngineAudit {
    /// A sink that writes through `capture`.
    #[must_use]
    pub const fn new(capture: CaptureHandle) -> Self {
        Self { capture }
    }
}

impl AuditSink for EngineAudit {
    fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        let sender = self.capture.audit_sender().ok_or_else(|| {
            AuditError("capture is off, so the writer takes no audit rows".to_owned())
        })?;
        sender
            .try_send(audit_record(record))
            .map_err(|e| AuditError(e.to_string()))
    }
}

fn audit_record(record: &AuditRecord) -> Record {
    let event = event_of(record);
    Record::Audit(Box::new(AuditEvent {
        at: record.at,
        command: event.command,
        client: event.client,
        client_id: event.client_id,
        args: event.args,
        destructive: event.destructive,
        confirmation: event.confirmation,
        pass: event.pass,
        exit_code: event.exit_code,
        reason: event.reason,
    }))
}

impl crate::challenge::SwitchAudit for EngineAudit {
    fn write_committed<'a>(
        &'a self,
        record: &'a AuditRecord,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), AuditError>> + Send + 'a>> {
        Box::pin(async move {
            let event = event_of(record);
            self.capture
                .run_on_writer_async(move |conn, _, _, _| {
                    teapot_store::writer::WriterJobOutcome::no_flow_change(
                        audit::insert(conn, &event)
                            .map(drop)
                            .map_err(|error| error.to_string()),
                    )
                })
                .await
                .map_err(|error| AuditError(error.to_string()))?
                .map_err(AuditError)
        })
    }
}

fn name_of<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The `events` row for `record`.
fn event_of(record: &AuditRecord) -> Event {
    Event {
        at_ns: i64::try_from(record.at.unix_timestamp_nanos()).unwrap_or(i64::MAX),
        command: record.command.clone(),
        client: name_of(&record.client.kind),
        client_id: record.client.id.clone(),
        args: record.args.to_string(),
        destructive: record.destructive.level(),
        confirmation: name_of(&record.confirmation),
        pass: record
            .pass
            .as_ref()
            .map(|p| (p.id.clone(), p.digest.clone())),
        exit_code: record.exit.code(),
        reason: record.reason.clone(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use serde_json::{Value, json};
    use teapot_api::registry::{
        Client, ClientKind, CollectItems, Confirmation, Envelope, Exit, Request,
    };
    use time::macros::datetime;

    use super::*;
    use crate::commands::offline_registry;

    /// Handlers here finish without waiting, so one poll is enough.
    fn block_on<F: Future>(future: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        match pin!(future).poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("a handler waited"),
        }
    }

    fn call_with(
        dir: &Path,
        command: &str,
        args: Value,
        confirmation: Confirmation,
    ) -> Result<Envelope, CommandError> {
        let registry = offline_registry(Some(dir.to_owned())).expect("registry");
        let request = Request::new(
            command,
            args,
            Client::new(ClientKind::Cli),
            datetime!(2026-11-19 12:00 UTC),
        )
        .confirmed(confirmation);
        block_on(registry.invoke(
            &Offline::new(Some(dir.to_owned())),
            &request,
            &mut CollectItems::default(),
        ))
    }

    pub fn call(dir: &Path, command: &str, args: Value) -> Result<Envelope, CommandError> {
        call_with(dir, command, args, Confirmation::None)
    }

    /// The envelope as JSON with the volatile parts (paths, IDs) named.
    pub fn shape(dir: &Path, envelope: &Envelope) -> String {
        let mut value = envelope.to_value();
        // Sizes of SQLite's own pages are not part of the contract.
        if let Some(Value::Object(inner)) = value.get_mut(&*envelope.key)
            && let Some(n) = inner.get_mut("db_bytes")
        {
            *n = json!("<n>");
        }
        let text = serde_json::to_string_pretty(&value).expect("json");
        let mut text = text.replace(&dir.to_string_lossy().into_owned(), "<dir>");
        if let Some(id) = envelope.value.get("id").and_then(Value::as_str) {
            text = text.replace(id, "<id>");
        }
        text
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777
    }

    fn events(dir: &Path) -> Vec<Event> {
        let conn = open::open_read(&ProjectDir::new(dir)).expect("open");
        audit::recent(&conn, 100).expect("events")
    }

    fn init(dir: &Path) -> Envelope {
        call(dir, "projects.init", json!({})).expect("init")
    }

    #[test]
    fn init_creates_the_layout_with_private_modes_and_show_reports_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        let envelope = init(&dir);
        assert_eq!(envelope.exit, Exit::Success);
        insta::assert_snapshot!("init", shape(&dir, &envelope));

        let store = dir.join(".teapot");
        for d in [
            &store,
            &store.join("blobs"),
            &store.join("scripts"),
            &store.join("macros"),
        ] {
            assert_eq!(mode(d), 0o700, "{}", d.display());
        }
        for f in ["project.db", "config.toml", "lock"] {
            assert_eq!(mode(&store.join(f)), 0o600, "{f}");
        }

        let shown = call(&dir, "projects.show", json!({})).expect("show");
        insta::assert_snapshot!("show", shape(&dir, &shown));
        assert_eq!(shown.value["id"], envelope.value["id"]);
        assert_eq!(shown.value["found"], "explicit");
        assert_eq!(shown.value["exists"], true);

        // Running init again is safe and says so.
        let again = init(&dir);
        assert_eq!(again.value["created"], false);
        assert_eq!(again.value["id"], envelope.value["id"]);
        assert!(again.advice.iter().any(|a| a.kind == "already-initialised"));
    }

    #[test]
    fn show_before_init_is_not_an_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("nothing");
        let shown = call(&dir, "projects.show", json!({})).expect("show");
        assert_eq!(shown.value["exists"], false);
        assert_eq!(shown.value["id"], Value::Null);
        assert!(!dir.exists(), "show creates nothing");
        let err = call(&dir, "projects.verify", json!({})).expect_err("no project");
        assert_eq!((err.exit(), err.reason()), (Exit::Usage, "no-project"));
    }

    #[test]
    fn init_dry_run_creates_nothing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        let envelope = call(&dir, "projects.init", json!({"dry_run": true})).expect("dry");
        assert_eq!(envelope.value["dry_run"], true);
        assert_eq!(envelope.value["created"], true);
        assert!(!dir.exists());
    }

    #[test]
    fn list_includes_the_current_project() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        let id = init(&dir).value["id"].clone();
        let listed = call(&dir, "projects.list", json!({})).expect("list");
        let entries = listed.value.as_array().expect("array");
        assert!(
            entries.iter().any(|e| e["current"] == true
                && e["id"] == id
                && e["path"] == dir.to_string_lossy().as_ref()),
            "{entries:?}"
        );
    }

    #[test]
    fn verify_is_clean_then_exit_3_on_damage_and_backup_round_trips() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        init(&dir);
        let clean = call(&dir, "projects.verify", json!({})).expect("verify");
        assert_eq!(clean.exit, Exit::Success);
        assert_eq!(clean.value["clean"], true);
        insta::assert_snapshot!("verify_clean", shape(&dir, &clean));

        let backup_dir = tmp.path().join("backup");
        let made = call(&dir, "projects.backup", json!({"dest": backup_dir})).expect("backup");
        insta::assert_snapshot!(
            "backup",
            shape(&dir, &made).replace(&backup_dir.to_string_lossy().into_owned(), "<backup>")
        );
        let copy = call(&backup_dir, "projects.verify", json!({})).expect("verify copy");
        assert_eq!(copy.value["clean"], true);

        // Damage: a mode that is too wide is a finding, so exit 3.
        let config = dir.join(".teapot/config.toml");
        fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).expect("chmod");
        let damaged = call(&dir, "projects.verify", json!({})).expect("a finding is not an error");
        assert_eq!(damaged.exit, Exit::GateFailed);
        assert_eq!(damaged.value["clean"], false);
        assert_eq!(damaged.value["counts"]["wrong_mode"], 1);
        assert!(damaged.advice.iter().any(|a| a.kind == "gate-failed"));
    }

    #[test]
    fn backup_refusals_are_exit_1_with_a_fix_and_create_nothing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        init(&dir);
        let inside = dir.join("inner");
        let err = call(&dir, "projects.backup", json!({"dest": inside})).expect_err("inside");
        assert_eq!((err.exit(), err.reason()), (Exit::Usage, "backup-refused"));
        assert!(err.fix().is_some());
        assert!(!inside.exists());

        let busy = tmp.path().join("busy");
        fs::create_dir(&busy).expect("dir");
        fs::write(busy.join("file"), b"x").expect("file");
        let err = call(&dir, "projects.backup", json!({"dest": busy})).expect_err("not empty");
        assert_eq!(err.reason(), "backup-refused");
        let err = call(
            &dir,
            "projects.backup",
            json!({"dest": tmp.path().join("a/b/c")}),
        )
        .expect_err("no parent");
        assert_eq!(err.exit(), Exit::Usage);
    }

    #[test]
    fn remove_needs_confirmation_and_goes_with_the_engine_lock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        init(&dir);
        let err = call(&dir, "projects.remove", json!({})).expect_err("unconfirmed");
        assert_eq!(err.reason(), "confirmation-required");
        assert!(dir.join(".teapot").exists());

        let preview = call(&dir, "projects.remove", json!({"dry_run": true})).expect("dry run");
        assert_eq!(preview.value["dry_run"], true);
        assert!(dir.join(".teapot").exists());

        // An engine holding the lock stops removal.
        let lock = EngineLock::acquire(&ProjectDir::new(&dir).lock_path(), "engine").expect("lock");
        let err = call_with(&dir, "projects.remove", json!({}), Confirmation::Yes)
            .expect_err("engine runs");
        assert_eq!(err.reason(), "engine-running");
        drop(lock);

        let done =
            call_with(&dir, "projects.remove", json!({}), Confirmation::Yes).expect("removed");
        assert_eq!(done.value["dry_run"], false);
        assert!(!dir.join(".teapot").exists());
        assert!(dir.exists(), "the directory itself stays");
    }

    /// Every file below `dir`, with its length (the lock file's aside).
    fn files(dir: &Path) -> Vec<(PathBuf, u64)> {
        let mut found = Vec::new();
        for entry in fs::read_dir(dir)
            .expect("a directory")
            .map(|e| e.expect("entry"))
        {
            let path = entry.path();
            if entry.file_type().expect("type").is_dir() {
                found.extend(files(&path));
            } else if path.file_name().is_some_and(|name| name != "lock") {
                found.push((path, entry.metadata().expect("metadata").len()));
            }
        }
        found.sort();
        found
    }

    /// Review cr-1novcc, th-2zyfay: another project comes to the path once the
    /// store is open, by a rename of the root or by a link above it. With an
    /// engine in the open one its own lock refuses the removal, not the lock
    /// at the path; with none, the path does. Neither store loses a file.
    #[test]
    fn remove_takes_the_locks_of_the_store_it_opened_not_of_one_at_its_path() {
        for (by_link, engine) in [(false, true), (true, true), (false, false), (true, false)] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let at = |name: &str| tmp.path().join(name);
            for place in ["one", "two"] {
                fs::create_dir(at(place)).expect("directory");
                init(&at(place).join("acme"));
            }
            std::os::unix::fs::symlink(at("one"), at("link")).expect("link");
            let (asked, opened, other) = if by_link {
                (at("link/acme"), at("one/acme"), at("two/acme"))
            } else {
                (at("one/acme"), at("one/old"), at("one/acme"))
            };
            let before = [files(&at("one/acme")).len(), files(&at("two/acme")).len()];
            let running = std::rc::Rc::new(std::cell::RefCell::new(None));
            let (slot, engine_in) = (std::rc::Rc::clone(&running), opened.clone());
            let base = tmp.path().to_owned();
            AFTER_OPEN.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    if by_link {
                        fs::remove_file(base.join("link")).expect("unlink");
                        std::os::unix::fs::symlink(base.join("two"), base.join("link"))
                            .expect("link");
                    } else {
                        fs::rename(base.join("one/acme"), base.join("one/old")).expect("rename");
                        fs::rename(base.join("two/acme"), base.join("one/acme")).expect("rename");
                    }
                    if engine {
                        let held = ProjectDir::new(&engine_in).acquire("engine-a");
                        *slot.borrow_mut() = Some(held.expect("the engine starts"));
                    }
                }));
            });
            let error = call_with(&asked, "projects.remove", json!({}), Confirmation::Yes)
                .expect_err("another project is at the path");
            let case = format!("link: {by_link}, engine: {engine}: {error}");
            if engine {
                assert_eq!(error.reason(), "engine-running", "{case}");
                assert!(error.message().contains("engine-a"), "{case}");
                // skip-guard: text the error must not hold, no host path
                assert!(!error.message().contains("/proc/"), "{case}");
            } else {
                assert_eq!(error.reason(), "remove-failed", "{case}");
            }
            let after = [files(&opened).len(), files(&other).len()];
            assert_eq!(before, after, "{case}");
            assert!(ProjectDir::new(&opened).exists() && ProjectDir::new(&other).exists());
            drop(running.borrow_mut().take());
        }
    }

    #[test]
    fn mutating_commands_are_audited_and_reads_are_not() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("acme");
        init(&dir);
        call(&dir, "projects.show", json!({})).expect("show");
        call(&dir, "projects.verify", json!({})).expect("verify");
        call(
            &dir,
            "projects.backup",
            json!({"dest": tmp.path().join("b")}),
        )
        .expect("backup");
        let _ = call(&dir, "projects.backup", json!({"dest": dir.join("in")}));

        let rows = events(&dir);
        let seen: Vec<(&str, u8, Option<&str>)> = rows
            .iter()
            .map(|e| (e.command.as_str(), e.exit_code, e.reason.as_deref()))
            .collect();
        assert_eq!(
            seen,
            [
                ("projects.init", 0, None),
                ("projects.backup", 0, None),
                ("projects.backup", 1, Some("backup-refused")),
            ]
        );
        assert_eq!(rows[0].client, "cli");
        assert_eq!(rows[0].at_ns, 1_795_089_600_000_000_000);
        assert_eq!(rows[0].confirmation, "none");
    }

    #[test]
    fn init_elsewhere_is_audited_in_the_new_project() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let other = tmp.path().join("other");
        let target = tmp.path().join("target");
        call(&other, "projects.init", json!({"dir": target})).expect("init");
        let rows = events(&target);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].command, "projects.init");
    }
}
