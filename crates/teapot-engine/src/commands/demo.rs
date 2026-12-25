//! Project preparation for the loopback demo (bn-3pxi).
//!
//! Scope is not an egress boundary: relayed traffic is not scope-bound and
//! scope is mutable. Do not start the demo engine without separate containment.

use std::fs::OpenOptions;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use teapot_api::registry::{ArgClass, CommandLine};

use std::future::{Future, Ready, ready};

use teapot_api::commands::demo::{Demo, DemoArgs, DemoStarted};
use teapot_api::registry::{CommandError, Handler, Reply};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_store::config::Config;
use teapot_store::project::{Acquired, ProjectDir, ProjectId};

use super::Offline;
use crate::engine::EngineCtx;

use crate::start_watch::StartWatch;

const DEMO_MARKER: &str = ".teapot-demo-v1";
const DEMO_MARKER_PREFIX: &str = "teapot-demo-v1\n";
const MAX_MARKER_BYTES: u64 = 128;

/// Whether this is the project created by the demo launcher.
#[must_use]
pub fn is_demo(project: &ProjectDir) -> bool {
    project.inspect_existing().is_ok_and(|inspected| {
        read_demo_marker(inspected.anchored().root()).ok() == Some(inspected.id)
    })
}

fn cli_only() -> Ready<Result<Reply<DemoStarted>, CommandError>> {
    ready(Err(CommandError::usage(
        "demo-cli-only",
        "teapot demo owns a bundled testbed and cannot run through an engine command channel",
    )
    .with_fix("teapot demo")))
}

impl Handler<Offline> for Demo {
    fn run(
        _ctx: &Offline,
        _args: DemoArgs,
    ) -> impl Future<Output = Result<Reply<DemoStarted>, CommandError>> + Send {
        cli_only()
    }
}

impl Handler<EngineCtx> for Demo {
    fn run(
        _ctx: &EngineCtx,
        _args: DemoArgs,
    ) -> impl Future<Output = Result<Reply<DemoStarted>, CommandError>> + Send {
        cli_only()
    }
}

/// Create a new persistent demo project with exactly this HTTP origin in scope.
///
/// Existing directories, including incomplete projects, are skipped. The caller
/// must enforce the separate demo-only egress boundary.
///
/// # Errors
/// Refuses a non-loopback or unbound origin and reports initialization errors.
pub fn prepare(
    data_dir: &Path,
    origin: SocketAddr,
    reset: bool,
) -> Result<ProjectDir, CommandError> {
    if !origin.ip().is_loopback() || origin.port() == 0 {
        return Err(CommandError::usage(
            "invalid-demo-origin",
            "demo origin must be a loopback address with a bound port",
        ));
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|e| {
            CommandError::system("demo-project", format!("create demo data directory: {e}"))
        })?;
    // A reset of an old project upgrades it first.
    let watch = StartWatch::start();
    watch.doing("preparing the demo project");
    for n in 1..=10_000 {
        let path = data_dir.join(format!("demo-{n}"));
        if reset && n == 1 && path.symlink_metadata().is_ok() {
            let (dir, acquired) = reset_project(&path)?;
            return configure_project(dir, acquired, origin);
        }
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {
                let dir = ProjectDir::new(path);
                // A failed initialization may leave a partial project. Name it
                // in the error rather than silently deleting user-visible data.
                let failed = |error: &dyn std::fmt::Display| {
                    CommandError::system(
                        "demo-project",
                        format!(
                            "preparing {}: {error}; the directory was retained",
                            dir.root().display()
                        ),
                    )
                };
                let acquired = dir
                    .acquire(&format!("demo-{}", std::process::id()))
                    .map_err(|e| failed(&e))?;
                return configure_project(dir, acquired, origin);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(CommandError::system(
                    "demo-project",
                    format!("create {}: {e}", path.display()),
                ));
            }
        }
    }
    Err(CommandError::system(
        "demo-project",
        "no unused demo project name remains",
    ))
}

/// The demo project directory a `--project` value names: a bare name such as
/// `demo-2` is looked up in `data_dir`, anything else is a path.
#[must_use]
pub fn resolve_named(data_dir: &Path, project: &Path) -> std::path::PathBuf {
    let mut parts = project.components();
    let bare = matches!(
        (parts.next(), parts.next()),
        (Some(std::path::Component::Normal(_)), None)
    );
    if bare && data_dir.join(project).symlink_metadata().is_ok() {
        data_dir.join(project)
    } else {
        project.to_owned()
    }
}

/// The project in `data_dir` that a launcher with these arguments opens:
/// `demo-1` to reset it, else the one named, else the most recent. `None`
/// when it makes a new one.
#[must_use]
pub fn existing(
    data_dir: &Path,
    named: Option<&Path>,
    new: bool,
    reset: bool,
) -> Option<std::path::PathBuf> {
    if reset {
        Some(data_dir.join("demo-1"))
    } else if new {
        None
    } else if let Some(named) = named {
        Some(resolve_named(data_dir, named))
    } else {
        most_recent(data_dir)
    }
}

/// The most recent launcher-created demo project in `data_dir`: the intact,
/// marked `demo-N` with the highest `N`. Unmarked directories are ignored.
#[must_use]
pub fn most_recent(data_dir: &Path) -> Option<std::path::PathBuf> {
    std::fs::read_dir(data_dir)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let n: u32 = entry
                .file_name()
                .to_str()?
                .strip_prefix("demo-")?
                .parse()
                .ok()?;
            let path = entry.path();
            let meta = path.symlink_metadata().ok()?;
            (meta.is_dir() && is_demo(&ProjectDir::new(&path))).then_some((n, path))
        })
        .max_by_key(|(n, _)| *n)
        .map(|(_, path)| path)
}

/// Whether `entry` names a loopback HTTP origin, the form the launcher writes.
fn is_demo_origin(entry: &ScopeEntry) -> bool {
    let text = entry.to_string();
    text.starts_with("http://127.0.0.1:") || text.starts_with("http://[::1]:")
}

/// The port of the practice app a demo project last ran on, from its scope.
#[must_use]
pub fn previous_port(project: &ProjectDir) -> Option<u16> {
    let config = Config::load(&project.config_path()).ok()?;
    let scope = config
        .section::<teapot_store::config::scope::Scope>()
        .ok()?
        .0;
    scope
        .entries()
        .iter()
        .filter(|e| is_demo_origin(e))
        .find_map(|e| {
            let text = e.to_string();
            let port = text.rsplit_once(':')?.1;
            port.trim_end_matches('/').parse().ok()
        })
}

/// Resumes the demo project at `path` for a practice app now on `origin`.
///
/// Its flows, sessions and notes stay, and its scope names exactly that origin
/// in place of the previous run's (the port is free to change). Only a
/// launcher-marked project is touched.
///
/// # Errors
/// Refuses a non-loopback origin, a directory that is not a demo project and
/// a project another engine holds.
pub fn resume(path: &Path, origin: SocketAddr) -> Result<ProjectDir, CommandError> {
    if !origin.ip().is_loopback() || origin.port() == 0 {
        return Err(CommandError::usage(
            "invalid-demo-origin",
            "demo origin must be a loopback address with a bound port",
        ));
    }
    let dir = ProjectDir::new(path);
    if !path.symlink_metadata().is_ok_and(|m| m.is_dir()) || !is_demo(&dir) {
        return Err(CommandError::refused(
            "not-a-demo-project",
            format!(
                "{} is not a demo project made by teapot demo",
                path.display()
            ),
        )
        .with_fix("teapot demo --new"));
    }
    // An old project is upgraded here, before there is an engine: whoever
    // waits is told as by one (cr-26tw9r, th-28wnm7).
    let watch = StartWatch::start();
    let acquired = dir
        .acquire_reporting(&format!("demo-resume-{}", std::process::id()), &|p| {
            watch.doing(p);
        })
        .map_err(|e| match e {
            teapot_store::project::ProjectError::Lock(_) => CommandError::refused(
                "demo-running",
                format!("the demo project {} is already running", path.display()),
            )
            .with_fix(CommandLine::with_classed(
                "teapot proxy stop --project {}",
                &[(ArgClass::Filter, &path.display())],
            )),
            e => CommandError::system("demo-project", format!("resuming {}: {e}", path.display())),
        })?;
    let failed = |error: &dyn std::fmt::Display| {
        CommandError::system(
            "demo-project",
            format!(
                "resuming {}: {error}; the directory was retained",
                path.display()
            ),
        )
    };
    let anchored = dir.anchored(&acquired).map_err(|e| failed(&e))?;
    let mut config = Config::load_for_edit(&anchored.config_path(), teapot_store::config::SECTIONS)
        .map_err(|e| failed(&e))?;
    let mut scope = config
        .section::<teapot_store::config::scope::Scope>()
        .map_err(|e| failed(&e))?
        .0;
    let want = ScopeEntry::parse(&format!("http://{origin}")).map_err(|e| failed(&e))?;
    if !scope.entries().contains(&want) {
        let old: Vec<ScopeEntry> = scope
            .entries()
            .iter()
            .filter(|e| is_demo_origin(e))
            .cloned()
            .collect();
        for entry in &old {
            scope.remove(entry);
        }
        scope.add(want).map_err(|e| failed(&e))?;
        config
            .set_section(&teapot_store::config::scope::Scope(scope))
            .map_err(|e| failed(&e))?;
        config.save().map_err(|e| failed(&e))?;
    }
    drop(acquired);
    Ok(dir)
}

fn configure_project(
    dir: ProjectDir,
    acquired: Acquired,
    origin: SocketAddr,
) -> Result<ProjectDir, CommandError> {
    let failed = |error: &dyn std::fmt::Display| {
        CommandError::system(
            "demo-project",
            format!(
                "preparing {}: {error}; the directory was retained",
                dir.root().display()
            ),
        )
    };
    let anchored = dir.anchored(&acquired).map_err(|e| failed(&e))?;
    let mut config = Config::load_for_edit(&anchored.config_path(), teapot_store::config::SECTIONS)
        .map_err(|e| failed(&e))?;
    let entry = ScopeEntry::parse(&format!("http://{origin}")).map_err(|e| failed(&e))?;
    let mut scope = Scope::default();
    scope.add(entry).map_err(|e| failed(&e))?;
    config
        .set_section(&teapot_store::config::scope::Scope(scope))
        .map_err(|e| failed(&e))?;
    config.save().map_err(|e| failed(&e))?;
    write_demo_marker(anchored.root(), acquired.id).map_err(|e| failed(&e))?;
    dir.anchored(&acquired).map_err(|e| failed(&e))?;
    drop(acquired);
    Ok(dir)
}

/// Resets only a launcher-created `demo-1` selected by explicit `--reset`.
///
/// Provenance is checked without creating any project files, then bound to
/// the persisted project ID. Root files are retained. The existing engine
/// lock remains held while store state is replaced, so no second engine can
/// enter an unlocked deletion gap.
fn reset_project(path: &Path) -> Result<(ProjectDir, Acquired), CommandError> {
    reset_project_with(path, || Ok(()), |_| Ok(()))
}

fn reset_project_with(
    path: &Path,
    before_acquire: impl FnOnce() -> Result<(), CommandError>,
    while_locked: impl FnOnce(&ProjectDir) -> Result<(), CommandError>,
) -> Result<(ProjectDir, Acquired), CommandError> {
    let retained = |reason: &str| {
        CommandError::refused(
            "unsafe-demo-reset",
            format!("{} {reason}; it was retained", path.display()),
        )
    };
    let meta = path.symlink_metadata().map_err(|e| {
        CommandError::system("demo-project", format!("inspect {}: {e}", path.display()))
    })?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(retained("is not a real directory"));
    }
    let me = rustix::process::getuid().as_raw();
    if meta.uid() != me {
        return Err(retained("is not owned by the current user"));
    }
    let identity = (meta.dev(), meta.ino());
    let dir = ProjectDir::new(path);
    let inspected = dir
        .inspect_existing()
        .map_err(|e| retained(&format!("is not an intact demo project ({e})")))?;
    let anchored = inspected.anchored();
    let inspected_meta = anchored
        .root()
        .metadata()
        .map_err(|e| retained(&format!("changed during reset ({e})")))?;
    if (inspected_meta.dev(), inspected_meta.ino()) != identity {
        return Err(retained("changed identity during reset"));
    }
    let marker_id = read_demo_marker(anchored.root()).map_err(|reason| retained(&reason))?;
    if marker_id != inspected.id {
        return Err(retained("has a demo marker for a different project"));
    }
    before_acquire()?;
    let acquired = dir
        .acquire_inspected(inspected, &format!("demo-reset-{}", std::process::id()))
        .map_err(|e| {
            CommandError::refused(
                "demo-reset-refused",
                format!("cannot reset {}: {e}", path.display()),
            )
        })?;
    let anchored = dir
        .anchored(&acquired)
        .map_err(|e| retained(&format!("changed during reset ({e})")))?;
    if acquired.id != marker_id
        || read_demo_marker(anchored.root()).map_err(|reason| retained(&reason))? != marker_id
    {
        return Err(retained("changed identity during reset"));
    }
    let acquired = dir.reinitialize(acquired).map_err(|e| {
        CommandError::system(
            "demo-project",
            format!("reset {}: {e}; the directory was retained", path.display()),
        )
    })?;
    while_locked(&dir)?;
    Ok((dir, acquired))
}

fn read_demo_marker(path: &Path) -> Result<ProjectId, String> {
    let marker = path.join(DEMO_MARKER);
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
        .bits()
        .cast_signed();
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(&marker)
        .map_err(|e| format!("has no readable launcher marker ({e})"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("has an unreadable launcher marker ({e})"))?;
    if !meta.is_file() || meta.uid() != rustix::process::getuid().as_raw() {
        return Err("has an unsafe launcher marker".to_owned());
    }
    if meta.len() > MAX_MARKER_BYTES {
        return Err("has an oversized launcher marker".to_owned());
    }
    let mut text = String::new();
    file.take(MAX_MARKER_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("has an unreadable launcher marker ({e})"))?;
    let id = text
        .strip_prefix(DEMO_MARKER_PREFIX)
        .and_then(|text| text.strip_suffix('\n'))
        .ok_or_else(|| "has a malformed launcher marker".to_owned())?;
    id.parse()
        .map_err(|_| "has a malformed launcher marker".to_owned())
}

fn write_demo_marker(path: &Path, id: ProjectId) -> std::io::Result<()> {
    let marker = path.join(DEMO_MARKER);
    let temporary = path.join(format!("{DEMO_MARKER}.tmp-{id}"));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        writeln!(file, "{DEMO_MARKER_PREFIX}{id}")?;
        file.sync_all()?;
        std::fs::rename(&temporary, &marker)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn prepares_exact_loopback_origin_and_skips_existing_directory() {
        let tmp = tempfile::tempdir().expect("temp directory");
        std::fs::create_dir(tmp.path().join("demo-1")).expect("stale directory");
        let dir =
            prepare(tmp.path(), "[::1]:4321".parse().expect("address"), false).expect("prepare");
        assert_eq!(dir.root(), tmp.path().join("demo-2"));
        let config = Config::load(&dir.config_path()).expect("config");
        let scope = config
            .section::<teapot_store::config::scope::Scope>()
            .expect("scope")
            .0;
        let expected = ScopeEntry::parse("http://[::1]:4321").expect("entry");
        assert_eq!(scope.entries(), &[expected]);
        assert!(tmp.path().join("demo-1").is_dir());
    }

    #[test]
    fn rejects_non_loopback_and_unbound_ports_before_creating_files() {
        let tmp = tempfile::tempdir().expect("temp directory");
        for address in ["192.0.2.1:1234", "127.0.0.1:0"] {
            assert!(
                prepare(
                    &tmp.path().join("data"),
                    address.parse().expect("address"),
                    false,
                )
                .is_err()
            );
        }
        assert!(!tmp.path().join("data").exists());
    }

    #[test]
    fn ipv4_origin_has_an_exact_scheme_and_port() {
        let tmp = tempfile::tempdir().expect("temp directory");
        let dir = prepare(
            tmp.path(),
            "127.0.0.1:1234".parse().expect("address"),
            false,
        )
        .expect("prepare");
        assert!(is_demo(&dir));
        std::fs::write(dir.root().join(DEMO_MARKER), b"not a demo marker").expect("replace marker");
        assert!(!is_demo(&dir));
        let scope = Config::load(&dir.config_path())
            .expect("config")
            .section::<teapot_store::config::scope::Scope>()
            .expect("scope")
            .0;
        assert_eq!(
            scope.entries(),
            &[ScopeEntry::parse("http://127.0.0.1:1234").expect("entry")]
        );
    }

    #[test]
    fn reset_reuses_demo_one_and_refuses_a_symlink() {
        let tmp = tempfile::tempdir().expect("temp directory");
        let first = prepare(
            tmp.path(),
            "127.0.0.1:1234".parse().expect("address"),
            false,
        )
        .expect("prepare");
        std::fs::write(first.store().join("old"), b"old").expect("old marker");
        std::fs::write(first.root().join("notes.txt"), b"keep").expect("root note");
        let reset =
            prepare(tmp.path(), "127.0.0.1:4321".parse().expect("address"), true).expect("reset");
        assert_eq!(reset.root(), tmp.path().join("demo-1"));
        assert!(!reset.store().join("old").exists());
        assert_eq!(
            std::fs::read(reset.root().join("notes.txt")).expect("root note retained"),
            b"keep"
        );

        std::fs::remove_dir_all(reset.root()).expect("remove reset project");
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), reset.root()).expect("symlink");
        let error = prepare(tmp.path(), "127.0.0.1:4321".parse().expect("address"), true)
            .expect_err("symlink refused");
        assert_eq!(error.reason(), "unsafe-demo-reset");
        assert!(reset.root().symlink_metadata().is_ok());
    }

    #[test]
    fn reset_retains_an_unmarked_directory_byte_for_byte() {
        let tmp = tempfile::tempdir().expect("temp directory");
        let path = tmp.path().join("demo-1");
        std::fs::create_dir(&path).expect("unrelated directory");
        std::fs::write(path.join("keep"), b"not a demo").expect("user data");

        let error = prepare(tmp.path(), "127.0.0.1:4321".parse().expect("address"), true)
            .expect_err("unmarked directory refused");

        assert_eq!(error.reason(), "unsafe-demo-reset");
        assert_eq!(
            std::fs::read(path.join("keep")).expect("retained"),
            b"not a demo"
        );
        assert!(!path.join(".teapot").exists(), "validation created a store");
    }

    #[test]
    fn reset_refuses_a_live_project_without_changing_it() {
        let tmp = tempfile::tempdir().expect("temp directory");
        let dir = prepare(
            tmp.path(),
            "127.0.0.1:1234".parse().expect("address"),
            false,
        )
        .expect("prepare");
        std::fs::write(dir.root().join("keep"), b"still here").expect("user data");
        let held = dir.acquire("live-demo").expect("hold project");

        let error = prepare(tmp.path(), "127.0.0.1:4321".parse().expect("address"), true)
            .expect_err("live project refused");

        assert_eq!(error.reason(), "demo-reset-refused");
        assert_eq!(
            std::fs::read(dir.root().join("keep")).expect("retained"),
            b"still here"
        );
        drop(held);
    }

    #[test]
    fn reset_keeps_the_engine_lock_across_reinitialization() {
        let tmp = tempfile::tempdir().expect("temp directory");
        let dir = prepare(
            tmp.path(),
            "127.0.0.1:1234".parse().expect("address"),
            false,
        )
        .expect("prepare");
        let root = dir.root().to_owned();

        let (reset, acquired) = reset_project_with(
            &root,
            || Ok(()),
            |locked| {
                locked
                    .acquire("contender")
                    .expect_err("contender excluded while reset store is live");
                Ok(())
            },
        )
        .expect("reset");

        reset
            .acquire("contender-after-return")
            .expect_err("returned reset still owns the lock");
        drop(acquired);
        reset
            .acquire("contender-after-drop")
            .expect("lock released only after reset owner drops it");
    }

    #[test]
    fn reset_refuses_a_root_replacement_before_acquire_without_mutating_it() {
        let tmp = tempfile::tempdir().expect("temp directory");
        let original = prepare(
            tmp.path(),
            "127.0.0.1:1234".parse().expect("address"),
            false,
        )
        .expect("prepare original");
        let root = original.root().to_owned();
        let moved = tmp.path().join("original-moved");
        let replacement_root = tmp.path().join("replacement");
        let replacement = ProjectDir::new(&replacement_root);
        drop(
            replacement
                .acquire("make-replacement")
                .expect("replacement"),
        );
        std::fs::write(replacement.config_path(), b"replacement bytes")
            .expect("replacement config");
        let mut permissions = std::fs::metadata(replacement.config_path())
            .expect("replacement metadata")
            .permissions();
        permissions.set_mode(0o640);
        std::fs::set_permissions(replacement.config_path(), permissions).expect("replacement mode");

        let swap_root = root.clone();
        let moved_for_swap = moved.clone();
        let error = reset_project_with(
            &root,
            move || {
                std::fs::rename(&swap_root, &moved_for_swap).map_err(|e| {
                    CommandError::system("test-swap", format!("move original: {e}"))
                })?;
                std::fs::rename(&replacement_root, &swap_root).map_err(|e| {
                    CommandError::system("test-swap", format!("install replacement: {e}"))
                })?;
                Ok(())
            },
            |_| Ok(()),
        )
        .expect_err("replacement refused");

        assert_eq!(error.reason(), "demo-reset-refused");
        let installed = ProjectDir::new(&root);
        assert_eq!(
            std::fs::read(installed.config_path()).expect("replacement bytes retained"),
            b"replacement bytes"
        );
        assert_eq!(
            std::fs::metadata(installed.config_path())
                .expect("replacement metadata retained")
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert!(ProjectDir::new(&moved).exists(), "original retained");
    }
}
