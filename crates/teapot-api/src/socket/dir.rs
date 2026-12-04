//! Where the control socket lives, and the checks that make it the user's own.
//!
//! Owner: bn-2rt.
//!
//! ```text
//! <runtime>/                      $XDG_RUNTIME_DIR/teapot (core::dirs::runtime_dir)
//!   <project-id>/                 0700, owned by the user, holds nothing else
//!     control.sock                0600
//! ```
//!
//! The directory is per project so that the `--enforce` launcher can
//! `--expose` it to the sandbox alone: an exposed directory lets the sandbox
//! connect to every socket in it (spike 5), so it must hold only this one.
//! The path is derived from the project ID; nothing stored in the project
//! names it.
//!
//! Security rests on these modes plus the peer check on every accepted
//! connection ([`check_peer`]). The socket is bound inside the directory
//! after the directory has been checked to be 0700, so there is never a
//! moment when the socket is reachable by anyone else, whatever the umask.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use thiserror::Error;

use super::protocol::reason;
use crate::registry::{ArgClass, CommandLine, ErrorClass, Failure};

/// The socket's file name inside its project directory.
pub const SOCKET_NAME: &str = "control.sock";

/// The target's `sockaddr_un.sun_path` capacity in bytes, reserving one byte
/// for the terminating NUL.
pub const MAX_SOCKET_PATH: usize = {
    // Infer the array length from the field type so struct padding is irrelevant.
    const fn sun_path_len<const N: usize>(
        _: fn(&libc::sockaddr_un) -> &[libc::c_char; N],
    ) -> usize {
        N
    }

    sun_path_len(|addr| &addr.sun_path) - 1
};

/// A project ID, validated as 32 lower-case hex digits, so it is always a
/// single safe path component.
///
/// The same form as `teapot_store::project::ProjectId`'s `Display`; this
/// crate cannot name that type (teapot-store will depend on this crate), so
/// callers convert with `ProjectKey::parse(&id.to_string())`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProjectKey(String);

/// Text that is not a project ID.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0:?} is not a project ID (32 lower-case hex digits)")]
pub struct BadProjectKey(pub String);

impl ProjectKey {
    /// Validates a project ID.
    ///
    /// # Errors
    ///
    /// [`BadProjectKey`] for anything but 32 lower-case hex digits.
    pub fn parse(text: &str) -> Result<Self, BadProjectKey> {
        if text.len() == 32
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(BadProjectKey(teapot_core::redact::cut_for_message(
                text, 64,
            )))
        }
    }

    /// The ID as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ProjectKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The socket directory or socket is not safe to use, or cannot be made.
#[derive(Debug, Error)]
pub enum SocketDirError {
    /// The socket path is longer than a Unix socket address can hold.
    #[error(
        "the control socket path {} is {len} bytes, longer than the {max} a Unix socket allows",
        path.display()
    )]
    PathTooLong {
        /// The socket path.
        path: PathBuf,
        /// Its length in bytes.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// A directory on the path is a symbolic link.
    #[error("{} is a symbolic link; refusing to use it for the control socket", path.display())]
    Symlink {
        /// The directory.
        path: PathBuf,
    },
    /// The path exists but is not a directory.
    #[error("{} is not a directory", path.display())]
    NotADirectory {
        /// The path.
        path: PathBuf,
    },
    /// The directory belongs to another user.
    #[error("{} belongs to uid {owner}, not to this user (uid {uid})", path.display())]
    NotOwned {
        /// The directory.
        path: PathBuf,
        /// Its owner.
        owner: u32,
        /// Our uid.
        uid: u32,
    },
    /// The directory's mode lets others in.
    #[error("{} has mode {mode:04o}; it must be {want:04o}", path.display())]
    Mode {
        /// The directory.
        path: PathBuf,
        /// What it has.
        mode: u32,
        /// What it must have.
        want: u32,
    },
    /// The socket directory holds something besides teapot's socket.
    #[error(
        "{} holds {entry:?}; the socket directory must hold only {SOCKET_NAME}, \
         because an enforced run exposes everything in it",
        path.display()
    )]
    Foreign {
        /// The directory.
        path: PathBuf,
        /// The first entry that is not ours.
        entry: String,
    },
    /// The socket path exists and is not a socket.
    #[error("{} exists and is not a socket", path.display())]
    NotASocket {
        /// The path.
        path: PathBuf,
    },
    /// An I/O error.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
}

impl Failure for SocketDirError {
    fn class(&self) -> ErrorClass {
        ErrorClass::System
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::PathTooLong { .. } => reason::SOCKET_PATH_TOO_LONG,
            _ => reason::SOCKET_UNSAFE,
        }
    }

    fn fix(&self) -> Option<CommandLine> {
        match self {
            Self::PathTooLong { .. } => Some(CommandLine::fixed(
                "set XDG_RUNTIME_DIR to a shorter directory you own, such as /run/user/$(id -u)",
            )),
            Self::Mode { path, want, .. } => Some(CommandLine::with_classed(
                "chmod {} {}",
                &[
                    (ArgClass::Kept, &format!("{want:o}")),
                    (ArgClass::Filter, &path.display()),
                ],
            )),
            Self::Foreign { path, entry } => Some(CommandLine::with_classed(
                "rm -r {}",
                &[(ArgClass::Filter, &path.join(entry).display())],
            )),
            _ => None,
        }
    }
}

/// The paths of one project's control socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketPaths {
    runtime: PathBuf,
    dir: PathBuf,
    socket: PathBuf,
}

impl SocketPaths {
    /// The paths for `project` under `runtime` (`core::dirs::runtime_dir`).
    ///
    /// # Errors
    ///
    /// [`SocketDirError::PathTooLong`] when the socket path does not fit in
    /// a Unix socket address; the fix is a shorter runtime directory.
    pub fn new(runtime: &Path, project: &ProjectKey) -> Result<Self, SocketDirError> {
        let dir = runtime.join(project.as_str());
        let socket = dir.join(SOCKET_NAME);
        let len = socket.as_os_str().len();
        if len > MAX_SOCKET_PATH {
            return Err(SocketDirError::PathTooLong {
                path: socket,
                len,
                max: MAX_SOCKET_PATH,
            });
        }
        Ok(Self {
            runtime: runtime.to_owned(),
            dir,
            socket,
        })
    }

    /// The runtime directory (`$XDG_RUNTIME_DIR/teapot`).
    #[must_use]
    pub fn runtime(&self) -> &Path {
        &self.runtime
    }

    /// The project's socket directory: what `--enforce` exposes.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The socket.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Creates what is missing of the runtime and socket directories (mode
    /// 0700) and checks both, as [`SocketPaths::check`] does. For the engine
    /// at start-up and for the `--enforce` launcher, which must create the
    /// directory on the host before the sandbox starts (inside, it cannot).
    ///
    /// # Errors
    ///
    /// As [`SocketPaths::check`], or [`SocketDirError::Io`] when a directory
    /// cannot be made.
    pub fn prepare(&self) -> Result<(), SocketDirError> {
        let uid = own_uid();
        if fs::symlink_metadata(&self.runtime).is_err() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.runtime)
                .map_err(|source| io_err(&self.runtime, source))?;
        }
        check_parent(&self.runtime, uid)?;
        match DirBuilder::new().mode(0o700).create(&self.dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(io_err(&self.dir, source)),
        }
        check_socket_dir(&self.dir, uid)
    }

    /// Removes this project's socket directory when it is empty. For a clean
    /// engine stop, after the socket file has gone. A directory that still
    /// holds anything, or is already gone, is left alone.
    pub fn remove_dir(&self) {
        let _ = fs::remove_dir(&self.dir);
    }

    /// Removes empty socket directories that engines of other projects left
    /// behind (a crash, or an older teapot that never removed them).
    ///
    /// Only real directories we own, named like a project ID, other than
    /// this project's, and not modified within `grace` are considered, and
    /// removal is `rmdir`, which fails on a directory that holds a socket.
    /// A live engine's directory holds its socket, so it is never touched;
    /// `grace` covers an engine that has made its directory but not yet
    /// bound. Returns how many were removed.
    #[must_use]
    pub fn sweep_stale(&self, grace: std::time::Duration) -> usize {
        let Ok(entries) = fs::read_dir(&self.runtime) else {
            return 0;
        };
        let uid = own_uid();
        let now = std::time::SystemTime::now();
        let mut removed = 0;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if ProjectKey::parse(name).is_err()
                || self.dir.file_name() == Some(entry.file_name().as_os_str())
            {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_dir() || meta.uid() != uid {
                continue;
            }
            let idle = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age >= grace);
            if idle && fs::remove_dir(&path).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    /// Checks, without creating anything, that the runtime directory is the
    /// user's and not writable by others, and that the socket directory is
    /// a real directory, owned by the user, mode 0700 and holding nothing but
    /// the socket. Clients run it before they connect.
    ///
    /// # Errors
    ///
    /// [`SocketDirError::Symlink`], [`SocketDirError::NotOwned`],
    /// [`SocketDirError::Mode`], [`SocketDirError::Foreign`],
    /// [`SocketDirError::NotADirectory`], or [`SocketDirError::Io`] (a
    /// directory that does not exist is `Io` with `NotFound`).
    pub fn check(&self) -> Result<(), SocketDirError> {
        let uid = own_uid();
        check_parent(&self.runtime, uid)?;
        check_socket_dir(&self.dir, uid)
    }
}

fn io_err(path: &Path, source: io::Error) -> SocketDirError {
    SocketDirError::Io {
        path: path.to_owned(),
        source,
    }
}

/// This process's real uid.
#[must_use]
pub fn own_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn dir_meta(path: &Path) -> Result<fs::Metadata, SocketDirError> {
    let meta = fs::symlink_metadata(path).map_err(|source| io_err(path, source))?;
    if meta.file_type().is_symlink() {
        return Err(SocketDirError::Symlink {
            path: path.to_owned(),
        });
    }
    if !meta.is_dir() {
        return Err(SocketDirError::NotADirectory {
            path: path.to_owned(),
        });
    }
    Ok(meta)
}

/// The runtime directory: a real directory, ours, writable by nobody else.
fn check_parent(path: &Path, uid: u32) -> Result<(), SocketDirError> {
    let meta = dir_meta(path)?;
    if meta.uid() != uid {
        return Err(SocketDirError::NotOwned {
            path: path.to_owned(),
            owner: meta.uid(),
            uid,
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(SocketDirError::Mode {
            path: path.to_owned(),
            mode,
            want: 0o700,
        });
    }
    Ok(())
}

/// The socket directory: a real directory, ours, exactly 0700, holding at
/// most our socket.
fn check_socket_dir(path: &Path, uid: u32) -> Result<(), SocketDirError> {
    let meta = dir_meta(path)?;
    if meta.uid() != uid {
        return Err(SocketDirError::NotOwned {
            path: path.to_owned(),
            owner: meta.uid(),
            uid,
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode != 0o700 {
        return Err(SocketDirError::Mode {
            path: path.to_owned(),
            mode,
            want: 0o700,
        });
    }
    let entries = fs::read_dir(path).map_err(|source| io_err(path, source))?;
    for entry in entries {
        let entry = entry.map_err(|source| io_err(path, source))?;
        let name = entry.file_name();
        if name != SOCKET_NAME {
            return Err(SocketDirError::Foreign {
                path: path.to_owned(),
                entry: name.to_string_lossy().into_owned(),
            });
        }
    }
    Ok(())
}

/// What is at the socket path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketFile {
    /// Nothing.
    Absent,
    /// A socket owned by the user.
    Socket {
        /// Device of the inode.
        dev: u64,
        /// The inode.
        ino: u64,
    },
}

/// Looks at the socket path without following a symbolic link.
///
/// # Errors
///
/// [`SocketDirError::NotASocket`] for anything but a socket (a symbolic link
/// included); [`SocketDirError::NotOwned`] for a socket owned by someone else.
pub fn socket_file(path: &Path) -> Result<SocketFile, SocketDirError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            let uid = own_uid();
            if meta.uid() != uid {
                return Err(SocketDirError::NotOwned {
                    path: path.to_owned(),
                    owner: meta.uid(),
                    uid,
                });
            }
            Ok(SocketFile::Socket {
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        Ok(_) => Err(SocketDirError::NotASocket {
            path: path.to_owned(),
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(SocketFile::Absent),
        Err(source) => Err(io_err(path, source)),
    }
}

/// A connecting peer that is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("refused a control-socket peer with uid {peer}; only uid {own} may connect")]
pub struct PeerRefused {
    /// The peer's uid.
    pub peer: u32,
    /// The engine's uid.
    pub own: u32,
}

/// The peer check: only a process of the engine's own user may use the
/// socket. Root is refused too: the modes already keep everyone else out, so
/// a peer of another uid means something is wrong.
///
/// # Errors
///
/// [`PeerRefused`] when the uids differ.
pub const fn check_peer(peer_uid: u32, own_uid: u32) -> Result<(), PeerRefused> {
    if peer_uid == own_uid {
        Ok(())
    } else {
        Err(PeerRefused {
            peer: peer_uid,
            own: own_uid,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn key() -> ProjectKey {
        ProjectKey::parse(ID).expect("id")
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    #[test]
    fn project_keys_are_validated() {
        assert_eq!(key().as_str(), ID);
        for bad in [
            "",
            "../../etc",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef/123456789abcdef",
        ] {
            assert!(ProjectKey::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn prepare_makes_0700_directories() {
        let tmp = tempfile::tempdir().expect("tmp");
        let runtime = tmp.path().join("run/teapot");
        let paths = SocketPaths::new(&runtime, &key()).expect("paths");
        paths.prepare().expect("prepare");
        for dir in [paths.runtime(), paths.dir()] {
            let mode = fs::metadata(dir).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", dir.display());
        }
        assert_eq!(paths.socket(), runtime.join(ID).join(SOCKET_NAME));
        // Idempotent.
        paths.prepare().expect("again");
        paths.check().expect("check");
    }

    #[test]
    fn remove_dir_removes_only_an_empty_directory() {
        let tmp = tempfile::tempdir().expect("tmp");
        let paths = SocketPaths::new(&tmp.path().join("teapot"), &key()).expect("paths");
        paths.prepare().expect("prepare");
        fs::write(paths.socket(), b"x").expect("file");
        paths.remove_dir();
        assert!(paths.dir().exists(), "a directory holding the socket stays");
        fs::remove_file(paths.socket()).expect("rm");
        paths.remove_dir();
        assert!(!paths.dir().exists());
        paths.remove_dir();
    }

    #[test]
    fn sweep_removes_only_old_empty_directories_of_other_projects() {
        let tmp = tempfile::tempdir().expect("tmp");
        let runtime = tmp.path().join("teapot");
        let paths = SocketPaths::new(&runtime, &key()).expect("paths");
        paths.prepare().expect("prepare");
        let make = |name: &str| {
            let dir = runtime.join(name);
            fs::create_dir(&dir).expect("dir");
            dir
        };
        let stale = make("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let live = make("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        fs::write(live.join(SOCKET_NAME), b"").expect("socket stand-in");
        let foreign = make("not-a-project-id");
        let young = make("cccccccccccccccccccccccccccccccc");
        // Own directory: empty, but this engine's, so left to its own stop.
        assert_eq!(paths.sweep_stale(std::time::Duration::ZERO), 3 - 1);
        assert!(!stale.exists() && !young.exists());
        assert!(live.exists() && foreign.exists() && paths.dir().exists());

        let young = make("dddddddddddddddddddddddddddddddd");
        assert_eq!(paths.sweep_stale(std::time::Duration::from_secs(3600)), 0);
        assert!(young.exists(), "an engine still starting is left alone");
    }

    #[test]
    fn sweep_leaves_symlinks_alone() {
        let tmp = tempfile::tempdir().expect("tmp");
        let runtime = tmp.path().join("teapot");
        let paths = SocketPaths::new(&runtime, &key()).expect("paths");
        paths.prepare().expect("prepare");
        let target = tmp.path().join("elsewhere");
        fs::create_dir(&target).expect("target");
        let link = runtime.join("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        assert_eq!(paths.sweep_stale(std::time::Duration::ZERO), 0);
        assert!(link.symlink_metadata().is_ok() && target.exists());
    }

    #[test]
    fn wider_modes_are_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let paths = SocketPaths::new(&tmp.path().join("teapot"), &key()).expect("paths");
        paths.prepare().expect("prepare");

        chmod(paths.dir(), 0o750);
        let err = paths.prepare().expect_err("0750 dir");
        assert!(
            matches!(err, SocketDirError::Mode { mode: 0o750, .. }),
            "{err}"
        );
        assert_eq!(
            err.fix().as_ref().map(CommandLine::as_str),
            Some(format!("chmod 700 {}", paths.dir().display()).as_str())
        );
        chmod(paths.dir(), 0o700);

        chmod(paths.runtime(), 0o777);
        assert!(matches!(
            paths.check(),
            Err(SocketDirError::Mode { mode: 0o777, .. })
        ));
        // Group-readable but not writable is fine for the parent.
        chmod(paths.runtime(), 0o750);
        paths.check().expect("0750 parent");
    }

    #[test]
    fn symlinks_are_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let runtime = tmp.path().join("teapot");
        fs::create_dir(&runtime).expect("mkdir");
        chmod(&runtime, 0o700);
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).expect("mkdir");
        chmod(&elsewhere, 0o700);
        std::os::unix::fs::symlink(&elsewhere, runtime.join(ID)).expect("symlink");
        let paths = SocketPaths::new(&runtime, &key()).expect("paths");
        assert!(matches!(
            paths.prepare(),
            Err(SocketDirError::Symlink { .. })
        ));

        // A symlinked runtime directory too.
        let linked = tmp.path().join("linked");
        std::os::unix::fs::symlink(&runtime, &linked).expect("symlink");
        let paths = SocketPaths::new(&linked, &key()).expect("paths");
        assert!(matches!(paths.check(), Err(SocketDirError::Symlink { .. })));

        // A symlink in place of the socket.
        let paths = SocketPaths::new(&elsewhere, &key()).expect("paths");
        paths.prepare().expect("prepare");
        std::os::unix::fs::symlink("/dev/null", paths.socket()).expect("symlink");
        assert!(matches!(
            socket_file(paths.socket()),
            Err(SocketDirError::NotASocket { .. })
        ));
    }

    #[test]
    fn foreign_entries_are_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let paths = SocketPaths::new(tmp.path(), &key()).expect("paths");
        chmod(tmp.path(), 0o700);
        paths.prepare().expect("prepare");
        fs::write(paths.dir().join("other.sock"), b"").expect("write");
        let err = paths.check().expect_err("foreign");
        assert!(matches!(&err, SocketDirError::Foreign { entry, .. } if entry == "other.sock"));
        assert_eq!(err.reason(), reason::SOCKET_UNSAFE);
    }

    #[test]
    fn a_file_in_place_of_the_directory_is_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        chmod(tmp.path(), 0o700);
        fs::write(tmp.path().join(ID), b"").expect("write");
        let paths = SocketPaths::new(tmp.path(), &key()).expect("paths");
        assert!(matches!(
            paths.prepare(),
            Err(SocketDirError::NotADirectory { .. })
        ));
    }

    #[test]
    fn path_too_long_is_a_typed_error_with_the_fix() {
        #[cfg(target_os = "linux")]
        assert_eq!(MAX_SOCKET_PATH, 107);
        #[cfg(target_os = "macos")]
        assert_eq!(MAX_SOCKET_PATH, 103);

        let project = key();
        let path_overhead = project.as_str().len() + SOCKET_NAME.len() + 3; // three slashes
        let mut runtime_name = "r".repeat(MAX_SOCKET_PATH - path_overhead);
        let root = Path::new("/");
        let fits = SocketPaths::new(&root.join(&runtime_name), &project).expect("fits exactly");
        assert_eq!(fits.socket().as_os_str().len(), MAX_SOCKET_PATH);
        let addr = std::os::unix::net::SocketAddr::from_pathname(fits.socket()).expect("fits std");
        assert_eq!(addr.as_pathname(), Some(fits.socket()));

        runtime_name.push('r');
        let err = SocketPaths::new(&root.join(&runtime_name), &project).expect_err("one byte over");
        let SocketDirError::PathTooLong { path, len, max } = &err else {
            panic!("{err}");
        };
        assert_eq!((*len, *max), (MAX_SOCKET_PATH + 1, MAX_SOCKET_PATH));
        assert!(std::os::unix::net::SocketAddr::from_pathname(path).is_err());
        assert_eq!(err.reason(), reason::SOCKET_PATH_TOO_LONG);
        assert!(err.fix().expect("fix").contains("XDG_RUNTIME_DIR"));
    }

    #[test]
    fn peer_check_accepts_only_the_same_uid() {
        assert_eq!(check_peer(1000, 1000), Ok(()));
        assert_eq!(
            check_peer(1001, 1000),
            Err(PeerRefused {
                peer: 1001,
                own: 1000
            })
        );
        assert!(check_peer(0, 1000).is_err(), "root is refused too");
        assert!(check_peer(65534, 1000).is_err(), "an unmapped uid");
    }
}
