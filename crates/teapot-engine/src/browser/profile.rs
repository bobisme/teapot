//! Throwaway profile under the user's cache directory, removed on exit, stale
//! ones swept; crashpad redirected.
//!
//! Layout, every directory mode 0700:
//!
//! ```text
//! <cache>/browser-profiles/            the cache directory is teapot's own
//!   p-<pid>-<random>/                  one per launch
//!     owner                            "<pid> <start time> <pid namespace>"
//!     lock                             flock held by the owner while it lives
//!     profile/                         --user-data-dir
//!     home/  config/  cache/  data/    HOME, XDG_CONFIG_HOME, XDG_CACHE_HOME,
//!                                      XDG_DATA_HOME of the browser
//!     tmp/                             TMPDIR of the browser, or, when that
//!                                      path is too long for Chromium's socket,
//!                                      <temp>/tp-<random>, then `outer` here
//!                                      records it and a marker inside it
//!                                      proves it (token and profile path)
//! ```
//!
//! Why the environment too: Chromium writes outside `--user-data-dir`.
//! Crashpad writes `$XDG_CONFIG_HOME/<product>/Crash Reports` whatever the
//! profile (spike 5), and NSS keeps its certificate database in
//! `$HOME/.pki/nssdb`, and the singleton socket directory
//! `org.chromium.Chromium.*` goes to `$TMPDIR`. Pointing all five at the throwaway directory keeps
//! the user's real profile, `~/.config` and certificate store untouched, and
//! the whole tree goes with the profile. The cache directory is used rather
//! than the runtime directory because the latter is memory-backed and a
//! profile is tens to hundreds of megabytes (plan 16.2, change 5).
//!
//! A profile whose owner is gone is swept before every launch. Liveness is
//! the `lock` file: the owner holds an exclusive `flock` on it for as long as
//! it lives and the kernel drops the lock when it dies, SIGKILL included.
//! A lock belongs to the open file, not to a PID, so it works across PID
//! namespaces (an enforced engine runs in a new one on every playpen run) as
//! long as both sides see the same cache directory. A profile with no lock
//! file (made before the lock existed) falls back to the owner file: matched
//! by start time and PID namespace, and kept when the namespace differs.
//!
//! Owner: bn-1a5.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// The directory of profiles under the cache directory.
pub const PROFILES_DIR: &str = "browser-profiles";

/// The owner file in each profile.
pub const OWNER_FILE: &str = "owner";

/// The lock file in each profile.
pub const LOCK_FILE: &str = "lock";

/// The longest `TMPDIR` that leaves room for
/// `/org.chromium.Chromium.XXXXXX/SingletonSocket` under the 107 bytes of a
/// Unix socket path.
const TMP_PATH_MAX: usize = 107 - "/org.chromium.Chromium.XXXXXX/SingletonSocket".len();

/// Name prefix of a temp directory outside the profile.
const OUTER_TMP_PREFIX: &str = "tp-";

/// The marker file inside an outside temp directory. It holds the profile's
/// token and absolute path.
const OUTER_MARKER: &str = ".teapot-profile";

/// The file in a profile that records its outside temp directory: the token
/// and the directory's absolute path.
pub const OUTER_FILE: &str = "outer";

/// This process's user ID.
fn my_uid() -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(fs::metadata("/proc/self")?.uid())
}

/// Checks that `dir` is a private parent: a real directory (not a link),
/// owned by `uid`, mode exactly 0700. Nobody else can then rename entries
/// into or out of it.
fn verify_private_dir(dir: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a real directory", dir.display()));
    }
    if meta.uid() != uid {
        return Err(format!("{} is not owned by this user", dir.display()));
    }
    if meta.mode() & 0o7777 != 0o700 {
        return Err(format!("{} is not mode 0700", dir.display()));
    }
    Ok(())
}

/// Whether a directory with this owner and mode may be on the path to a
/// private parent: a directory, owned by root or by `me`, and not writable by
/// group or others, or sticky. Then no other user can rename it, or anything
/// in it that is not theirs: in a sticky directory an entry can be renamed
/// only by its owner, the directory's owner, or root.
const fn dir_ok(is_dir: bool, owner: u32, mode: u32, me: u32) -> Result<(), &'static str> {
    if !is_dir {
        Err("is not a real directory")
    } else if owner != 0 && owner != me {
        Err("is owned by another user")
    } else if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        Err("is writable by others and not sticky")
    } else {
        Ok(())
    }
}

/// Checks the literal path `path` (absolute, with no `.` or `..`) and every
/// ancestor of it, from `/` down to `path` itself, by [`dir_ok`]. A link
/// anywhere on it is refused (`symlink_metadata`, no follow; nothing is
/// canonicalized).
fn check_path_safe(path: &Path, me: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Component;
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!("{} is not a plain absolute path", path.display()));
    }
    for dir in path.ancestors() {
        let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        dir_ok(meta.is_dir(), meta.uid(), meta.mode(), me)
            .map_err(|why| format!("{} {why}", dir.display()))?;
    }
    Ok(())
}

/// A private parent that holds outside temp directories: private itself
/// ([`verify_private_dir`]) and on a safe path ([`check_path_safe`]).
fn verify_private_parent(dir: &Path, uid: u32) -> Result<(), String> {
    verify_private_dir(dir, uid)?;
    check_path_safe(dir, uid)
}

/// Makes (when `create`) and verifies one private parent `base/name`. The
/// base must be on a safe path first, so nothing is made in a bad one.
fn private_parent(base: &Path, name: &str, create: bool) -> Result<PathBuf, String> {
    let uid = my_uid().map_err(|e| e.to_string())?;
    check_path_safe(base, uid)?;
    let dir = base.join(name);
    if create {
        match private_dir(&dir) {
            Ok(()) => {}
            // Whoever made it, it is verified below; never chmod it.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
    }
    verify_private_parent(&dir, uid)?;
    Ok(dir)
}

/// The private parents that may hold an outside temp directory, in order:
/// `$XDG_RUNTIME_DIR/teapot-tp`, `<system temp>/teapot-<uid>`, then
/// `/tmp/teapot-<uid>` (short, so it fits when the others do not). One that
/// fails its checks is skipped with a warning.
fn private_parents() -> Vec<PathBuf> {
    let Ok(uid) = my_uid() else {
        return Vec::new();
    };
    let user = format!("teapot-{uid}");
    let mut wanted: Vec<(PathBuf, String)> = Vec::new();
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        wanted.push((PathBuf::from(runtime), "teapot-tp".to_owned()));
    }
    let temp = std::env::temp_dir();
    wanted.push((temp.clone(), user.clone()));
    if temp != Path::new("/tmp") {
        wanted.push((PathBuf::from("/tmp"), user));
    }
    let mut parents = Vec::new();
    for (base, name) in wanted {
        match private_parent(&base, &name, true) {
            Ok(dir) => parents.push(dir),
            Err(why) => {
                tracing::warn!(reason = %why, "not using this directory for the browser's temp files");
            }
        }
    }
    parents
}

/// A profile's outside temp directory and the token that proves it is the
/// profile's.
#[derive(Debug, Clone)]
struct Outer {
    dir: PathBuf,
    token: String,
}

fn random_hex<const N: usize>() -> io::Result<String> {
    let mut random = [0_u8; N];
    getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(random.iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    }))
}

/// What the marker in an outside directory must say for the profile `root`.
fn marker_text(token: &str, root: &Path) -> String {
    format!("{token}\n{}\n", hex_of(root))
}

/// A path as hex of its raw bytes: no loss when it is not UTF-8.
fn hex_of(path: &Path) -> String {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;
    path.as_os_str()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn path_of_hex(hex: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt as _;
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    Some(PathBuf::from(std::ffi::OsString::from_vec(bytes?)))
}

/// What the profile says about its outside directory.
fn outer_text(token: &str, dir: &Path) -> String {
    format!("{token}\n{}\n", hex_of(dir))
}

/// Reads a regular file of at most 4 KiB, not through a link.
fn read_plain_file(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    fs::read_to_string(path).ok()
}

/// The outside directory a profile recorded, when it wrote one.
fn recorded_outer(root: &Path) -> Option<Outer> {
    let text = read_plain_file(&root.join(OUTER_FILE))?;
    let (token, dir) = text.split_once('\n')?;
    let dir = dir.strip_suffix('\n')?;
    let dir = path_of_hex(dir)?;
    (!token.is_empty() && dir.is_absolute()).then(|| Outer {
        dir,
        token: token.to_owned(),
    })
}

/// Removes a profile's outside temp directory.
///
/// A name proves nothing, so it is removed only when all hold: its parent is
/// a private directory (real, ours, mode 0700) on a safe path (see
/// [`check_path_safe`]), it is a real directory
/// (`symlink_metadata`, no follow) owned by this user, and the
/// marker inside it is a regular file (not a link) that names this profile's
/// token and this profile's path. `remove_dir_all` does not follow links
/// inside it.
///
/// - Absent: nothing to do. `Ok`.
/// - Not proven ours: left alone with a warning, `Ok`. Nothing more can ever
///   prove it, so it must not hold the profile for ever.
/// - Ours, but not removable: `Err`; the caller keeps the profile, whose
///   record lets the next sweep try again.
fn remove_outer(root: &Path, outer: &Outer) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = match fs::symlink_metadata(&outer.dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mine = my_uid()?;
    let marked = read_plain_file(&outer.dir.join(OUTER_MARKER))
        .is_some_and(|text| text == marker_text(&outer.token, root));
    // Its parent must be a private one: only this user can rename entries
    // into or out of it, so what was checked below is what is removed.
    let private = outer
        .dir
        .parent()
        .is_some_and(|parent| verify_private_parent(parent, mine).is_ok());
    if !meta.is_dir() || meta.uid() != mine || !marked || !private {
        tracing::warn!(
            dir = %outer.dir.display(),
            profile = %root.display(),
            "not removing a temp directory that is not proven to be this profile's"
        );
        return Ok(());
    }
    // Sound because of the checks above: the parent is private (ours, 0700)
    // and every directory from `/` down to it is a real directory (no link)
    // owned by root or us, and either not writable by group or others or
    // sticky. So no other user can rename the parent, or any directory above
    // it, or the directory below it, between those checks and this removal:
    // in a sticky directory only the entry's owner, the directory's owner or
    // root can rename an entry. `remove_dir_all` does not follow links inside
    // the directory.
    match fs::remove_dir_all(&outer.dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => {
            tracing::warn!(profile = %root.display(), error = %e, "cannot remove the browser temp directory");
            Err(e)
        }
        Ok(()) => Ok(()),
    }
}

/// Mode of every directory teapot makes here.
pub const DIR_MODE: u32 = 0o700;

/// The process that owns a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// Its process ID.
    pub pid: u32,
    /// Field 22 of `/proc/<pid>/stat` (start time in clock ticks).
    pub start: u64,
    /// The `/proc/<pid>/ns/pid` link, such as `pid:[4026531836]`.
    pub pid_ns: String,
}

fn start_time(stat: &str) -> Option<u64> {
    // `pid (comm) state ppid ...`: comm may hold spaces and parentheses, so
    // count from the last `)`. Start time is field 22, the 20th after it.
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Field 3 of `/proc/<pid>/stat` is `Z` (exited, not yet reaped) or `X`.
fn is_zombie(stat: &str) -> bool {
    stat.rfind(')')
        .and_then(|i| stat[i + 1..].split_whitespace().next())
        .is_some_and(|state| state == "Z" || state == "X")
}

impl Owner {
    /// This process.
    #[must_use]
    pub fn this_process() -> Option<Self> {
        Self::of(std::process::id())
    }

    /// Process `pid`, as `/proc` shows it now; `None` when it is gone,
    /// a zombie included (an engine killed with SIGKILL whose parent has not
    /// reaped it yet is dead: bn-3mn).
    #[must_use]
    pub fn of(pid: u32) -> Option<Self> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        if is_zombie(&stat) {
            return None;
        }
        let pid_ns = fs::read_link(format!("/proc/{pid}/ns/pid"))
            .map_or_else(|_| String::new(), |p| p.display().to_string());
        Some(Self {
            pid,
            start: start_time(&stat)?,
            pid_ns,
        })
    }

    fn line(&self) -> String {
        format!("{} {} {}\n", self.pid, self.start, self.pid_ns)
    }

    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        Some(Self {
            pid: parts.next()?.parse().ok()?,
            start: parts.next()?.parse().ok()?,
            pid_ns: parts.next().unwrap_or_default().to_owned(),
        })
    }
}

/// A throwaway profile. Removed by [`Profile::remove`], or when dropped.
#[derive(Debug)]
pub struct Profile {
    root: PathBuf,
    removed: bool,
    /// The browser's `TMPDIR`: `root/tmp`, or, when that is too long for
    /// Chromium's singleton socket, the outside directory. Removed with the
    /// profile.
    tmp: PathBuf,
    /// The outside temp directory, when `tmp` is one.
    outer: Option<Outer>,
    /// Holds the owner's `flock`; closed (and so released) after the
    /// directory is removed, or by the kernel when the process dies.
    lock: File,
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(DIR_MODE).create(path)
}

fn write_private(path: &Path, text: &str) -> io::Result<()> {
    use std::io::Write as _;
    // A new file each time, so the mode is always ours.
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?
        .write_all(text.as_bytes())
}

fn private_dirs(path: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(path)
}

/// The directory of profiles under `cache`.
#[must_use]
pub fn profiles_dir(cache: &Path) -> PathBuf {
    cache.join(PROFILES_DIR)
}

impl Profile {
    /// Makes a fresh profile under `cache` (teapot's cache directory), owned
    /// by this process.
    ///
    /// # Errors
    ///
    /// The file system's error.
    pub fn create(cache: &Path) -> io::Result<Self> {
        Self::create_in(cache, &|| private_parents())
    }

    fn create_in(cache: &Path, parents: &dyn Fn() -> Vec<PathBuf>) -> io::Result<Self> {
        let owner = Owner::this_process()
            .ok_or_else(|| io::Error::other("cannot read this process in /proc"))?;
        let parent = profiles_dir(cache);
        private_dirs(&parent)?;
        let id = random_hex::<6>()?;
        let root = parent.join(format!("p-{}-{id}", owner.pid));
        // Not recursive: a name that exists already is an error, never reuse.
        private_dir(&root)?;
        // Lock first, so the directory is never seen unlocked and owned.
        let lock = match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.join(LOCK_FILE))
        {
            Ok(file) => file,
            Err(e) => {
                let _ = fs::remove_dir_all(&root);
                return Err(e);
            }
        };
        let tmp = root.join("tmp");
        let profile = Self {
            root,
            removed: false,
            tmp,
            outer: None,
            lock,
        };
        profile.lock.try_lock().map_err(|e| match e {
            TryLockError::Error(e) => e,
            TryLockError::WouldBlock => io::Error::other("a new profile lock is already held"),
        })?;
        for sub in ["profile", "home", "config", "cache", "data"] {
            private_dir(&profile.root.join(sub))?;
        }
        let mut profile = profile;
        profile.make_tmp(parents)?;
        fs::write(profile.root.join(OWNER_FILE), owner.line())?;
        Ok(profile)
    }

    /// Makes the browser's temp directory. Chromium makes
    /// `$TMPDIR/org.chromium.Chromium.XXXXXX/SingletonSocket`, a Unix socket
    /// path, and dies when that is over `sun_path`. So the first that fits is
    /// used: `<profile>/tmp`, then a `tp-<random>` directory in each of the
    /// private parents (see [`private_parents`]; never a directory other
    /// users can write).
    ///
    /// An outside directory is made exclusively (a name that exists is never
    /// reused; a new name is drawn), holds a marker with a fresh token and
    /// the profile's path, and is recorded in the profile with the same token.
    /// Cleanup trusts neither alone (see [`remove_outer`]).
    fn make_tmp(&mut self, parents: &dyn Fn() -> Vec<PathBuf>) -> io::Result<()> {
        let inner = self.root.join("tmp");
        if inner.as_os_str().len() <= TMP_PATH_MAX {
            return private_dir(&inner);
        }
        let mut tried = Vec::new();
        let uid = my_uid()?;
        for parent in &parents() {
            if let Err(why) = verify_private_parent(parent, uid) {
                tried.push(why);
                continue;
            }
            let probe = parent.join(format!("{OUTER_TMP_PREFIX}{}", random_hex::<6>()?));
            if probe.as_os_str().len() > TMP_PATH_MAX {
                tried.push(format!("{} (too long)", probe.display()));
                continue;
            }
            match self.make_outer(parent) {
                Ok(()) => return Ok(()),
                Err(e) => tried.push(format!("{} ({e})", parent.display())),
            }
        }
        Err(io::Error::other(format!(
            "no temp directory fits Chromium's socket path limit ({TMP_PATH_MAX} bytes before \
             /org.chromium.Chromium.XXXXXX/SingletonSocket); tried {}, {}; \
             set a shorter cache directory",
            inner.display(),
            tried.join(", ")
        )))
    }

    fn make_outer(&mut self, parent: &Path) -> io::Result<()> {
        let token = random_hex::<16>()?;
        let mut last = io::Error::other("no free name");
        for _ in 0..8 {
            let dir = parent.join(format!("{OUTER_TMP_PREFIX}{}", random_hex::<6>()?));
            // The record first: a crash after the directory exists but
            // before the marker is written still leaves a way to find it.
            write_private(&self.root.join(OUTER_FILE), &outer_text(&token, &dir))?;
            match private_dir(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    last = e;
                    continue;
                }
                Err(e) => return Err(e),
            }
            let outer = Outer { dir, token };
            if let Err(e) = write_private(
                &outer.dir.join(OUTER_MARKER),
                &marker_text(&outer.token, &self.root),
            ) {
                let _ = fs::remove_dir(&outer.dir);
                return Err(e);
            }
            self.tmp.clone_from(&outer.dir);
            self.outer = Some(outer);
            return Ok(());
        }
        Err(last)
    }

    /// The profile's own directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `--user-data-dir`.
    #[must_use]
    pub fn user_data_dir(&self) -> PathBuf {
        self.root.join("profile")
    }

    /// The variables pointed into the profile for the browser.
    #[must_use]
    pub fn env(&self) -> Vec<(&'static str, PathBuf)> {
        vec![
            ("HOME", self.root.join("home")),
            ("XDG_CONFIG_HOME", self.root.join("config")),
            ("XDG_CACHE_HOME", self.root.join("cache")),
            ("XDG_DATA_HOME", self.root.join("data")),
            // bn-gncm4: Chromium makes `org.chromium.Chromium.*` (its
            // singleton socket) in the temp directory, outside the profile.
            ("TMPDIR", self.tmp.clone()),
        ]
    }

    /// Removes the whole profile. True when it is gone.
    pub fn remove(&mut self) -> bool {
        if !self.removed {
            // A temp directory that cannot be removed keeps the profile and
            // its record of it, so the next sweep tries again.
            if let Some(outer) = &self.outer
                && remove_outer(&self.root, outer).is_err()
            {
                return false;
            }
            match fs::remove_dir_all(&self.root) {
                Ok(()) => self.removed = true,
                Err(e) if e.kind() == io::ErrorKind::NotFound => self.removed = true,
                Err(e) => {
                    tracing::warn!(profile = %self.root.display(), error = %e, "cannot remove the browser profile");
                }
            }
        }
        self.removed && fs::symlink_metadata(&self.root).is_err()
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Removes every profile under `cache` whose owner is gone.
///
/// Returns the directories removed. A profile whose lock is held is kept, whatever PID
/// namespace its owner is in. Only `p-*` directories (not symlinks) are
/// touched, and `remove_dir_all` does not follow symlinks.
#[must_use]
pub fn sweep(cache: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(profiles_dir(cache)) else {
        return Vec::new();
    };
    let here = Owner::this_process().map_or_else(String::new, |o| o.pid_ns);
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_profile = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("p-"))
            && fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
        if !is_profile {
            continue;
        }
        // The lock, when there is one, decides. Held by a live owner: keep.
        // Taken here: the owner is dead and we keep the lock while removing.
        let lock_path = path.join(LOCK_FILE);
        let lock = if fs::symlink_metadata(&lock_path).is_ok_and(|m| m.is_file()) {
            match OpenOptions::new().write(true).open(&lock_path) {
                Ok(file) => match file.try_lock() {
                    Ok(()) => Some(file),
                    Err(_) => continue,
                },
                Err(_) => continue,
            }
        } else {
            None
        };
        let recorded = fs::read_to_string(path.join(OWNER_FILE))
            .ok()
            .and_then(|t| Owner::parse(&t));
        let stale = match recorded {
            _ if lock.is_some() => true,
            // Half-made (no owner file yet) or damaged: nobody can use it.
            None => true,
            Some(owner) if owner.pid_ns != here => false,
            Some(owner) => Owner::of(owner.pid).is_none_or(|now| now.start != owner.start),
        };
        // An outside temp directory that cannot be removed keeps the profile
        // (and so its record of it) for the next sweep.
        if stale
            && recorded_outer(&path).is_none_or(|outer| remove_outer(&path, &outer).is_ok())
            && fs::remove_dir_all(&path).is_ok()
        {
            removed.push(path);
        }
        drop(lock);
    }
    removed
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use teapot_test_support::pipe::{Line, LineReader};

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("meta").permissions().mode() & 0o7777
    }

    #[test]
    fn a_profile_is_private_and_removed_on_drop() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cache = tmp.path().join("cache/teapot");
        let profile = Profile::create(&cache).expect("profile");
        let root = profile.root().to_owned();
        assert!(root.starts_with(profiles_dir(&cache)));
        assert_eq!(mode(&profiles_dir(&cache)), 0o700);
        assert_eq!(mode(&cache), 0o700);
        for sub in ["", "profile", "home", "config", "cache", "data"] {
            assert_eq!(mode(&root.join(sub)), 0o700, "{sub}");
        }
        assert_eq!(mode(&tmpdir_of(&profile)), 0o700, "tmp");
        assert_eq!(profile.user_data_dir(), root.join("profile"));
        let env = profile.env();
        assert!(
            env.iter()
                .filter(|(k, _)| *k != "TMPDIR")
                .all(|(_, p)| p.starts_with(&root))
        );
        assert!(env.iter().any(|(k, _)| *k == "XDG_CONFIG_HOME"));
        // bn-gncm4: the browser's temp directory goes with the profile: it is
        // `root/tmp`, or a `tp-<id>` directory outside it (never a link).
        let (_, tmpdir) = env.iter().find(|(k, _)| *k == "TMPDIR").expect("TMPDIR");
        assert!(tmpdir.is_dir());
        assert!(
            tmpdir == &root.join("tmp")
                || tmpdir
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("tp-"))
        );
        assert!(!fs::symlink_metadata(tmpdir).expect("meta").is_symlink());
        let tmpdir = tmpdir.clone();
        fs::write(root.join("profile/Local State"), "{}").expect("write");
        drop(profile);
        assert!(fs::symlink_metadata(&root).is_err());
        assert!(
            fs::symlink_metadata(&tmpdir).is_err(),
            "temp directory left"
        );
    }

    #[test]
    fn a_short_cache_path_keeps_the_temp_directory_inside_the_profile() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cache = tmp.path().join("c");
        let mut profile = Profile::create(&cache).expect("profile");
        // Too deep for a Unix socket only when the test directory is.
        if profile.root().join("tmp").as_os_str().len() > TMP_PATH_MAX {
            return; // skip-guard: depends on where the test directory is
        }
        let env = profile.env();
        let (_, tmpdir) = env.iter().find(|(k, _)| *k == "TMPDIR").expect("TMPDIR");
        assert_eq!(tmpdir, &profile.root().join("tmp"));
        assert!(!fs::symlink_metadata(tmpdir).expect("meta").is_symlink());
        assert!(profile.remove());
    }

    /// A short directory for outside temp directories, and a cache path deep
    /// enough that `<profile>/tmp` does not fit.
    fn short_parent() -> tempfile::TempDir {
        // skip-guard: test data, a short real directory
        let dir = tempfile::tempdir_in("/tmp").expect("short parent");
        // A private parent is mode 0700 whatever the umask made.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        dir
    }

    fn create_with(cache: &Path, parents: &[PathBuf]) -> io::Result<Profile> {
        let parents = parents.to_vec();
        Profile::create_in(cache, &|| parents.clone())
    }

    fn deep_cache(base: &Path) -> PathBuf {
        base.join("a".repeat(40)).join("b".repeat(40))
    }

    /// A directory whose path is exactly 59 bytes: an inherited `TMPDIR`
    /// that fits Chromium by itself (59 + 45 = 104) but not with `tp-<id>`.
    fn parent_of_59_bytes() -> (tempfile::TempDir, PathBuf) {
        let base = short_parent();
        let mut dir = base.path().to_owned();
        let fill = 59 - dir.as_os_str().len() - 1;
        dir.push("x".repeat(fill));
        assert_eq!(dir.as_os_str().len(), 59);
        fs::create_dir(&dir).expect("59-byte dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        (base, dir)
    }

    fn tmpdir_of(profile: &Profile) -> PathBuf {
        profile
            .env()
            .into_iter()
            .find_map(|(k, v)| (k == "TMPDIR").then_some(v))
            .expect("TMPDIR")
    }

    /// The owner dies without removing: its lock goes, the files stay.
    fn abandon(profile: Profile) {
        profile.lock.unlock().expect("unlock");
        std::mem::forget(profile);
    }

    #[test]
    fn a_deep_cache_path_gets_a_short_temp_directory_removed_with_the_profile() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let mut profile =
            create_with(&deep_cache(tmp.path()), &[parent.path().to_owned()]).expect("profile");
        let root = profile.root().to_owned();
        let tmpdir = tmpdir_of(&profile);
        assert_eq!(tmpdir.parent(), Some(parent.path()));
        assert!(
            tmpdir
                .file_name()
                .expect("name")
                .to_string_lossy()
                .starts_with("tp-")
        );
        assert!(tmpdir.join(OUTER_MARKER).is_file());
        // Room for Chromium's singleton socket path, and outside the profile.
        let socket = tmpdir.join("org.chromium.Chromium.XXXXXX/SingletonSocket");
        assert!(socket.as_os_str().len() <= 107, "{}", socket.display());
        assert!(tmpdir.is_dir());
        // The profile records it (verified by the marker, not trusted).
        let recorded = recorded_outer(&root).expect("recorded");
        assert_eq!(recorded.dir, tmpdir);
        fs::create_dir(tmpdir.join("org.chromium.Chromium.XXXXXX")).expect("singleton dir");
        assert!(profile.remove());
        assert!(
            fs::symlink_metadata(&tmpdir).is_err(),
            "temp directory left"
        );
    }

    #[test]
    fn a_59_byte_inherited_temp_directory_still_launches_with_a_deep_cache() {
        // The old code used the inherited TMPDIR as it was: 59 + 45 = 104.
        // `tp-<id>` there is 120 bytes; the next parent fits.
        let tmp = tempfile::tempdir().expect("tmp");
        let (_base, long) = parent_of_59_bytes();
        let short = short_parent();
        let mut profile = create_with(
            &deep_cache(tmp.path()),
            &[long.clone(), short.path().to_owned()],
        )
        .expect("a candidate that fits is used");
        let tmpdir = tmpdir_of(&profile);
        assert!(tmpdir.starts_with(short.path()), "{}", tmpdir.display());
        assert!(
            tmpdir
                .join("org.chromium.Chromium.XXXXXX/SingletonSocket")
                .as_os_str()
                .len()
                <= 107
        );
        assert_eq!(fs::read_dir(&long).expect("read").count(), 0);
        assert!(profile.remove());
        assert!(fs::symlink_metadata(&tmpdir).is_err());
    }

    #[test]
    fn when_nothing_fits_the_launch_fails_naming_the_limit_and_leaves_nothing() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (_base, long) = parent_of_59_bytes();
        let cache = deep_cache(tmp.path());
        let error = create_with(&cache, &[long]).expect_err("nothing fits");
        let text = error.to_string();
        assert!(text.contains(&TMP_PATH_MAX.to_string()), "{text}");
        assert!(text.contains("too long"), "{text}");
        assert_eq!(
            fs::read_dir(profiles_dir(&cache)).expect("dir").count(),
            0,
            "the half-made profile is removed"
        );
    }

    /// A directory with a file KEEP that nothing may delete.
    fn victim(base: &Path, name: &str) -> PathBuf {
        let dir = base.join(name);
        fs::create_dir_all(&dir).expect("victim");
        fs::write(dir.join("KEEP"), "x").expect("keep");
        dir
    }

    #[test]
    fn a_stale_profile_with_the_name_of_a_directory_deletes_nothing() {
        // The reviewer's reproducer: /tmp/tp-aaaaaaaaaaaa/KEEP and a stale
        // p-1-aaaaaaaaaaaa with no owner and no lock.
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let keep = victim(parent.path(), "tp-aaaaaaaaaaaa");
        let cache = tmp.path().to_owned();
        let forged = profiles_dir(&cache).join("p-1-aaaaaaaaaaaa");
        private_dirs(&forged).expect("forged");
        assert_eq!(sweep(&cache), vec![forged.clone()]);
        assert!(keep.join("KEEP").exists(), "the name alone deleted it");
        // The same, with a record that points at it (no marker inside).
        private_dirs(&forged).expect("forged");
        write_private(&forged.join(OUTER_FILE), &outer_text("abc", &keep)).expect("record");
        assert_eq!(sweep(&cache), vec![forged]);
        assert!(
            keep.join("KEEP").exists(),
            "an unmarked directory was deleted"
        );
    }

    /// A deep-cache profile with an outside directory, and the directory.
    fn outside_profile(base: &Path, parent: &Path) -> (Profile, PathBuf) {
        let profile = create_with(&deep_cache(base), &[parent.to_owned()]).expect("profile");
        let dir = tmpdir_of(&profile);
        fs::write(dir.join("KEEP"), "x").expect("keep");
        (profile, dir)
    }

    #[test]
    fn a_marker_with_the_wrong_token_keeps_the_directory() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let (mut profile, dir) = outside_profile(tmp.path(), parent.path());
        let root = profile.root().to_owned();
        fs::write(dir.join(OUTER_MARKER), marker_text("not-the-token", &root)).expect("marker");
        assert!(
            profile.remove(),
            "an unproven directory does not pin the profile"
        );
        assert!(
            dir.join("KEEP").exists(),
            "a marker with another token was trusted"
        );
        assert!(fs::symlink_metadata(&root).is_err());
    }

    #[test]
    fn a_marker_that_is_a_link_keeps_the_directory() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let (mut profile, dir) = outside_profile(tmp.path(), parent.path());
        let good = fs::read_to_string(dir.join(OUTER_MARKER)).expect("marker");
        let elsewhere = tmp.path().join("marker-copy");
        fs::write(&elsewhere, good).expect("copy");
        fs::remove_file(dir.join(OUTER_MARKER)).expect("rm");
        std::os::unix::fs::symlink(&elsewhere, dir.join(OUTER_MARKER)).expect("link");
        assert!(profile.remove());
        assert!(dir.join("KEEP").exists(), "a linked marker was trusted");
    }

    #[test]
    fn a_marker_for_another_profile_path_keeps_the_directory() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let (mut profile, dir) = outside_profile(tmp.path(), parent.path());
        let token = recorded_outer(profile.root()).expect("recorded").token;
        fs::write(
            dir.join(OUTER_MARKER),
            marker_text(&token, Path::new("/some/other/profile")),
        )
        .expect("marker");
        assert!(profile.remove());
        assert!(
            dir.join("KEEP").exists(),
            "a marker for another path was trusted"
        );
    }

    #[test]
    fn a_record_that_points_elsewhere_deletes_nothing_there() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let (profile, dir) = outside_profile(tmp.path(), parent.path());
        let root = profile.root().to_owned();
        let other = victim(tmp.path(), "tp-other");
        // The record names another directory, which has no marker.
        let token = recorded_outer(&root).expect("recorded").token;
        write_private(&root.join(OUTER_FILE), &outer_text(&token, &other)).expect("forge");
        abandon(profile);
        assert_eq!(sweep(&deep_cache(tmp.path())), vec![root]);
        assert!(other.join("KEEP").exists(), "the record was trusted");
        assert!(
            dir.join("KEEP").exists(),
            "the real one is left too: nothing proved it"
        );
    }

    #[test]
    fn sweep_removes_the_outside_directory_after_the_temp_directory_changed() {
        // The creator's TMPDIR was parent-a; this sweep knows nothing of it.
        let tmp = tempfile::tempdir().expect("tmp");
        let parent_a = short_parent();
        let (profile, dir) = outside_profile(tmp.path(), parent_a.path());
        let root = profile.root().to_owned();
        abandon(profile);
        assert_eq!(sweep(&deep_cache(tmp.path())), vec![root]);
        assert!(fs::symlink_metadata(&dir).is_err(), "temp directory left");
    }

    #[test]
    fn an_existing_directory_is_never_reused_as_the_outside_directory() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let mut profile =
            create_with(&deep_cache(tmp.path()), &[parent.path().to_owned()]).expect("profile");
        let dir = tmpdir_of(&profile);
        // Another profile in the same parent gets a different directory.
        let other =
            create_with(&deep_cache(tmp.path()), &[parent.path().to_owned()]).expect("other");
        assert_ne!(tmpdir_of(&other), dir);
        assert!(profile.remove());
        assert!(tmpdir_of(&other).is_dir(), "removing one took the other's");
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    #[test]
    fn a_parent_that_others_can_write_is_refused_as_a_candidate() {
        let tmp = tempfile::tempdir().expect("tmp");
        let uid = my_uid().expect("uid");
        for mode in [0o770, 0o707, 0o777, 0o755, 0o500] {
            let parent = short_parent();
            chmod(parent.path(), mode);
            assert!(verify_private_dir(parent.path(), uid).is_err(), "{mode:o}");
            let error = create_with(&deep_cache(tmp.path()), &[parent.path().to_owned()])
                .expect_err("refused");
            assert!(error.to_string().contains("0700"), "{error}");
            chmod(parent.path(), 0o700);
        }
    }

    #[test]
    fn a_private_parent_that_is_a_link_or_not_ours_is_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let uid = my_uid().expect("uid");
        let real = short_parent();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(real.path(), &link).expect("link");
        assert!(verify_private_dir(real.path(), uid).is_ok());
        assert!(
            verify_private_dir(&link, uid).is_err(),
            "a link was accepted"
        );
        assert!(create_with(&deep_cache(tmp.path()), &[link]).is_err());
        let not_ours = verify_private_dir(real.path(), uid.wrapping_add(1)).expect_err("owner");
        assert!(not_ours.contains("not owned"), "{not_ours}");
        let file = tmp.path().join("file");
        fs::write(&file, "").expect("file");
        assert!(verify_private_dir(&file, uid).is_err());
    }

    #[test]
    fn a_directory_on_the_path_must_be_ours_or_root_and_not_open_to_renames() {
        let me = 1000;
        // Ours or root's, not writable by group or others: fine.
        assert!(dir_ok(true, me, 0o755, me).is_ok());
        assert!(dir_ok(true, 0, 0o755, me).is_ok());
        assert!(dir_ok(true, me, 0o700, me).is_ok());
        // Another user's: refused, whatever the mode.
        let other = dir_ok(true, 4242, 0o700, me).expect_err("another owner");
        assert!(other.contains("another user"), "{other}");
        assert!(dir_ok(true, 4242, 0o1777, me).is_err());
        // Writable by group or others and not sticky: refused.
        for mode in [0o775, 0o757, 0o777, 0o770, 0o702] {
            assert!(dir_ok(true, me, mode, me).is_err(), "{mode:o}");
            assert!(dir_ok(true, 0, mode, me).is_err(), "{mode:o}");
        }
        // Sticky, ours or root's: fine.
        assert!(dir_ok(true, me, 0o1777, me).is_ok());
        assert!(dir_ok(true, 0, 0o1777, me).is_ok());
        // Not a directory (a link, a file): refused.
        assert!(dir_ok(false, me, 0o755, me).is_err());
    }

    #[test]
    fn the_whole_path_to_a_private_parent_is_checked_on_the_real_file_system() {
        let uid = my_uid().expect("uid");
        let base = short_parent();
        let inner = base.path().join("inner");
        private_dir(&inner).expect("inner");
        chmod(&inner, 0o755);
        let parent = inner.join("teapot-1");
        // Our own directories on a root-owned sticky /tmp: accepted.
        assert!(check_path_safe(&inner, uid).is_ok());
        assert!(private_parent(&inner, "teapot-1", true).is_ok());
        assert!(verify_private_parent(&parent, uid).is_ok());
        // Sticky and ours: accepted.
        chmod(&inner, 0o1777);
        assert!(check_path_safe(&inner, uid).is_ok());
        // Group or other writable and not sticky, anywhere above: refused.
        chmod(&inner, 0o775);
        assert!(check_path_safe(&inner, uid).is_err());
        assert!(verify_private_parent(&parent, uid).is_err());
        assert!(private_parent(&inner, "other", true).is_err());
        assert!(
            fs::symlink_metadata(inner.join("other")).is_err(),
            "made in a bad base"
        );
        chmod(&inner, 0o755);
        chmod(base.path(), 0o777);
        let above = check_path_safe(&inner, uid).expect_err("above the base");
        assert!(above.contains("not sticky"), "{above}");
        chmod(base.path(), 0o700);
        // A link anywhere on the path: refused; nothing is canonicalized.
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&inner, &link).expect("link");
        assert!(check_path_safe(&link, uid).is_err());
        assert!(check_path_safe(&link.join("teapot-1"), uid).is_err());
        assert!(verify_private_parent(&link.join("teapot-1"), uid).is_err());
        assert!(private_parent(&link, "x", true).is_err());
        // `..`, `.` and relative paths are refused.
        assert!(check_path_safe(&inner.join("..").join("inner"), uid).is_err());
        assert!(
            check_path_safe(&inner.join("."), uid).is_ok(),
            "`.` is dropped by Path"
        );
        assert!(check_path_safe(Path::new("relative"), uid).is_err());
        // A missing directory, and one that is another user's (a value
        // check: `dir_ok` above) are refused.
        assert!(check_path_safe(&inner.join("missing"), uid).is_err());
        // An existing private parent with another mode is refused and left.
        let loose = inner.join("loose");
        fs::create_dir(&loose).expect("loose");
        chmod(&loose, 0o755);
        assert!(private_parent(&inner, "loose", true).is_err());
        assert_eq!(mode(&loose), 0o755, "chmod of a directory we did not make");
        // The real /tmp (root, sticky) is on a safe path.
        assert!(check_path_safe(Path::new("/tmp"), uid).is_ok()); // skip-guard: the host's /tmp
    }

    #[test]
    fn a_base_that_fails_is_not_a_candidate_and_a_recorded_path_that_fails_is_not_deleted() {
        let tmp = tempfile::tempdir().expect("tmp");
        let base = short_parent();
        let above = base.path().join("above");
        private_dir(&above).expect("above");
        let parent = above.join("teapot-1");
        private_dir(&parent).expect("parent");
        let mut profile =
            create_with(&deep_cache(tmp.path()), std::slice::from_ref(&parent)).expect("profile");
        let dir = tmpdir_of(&profile);
        fs::write(dir.join("KEEP"), "x").expect("keep");
        // Another user could now rename `above`: the directory is not
        // deleted, and the profile is not pinned.
        chmod(&above, 0o777);
        assert!(profile.remove());
        assert!(dir.join("KEEP").exists(), "deleted below an open directory");
        // And the same path is not a candidate.
        let error = create_with(&deep_cache(tmp.path()), &[parent]).expect_err("refused");
        assert!(error.to_string().contains("not sticky"), "{error}");
        chmod(&above, 0o700);
    }

    #[test]
    fn a_record_into_a_parent_that_is_not_private_deletes_nothing() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let (mut profile, dir) = outside_profile(tmp.path(), parent.path());
        // The parent became writable by others after the directory was made.
        chmod(parent.path(), 0o777);
        assert!(
            profile.remove(),
            "an unproven directory does not pin the profile"
        );
        assert!(dir.join("KEEP").exists(), "removed inside a shared parent");
        chmod(parent.path(), 0o700);
    }

    #[test]
    fn an_outside_directory_under_a_non_utf8_path_is_found_and_removed_by_the_sweep() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = tempfile::tempdir().expect("tmp");
        let base = short_parent();
        let odd = base.path().join(std::ffi::OsStr::from_bytes(b"p\xffq"));
        private_dir(&odd).expect("odd");
        let profile =
            create_with(&deep_cache(tmp.path()), std::slice::from_ref(&odd)).expect("profile");
        let root = profile.root().to_owned();
        let dir = tmpdir_of(&profile);
        assert!(dir.starts_with(&odd));
        assert_eq!(recorded_outer(&root).expect("recorded").dir, dir);
        abandon(profile);
        assert_eq!(sweep(&deep_cache(tmp.path())), vec![root]);
        assert!(fs::symlink_metadata(&dir).is_err(), "temp directory left");
    }

    #[test]
    fn a_sweep_never_deletes_an_old_unmarked_directory_in_a_private_parent() {
        // The reviewer's reproducer: an old, unmarked tp-backup/KEEP in the
        // private parent. Nothing is deleted without its marker.
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let backup = victim(parent.path(), "tp-backup");
        let two_days = fs::metadata(parent.path())
            .and_then(|m| m.modified())
            .expect("mtime")
            - std::time::Duration::from_hours(48);
        File::open(&backup)
            .expect("open")
            .set_modified(two_days)
            .expect("age");
        let profile = create_with(
            &deep_cache(tmp.path()),
            std::slice::from_ref(&parent.path().to_owned()),
        )
        .expect("profile");
        let root = profile.root().to_owned();
        abandon(profile);
        assert_eq!(sweep(&deep_cache(tmp.path())), vec![root]);
        assert!(
            backup.join("KEEP").exists(),
            "an unmarked directory was swept"
        );
    }

    #[test]
    fn a_link_in_place_of_the_temp_directory_is_not_followed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let victim = tmp.path().join("victim");
        fs::create_dir(&victim).expect("victim");
        fs::write(victim.join("KEEP"), "x").expect("keep");
        let mut profile =
            create_with(&deep_cache(tmp.path()), &[parent.path().to_owned()]).expect("profile");
        let tmpdir = tmpdir_of(&profile);
        fs::remove_dir_all(&tmpdir).expect("remove");
        std::os::unix::fs::symlink(&victim, &tmpdir).expect("swap");
        assert!(profile.remove());
        assert!(victim.join("KEEP").exists(), "followed the swapped link");
        fs::remove_file(&tmpdir).expect("clean");
    }

    /// Makes `tmpdir` impossible to empty (a read-only subdirectory).
    /// False when this user can empty it anyway (root).
    fn lock_down(tmpdir: &Path) -> bool {
        let nested = tmpdir.join("nested");
        fs::create_dir(&nested).expect("nested");
        fs::write(nested.join("secret"), "x").expect("secret");
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o500)).expect("chmod");
        // A user that ignores modes can write here anyway.
        if fs::write(nested.join("probe"), "").is_ok() {
            fs::remove_file(nested.join("probe")).expect("probe");
            return false;
        }
        true
    }

    fn unlock(tmpdir: &Path) {
        fs::set_permissions(tmpdir.join("nested"), fs::Permissions::from_mode(0o700))
            .expect("chmod back");
    }

    #[test]
    fn a_failed_outer_removal_is_reported_and_kept_for_a_retry() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let mut profile =
            create_with(&deep_cache(tmp.path()), &[parent.path().to_owned()]).expect("profile");
        let root = profile.root().to_owned();
        let tmpdir = tmpdir_of(&profile);
        if !lock_down(&tmpdir) {
            unlock(&tmpdir);
            return; // skip-guard: running as a user that ignores modes
        }
        assert!(!profile.remove(), "reported as not removed");
        assert!(
            root.exists(),
            "the profile is kept, so the name can be recomputed"
        );
        assert!(tmpdir.join("nested/secret").exists());
        unlock(&tmpdir);
        assert!(profile.remove(), "the retry succeeds");
        assert!(fs::symlink_metadata(&tmpdir).is_err());
        assert!(fs::symlink_metadata(&root).is_err());
    }

    #[test]
    fn a_failed_outer_removal_in_the_sweep_keeps_the_profile_for_the_next_one() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let parents = &[parent.path().to_owned()];
        let cache = deep_cache(tmp.path());
        let profile = create_with(&cache, parents).expect("profile");
        let root = profile.root().to_owned();
        let tmpdir = tmpdir_of(&profile);
        if !lock_down(&tmpdir) {
            unlock(&tmpdir);
            return; // skip-guard: running as a user that ignores modes
        }
        abandon(profile);
        assert_eq!(sweep(&cache), Vec::<PathBuf>::new());
        assert!(root.exists());
        unlock(&tmpdir);
        assert_eq!(sweep(&cache), vec![root]);
        assert!(
            fs::symlink_metadata(&tmpdir).is_err(),
            "temp directory left"
        );
    }

    #[test]
    fn sweep_removes_the_temp_directory_of_a_gone_owner() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let parents = &[parent.path().to_owned()];
        let cache = deep_cache(tmp.path());
        let profile = create_with(&cache, parents).expect("profile");
        let root = profile.root().to_owned();
        let outer = tmpdir_of(&profile);
        abandon(profile);
        assert!(outer.is_dir());
        assert_eq!(sweep(&cache), vec![root]);
        assert!(fs::symlink_metadata(&outer).is_err(), "temp directory left");
    }

    #[test]
    fn sweep_removes_only_profiles_of_gone_owners() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cache = tmp.path().to_owned();
        let mut live = Profile::create(&cache).expect("live");
        let parent = profiles_dir(&cache);
        let here = Owner::this_process().expect("me");
        // A dead owner: same namespace, a start time that is not ours.
        let dead = parent.join("p-1-dead");
        fs::create_dir(&dead).expect("dead");
        fs::write(
            dead.join(OWNER_FILE),
            Owner {
                pid: here.pid,
                start: here.start + 1,
                pid_ns: here.pid_ns,
            }
            .line(),
        )
        .expect("owner");
        let broken = parent.join("p-2-broken");
        fs::create_dir(&broken).expect("broken");
        let elsewhere = parent.join("p-3-elsewhere");
        fs::create_dir(&elsewhere).expect("elsewhere");
        fs::write(elsewhere.join(OWNER_FILE), "1 1 pid:[1]\n").expect("owner");
        let other = parent.join("not-a-profile");
        fs::create_dir(&other).expect("other");

        let mut removed = sweep(&cache);
        removed.sort();
        assert_eq!(removed, [dead, broken]);
        assert!(live.root().exists());
        assert!(elsewhere.exists());
        assert!(other.exists());
        assert!(live.remove());
    }

    /// An owner in another PID namespace is judged by its lock alone: a live
    /// holder keeps the profile, and once it is killed (`SIGKILL`) the sweep removes
    /// it. The holder is `sh` holding a `flock(1)` lock, a stand-in for the
    /// enforced engine (a real playpen run is not started here).
    #[test]
    fn sweep_by_lock_survives_a_foreign_namespace_and_sigkill() {
        let tmp = tempfile::tempdir().expect("tmp");
        let cache = tmp.path().to_owned();
        let dir = profiles_dir(&cache).join("p-9-foreign");
        private_dirs(&dir).expect("dir");
        fs::write(dir.join(OWNER_FILE), "1 1 pid:[1]\n").expect("owner");
        fs::write(dir.join(LOCK_FILE), "").expect("lock");
        // The shell locks fd 9 with flock(1), says `ready` on its stdout
        // pipe only after flock(1) has returned (so no child still shares
        // the lock), then becomes `sleep`: the one process killed below is
        // the only holder of the lock.
        let mut holder = std::process::Command::new("sh")
            .arg("-c")
            .arg(r#"exec 9>>"$1"; flock --exclusive 9; echo ready; exec sleep 600"#)
            .arg("sh")
            .arg(dir.join(LOCK_FILE))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("sh, flock(1) and sleep are needed");
        // Wait (a 30 s hang guard) for that line; end of file means the
        // shell exited without it.
        let lines = LineReader::spawn(holder.stdout.take().expect("piped"));
        let said = lines.recv_within(std::time::Duration::from_secs(30));
        if said != Line::Text("ready".to_owned()) {
            let _ = holder.kill();
            let _ = holder.wait();
            panic!("the holder did not take the lock and say ready: {said:?}");
        }
        assert_eq!(sweep(&cache), Vec::<PathBuf>::new());
        assert!(dir.exists());
        holder.kill().expect("SIGKILL");
        let _ = holder.wait();
        assert_eq!(sweep(&cache), std::slice::from_ref(&dir));
        assert!(!dir.exists());
    }

    #[test]
    fn start_time_survives_odd_process_names() {
        let stat = "42 (a) b (c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777 19";
        assert_eq!(start_time(stat), Some(777));
        assert!(!is_zombie(stat));
        assert!(is_zombie("42 (a) Z) Z 1 2 3"));
        assert!(!is_zombie("42 (Z) S 1"));
    }

    #[test]
    fn a_zombie_owner_is_gone() {
        // A child that has exited and is not reaped yet.
        let mut child = std::process::Command::new("/bin/true") // skip-guard: a fixture program, run with expect: the test fails without it
            .spawn()
            .expect("spawn");
        let pid = child.id();
        // Bounded by steps, not the clock (engine code never reads it):
        // 3000 steps of 10 ms is a 30 s hang guard.
        let mut steps = 0;
        while Owner::of(pid).is_some() {
            steps += 1;
            assert!(steps < 3000, "never seen as a zombie");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            fs::metadata(format!("/proc/{pid}")).is_ok(),
            "reaped too early"
        );
        let _ = child.wait();
    }
}
