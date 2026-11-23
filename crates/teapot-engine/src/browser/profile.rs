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
//! ```
//!
//! Why the environment too: Chromium writes outside `--user-data-dir`.
//! Crashpad writes `$XDG_CONFIG_HOME/<product>/Crash Reports` whatever the
//! profile (spike 5), and NSS keeps its certificate database in
//! `$HOME/.pki/nssdb`. Pointing all four at the throwaway directory keeps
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
    /// Holds the owner's `flock`; closed (and so released) after the
    /// directory is removed, or by the kernel when the process dies.
    lock: File,
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(DIR_MODE).create(path)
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
        let owner = Owner::this_process()
            .ok_or_else(|| io::Error::other("cannot read this process in /proc"))?;
        let parent = profiles_dir(cache);
        private_dirs(&parent)?;
        let mut random = [0_u8; 6];
        getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
        let id = random.iter().fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        });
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
        let profile = Self {
            root,
            removed: false,
            lock,
        };
        profile.lock.try_lock().map_err(|e| match e {
            TryLockError::Error(e) => e,
            TryLockError::WouldBlock => io::Error::other("a new profile lock is already held"),
        })?;
        for sub in ["profile", "home", "config", "cache", "data"] {
            private_dir(&profile.root.join(sub))?;
        }
        fs::write(profile.root.join(OWNER_FILE), owner.line())?;
        Ok(profile)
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
        ]
    }

    /// Removes the whole profile. True when it is gone.
    pub fn remove(&mut self) -> bool {
        if !self.removed {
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
        if stale && fs::remove_dir_all(&path).is_ok() {
            removed.push(path);
        }
        drop(lock);
    }
    removed
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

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
        assert_eq!(profile.user_data_dir(), root.join("profile"));
        let env = profile.env();
        assert!(env.iter().all(|(_, p)| p.starts_with(&root)));
        assert!(env.iter().any(|(k, _)| *k == "XDG_CONFIG_HOME"));
        fs::write(root.join("profile/Local State"), "{}").expect("write");
        drop(profile);
        assert!(fs::symlink_metadata(&root).is_err());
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
        let stdout = holder.stdout.take().expect("piped");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead as _;
            let mut line = String::new();
            let read = std::io::BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send((read.is_ok(), line));
        });
        let said = rx.recv_timeout(std::time::Duration::from_secs(30));
        if !said
            .as_ref()
            .is_ok_and(|(ok, line)| *ok && line == "ready\n")
        {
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
        let mut child = std::process::Command::new("/bin/true")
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
