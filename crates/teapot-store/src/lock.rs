//! The engine lock: an exclusive advisory lock on `.teapot/lock`, held by the
//! engine for its whole life (plan 5.1).
//!
//! - Taken with `std::fs::File::try_lock` (on Linux `flock(2)`), so the
//!   kernel releases it when the engine exits for any reason, crash included.
//!   There is no "stale lock" to clean up: a lock file nobody holds is simply
//!   taken over, and [`EngineLock::previous`] says who had written it last.
//! - The holder writes its pid and engine instance ID into the file, so a
//!   second engine fails with [`LockError::Held`] naming the holder.
//! - The lock belongs to the open file, not the process: a second
//!   [`EngineLock::acquire`] in the same process fails too. The file is opened
//!   close-on-exec (std's default), so child processes never inherit it.
//! - Read-only opens never take it (`crate::open::open_read`).
//!
//! Start-up, migrations, recovery (bn-2qj) and stale-socket removal (bn-2rt)
//! all happen while it is held.
//!
//! Owner: bn-2my. Used by bn-2qj (recovery under the lock) and bn-2rt (start-up
//! and stale-socket removal under the lock).

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The most bytes read from a lock file: it holds one short JSON line, and a
/// hostile project must not make us read a huge one.
const MAX_HOLDER_LEN: u64 = 1024;

/// How many times [`EngineLock::acquire`] looks again at a lock that is held
/// but names no holder, and how long it waits between looks (100 ms in all).
const HELD_RETRIES: u32 = 20;
const HELD_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(5);

/// Who holds (or last held) the engine lock, as written in the lock file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holder {
    /// Process ID of the engine.
    pub pid: u32,
    /// The engine instance ID (bn-2rt's handshake carries the same value).
    pub instance: String,
}

/// The engine lock could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another engine holds the lock. `holder` is what it wrote in the lock
    /// file; `None` when the file was unreadable or not yet written.
    #[error("another teapot engine is running for this project ({})",
        holder.as_ref().map_or_else(
            || "holder unknown".to_owned(),
            |h| format!("pid {}, instance {}", h.pid, h.instance)))]
    Held {
        /// The lock file.
        path: PathBuf,
        /// What the holder wrote.
        holder: Option<Holder>,
    },
    /// The lock file is a symbolic link or not a regular file.
    #[error("{} is not a regular file; refusing to use it as the engine lock", path.display())]
    NotAFile {
        /// The lock file.
        path: PathBuf,
    },
    /// The lock file could not be opened or written.
    #[error("engine lock {}: {source}", path.display())]
    Io {
        /// The lock file.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
}

/// The held engine lock. Dropping it releases the lock.
#[derive(Debug)]
pub struct EngineLock {
    file: File,
    path: PathBuf,
    holder: Holder,
    previous: Option<Holder>,
}

impl EngineLock {
    /// Takes the lock at `path` (`ProjectDir::lock_path`), creating the file
    /// mode 0600 if missing, and writes `instance` and this process's pid into
    /// it. Never blocks.
    ///
    /// Most callers want [`crate::project::ProjectDir::acquire`], which also
    /// creates the project and migrates it under the lock.
    ///
    /// # Errors
    ///
    /// [`LockError::Held`] when another engine holds it; [`LockError::NotAFile`]
    /// for a symlink or a directory; [`LockError::Io`] otherwise.
    pub fn acquire(path: &Path, instance: &str) -> Result<Self, LockError> {
        let io_err = |source| LockError::Io {
            path: path.to_owned(),
            source,
        };
        if let Ok(meta) = path.symlink_metadata()
            && !meta.file_type().is_file()
        {
            return Err(LockError::NotAFile {
                path: path.to_owned(),
            });
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(io_err)?;
        let mut attempt = 0;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) => {
                    let holder = read_holder(&mut file);
                    // An engine writes its line as soon as it has the lock, so
                    // a held lock with no holder line is either an engine in
                    // that instant or a brief shared probe from
                    // `EngineLock::holder`. Look again a few times before
                    // reporting it.
                    if holder.is_some() || attempt == HELD_RETRIES {
                        return Err(LockError::Held {
                            path: path.to_owned(),
                            holder,
                        });
                    }
                    attempt += 1;
                    std::thread::sleep(HELD_RETRY_DELAY);
                }
                Err(TryLockError::Error(e)) => return Err(io_err(e)),
            }
        }
        let previous = read_holder(&mut file);
        let holder = Holder {
            pid: std::process::id(),
            instance: instance.to_owned(),
        };
        write_holder(&mut file, &holder).map_err(io_err)?;
        Ok(Self {
            file,
            path: path.to_owned(),
            holder,
            previous,
        })
    }

    /// Reads who holds the lock at `path`, without taking it: `None` when
    /// nobody does (or the file does not exist). For `proxy status` and engine
    /// discovery.
    ///
    /// It tests by taking a shared lock for an instant. An engine starting in
    /// that instant does not fail: [`EngineLock::acquire`] looks again for up
    /// to 100 ms when a held lock names no holder.
    ///
    /// # Errors
    ///
    /// [`LockError::Io`] when the file exists but cannot be opened or tested.
    pub fn holder(path: &Path) -> Result<Option<Holder>, LockError> {
        let io_err = |source| LockError::Io {
            path: path.to_owned(),
            source,
        };
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(e)),
        };
        // A shared lock succeeds only when no engine holds the exclusive one.
        match file.try_lock_shared() {
            Ok(()) => Ok(None),
            Err(TryLockError::WouldBlock) => Ok(read_holder(&mut file)),
            Err(TryLockError::Error(e)) => Err(io_err(e)),
        }
    }

    /// The lock file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What this engine wrote into the lock file.
    #[must_use]
    pub const fn holder_info(&self) -> &Holder {
        &self.holder
    }

    /// What the lock file held when it was taken over: the last engine that
    /// held it and did not clean up (it crashed or was killed). `None` after a
    /// clean shutdown or for a new project. A caller that finds one knows the
    /// previous engine's socket may be stale (bn-2rt).
    #[must_use]
    pub const fn previous(&self) -> Option<&Holder> {
        self.previous.as_ref()
    }
}

impl Drop for EngineLock {
    fn drop(&mut self) {
        // A clean shutdown empties the file, so the next engine's `previous`
        // is `None`. Closing the file releases the lock.
        let _ = self.file.set_len(0);
        let _ = self.file.unlock();
    }
}

/// Parses the holder from the start of `file`; `None` for an empty, long or
/// malformed file.
fn read_holder(file: &mut File) -> Option<Holder> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut text = Vec::new();
    file.take(MAX_HOLDER_LEN).read_to_end(&mut text).ok()?;
    serde_json::from_slice(&text).ok()
}

fn write_holder(file: &mut File, holder: &Holder) -> io::Result<()> {
    let mut line = serde_json::to_vec(holder).map_err(io::Error::other)?;
    line.push(b'\n');
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&line)?;
    file.flush()
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Stdio};

    use super::*;

    /// The child process of `held_by_another_process`.
    const CHILD_ENV: &str = "TEAPOT_TEST_LOCK_PATH";

    #[test]
    fn second_acquire_fails_naming_the_holder() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        let first = EngineLock::acquire(&path, "first").expect("first");
        assert_eq!(first.previous(), None);
        let err = EngineLock::acquire(&path, "second").expect_err("held");
        match err {
            LockError::Held { holder, .. } => assert_eq!(
                holder,
                Some(Holder {
                    pid: std::process::id(),
                    instance: "first".to_owned()
                })
            ),
            other => panic!("{other}"),
        }
        assert_eq!(
            EngineLock::holder(&path)
                .expect("holder")
                .map(|h| h.instance),
            Some("first".to_owned())
        );
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(first);
        assert_eq!(EngineLock::holder(&path).expect("holder"), None);
        let again = EngineLock::acquire(&path, "second").expect("released");
        // Clean shutdown emptied the file.
        assert_eq!(again.previous(), None);
    }

    #[test]
    fn stale_file_is_taken_over() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        std::fs::write(&path, br#"{"pid":999999,"instance":"crashed"}"#).expect("write");
        assert_eq!(EngineLock::holder(&path).expect("holder"), None);
        let lock = EngineLock::acquire(&path, "new").expect("take over");
        assert_eq!(
            lock.previous().map(|h| h.instance.as_str()),
            Some("crashed")
        );
        let on_disk: Holder =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
        assert_eq!(&on_disk, lock.holder_info());
    }

    #[test]
    fn garbage_in_the_lock_file_is_tolerated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        std::fs::write(&path, vec![b'x'; 10_000]).expect("write");
        let lock = EngineLock::acquire(&path, "new").expect("take over");
        assert_eq!(lock.previous(), None);
    }

    #[test]
    fn symlink_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, b"").expect("write");
        let path = dir.path().join("lock");
        std::os::unix::fs::symlink(&target, &path).expect("symlink");
        assert!(matches!(
            EngineLock::acquire(&path, "x"),
            Err(LockError::NotAFile { .. })
        ));
    }

    /// Run as a child process by `held_by_another_process`: takes the lock,
    /// says so on stdout, and holds it until stdin closes.
    #[test]
    #[ignore = "helper process for held_by_another_process"]
    fn child_holds_lock() {
        let Some(path) = std::env::var_os(CHILD_ENV) else {
            return;
        };
        let _lock = EngineLock::acquire(Path::new(&path), "child").expect("child lock");
        println!("locked");
        let mut sink = String::new();
        let _ = io::stdin().read_line(&mut sink);
    }

    #[test]
    fn held_by_another_process() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        let mut child = Command::new(std::env::current_exe().expect("exe"))
            .args([
                "--exact",
                "lock::tests::child_holds_lock",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, &path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let pid = child.id();
        let mut out = BufReader::new(child.stdout.take().expect("stdout"));
        let mut line = String::new();
        while !line.contains("locked") {
            line.clear();
            assert!(out.read_line(&mut line).expect("read") > 0, "child ended");
        }
        let err = EngineLock::acquire(&path, "parent").expect_err("held");
        assert!(
            matches!(&err, LockError::Held { holder: Some(h), .. } if h.pid == pid && h.instance == "child"),
            "{err}"
        );
        assert!(err.to_string().contains(&format!("pid {pid}")));
        // Killing the holder releases the lock; its file content stays behind
        // and is reported as the previous holder.
        child.kill().expect("kill");
        child.wait().expect("wait");
        let lock = EngineLock::acquire(&path, "parent").expect("after kill");
        assert_eq!(lock.previous().map(|h| h.pid), Some(pid));
    }
}
