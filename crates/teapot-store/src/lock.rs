//! The engine lock: an exclusive advisory lock on `.teapot/lock`, held by the
//! engine for its whole life (plan 5.1).
//!
//! - Taken with `std::fs::File::try_lock` (on Linux `flock(2)`), so the
//!   kernel releases it when the engine exits for any reason, crash included.
//!   There is no "stale lock" to clean up: a lock file nobody holds is simply
//!   taken over, and [`EngineLock::previous`] says who had written it last.
//! - The holder writes its pid and engine instance ID into the file, so a
//!   second engine fails with [`LockError::Held`] naming the holder.
//! - The lock belongs to the open file description, not the process: a
//!   second [`EngineLock::acquire`] in the same process fails too. The file is
//!   opened close-on-exec (std's default), so a child process (playpen, a
//!   browser) holds a copy of the descriptor only between its fork and its
//!   exec, never for its life. A crashed engine's lock therefore outlives it
//!   by at most that window, which `acquire`'s bounded retry covers; a clean
//!   drop unlocks the description explicitly, which releases every copy at
//!   once. Never hand this descriptor to a child or fork without exec.
//! - Read-only opens never take it (`crate::open::open_read`).
//!
//! Start-up, migrations, recovery (bn-2qj) and stale-socket removal (bn-2rt)
//! all happen while it is held.
//!
//! Owner: bn-2my. Used by bn-2qj (recovery under the lock) and bn-2rt (start-up
//! and stale-socket removal under the lock).

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// The most bytes read from a lock file: it holds one short JSON line, and a
/// hostile project must not make us read a huge one.
const MAX_HOLDER_LEN: u64 = 1024;

/// How many times [`EngineLock::acquire`] looks again at a held lock before
/// it reports [`LockError::Held`], and how long it waits between looks
/// (100 ms in all). A real engine holds the lock for its whole life, so the
/// wait costs nothing but 100 ms on a start that fails anyway; it lets the
/// brief holds that are not an engine (see `acquire`) go away.
pub(crate) const HELD_RETRIES: u32 = 20;
pub(crate) const HELD_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(5);

/// Who holds (or last held) the engine lock, as written in the lock file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holder {
    /// Process ID of the engine.
    pub pid: u32,
    /// The engine instance ID (bn-2rt's handshake carries the same value).
    pub instance: String,
}

impl Holder {
    /// The command that holds the project for a write of its own, with no
    /// engine (`ProjectDir::lock_offline`); `None` for an engine. Such a
    /// record's instance is the command's word and this very pid, which no
    /// engine's is.
    #[must_use]
    pub fn command(&self) -> Option<&str> {
        self.instance
            .strip_suffix(&self.pid.to_string())
            .and_then(|word| word.strip_suffix('-'))
            .filter(|word| !word.is_empty())
    }
}

/// Who holds the project, for people.
fn held_words(holder: Option<&Holder>) -> String {
    let Some(h) = holder else {
        return "another teapot engine or command holds this project (holder unknown)".to_owned();
    };
    let Some(word) = h.command() else {
        return format!(
            "another teapot engine is running for this project (pid {}, instance {})",
            h.pid, h.instance
        );
    };
    format!(
        "another teapot command ({word}, pid {}) is at work on this project, and no engine runs; try again when it has ended",
        h.pid
    )
}

/// The engine lock could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another engine holds the lock. `holder` is what it wrote in the lock
    /// file; `None` when the file was unreadable or not yet written.
    #[error("{}", held_words(holder.as_ref()))]
    Held {
        /// The lock file.
        path: PathBuf,
        /// What the holder wrote.
        holder: Option<Holder>,
    },
    /// The lock is held, but its record names nobody that can be read: empty
    /// (a holder starting or leaving), long or malformed. Only
    /// [`EngineLock::holder`] returns it. The lock is held, so it is never
    /// read as "free".
    #[error("the engine lock {} is held by an unknown process (its record cannot be read)", path.display())]
    HeldUnknown {
        /// The lock file.
        path: PathBuf,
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

impl LockError {
    /// This error of a lock that was reached another way than by its `path`.
    pub(crate) fn named(self, path: PathBuf) -> Self {
        match self {
            Self::Held { holder, .. } => Self::Held { path, holder },
            Self::HeldUnknown { .. } => Self::HeldUnknown { path },
            Self::NotAFile { .. } => Self::NotAFile { path },
            Self::Io { source, .. } => Self::Io { path, source },
        }
    }
}

/// The held engine lock. Dropping it releases the lock.
#[derive(Debug)]
pub struct EngineLock {
    file: File,
    path: PathBuf,
    holder: Holder,
    previous: Option<Holder>,
    locked_root: Option<Arc<File>>,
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
        Self::acquire_named(path, path, instance)
    }

    /// Takes the lock through `open_path` while retaining `path` as its stable,
    /// user-facing project identity.
    ///
    /// Destructive project maintenance opens the store directory first and
    /// reaches the lock through that held directory descriptor. That prevents
    /// a later project-path replacement from redirecting the lock open, while
    /// callers of [`EngineLock::path`] still see the ordinary project path.
    pub(crate) fn acquire_named(
        open_path: &Path,
        path: &Path,
        instance: &str,
    ) -> Result<Self, LockError> {
        let io_err = |source| LockError::Io {
            path: path.to_owned(),
            source,
        };
        if let Ok(meta) = open_path.symlink_metadata()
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
            .open(open_path)
            .map_err(io_err)?;
        let mut attempt = 0;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) => {
                    // The file names who wrote it last, not who holds the lock
                    // now, so a named holder is a claim to check, not proof.
                    // Brief holds that are not a running engine:
                    // - an engine between taking the lock and writing its line
                    //   (the file is empty or names the last, crashed engine);
                    // - a shared probe from `EngineLock::holder` in another
                    //   process, over a file a crashed engine left behind;
                    // - a child that a crashed engine (or another thread of
                    //   ours) was spawning: it holds a copy of the locked
                    //   descriptor until its exec closes it.
                    // Look again for a bounded time before reporting it.
                    if attempt == HELD_RETRIES {
                        return Err(LockError::Held {
                            path: path.to_owned(),
                            holder: read_holder(&mut file),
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
            locked_root: None,
        })
    }

    /// Keeps the acquired project's root flock with the engine lock even
    /// when the caller takes only this field from `Acquired`.
    pub(crate) fn with_locked_root(mut self, root: Arc<File>) -> Self {
        self.locked_root = Some(root);
        self
    }

    /// Reads who holds the lock at `path`, without taking it: `None` when
    /// nobody does (or the file does not exist). For `proxy status` and engine
    /// discovery.
    ///
    /// It tests by taking a shared lock for an instant and releasing it
    /// explicitly (so a child spawned by another thread in that instant cannot
    /// keep it). An engine starting in that instant does not fail:
    /// [`EngineLock::acquire`] looks again for up to 100 ms before it reports
    /// a held lock.
    ///
    /// # Errors
    ///
    /// [`LockError::NotAFile`] when it is a symbolic link, a FIFO or anything
    /// but a regular file (it is not followed or waited on);
    /// [`LockError::Io`] when the file exists but cannot be opened or tested;
    /// [`LockError::HeldUnknown`] when the lock is held and its record stays
    /// unreadable (`None` is returned only after a shared lock was actually
    /// taken, never as the end of a wait: bn-3t691).
    pub fn holder(path: &Path) -> Result<Option<Holder>, LockError> {
        let io_err = |source| LockError::Io {
            path: path.to_owned(),
            source,
        };
        // bn-21o9: the lock file is in the project, which may come from
        // someone else. A FIFO there must not make every command wait for a
        // writer, and a link must not name another project's lock (and so
        // route this project's commands to that project's engine): opened
        // without following a link or waiting, and only a regular file is a
        // lock, as `acquire` requires.
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
            .bits()
            .cast_signed();
        let mut file = match OpenOptions::new().read(true).custom_flags(flags).open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) if path.symlink_metadata().is_ok_and(|m| !m.is_file()) => {
                return Err(LockError::NotAFile {
                    path: path.to_owned(),
                });
            }
            Err(e) => return Err(io_err(e)),
        };
        if !file.metadata().map_err(io_err)?.is_file() {
            return Err(LockError::NotAFile {
                path: path.to_owned(),
            });
        }
        // A shared lock succeeds only when no engine holds the exclusive one.
        match file.try_lock_shared() {
            Ok(()) => {
                // Release it explicitly rather than by closing the file. The
                // lock belongs to the open file description, and a child that
                // another thread is spawning right now holds a copy of this
                // descriptor until its exec closes it. Closing only our copy
                // would leave the shared lock held for that window, and an
                // engine taking over in it would see the lock as held.
                // Unlocking acts on the description, so it drops it for every
                // copy at once.
                let _ = file.unlock();
                Ok(None)
            }
            Err(TryLockError::WouldBlock) => settled_holder(&mut file, path),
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

    /// Whether `path` still names the inode held by this lock.
    ///
    /// A missing path, a symlink, a non-file, or a replacement inode returns
    /// `false`. This lets destructive maintenance refuse a namespace change
    /// instead of assuming that an equal pathname is still the locked file.
    ///
    /// # Errors
    ///
    /// Returns [`LockError::Io`] when either inode cannot be inspected for a
    /// reason other than the path being absent.
    pub fn matches_path(&self, path: &Path) -> Result<bool, LockError> {
        let io_err = |source| LockError::Io {
            path: path.to_owned(),
            source,
        };
        let named = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io_err(e)),
        };
        if !named.file_type().is_file() || named.file_type().is_symlink() {
            return Ok(false);
        }
        let held = self.file.metadata().map_err(io_err)?;
        Ok((named.dev(), named.ino()) == (held.dev(), held.ino()))
    }
}

impl Drop for EngineLock {
    fn drop(&mut self) {
        // Stop waiters watch the engine lock and can start a new acquisition
        // as soon as its holder record is cleared. Release the namespace
        // first, even if another descriptor still pins the root inode.
        if let Some(root) = &self.locked_root {
            let _ = root.unlock();
        }
        // A clean shutdown leaves the next engine's `previous` empty.
        let _ = self.file.set_len(0);
        let _ = self.file.unlock();
    }
}

/// How long [`EngineLock::holder`] waits for the record of a held lock to
/// show, or for the lock to go.
const RECORD_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// The record of a lock `file` that is held. A held lock has an empty record
/// for a moment at both ends of an engine's life: a new holder truncates the
/// file before it writes, and a leaving one clears the record before it
/// unlocks. Waits up to [`RECORD_SETTLE`] for the record or for the release.
/// "Free" (`Ok(None)`) is answered only when a shared lock was taken; a record
/// that stays unreadable while the lock is held is [`LockError::HeldUnknown`]
/// (bn-3t691).
fn settled_holder(file: &mut File, path: &Path) -> Result<Option<Holder>, LockError> {
    let end = std::time::Instant::now() + RECORD_SETTLE;
    loop {
        if let Some(holder) = read_holder(file) {
            return Ok(Some(holder));
        }
        match file.try_lock_shared() {
            Ok(()) => {
                let _ = file.unlock();
                return Ok(None);
            }
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(source)) => {
                return Err(LockError::Io {
                    path: path.to_owned(),
                    source,
                });
            }
        }
        if std::time::Instant::now() >= end {
            return Err(LockError::HeldUnknown {
                path: path.to_owned(),
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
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
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    use teapot_test_support::pipe::{LINE_WAIT, LineReader};

    use super::*;

    /// The child process of `held_by_another_process`.
    const CHILD_ENV: &str = "TEAPOT_TEST_LOCK_PATH";
    /// Set for `child_holds_lock` to spawn a long-lived grandchild first.
    const GRANDCHILD_ENV: &str = "TEAPOT_TEST_LOCK_GRANDCHILD";

    const STALE: &[u8] = br#"{"pid":999999,"instance":"crashed"}"#;

    /// Kills a process that is not our child (a grandchild) on drop, so a
    /// failing test leaves nothing running.
    struct KillOnDrop(u32);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if let Some(pid) = rustix::process::Pid::from_raw(self.0.cast_signed()) {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
            }
        }
    }

    fn spawn_lock_child(path: &Path, grandchild: bool) -> std::process::Child {
        let mut cmd = teapot_test_support::role_command("lock::tests::child_holds_lock");
        cmd.args(["--ignored", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if grandchild {
            cmd.env(GRANDCHILD_ENV, "1");
        }
        cmd.spawn().expect("spawn")
    }

    /// Reads the child's stdout up to its "locked" line; returns the
    /// grandchild pid if it printed one.
    fn wait_locked(child: &mut std::process::Child) -> Option<u32> {
        let lines = LineReader::spawn(child.stdout.take().expect("stdout"));
        let deadline = Instant::now() + LINE_WAIT;
        let mut grandchild = None;
        let mut line = String::new();
        while !line.contains("locked") {
            line = lines.expect_line_before(deadline, "the line `locked`");
            // libtest may print the test name on the same line first.
            if let Some((_, pid)) = line.trim().split_once("grandchild ") {
                grandchild = Some(pid.parse().expect("pid"));
            }
        }
        grandchild
    }

    fn clear_record(path: &Path) {
        OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open")
            .set_len(0)
            .expect("clear the record");
    }

    /// bn-3t691: an engine that is leaving clears its record, then unlocks.
    /// `holder` must not say "nobody" in between: the stop that waits on it
    /// would return, and the next acquire would find the project held.
    #[test]
    fn a_held_lock_with_a_cleared_record_is_not_reported_free() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        let lock = EngineLock::acquire(&path, "leaving").expect("lock");
        clear_record(&path);
        let unlocking = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let leaving = {
            let unlocking = std::sync::Arc::clone(&unlocking);
            std::thread::spawn(move || {
                // Time for a holder check that does not wait to answer.
                std::thread::sleep(std::time::Duration::from_millis(150));
                unlocking.store(true, std::sync::atomic::Ordering::SeqCst);
                drop(lock);
            })
        };
        assert_eq!(EngineLock::holder(&path).expect("holder"), None);
        assert!(
            unlocking.load(std::sync::atomic::Ordering::SeqCst),
            "said free while the lock was held"
        );
        drop(EngineLock::acquire(&path, "next").expect("free at once"));
        leaving.join().expect("thread");
    }

    /// bn-3t691 (review cr-kmiuv9): a lock held past the settle with an
    /// unreadable record is held by an unknown process, never free.
    #[test]
    fn a_lock_held_with_an_unreadable_record_is_never_free() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        let lock = EngineLock::acquire(&path, "silent").expect("lock");
        clear_record(&path);
        let began = std::time::Instant::now();
        match EngineLock::holder(&path) {
            Err(LockError::HeldUnknown { .. }) => {}
            other => panic!("expected held-unknown, got {other:?}"),
        }
        assert!(began.elapsed() >= RECORD_SETTLE);
        assert!(EngineLock::acquire(&path, "second").is_err(), "still held");
        drop(lock);
        assert_eq!(EngineLock::holder(&path).expect("holder"), None);
        // A malformed record is the same.
        let lock = EngineLock::acquire(&path, "garbled").expect("lock");
        std::fs::write(&path, b"not json").expect("garble");
        assert!(matches!(
            EngineLock::holder(&path),
            Err(LockError::HeldUnknown { .. })
        ));
        drop(lock);
    }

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
        std::fs::write(&path, STALE).expect("write");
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
            return; // skip-guard: a role: runs only when its test sets its variable
        };
        teapot_test_support::exit_with_parent();
        let _lock = EngineLock::acquire(Path::new(&path), "child").expect("child lock");
        // Like an engine spawning playpen or a browser while it holds the
        // lock: the grandchild outlives this process when it is killed.
        let mut grandchild = std::env::var_os(GRANDCHILD_ENV).map(|_| {
            Command::new("sleep")
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn grandchild")
        });
        if let Some(g) = &grandchild {
            println!("grandchild {}", g.id());
        }
        println!("locked");
        let mut sink = String::new();
        let _ = io::stdin().read_line(&mut sink);
        // Reached only when not killed first.
        if let Some(g) = &mut grandchild {
            let _ = g.kill();
            let _ = g.wait();
        }
    }

    /// Set for [`launcher_of_a_holder`].
    const LAUNCHER_ENV: &str = "TEAPOT_TEST_LOCK_LAUNCHER";

    /// Run as a child process by
    /// `a_lock_holder_ends_when_its_launcher_is_killed`: starts
    /// [`child_holds_lock`] with this process's stdin and no stdout, so
    /// nothing of this process's ends it, prints its pid, then waits to be
    /// killed.
    #[test]
    #[ignore = "helper process for a_lock_holder_ends_when_its_launcher_is_killed"]
    fn launcher_of_a_holder() {
        let Some(path) = std::env::var_os(LAUNCHER_ENV) else {
            return; // skip-guard: a role: runs only when its test sets its variable
        };
        teapot_test_support::exit_with_parent();
        let mut holder = teapot_test_support::role_command("lock::tests::child_holds_lock")
            .args(["--ignored", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, &path)
            .env_remove(LAUNCHER_ENV)
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the holder");
        println!("HOLDER {}", holder.id());
        std::thread::sleep(std::time::Duration::from_secs(300));
        // Reached only when not killed first.
        let _ = holder.kill();
        let _ = holder.wait();
    }

    /// bn-2sce: a role ends when its launcher is killed with `SIGKILL`, and
    /// releases what it held. The chain: this test, a launcher role, a lock
    /// holder role. The holder's stdin is this test's pipe and its stdout
    /// goes nowhere, so only the watch can end it; then the lock is free.
    #[test]
    fn a_lock_holder_ends_when_its_launcher_is_killed() {
        use std::time::Duration;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        let mut launcher = teapot_test_support::role_command("lock::tests::launcher_of_a_holder")
            .args(["--ignored", "--nocapture", "--test-threads=1"])
            .env(LAUNCHER_ENV, &path)
            .env_remove(CHILD_ENV)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the launcher");
        // Kept until the end (`Child::wait` would close it): the holder's
        // stdin.
        let stdin = launcher.stdin.take();
        let lines = LineReader::spawn(launcher.stdout.take().expect("stdout"));
        let line = lines.expect_line_with("HOLDER ", "the launcher's HOLDER line");
        // libtest may print the test name on the same line first.
        let (_, pid) = line.trim().split_once("HOLDER ").expect("the line has it");
        let holder: u32 = pid.parse().expect("pid");
        // Hang guards below, not durations under test: the watch wakes when
        // the launcher exits.
        let deadline = Instant::now() + Duration::from_secs(30);
        while EngineLock::holder(&path).ok().flatten().map(|h| h.pid) != Some(holder) {
            assert!(Instant::now() < deadline, "the holder never took the lock");
            std::thread::sleep(Duration::from_millis(5));
        }
        launcher.kill().expect("SIGKILL");
        launcher.wait().expect("reap");
        let deadline = Instant::now() + Duration::from_secs(30);
        let lock = loop {
            match EngineLock::acquire(&path, "parent") {
                Ok(lock) => break lock, // skip-guard: the wait ends with the lock taken
                Err(LockError::Held { .. }) => {}
                Err(e) => panic!("{e}"),
            }
            assert!(
                Instant::now() < deadline,
                "the holder {holder} outlived its killed launcher"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        drop(lock);
        drop(stdin);
    }

    #[test]
    fn held_by_another_process() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        let mut child = spawn_lock_child(&path, false);
        let pid = child.id();
        wait_locked(&mut child);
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

    /// bn-36c regression. `EngineLock::holder` used to drop its shared probe
    /// lock by closing the file; a child that another thread was spawning at
    /// that moment held a copy of the descriptor until its exec, so the shared
    /// lock outlived the probe, and an engine taking over a stale file in that
    /// window got `Held` naming the crashed engine (about 1 in 200 probes with
    /// 4 threads spawning). Now the probe unlocks explicitly and `acquire`
    /// verifies a named holder before giving up.
    #[test]
    fn takeover_after_probe_survives_concurrent_spawns() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let stop = Arc::new(AtomicBool::new(false));
        let spawners: Vec<_> = (0..4)
            .map(|_| {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = Command::new("true")
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                })
            })
            .collect();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut failures = Vec::new();
        for i in 0..2000 {
            let path = dir.path().join(format!("lock{i}"));
            std::fs::write(&path, STALE).expect("write");
            match EngineLock::holder(&path) {
                Ok(None) => {}
                other => failures.push(format!("{i}: probe {other:?}")),
            }
            if let Err(e) = EngineLock::acquire(&path, "new") {
                failures.push(format!("{i}: take over {e:?}"));
            }
        }
        stop.store(true, Ordering::Relaxed);
        for spawner in spawners {
            spawner.join().expect("spawner");
        }
        assert!(
            failures.is_empty(),
            "{} failures: {failures:?}",
            failures.len()
        );
    }

    /// A brief hold over a stale file that names a holder (another process's
    /// `holder` probe, or a child mid-spawn holding a crashed engine's
    /// descriptor) does not make `acquire` report the crashed engine as
    /// running.
    #[test]
    fn brief_hold_over_named_stale_file_is_waited_out() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        std::fs::write(&path, STALE).expect("write");
        let other = File::open(&path).expect("open");
        other.try_lock_shared().expect("shared");
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            other.unlock().expect("unlock");
        });
        let lock = EngineLock::acquire(&path, "new").expect("take over");
        release.join().expect("release");
        assert_eq!(
            lock.previous().map(|h| h.instance.as_str()),
            Some("crashed")
        );
    }

    /// A child the engine spawned while holding the lock does not keep the
    /// project locked after the engine dies: the descriptor is close-on-exec,
    /// so the long-lived child never had it.
    #[test]
    fn child_outliving_a_killed_holder_does_not_keep_the_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        let mut child = spawn_lock_child(&path, true);
        let grandchild = wait_locked(&mut child).expect("grandchild pid");
        let _guard = KillOnDrop(grandchild);
        assert!(matches!(
            EngineLock::acquire(&path, "parent"),
            Err(LockError::Held { .. })
        ));
        child.kill().expect("kill");
        child.wait().expect("wait");
        let gpid = rustix::process::Pid::from_raw(grandchild.cast_signed()).expect("pid");
        rustix::process::test_kill_process(gpid).expect("grandchild still alive");
        let lock = EngineLock::acquire(&path, "parent").expect("released despite grandchild");
        assert_eq!(lock.previous().map(|h| h.pid), Some(child.id()));
    }
}
