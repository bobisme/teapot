//! The files of one detached engine, and the removal of the dead ones
//! (bn-mnt4).
//!
//! A detached engine (`proxy start --detach`, `demo --detach`) has a *set* of
//! files in the state directory's `logs/`, named by one key `<pid>-<nonce>`
//! (the process that started it, and 16 hex digits):
//!
//! | File | What |
//! |---|---|
//! | `engine-<key>.log`, `.log.1` ... | the durable log; only [`super::log_file::LogFile`] writes it |
//! | `engine-<key>.lock` | the liveness lock; never written |
//! | `detach-<key>.stderr` | the engine's standard error while it starts; the starter reads a bounded tail and removes it |
//!
//! **Liveness is a lock, never a time.** The starter makes the `.lock` under a
//! name nothing looks at, takes an exclusive `flock` on it, and only then
//! renames it to its final name, so no set a starting engine owns is ever
//! seen unlocked. It gives the open file to the child as its standard input;
//! the child checks it is that file, locks it again (the same open file
//! description, so that succeeds) and keeps it for as long as it lives. A set
//! is live while its `.lock` is locked. A set with no `.lock` (an older
//! build's log, or a `detach-*.stderr` left by one) is dead.
//!
//! [`prune_dead`] removes dead sets past the newest [`MAX_DEAD_ENGINE_SETS`].
//! It runs when a detached engine is started and when one stops cleanly, so
//! the bound holds after a stop too; only an engine that crashes leaves one
//! more until the next start or stop. It touches only exact names of regular
//! files, never a link, and nothing else in the directory.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rustix::fs::{FlockOperation, flock};

/// How many dead engines' sets are kept. Each holds at most
/// [`super::log_file::LogFileConfig::total_cap`] bytes of log.
pub const MAX_DEAD_ENGINE_SETS: usize = 5;

const LOG_PREFIX: &str = "engine-";
const LOG_SUFFIX: &str = ".log";
const LOCK_SUFFIX: &str = ".lock";
const CAPTURE_PREFIX: &str = "detach-";
const CAPTURE_SUFFIX: &str = ".stderr";

/// What a file of a set is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Log,
    Rotated,
    Lock,
    Capture,
}

/// The key `<pid>-<nonce>` of the process `pid` and `nonce`.
#[must_use]
pub fn key(pid: u32, nonce: u64) -> String {
    format!("{pid}-{nonce:016x}")
}

fn valid_key(key: &str) -> bool {
    key.split_once('-').is_some_and(|(pid, nonce)| {
        !pid.is_empty()
            && pid.len() <= 10
            && pid.bytes().all(|b| b.is_ascii_digit())
            && nonce.len() == 16
            && nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The log file's name for `key`: `engine-<key>.log`.
#[must_use]
pub fn log_name(key: &str) -> String {
    format!("{LOG_PREFIX}{key}{LOG_SUFFIX}")
}

/// The liveness lock's name for `key`: `engine-<key>.lock`.
#[must_use]
pub fn lock_name(key: &str) -> String {
    format!("{LOG_PREFIX}{key}{LOCK_SUFFIX}")
}

/// The startup capture's name for `key`: `detach-<key>.stderr`.
#[must_use]
pub fn capture_name(key: &str) -> String {
    format!("{CAPTURE_PREFIX}{key}{CAPTURE_SUFFIX}")
}

/// The key of an engine log's exact file name, `None` for any other name.
#[must_use]
pub fn log_key(name: &str) -> Option<&str> {
    let key = name.strip_prefix(LOG_PREFIX)?.strip_suffix(LOG_SUFFIX)?;
    valid_key(key).then_some(key)
}

/// The key and kind of an exact file name of a set.
fn classify(name: &str) -> Option<(&str, Kind)> {
    if let Some(rest) = name.strip_prefix(LOG_PREFIX) {
        if let Some(key) = rest.strip_suffix(LOG_SUFFIX) {
            return valid_key(key).then_some((key, Kind::Log));
        }
        if let Some(key) = rest.strip_suffix(LOCK_SUFFIX) {
            return valid_key(key).then_some((key, Kind::Lock));
        }
        let (key, n) = rest.rsplit_once(".log.")?;
        let numbered = !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit());
        return (valid_key(key) && numbered).then_some((key, Kind::Rotated));
    }
    let key = name
        .strip_prefix(CAPTURE_PREFIX)?
        .strip_suffix(CAPTURE_SUFFIX)?;
    valid_key(key).then_some((key, Kind::Capture))
}

/// A lock file made and locked by the starter of an engine.
#[derive(Debug)]
pub struct EngineLock {
    /// Where it is, once renamed to its final name.
    pub path: PathBuf,
    /// The open file; the exclusive lock lives as long as this open file
    /// description does (the child's copy keeps it).
    pub file: File,
}

/// Makes `engine-<key>.lock` in `dir`, locked from the first moment it has
/// its final name: made as `.engine-<key>.lock.new`, locked, then linked to
/// its name.
///
/// # Errors
///
/// The file cannot be made, locked or renamed.
pub fn create_lock(dir: &Path, key: &str) -> io::Result<EngineLock> {
    let staging = dir.join(format!(".{}.new", lock_name(key)));
    let path = dir.join(lock_name(key));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)?;
    // A hard link, not a rename: a lock that has its name already is never
    // replaced.
    let locked = flock(&file, FlockOperation::NonBlockingLockExclusive)
        .map_err(io::Error::from)
        .and_then(|()| fs::hard_link(&staging, &path));
    let _ = fs::remove_file(&staging);
    locked?;
    Ok(EngineLock { path, file })
}

/// One engine's files found in the directory.
struct Set {
    files: Vec<PathBuf>,
    newest: Option<SystemTime>,
    has_lock: bool,
}

/// Opens `path` as a lock file and tries the lock: `Some(file)` (holding it)
/// when nobody holds it, `None` when someone does or it cannot be told.
fn try_lock(path: &Path) -> Option<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
        .ok()?;
    file.metadata().ok()?.is_file().then_some(())?;
    flock(&file, FlockOperation::NonBlockingLockExclusive).ok()?;
    Some(file)
}

/// Removes the sets of dead engines in `dir` past the newest `keep`; returns
/// how many files it removed.
///
/// With `own` (the key of the engine that calls this as it stops), that set
/// counts as one of the `keep` and is never removed. Everything else that
/// matters is in the module docs. The age of a set orders the dead ones
/// (newest kept); it never decides whether one is dead.
#[must_use]
pub fn prune_dead(dir: &Path, keep: usize, own: Option<&str>) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut sets: BTreeMap<String, Set> = BTreeMap::new();
    for entry in entries.filter_map(Result::ok) {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some((key, kind)) = classify(&name) else {
            continue;
        };
        // A link, a directory or anything but a regular file is not ours.
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let set = sets.entry(key.to_owned()).or_insert_with(|| Set {
            files: Vec::new(),
            newest: None,
            has_lock: false,
        });
        set.files.push(entry.path());
        set.newest = set.newest.max(meta.modified().ok());
        set.has_lock |= kind == Kind::Lock;
    }
    // Dead sets, holding each lock probe until the set is dealt with.
    let mut dead: Vec<(Option<SystemTime>, String, Set, Option<File>)> = Vec::new();
    for (key, set) in sets {
        if own == Some(key.as_str()) {
            continue;
        }
        let probe = if set.has_lock {
            match try_lock(&dir.join(lock_name(&key))) {
                Some(held) => Some(held),
                None => continue,
            }
        } else {
            None
        };
        dead.push((set.newest, key, set, probe));
    }
    dead.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let allowed = keep.saturating_sub(usize::from(own.is_some()));
    dead.into_iter()
        .skip(allowed)
        .flat_map(|(_, _, set, probe)| {
            let removed: Vec<bool> = set
                .files
                .iter()
                .map(|file| fs::remove_file(file).is_ok())
                .collect();
            drop(probe);
            removed
        })
        .filter(|ok| *ok)
        .count()
}

/// True when `fd` (an open file of this process) is the file at `path`.
///
/// # Errors
///
/// `path` cannot be examined.
pub fn is_same_file(fd: &File, path: &Path) -> io::Result<bool> {
    let by_fd = fd.metadata()?;
    let by_path = fs::symlink_metadata(path)?;
    Ok(by_path.file_type().is_file()
        && by_fd.dev() == by_path.dev()
        && by_fd.ino() == by_path.ino())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn base() -> SystemTime {
        SystemTime::from(time::macros::datetime!(2033-05-18 03:33:20 UTC))
    }

    fn set_mtime(path: &Path, at: SystemTime) {
        File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_modified(at)
            .expect("mtime");
    }

    /// A dead engine's set: a log and a rotated file, a lock (when `lock`),
    /// `age` seconds older than `base()`.
    fn dead_set(dir: &Path, pid: u32, age: u64, lock: bool) -> String {
        let key = key(pid, u64::from(pid));
        let mut names = vec![log_name(&key), format!("{}.1", log_name(&key))];
        if lock {
            names.push(lock_name(&key));
        }
        for name in names {
            let path = dir.join(name);
            fs::write(&path, b"line\n").expect("write");
            set_mtime(&path, base() - Duration::from_secs(age));
        }
        key
    }

    fn engine_files(dir: &Path) -> usize {
        fs::read_dir(dir)
            .expect("dir")
            .flatten()
            .filter(|e| classify(&e.file_name().to_string_lossy()).is_some())
            .count()
    }

    #[test]
    fn names_round_trip_and_nothing_else_matches() {
        let k = key(4242, 0xdead_beef);
        assert_eq!(k, "4242-00000000deadbeef");
        assert_eq!(log_name(&k), "engine-4242-00000000deadbeef.log");
        assert_eq!(log_key(&log_name(&k)), Some(k.as_str()));
        assert_eq!(classify(&lock_name(&k)), Some((k.as_str(), Kind::Lock)),);
        assert_eq!(
            classify(&capture_name(&k)),
            Some((k.as_str(), Kind::Capture)),
        );
        assert_eq!(
            classify(&format!("{}.12", log_name(&k))),
            Some((k.as_str(), Kind::Rotated)),
        );
        for bad in [
            "engine-4242-00000000deadbeef.log.x",
            "engine-4242-00000000deadbeef.log.",
            "engine--00000000deadbeef.log",
            "engine-4242-DEADBEEF.log",
            "engine-4242-00000000deadbeeg.log",
            "engine-4242-00000000deadbeef0.log",
            "engine-4x-00000000deadbeef.log",
            "../engine-4242-00000000deadbeef.log",
            ".engine-4242-00000000deadbeef.lock.new",
            "detach-4242-00000000deadbeef.log",
            "p.log",
        ] {
            assert!(classify(bad).is_none(), "{bad}");
            assert!(log_key(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_set_is_live_only_while_its_lock_is_locked_and_a_lockless_set_is_dead() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = dir.path();
        // Eight dead sets with a lock nobody holds, the oldest first; one
        // set made by an older build (no lock), the oldest of all.
        let legacy = dead_set(d, 99, 100_000, false);
        let dead: Vec<String> = (1..=8_u32)
            .map(|pid| dead_set(d, pid, 1_000 * u64::from(100 - pid), true))
            .collect();
        // A live set: its engine holds the lock. It is the oldest.
        let live_key = key(50, 50);
        let held = create_lock(d, &live_key).expect("lock");
        fs::write(d.join(log_name(&live_key)), b"x").expect("live log");
        set_mtime(
            &d.join(log_name(&live_key)),
            base() - Duration::from_secs(10_000_000),
        );
        // A stray capture of an older build, with the old naming.
        fs::write(d.join(capture_name(&key(77, 77))), b"x").expect("capture");
        set_mtime(
            &d.join(capture_name(&key(77, 77))),
            base() - Duration::from_hours(2500),
        );
        // Files that are none of this are never touched.
        fs::write(d.join("p.log"), b"x").expect("project log");
        fs::write(d.join("notes.txt"), b"x").expect("other");

        let removed = prune_dead(d, MAX_DEAD_ENGINE_SETS, None);
        // 9 dead sets (8 + legacy) + the stray capture = 10 sets; 5 kept.
        let kept: Vec<&String> = dead
            .iter()
            .filter(|k| d.join(log_name(k)).exists())
            .collect();
        assert_eq!(
            kept,
            dead[3..].iter().collect::<Vec<_>>(),
            "the five newest dead sets stay; removed {removed}"
        );
        assert!(
            !d.join(log_name(&legacy)).exists(),
            "a lockless set is dead"
        );
        assert!(!d.join(capture_name(&key(77, 77))).exists());
        assert!(d.join(log_name(&live_key)).exists(), "a locked set is live");
        assert!(d.join("p.log").exists() && d.join("notes.txt").exists());
        drop(held);
        // Once the lock is released the set is dead, and it is the oldest.
        let _ = prune_dead(d, MAX_DEAD_ENGINE_SETS, None);
        assert!(!d.join(log_name(&live_key)).exists());
        assert_eq!(engine_files(d), 5 * 3);
    }

    #[test]
    fn a_starting_engines_set_is_never_seen_unlocked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = dir.path();
        let k = key(1, 1);
        // The starter's staging file is not a set, and once it has its
        // final name it is locked.
        let lock = create_lock(d, &k).expect("lock");
        assert_eq!(lock.path, d.join(lock_name(&k)));
        assert!(try_lock(&lock.path).is_none(), "locked from its first name");
        fs::write(d.join(log_name(&k)), b"x").expect("log");
        fs::write(d.join(capture_name(&k)), b"x").expect("capture");
        for keep in [0, 5] {
            assert_eq!(prune_dead(d, keep, None), 0, "keep {keep}");
        }
        assert!(
            create_lock(d, &k).is_err(),
            "one lock for a key, never replaced"
        );
        drop(lock);
        assert_eq!(prune_dead(d, 0, None), 3, "dead the moment it is released");
    }

    #[test]
    fn the_stopping_engine_counts_itself_and_is_never_removed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = dir.path();
        for pid in 1..=5_u32 {
            let _ = dead_set(d, pid, 1_000 * u64::from(10 - pid), true);
        }
        let own = key(60, 60);
        let held = create_lock(d, &own).expect("lock");
        fs::write(d.join(log_name(&own)), b"x").expect("own log");
        assert_eq!(prune_dead(d, 5, Some(&own)), 3, "the oldest set goes");
        drop(held);
        // Five dead sets in all remain: itself and four others.
        assert!(d.join(log_name(&own)).exists());
        let logs = fs::read_dir(d)
            .expect("dir")
            .flatten()
            .filter(|e| log_key(&e.file_name().to_string_lossy()).is_some())
            .count();
        assert_eq!(logs, 5);
    }

    #[test]
    fn a_link_or_a_directory_in_place_of_an_engine_file_is_never_followed_or_removed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = dir.path();
        let target = d.join("precious");
        fs::write(&target, b"keep me").expect("target");
        let link = d.join(log_name(&key(1, 1)));
        std::os::unix::fs::symlink(&target, &link).expect("link");
        let lock_link = d.join(lock_name(&key(2, 2)));
        std::os::unix::fs::symlink(&target, &lock_link).expect("lock link");
        fs::write(d.join(log_name(&key(2, 2))), b"x").expect("log");
        let folder = d.join(log_name(&key(3, 3)));
        fs::create_dir(&folder).expect("dir");
        fs::write(folder.join("inside"), b"x").expect("inside");
        for pid in 10..=20_u32 {
            let _ = dead_set(d, pid, u64::from(pid) * 1000, true);
        }
        let _ = prune_dead(d, 0, None);
        assert!(link.symlink_metadata().is_ok(), "the link stays");
        assert!(lock_link.symlink_metadata().is_ok(), "the lock link stays");
        assert!(
            !d.join(log_name(&key(2, 2))).exists(),
            "a set whose lock is a link has no lock: it is dead"
        );
        assert!(folder.join("inside").exists());
        assert_eq!(fs::read(&target).expect("read"), b"keep me");
    }

    #[test]
    fn six_quick_starts_and_stops_leave_at_most_five_dead_sets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = dir.path();
        for n in 1..=6_u32 {
            // A start: prune, then the new engine's set.
            let _ = prune_dead(d, MAX_DEAD_ENGINE_SETS, None);
            let k = key(n, u64::from(n));
            let lock = create_lock(d, &k).expect("lock");
            fs::write(d.join(log_name(&k)), b"x").expect("log");
            set_mtime(
                &d.join(log_name(&k)),
                base() + Duration::from_secs(u64::from(n)),
            );
            // A clean stop: prune, counting itself.
            let _ = prune_dead(d, MAX_DEAD_ENGINE_SETS, Some(&k));
            drop(lock);
            let logs = fs::read_dir(d)
                .expect("dir")
                .flatten()
                .filter(|e| log_key(&e.file_name().to_string_lossy()).is_some())
                .count();
            assert!(logs <= MAX_DEAD_ENGINE_SETS, "after stop {n}: {logs}");
        }
    }

    #[test]
    fn the_same_file_check_compares_the_open_file_with_the_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::write(&a, b"").expect("a");
        fs::write(&b, b"").expect("b");
        let open = File::open(&a).expect("open");
        assert!(is_same_file(&open, &a).expect("same"));
        assert!(!is_same_file(&open, &b).expect("other"));
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&a, &link).expect("link");
        assert!(
            !is_same_file(&open, &link).expect("link"),
            "a link is not it"
        );
    }
}
