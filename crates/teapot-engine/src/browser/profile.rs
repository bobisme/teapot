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

/// The longest `XDG_CACHE_HOME` that keeps `<profile>/tmp` within
/// [`TMP_PATH_MAX`], whatever this process's ID is (Linux: up to 7 digits).
const CACHE_HOME_MAX: usize =
    TMP_PATH_MAX - "/teapot/browser-profiles/p-4194304-0123456789ab/tmp".len();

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

/// Whether `owner`, as `stat` gave it, stands for a user that this process's
/// user namespace does not map: it is the kernel's overflow ID, and no line of
/// `uid_map` (first ID here, first ID outside, count) maps an ID to it.
fn is_unmapped(owner: u32, overflow: &str, uid_map: &str) -> bool {
    let owner = u64::from(owner);
    let mapped = uid_map.lines().any(|line| {
        let mut fields = line.split_whitespace().map(str::parse::<u64>);
        match (fields.next(), fields.nth(1)) {
            (Some(Ok(first)), Some(Ok(count))) => (first..first + count).contains(&owner),
            _ => false,
        }
    });
    overflow.trim().parse() == Ok(owner) && !mapped
}

/// [`is_unmapped`] in this process's user namespace. It only words a refusal:
/// an unmapped owner can be any user of the host, so it is never trusted.
fn unmapped_here(owner: u32) -> bool {
    let read = |path| fs::read_to_string(path).ok();
    match (
        read("/proc/sys/kernel/overflowuid"),
        read("/proc/self/uid_map"),
    ) {
        (Some(overflow), Some(map)) => is_unmapped(owner, &overflow, &map),
        _ => false,
    }
}

/// The reason to refuse a directory whose owner [`is_unmapped`].
fn unmapped_owner(owner: u32) -> String {
    format!(
        "belongs to a user that this user namespace does not map (shown as user ID {owner}), \
         so it may be anyone's"
    )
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
        dir_ok(meta.is_dir(), meta.uid(), meta.mode(), me).map_err(|why| {
            let owner = meta.uid();
            if meta.is_dir() && owner != 0 && owner != me && unmapped_here(owner) {
                format!("{} {}", dir.display(), unmapped_owner(owner))
            } else {
                format!("{} {why}", dir.display())
            }
        })?;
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

/// The private parents that passed their checks, and each one that did not
/// with its reason, for the error when none can be used.
#[derive(Clone, Default)]
struct Parents {
    usable: Vec<PathBuf>,
    refused: Vec<String>,
}

/// The private parents that may hold an outside temp directory, in order:
/// `$XDG_RUNTIME_DIR/teapot-tp`, `<system temp>/teapot-<uid>`, then
/// `/tmp/teapot-<uid>` (short, so it fits when the others do not).
fn private_parents() -> Parents {
    let uid = match my_uid() {
        Ok(uid) => uid,
        Err(e) => {
            return Parents {
                usable: Vec::new(),
                refused: vec![format!(
                    "no private directory (cannot read this process's user ID: {e})"
                )],
            };
        }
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
    check_parents(wanted)
}

/// Makes and verifies each `base/name`. One that fails its checks is refused,
/// with a warning.
fn check_parents(wanted: Vec<(PathBuf, String)>) -> Parents {
    let mut parents = Parents::default();
    for (base, name) in wanted {
        match private_parent(&base, &name, true) {
            Ok(dir) => parents.usable.push(dir),
            Err(why) => {
                tracing::warn!(reason = %why, "not using this directory for the browser's temp files");
                parents
                    .refused
                    .push(format!("{} ({why})", base.join(&name).display()));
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

// ---- removal through held directory handles (bn-2jf84) -------------------
//
// What is checked is what is removed: a directory is opened without following
// a link (`O_NOFOLLOW`), checked through that handle (its owner, its marker or
// lock), and emptied relative to the handle (`unlinkat`), never through a
// path again. A same-user process that renames the directory away and puts a
// link or another directory at its name after the check gains nothing: the
// emptying stays in the checked directory, a subdirectory is opened the same
// way, nothing crosses into another file system, and the name is removed only
// while it still names the held directory.

fn dir_open_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Opens the directory `name` in `at` without following a link.
fn open_dir_at<P: rustix::path::Arg>(
    at: impl std::os::fd::AsFd,
    name: P,
) -> rustix::io::Result<std::os::fd::OwnedFd> {
    rustix::fs::openat(at, name, dir_open_flags(), rustix::fs::Mode::empty())
}

fn is_dir_stat(stat: &rustix::fs::Stat) -> bool {
    rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Directory
}

const fn same_inode(a: &rustix::fs::Stat, b: &rustix::fs::Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

/// Reads the regular file `name` (at most 4 KiB) in the held directory `at`,
/// not through a link.
fn read_plain_at(at: impl std::os::fd::AsFd, name: &str) -> Option<String> {
    use rustix::fs::{FileType, Mode, OFlags};
    use std::io::Read as _;
    let fd = rustix::fs::openat(
        at,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let stat = rustix::fs::fstat(&fd).ok()?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_size > 4096 {
        return None;
    }
    let mut text = String::new();
    File::from(fd).take(4097).read_to_string(&mut text).ok()?;
    Some(text)
}

/// Writes a new private file `name` in the held directory `at` (an existing
/// one is left as it is).
fn put_private_at(at: impl std::os::fd::AsFd, name: &str, text: &str) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Write as _;
    match rustix::fs::openat(
        at,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => File::from(fd).write_all(text.as_bytes()),
        Err(rustix::io::Errno::EXIST) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// A directory's identity: device and inode.
type Ident = (u64, u64);

const fn ident(stat: &rustix::fs::Stat) -> Ident {
    (stat.st_dev, stat.st_ino)
}

/// How many times one directory is read to confirm it empty, after the
/// walk went below it, before the removal gives up (a writer that keeps
/// adding to it).
const MAX_CONFIRM_READS: u32 = 4;

#[cfg(test)]
thread_local! {
    /// How many times each directory was read by [`read_level`] (bn-2jf84:
    /// the walk reads each directory a bounded number of times).
    static READS: std::cell::RefCell<std::collections::HashMap<Ident, u32>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// One directory on the walk's path: its identity, its name in the
/// directory above (none at the top), and the subdirectories still to go.
struct Level {
    me: Ident,
    name: Option<std::ffi::CString>,
    subdirs: Vec<(std::ffi::CString, Ident)>,
    /// The walk went below since this directory was last read, so it is read
    /// once more to confirm it is empty.
    went_below: bool,
    confirm_reads: u32,
}

/// Reads the held directory `cur` once to the end: an entry that is not a
/// directory is unlinked at once, a subdirectory is noted (name and identity)
/// for the walk. A subdirectory on another device (a mount) is refused, not
/// noted. `keep` is skipped.
fn read_level(
    cur: &std::os::fd::OwnedFd,
    me: Ident,
    dev: u64,
    keep: Option<&str>,
    subdirs: &mut Vec<(std::ffi::CString, Ident)>,
) -> io::Result<()> {
    use rustix::fs::AtFlags;
    use rustix::io::Errno;
    #[cfg(test)]
    READS.with(|reads| *reads.borrow_mut().entry(me).or_default() += 1);
    #[cfg(not(test))]
    let _ = me;
    for entry in rustix::fs::Dir::read_from(cur)? {
        let entry = entry?;
        let name = entry.file_name();
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." || keep.is_some_and(|k| k.as_bytes() == bytes) {
            continue;
        }
        let stat = match rustix::fs::statat(cur, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => continue,
            Err(e) => return Err(e.into()),
        };
        if is_dir_stat(&stat) {
            if stat.st_dev != dev {
                return Err(io::Error::other(
                    "a mount inside the directory; not crossing it",
                ));
            }
            subdirs.push((name.to_owned(), ident(&stat)));
            continue;
        }
        match rustix::fs::unlinkat(cur, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Empties the held directory `dir`, all but `keep` (at its top level),
/// through descriptors only, in time linear in the tree and with a constant
/// number of descriptors at any depth (bn-2jf84). The walk holds one
/// directory open and keeps, for each directory on its path, the identity
/// and name of that directory and the subdirectories it still has to remove:
///
/// - A directory is read once when the walk enters it: what is not a
///   directory is unlinked at once, subdirectories are noted.
/// - Down: each noted subdirectory is opened in the current one without
///   following a link, and must be the entry that was noted.
/// - Up: once a directory's noted subdirectories are gone (and, when the walk
///   went below it, one more read finds it empty), its parent is opened as
///   `..` of it and must be the directory the walk came from; the emptied one
///   is removed from it only while its name there still holds the same inode.
///
/// Anything that does not match stops the walk with an error: nothing outside
/// the tree is reached, and a caller keeps its marker or record for a retry.
/// A directory something keeps writing to fails after a bounded number of
/// reads. Nothing on another device is entered.
fn empty_dir(dir: &std::os::fd::OwnedFd, keep: Option<&str>) -> io::Result<()> {
    use rustix::fs::AtFlags;
    use rustix::io::Errno;
    let top = rustix::fs::fstat(dir)?;
    let dev = top.st_dev;
    let mut cur = dir.try_clone()?;
    let mut first = Level {
        me: ident(&top),
        name: None,
        subdirs: Vec::new(),
        went_below: false,
        confirm_reads: 0,
    };
    read_level(&cur, first.me, dev, keep, &mut first.subdirs)?;
    let mut path = vec![first];
    loop {
        let depth = path.len();
        let Some(level) = path.last_mut() else {
            return Ok(());
        };
        if let Some((name, noted)) = level.subdirs.pop() {
            let sub = match open_dir_at(&cur, name.as_c_str()) {
                Ok(sub) => sub,
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            if ident(&rustix::fs::fstat(&sub)?) != noted {
                return Err(io::Error::other("a directory changed while it was removed"));
            }
            level.went_below = true;
            let mut next = Level {
                me: noted,
                name: Some(name),
                subdirs: Vec::new(),
                went_below: false,
                confirm_reads: 0,
            };
            read_level(&sub, next.me, dev, None, &mut next.subdirs)?;
            path.push(next);
            cur = sub;
            continue;
        }
        if level.went_below {
            if level.confirm_reads >= MAX_CONFIRM_READS {
                return Err(io::Error::other(
                    "a directory kept filling while it was removed",
                ));
            }
            level.confirm_reads += 1;
            level.went_below = false;
            let keep_here = if depth == 1 { keep } else { None };
            read_level(&cur, level.me, dev, keep_here, &mut level.subdirs)?;
            continue;
        }
        // This directory is empty.
        let Some(done) = path.pop() else {
            return Ok(());
        };
        let (Some(name), Some(above)) = (done.name, path.last()) else {
            // The top: the caller removes it.
            return Ok(());
        };
        let parent = open_dir_at(&cur, "..")?;
        if ident(&rustix::fs::fstat(&parent)?) != above.me {
            return Err(io::Error::other("a directory moved while it was removed"));
        }
        match rustix::fs::statat(&parent, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(named) if ident(&named) == done.me => {}
            Ok(_) | Err(Errno::NOENT) => {
                return Err(io::Error::other(
                    "a directory was replaced under its name while it was removed",
                ));
            }
            Err(e) => return Err(e.into()),
        }
        match rustix::fs::unlinkat(&parent, name.as_c_str(), AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        cur = parent;
    }
}

/// Removes `name` from the held directory `parent` when it still names the
/// held (and emptied) directory `dir`. A name that now holds something else
/// (a link, another directory) is left: `Err`. A name that is gone: `Ok`.
fn remove_held_dir(
    parent: &std::os::fd::OwnedFd,
    name: &std::ffi::OsStr,
    dir: &std::os::fd::OwnedFd,
) -> io::Result<()> {
    use rustix::fs::AtFlags;
    use rustix::io::Errno;
    let held = rustix::fs::fstat(dir)?;
    match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(named) if same_inode(&held, &named) => {}
        Ok(_) => {
            return Err(io::Error::other(
                "the directory was replaced under its name; not removing the replacement",
            ));
        }
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    // A swap after the check is a rename inside the parent: `rmdir` of a
    // link fails, and of another directory removes it only when it is empty.
    match rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Empties and removes the held directory `dir`, named `name` in `parent`.
fn remove_tree_at(
    parent: &std::os::fd::OwnedFd,
    name: &std::ffi::OsStr,
    dir: &std::os::fd::OwnedFd,
) -> io::Result<()> {
    empty_dir(dir, None)?;
    remove_held_dir(parent, name, dir)
}

/// A directory held open with the one above it, so that what is checked of it
/// is what is removed (bn-1k1oh).
pub(crate) struct HeldDir {
    parent: std::os::fd::OwnedFd,
    name: std::ffi::OsString,
    dir: std::os::fd::OwnedFd,
}

impl HeldDir {
    /// Opens the directory at `path`; its last name may not be a link.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let (Some(above), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(io::Error::other("a path with no directory above it"));
        };
        let flags = dir_open_flags() - rustix::fs::OFlags::NOFOLLOW;
        let above = if above.as_os_str().is_empty() {
            Path::new(".")
        } else {
            above
        };
        let parent = rustix::fs::open(above, flags, rustix::fs::Mode::empty())?;
        let dir = open_dir_at(&parent, name)?;
        Ok(Self {
            parent,
            name: name.to_owned(),
            dir,
        })
    }

    /// Who owns it.
    pub(crate) fn owner(&self) -> io::Result<u32> {
        Ok(rustix::fs::fstat(&self.dir)?.st_uid)
    }

    /// The directory above it, and it.
    pub(crate) fn handles(&self) -> (std::os::fd::BorrowedFd<'_>, std::os::fd::BorrowedFd<'_>) {
        use std::os::fd::AsFd as _;
        (self.parent.as_fd(), self.dir.as_fd())
    }

    /// Whether its name in the held directory above it, and `path`, still
    /// name it.
    pub(crate) fn in_place(&self, path: &Path) -> io::Result<bool> {
        let held = rustix::fs::fstat(&self.dir)?;
        let flags = rustix::fs::AtFlags::SYMLINK_NOFOLLOW;
        let named = rustix::fs::statat(&self.parent, &self.name, flags)?;
        let by_path = rustix::fs::statat(rustix::fs::CWD, path, flags)?;
        Ok(same_inode(&held, &named) && same_inode(&held, &by_path))
    }

    /// Removes it with all it holds. Nothing outside it is reached, and
    /// nothing on another file system is entered.
    pub(crate) fn remove(self) -> io::Result<()> {
        remove_tree_at(&self.parent, &self.name, &self.dir)
    }
}

/// What a profile's `outer` record says.
fn parse_outer(text: &str) -> Option<Outer> {
    let (token, dir) = text.split_once('\n')?;
    let dir = dir.strip_suffix('\n')?;
    let dir = path_of_hex(dir)?;
    (!token.is_empty() && dir.is_absolute()).then(|| Outer {
        dir,
        token: token.to_owned(),
    })
}

/// The outside directory a profile recorded, when it wrote one.
#[cfg(test)]
fn recorded_outer(root: &Path) -> Option<Outer> {
    parse_outer(&read_plain_at(
        open_dir_at(rustix::fs::CWD, root).ok()?,
        OUTER_FILE,
    )?)
}

/// A test's step at a point inside a removal.
#[cfg(test)]
type TestHook = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    /// Runs in `remove_outer` after the directory is proven and held, before
    /// anything in it is removed (bn-2jf84: the swap test).
    static AFTER_OUTER_PROOF: std::cell::RefCell<Option<TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// The outside directory, proven and held.
enum OuterProof {
    Absent,
    NotProven,
    Held {
        parent: std::os::fd::OwnedFd,
        dir: std::os::fd::OwnedFd,
    },
}

/// Opens and proves a profile's outside temp directory: its parent, opened
/// without following a link, is a private directory (a real directory, ours,
/// mode 0700, checked through the handle) on a safe path ([`check_path_safe`]);
/// the directory, opened in that handle without following a link, is ours;
/// and its marker, read through the directory's handle (a regular file, not a
/// link), names this profile's token and path.
fn prove_outer(root: &Path, outer: &Outer) -> io::Result<OuterProof> {
    use rustix::io::Errno;
    let mine = my_uid()?;
    let (Some(parent_path), Some(name)) = (outer.dir.parent(), outer.dir.file_name()) else {
        return Ok(OuterProof::NotProven);
    };
    let parent = match open_dir_at(rustix::fs::CWD, parent_path) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(OuterProof::Absent),
        Err(Errno::LOOP | Errno::NOTDIR) => return Ok(OuterProof::NotProven),
        Err(e) => return Err(e.into()),
    };
    let held = rustix::fs::fstat(&parent)?;
    if !is_dir_stat(&held)
        || held.st_uid != mine
        || held.st_mode & 0o7777 != 0o700
        || check_path_safe(parent_path, mine).is_err()
    {
        return Ok(OuterProof::NotProven);
    }
    let dir = match open_dir_at(&parent, name) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(OuterProof::Absent),
        Err(Errno::LOOP | Errno::NOTDIR) => return Ok(OuterProof::NotProven),
        Err(e) => return Err(e.into()),
    };
    if rustix::fs::fstat(&dir)?.st_uid != mine
        || read_plain_at(&dir, OUTER_MARKER)
            .is_none_or(|text| text != marker_text(&outer.token, root))
    {
        return Ok(OuterProof::NotProven);
    }
    Ok(OuterProof::Held { parent, dir })
}

/// Removes a profile's outside temp directory.
///
/// A name proves nothing, so it is removed only when [`prove_outer`] holds,
/// and then through the handles it opened, never by its path again
/// (bn-2jf84): the marker goes last ([`remove_marked`]).
///
/// - Absent: nothing to do. `Ok`.
/// - Not proven ours: left alone with a warning, `Ok`. Nothing more can ever
///   prove it, so it must not hold the profile for ever.
/// - Ours, but not removable (or replaced under its name meanwhile): `Err`;
///   the caller keeps the profile, whose record lets the next sweep try
///   again.
fn remove_outer(root: &Path, outer: &Outer) -> io::Result<()> {
    let (parent, dir) = match prove_outer(root, outer)? {
        OuterProof::Absent => return Ok(()),
        OuterProof::NotProven => {
            tracing::warn!(
                dir = %outer.dir.display(),
                profile = %root.display(),
                "not removing a temp directory that is not proven to be this profile's"
            );
            return Ok(());
        }
        OuterProof::Held { parent, dir } => (parent, dir),
    };
    #[cfg(test)]
    AFTER_OUTER_PROOF.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(&outer.dir);
        }
    });
    remove_marked(root, outer, &parent, &dir).inspect_err(|e| {
        tracing::warn!(profile = %root.display(), error = %e, "cannot remove the browser temp directory");
    })
}

/// Removes a proven and held outside directory with its marker last. A
/// removal that fails part way leaves the marker, so the retry can still
/// prove the directory is this profile's (with one `remove_dir_all` the
/// marker went whenever the directory listed it before the entry that failed:
/// on ext4 a hash order; on tmpfs newest first, which hid it).
fn remove_marked(
    root: &Path,
    outer: &Outer,
    parent: &std::os::fd::OwnedFd,
    dir: &std::os::fd::OwnedFd,
) -> io::Result<()> {
    let name = outer.dir.file_name().unwrap_or_default();
    let removed = (|| {
        empty_dir(dir, Some(OUTER_MARKER))?;
        match rustix::fs::unlinkat(dir, OUTER_MARKER, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        remove_held_dir(parent, name, dir)
    })();
    // Something was made in it since it was emptied (the browser is still
    // running), or its name now holds something else: put the marker back,
    // in the held directory, so the retry can prove it. A marker that cannot
    // be put back leaves a directory a later sweep cannot prove (a follow-up
    // of bn-2jf84 tracks keeping such a profile pinned); say so.
    if removed.is_err()
        && let Err(e) = put_private_at(dir, OUTER_MARKER, &marker_text(&outer.token, root))
    {
        tracing::warn!(
            dir = %outer.dir.display(),
            profile = %root.display(),
            error = %e,
            "cannot put back the temp directory's marker; a later sweep will leave the directory"
        );
    }
    removed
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
    /// The device and inode of `root` when this profile made it: removal
    /// empties only that directory (bn-2jf84).
    root_id: Ident,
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

    fn create_in(cache: &Path, parents: &dyn Fn() -> Parents) -> io::Result<Self> {
        let owner = Owner::this_process()
            .ok_or_else(|| io::Error::other("cannot read this process in /proc"))?;
        let parent = profiles_dir(cache);
        private_dirs(&parent)?;
        let id = random_hex::<6>()?;
        let root = parent.join(format!("p-{}-{id}", owner.pid));
        // Not recursive: a name that exists already is an error, never reuse.
        private_dir(&root)?;
        // bn-2jf84: the directory's identity is taken from a handle opened
        // right after it was made, and the lock is made through that handle,
        // so both are of the directory this profile made.
        let made = (|| {
            let dir = open_dir_at(rustix::fs::CWD, &root)?;
            let root_id = ident(&rustix::fs::fstat(&dir)?);
            // Lock first, so the directory is never seen unlocked and owned.
            let lock = rustix::fs::openat(
                &dir,
                LOCK_FILE,
                rustix::fs::OFlags::WRONLY
                    | rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::EXCL
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::from_raw_mode(0o600),
            )?;
            Ok::<_, io::Error>((root_id, File::from(lock)))
        })();
        let (root_id, lock) = match made {
            Ok(made) => made,
            Err(e) => {
                let _ = fs::remove_dir_all(&root);
                return Err(e);
            }
        };
        let tmp = root.join("tmp");
        let profile = Self {
            root,
            root_id,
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
    ///
    /// When none can be used, the error names each one and why.
    fn make_tmp(&mut self, parents: &dyn Fn() -> Parents) -> io::Result<()> {
        let inner = self.root.join("tmp");
        if inner.as_os_str().len() <= TMP_PATH_MAX {
            return private_dir(&inner);
        }
        let uid = my_uid()?;
        let parents = parents();
        let mut tried = vec![format!("{} (too long)", inner.display())];
        tried.extend(parents.refused);
        for parent in &parents.usable {
            if let Err(why) = verify_private_parent(parent, uid) {
                tried.push(format!("{} ({why})", parent.display()));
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
             /org.chromium.Chromium.XXXXXX/SingletonSocket); tried: {}. \
             Set a shorter cache directory: XDG_CACHE_HOME, a private directory whose path \
             is at most {CACHE_HOME_MAX} bytes",
            tried.join("; ")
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

    /// Removes the profile's own directory through held handles (bn-2jf84):
    /// opened without following a link in its parent, and proven this
    /// profile's by its device and inode, recorded when it was made. Its lock
    /// must also be the file this profile holds.
    fn remove_root(&self) -> io::Result<()> {
        use rustix::io::Errno;
        let (Some(parent_path), Some(name)) = (self.root.parent(), self.root.file_name()) else {
            return Err(io::Error::other("a profile path with no parent"));
        };
        let parent = match open_dir_at(rustix::fs::CWD, parent_path) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let root = match open_dir_at(&parent, name) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if ident(&rustix::fs::fstat(&root)?) != self.root_id {
            return Err(io::Error::other(
                "the profile directory was replaced under its name; not removing it",
            ));
        }
        // The lock entry in that directory is the very file this profile
        // holds open. Its link count does not matter here: a hard link
        // elsewhere cannot give another directory the recorded inode, and the
        // browser can add one inside its own profile (cr-19kodb round 3).
        let held = rustix::fs::fstat(&self.lock)?;
        let named = rustix::fs::statat(&root, LOCK_FILE, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
        if !same_inode(&named, &held) {
            return Err(io::Error::other(
                "the profile's lock is not the one this profile holds; not removing the profile",
            ));
        }
        remove_tree_at(&parent, name, &root)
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
            match self.remove_root() {
                Ok(()) => self.removed = true,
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

/// The reason a crashed profile's directory is left when its lock has
/// another hard link (bn-2jf84).
pub const LEFT_LINKED_LOCK: &str = "left: its lock has another hard link";

/// What a sweep did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// The profile directories removed.
    pub removed: Vec<PathBuf>,
    /// Stale profile directories it left, and why.
    pub left: Vec<Left>,
}

/// A stale profile directory a sweep left.
#[derive(Debug, PartialEq, Eq)]
pub struct Left {
    /// The directory.
    pub path: PathBuf,
    /// Why it was left.
    pub reason: String,
}

/// Removes every profile under `cache` whose owner is gone.
///
/// Says which it removed and which stale ones it left, and why: one whose
/// lock has another hard link may not be a profile this machine made (a
/// directory moved in with a link to a profile's lock), so it is left and
/// reported ([`LEFT_LINKED_LOCK`]). A profile whose lock is held is kept,
/// whatever PID namespace its owner is in. Only `p-*` directories (not
/// links) are touched: each is opened without following a link, judged by
/// the lock and owner files read through that handle, and removed through it
/// ([`remove_tree_at`], bn-2jf84), never by its path again.
#[must_use]
pub fn sweep(cache: &Path) -> Swept {
    let mut swept = Swept::default();
    let dir = profiles_dir(cache);
    let Ok(profiles) = open_dir_at(rustix::fs::CWD, &dir) else {
        return swept;
    };
    let Ok(entries) = rustix::fs::Dir::read_from(&profiles) else {
        return swept;
    };
    let here = Owner::this_process().map_or_else(String::new, |o| o.pid_ns);
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("p-") {
            continue;
        }
        // A link or anything not a directory is not a profile.
        let Ok(root) = open_dir_at(&profiles, name.as_str()) else {
            continue;
        };
        let path = dir.join(&name);
        // The lock, when there is one, decides. Held by a live owner: keep.
        // Taken here: the owner is dead and we keep the lock while removing.
        let lock = match open_lock_at(&root) {
            Ok(Some((file, links))) => match file.try_lock() {
                Ok(()) if links != 1 => {
                    tracing::warn!(profile = %path.display(), links, "stale browser profile {LEFT_LINKED_LOCK}");
                    swept.left.push(Left {
                        path,
                        reason: LEFT_LINKED_LOCK.to_owned(),
                    });
                    continue;
                }
                Ok(()) => Some(file),
                Err(_) => continue,
            },
            Ok(None) => None,
            Err(_) => continue,
        };
        let recorded = read_plain_at(&root, OWNER_FILE).and_then(|t| Owner::parse(&t));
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
            && read_plain_at(&root, OUTER_FILE)
                .and_then(|text| parse_outer(&text))
                .is_none_or(|outer| remove_outer(&path, &outer).is_ok())
        {
            match remove_tree_at(&profiles, std::ffi::OsStr::new(&name), &root) {
                Ok(()) => swept.removed.push(path),
                Err(e) => {
                    tracing::warn!(profile = %path.display(), error = %e, "cannot remove a stale browser profile; it is kept");
                    swept.left.push(Left {
                        path,
                        reason: format!("left: cannot remove it: {e}"),
                    });
                }
            }
        }
        drop(lock);
    }
    swept
}

/// A profile's lock file and its link count, opened in the held profile
/// directory without following a link, so it is that directory's own entry:
/// `None` when there is none, or it is not a regular file (a profile made
/// before the lock existed).
fn open_lock_at(root: &std::os::fd::OwnedFd) -> io::Result<Option<(File, u64)>> {
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    match rustix::fs::openat(
        root,
        LOCK_FILE,
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let stat = rustix::fs::fstat(&fd)?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                return Ok(None);
            }
            Ok(Some((File::from(fd), stat.st_nlink)))
        }
        Err(Errno::NOENT | Errno::LOOP | Errno::ISDIR | Errno::NXIO) => Ok(None),
        Err(e) => Err(e.into()),
    }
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
        let parents = Parents {
            usable: parents.to_vec(),
            refused: Vec::new(),
        };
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
        let error = create_with(&cache, std::slice::from_ref(&long)).expect_err("nothing fits");
        let text = error.to_string();
        assert!(text.contains(&TMP_PATH_MAX.to_string()), "{text}");
        let tried = tried_of(&text);
        assert_eq!(tried.len(), 2, "{text}");
        assert!(tried[1].starts_with(&long.display().to_string()), "{text}");
        assert!(tried[1].ends_with("(too long)"), "{text}");
        assert_eq!(
            fs::read_dir(profiles_dir(&cache)).expect("dir").count(),
            0,
            "the half-made profile is removed"
        );
    }

    /// The items of the "tried" list in [`Profile::make_tmp`]'s error.
    fn tried_of(text: &str) -> Vec<&str> {
        let (_, rest) = text.split_once("; tried: ").expect("a tried list");
        let (list, _) = rest.split_once(". Set a shorter").expect("the remedy");
        list.split("; ").collect()
    }

    #[test]
    fn when_every_private_parent_is_refused_the_error_names_each_one_and_why() {
        // bn-ljjd8: the refusals were only logged, and the list was empty.
        let tmp = tempfile::tempdir().expect("tmp");
        let base = short_parent();
        let open = base.path().join("open");
        private_dir(&open).expect("open");
        chmod(&open, 0o777);
        let missing = base.path().join("missing");
        let wanted = vec![
            (open.clone(), "teapot-tp".to_owned()),
            (missing.clone(), "teapot-1".to_owned()),
        ];
        let cache = deep_cache(tmp.path());
        let error = Profile::create_in(&cache, &|| check_parents(wanted.clone()))
            .expect_err("every parent is refused");
        let text = error.to_string();
        let tried = tried_of(&text);
        assert_eq!(tried.len(), 3, "{text}");
        assert!(tried.iter().all(|item| !item.trim().is_empty()), "{text}");
        assert!(
            tried[0].starts_with(&cache.display().to_string()) && tried[0].ends_with("(too long)"),
            "{text}"
        );
        let refused = |dir: PathBuf| format!("{} (", dir.display());
        assert!(
            tried[1].starts_with(&refused(open.join("teapot-tp"))),
            "{text}"
        );
        assert!(tried[1].contains("not sticky"), "{text}");
        assert!(
            tried[2].starts_with(&refused(missing.join("teapot-1"))),
            "{text}"
        );
        assert!(tried[2].contains("No such file"), "{text}");
        assert!(text.contains("XDG_CACHE_HOME"), "{text}");
        chmod(&open, 0o700);
    }

    #[test]
    fn a_cache_home_of_the_length_the_error_names_fits() {
        let home = "c".repeat(CACHE_HOME_MAX);
        let tmp = profiles_dir(&Path::new(&home).join("teapot"))
            .join(format!("p-4194304-{}", random_hex::<6>().expect("id")))
            .join("tmp");
        assert_eq!(tmp.as_os_str().len(), TMP_PATH_MAX);
    }

    #[test]
    fn an_owner_the_user_namespace_does_not_map_is_named_as_such_and_still_refused() {
        // `unshare -U --map-user=1000`: only 1000 is mapped.
        let one = "      1000          0          1\n";
        assert!(is_unmapped(65534, "65534\n", one));
        assert!(!is_unmapped(4242, "65534\n", one), "not the overflow ID");
        // The host maps every ID: 65534 there is the user nobody.
        let host = "         0          0 4294967295\n";
        assert!(!is_unmapped(65534, "65534\n", host));
        // A range that ends just before the overflow ID, and one that holds it.
        assert!(is_unmapped(65534, "65534\n", "0 100000 65534\n"));
        assert!(!is_unmapped(65534, "65534\n", "0 1000 1\n1 100000 65536\n"));
        // It words the refusal and never lifts it.
        assert!(dir_ok(true, 65534, 0o755, 1000).is_err());
        assert!(dir_ok(true, 65534, 0o1777, 1000).is_err());
        let why = unmapped_owner(65534);
        assert!(
            why.contains("does not map") && why.contains("65534"),
            "{why}"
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
        assert_eq!(sweep(&cache).removed, vec![forged.clone()]);
        assert!(keep.join("KEEP").exists(), "the name alone deleted it");
        // The same, with a record that points at it (no marker inside).
        private_dirs(&forged).expect("forged");
        write_private(&forged.join(OUTER_FILE), &outer_text("abc", &keep)).expect("record");
        assert_eq!(sweep(&cache).removed, vec![forged]);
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
        assert_eq!(sweep(&deep_cache(tmp.path())).removed, vec![root]);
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
        assert_eq!(sweep(&deep_cache(tmp.path())).removed, vec![root]);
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
        assert_eq!(sweep(&deep_cache(tmp.path())).removed, vec![root]);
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
        assert_eq!(sweep(&deep_cache(tmp.path())).removed, vec![root]);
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
    ///
    /// The marker is made again after the subdirectory, so it is the newest
    /// entry: tmpfs lists newest first, so a removal that does not keep the
    /// marker for last reaches it before the entry that fails (bn-2jf84; on
    /// ext4, as on CI's /tmp, the order is a hash).
    fn lock_down(tmpdir: &Path) -> bool {
        let nested = tmpdir.join("nested");
        fs::create_dir(&nested).expect("nested");
        fs::write(nested.join("secret"), "x").expect("secret");
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o500)).expect("chmod");
        let marker = tmpdir.join(OUTER_MARKER);
        let text = fs::read(&marker).expect("marker");
        fs::remove_file(&marker).expect("unmark");
        fs::write(&marker, text).expect("mark again");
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
        assert!(
            tmpdir.join(OUTER_MARKER).exists(),
            "the marker is kept, so the retry can prove the directory"
        );
        unlock(&tmpdir);
        assert!(profile.remove(), "the retry succeeds");
        assert!(fs::symlink_metadata(&tmpdir).is_err());
        assert!(fs::symlink_metadata(&root).is_err());
    }

    /// A victim directory of this user, with a file and a subdirectory.
    fn victim_dir(base: &Path) -> PathBuf {
        let victim = base.join("victim");
        fs::create_dir_all(victim.join("sub")).expect("victim");
        fs::write(victim.join("KEEP"), "x").expect("keep");
        fs::write(victim.join("sub/KEEP2"), "x").expect("keep2");
        victim
    }

    fn assert_victim_intact(victim: &Path) {
        assert!(
            victim.join("KEEP").exists(),
            "the victim's file was removed"
        );
        assert!(
            victim.join("sub/KEEP2").exists(),
            "the victim's subdirectory was removed"
        );
    }

    /// bn-2jf84 (cr-19kodb): a same-user process (the browser has the temp
    /// directory as TMPDIR) renames the proven temp directory away and puts
    /// a link to a victim directory at its name, after the proof and before
    /// anything is removed. The removal stays in the directory it proved:
    /// the victim keeps every file, the link is not followed or removed, and
    /// the profile is kept (reported not removed).
    #[test]
    fn a_temp_directory_swapped_for_a_link_after_its_proof_is_not_followed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let victim = victim_dir(tmp.path());
        let mut profile =
            create_with(&deep_cache(tmp.path()), &[parent.path().to_owned()]).expect("profile");
        let tmpdir = tmpdir_of(&profile);
        fs::write(tmpdir.join("browser-file"), "x").expect("browser file");
        let saved = tmpdir.with_extension("saved");
        let (from, to, target) = (tmpdir.clone(), saved.clone(), victim.clone());
        AFTER_OUTER_PROOF.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |dir: &Path| {
                assert_eq!(dir, from);
                fs::rename(&from, &to).expect("rename the proven directory away");
                std::os::unix::fs::symlink(&target, &from).expect("link to the victim");
            }));
        });
        let removed = profile.remove();
        AFTER_OUTER_PROOF.with(|hook| hook.borrow_mut().take());
        assert_victim_intact(&victim);
        assert!(!removed, "a replaced temp directory is reported");
        assert!(
            fs::symlink_metadata(&tmpdir).is_ok_and(|m| m.is_symlink()),
            "the link at the name is left alone"
        );
        assert!(
            !saved.join("browser-file").exists(),
            "the proven directory itself was emptied"
        );
        assert!(saved.join(OUTER_MARKER).is_file(), "its marker is put back");
        fs::remove_file(&tmpdir).expect("clean link");
        fs::remove_dir_all(&saved).expect("clean saved");
    }

    /// Links the browser leaves inside its temp directory are removed as
    /// links: only names inside the held directory go, never through a link.
    #[test]
    fn a_link_inside_the_temp_directory_is_removed_not_followed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let victim = victim_dir(tmp.path());
        let mut profile =
            create_with(&deep_cache(tmp.path()), &[parent.path().to_owned()]).expect("profile");
        let tmpdir = tmpdir_of(&profile);
        std::os::unix::fs::symlink(&victim, tmpdir.join("to-victim")).expect("dir link");
        std::os::unix::fs::symlink(victim.join("KEEP"), tmpdir.join("to-keep")).expect("file link");
        assert!(profile.remove());
        assert_victim_intact(&victim);
        assert!(fs::symlink_metadata(&tmpdir).is_err());
    }

    /// bn-2jf84: the profile's own directory is removed only while its name
    /// holds the directory whose lock this profile holds. A same-user process
    /// that moves another directory in at that name loses nothing.
    #[test]
    fn a_profile_directory_replaced_under_its_name_is_not_removed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let victim = victim_dir(tmp.path());
        let mut profile = Profile::create(tmp.path()).expect("profile");
        let root = profile.root().to_owned();
        let saved = root.with_extension("saved");
        fs::rename(&root, &saved).expect("move the profile away");
        fs::rename(&victim, &root).expect("move the victim in");
        assert!(!profile.remove(), "a replaced profile is reported");
        assert_victim_intact(&root);
        fs::remove_dir_all(&saved).expect("clean saved");
    }

    /// Moves `victim` in at the profile's name with a hard link to the
    /// profile's lock in it, and the profile out of the way (cr-19kodb).
    fn swap_in_with_linked_lock(root: &Path, victim: &Path) -> PathBuf {
        fs::hard_link(root.join(LOCK_FILE), victim.join(LOCK_FILE)).expect("link the lock");
        let saved = root
            .parent()
            .expect("parent")
            .parent()
            .expect("cache")
            .join("saved");
        fs::rename(root, &saved).expect("move the profile away");
        fs::rename(victim, root).expect("move the victim in");
        saved
    }

    /// bn-2jf84 (cr-19kodb): a hard link to the profile's lock does not make
    /// another directory the profile's. Moved in at the profile's name, the
    /// victim keeps every file; the profile is reported not removed.
    #[test]
    fn a_directory_with_a_hard_linked_lock_is_not_removed_as_the_profile() {
        let tmp = tempfile::tempdir().expect("tmp");
        let victim = victim_dir(tmp.path());
        let mut profile = Profile::create(tmp.path()).expect("profile");
        let root = profile.root().to_owned();
        let saved = swap_in_with_linked_lock(&root, &victim);
        assert!(!profile.remove(), "a replaced profile is reported");
        assert_victim_intact(&root);
        fs::remove_dir_all(&saved).expect("clean saved");
    }

    /// The same for the sweep, which has no record in memory: a lock with
    /// another name is not trusted, so the directory is left.
    #[test]
    fn the_sweep_leaves_a_directory_with_a_hard_linked_lock() {
        let tmp = tempfile::tempdir().expect("tmp");
        let victim = victim_dir(tmp.path());
        let profile = Profile::create(tmp.path()).expect("profile");
        let root = profile.root().to_owned();
        abandon(profile);
        let saved = swap_in_with_linked_lock(&root, &victim);
        let swept = sweep(tmp.path());
        assert_eq!(swept.removed, Vec::<PathBuf>::new());
        assert_eq!(
            swept.left,
            vec![Left {
                path: root.clone(),
                reason: LEFT_LINKED_LOCK.to_owned(),
            }]
        );
        assert_victim_intact(&root);
        fs::remove_dir_all(&saved).expect("clean saved");
    }

    /// bn-2jf84 (cr-19kodb round 3): the browser hard-links the lock inside
    /// its own profile. The owner still removes the profile: its proof is the
    /// directory's recorded inode and the lock entry being the file it holds,
    /// not the link count. After a crash the sweep cannot tell this from a
    /// moved-in directory, so it leaves it and says why.
    #[test]
    fn a_second_link_to_the_lock_inside_the_profile_does_not_stop_its_removal() {
        let tmp = tempfile::tempdir().expect("tmp");
        let mut profile = Profile::create(tmp.path()).expect("profile");
        let root = profile.root().to_owned();
        fs::hard_link(root.join(LOCK_FILE), root.join("extra_lock")).expect("extra link");
        assert!(profile.remove(), "the owner removes its profile");
        assert!(fs::symlink_metadata(&root).is_err());

        let crashed = Profile::create(tmp.path()).expect("profile");
        let root = crashed.root().to_owned();
        fs::hard_link(root.join(LOCK_FILE), root.join("extra_lock")).expect("extra link");
        abandon(crashed);
        let swept = sweep(tmp.path());
        assert_eq!(swept.removed, Vec::<PathBuf>::new());
        assert_eq!(
            swept.left,
            vec![Left {
                path: root.clone(),
                reason: LEFT_LINKED_LOCK.to_owned(),
            }]
        );
        assert!(root.join("extra_lock").exists(), "left as it was");
    }

    /// bn-1k1oh: what comes at the name after the check is not removed.
    #[test]
    fn a_held_directory_is_removed_and_one_that_came_in_its_place_is_not() {
        let base = tempfile::tempdir().expect("tempdir");
        let path = base.path().join("store");
        let make = |text: &str| {
            fs::create_dir_all(path.join("sub")).expect("dir");
            fs::write(path.join("sub/file"), text).expect("file");
        };
        make("one");
        let held = HeldDir::open(&path).expect("open");
        assert!(held.in_place(&path).expect("look"));
        held.remove().expect("remove");
        assert!(!path.exists());

        make("one");
        let held = HeldDir::open(&path).expect("open");
        fs::rename(&path, base.path().join("moved")).expect("move");
        make("two");
        assert!(!held.in_place(&path).expect("look"));
        held.remove().expect_err("another directory has the name");
        let kept = fs::read_to_string(path.join("sub/file")).expect("kept");
        assert_eq!(kept, "two");

        let link = base.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("link");
        assert!(HeldDir::open(&link).is_err(), "a link is not opened");
    }

    /// bn-2jf84 (cr-19kodb round 3): a wide tree is removed in linear time.
    /// 20,000 sibling directories the browser made go with the profile, and
    /// no directory is read more than twice (once on entry, once to confirm it
    /// empty after the walk went below it).
    #[test]
    fn a_wide_tree_is_removed_reading_each_directory_at_most_twice() {
        let tmp = tempfile::tempdir().expect("tmp");
        let mut profile = Profile::create(tmp.path()).expect("profile");
        let wide = tmpdir_of(&profile).join("wide");
        fs::create_dir(&wide).expect("wide");
        for i in 0..20_000 {
            fs::create_dir(wide.join(format!("{i}"))).expect("sibling");
        }
        fs::write(wide.join("0/leaf"), "x").expect("leaf");
        READS.with(|reads| reads.borrow_mut().clear());
        let root = profile.root().to_owned();
        assert!(profile.remove());
        assert!(fs::symlink_metadata(&root).is_err());
        let (most, total) = READS.with(|reads| {
            let reads = reads.borrow();
            (
                reads.values().copied().max().unwrap_or(0),
                reads.values().sum::<u32>(),
            )
        });
        assert!(most <= 2, "a directory was read {most} times");
        assert!(
            total <= 2 * 20_010,
            "{total} reads for about 20,008 directories"
        );
    }

    /// `levels` nested directories, each with a file, under `dir`.
    fn nest(dir: &Path, levels: usize) {
        let mut at = dir.to_owned();
        for _ in 0..levels {
            at.push("d");
        }
        fs::create_dir_all(&at).expect("nested");
        fs::write(at.join("leaf"), "x").expect("leaf");
    }

    /// bn-2jf84 (cr-19kodb): no depth stops the removal. 300 nested
    /// directories the browser made, in its own temp directory and in an
    /// outside one, go with the profile.
    #[test]
    fn a_deep_tree_is_removed_with_the_profile() {
        let tmp = tempfile::tempdir().expect("tmp");
        let mut inner = Profile::create(tmp.path()).expect("profile");
        nest(&tmpdir_of(&inner), 300);
        let inner_root = inner.root().to_owned();
        assert!(inner.remove(), "the inner tree is removed");
        assert!(fs::symlink_metadata(&inner_root).is_err());

        let parent = short_parent();
        let mut outer =
            create_with(&deep_cache(tmp.path()), &[parent.path().to_owned()]).expect("profile");
        let tmpdir = tmpdir_of(&outer);
        nest(&tmpdir, 300);
        assert!(outer.remove(), "the outer tree is removed");
        assert!(fs::symlink_metadata(&tmpdir).is_err());
    }

    #[test]
    fn the_sweep_removes_a_deep_tree() {
        let tmp = tempfile::tempdir().expect("tmp");
        let parent = short_parent();
        let cache = deep_cache(tmp.path());
        let profile = create_with(&cache, &[parent.path().to_owned()]).expect("profile");
        let root = profile.root().to_owned();
        let tmpdir = tmpdir_of(&profile);
        nest(&tmpdir, 300);
        nest(&root.join("profile"), 300);
        abandon(profile);
        assert_eq!(sweep(&cache).removed, vec![root]);
        assert!(fs::symlink_metadata(&tmpdir).is_err());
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
        assert_eq!(sweep(&cache).removed, Vec::<PathBuf>::new());
        assert!(root.exists());
        assert!(tmpdir.join(OUTER_MARKER).exists(), "the marker is kept");
        unlock(&tmpdir);
        assert_eq!(sweep(&cache).removed, vec![root]);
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
        assert_eq!(sweep(&cache).removed, vec![root]);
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

        let mut removed = sweep(&cache).removed;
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
        assert_eq!(sweep(&cache).removed, Vec::<PathBuf>::new());
        assert!(dir.exists());
        holder.kill().expect("SIGKILL");
        let _ = holder.wait();
        assert_eq!(sweep(&cache).removed, std::slice::from_ref(&dir));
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
