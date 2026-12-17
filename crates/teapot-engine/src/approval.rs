//! The approval store outside the project (plan 8.3, 13).
//!
//! Approvals are kept in the user's state directory against the project ID, an
//! item kind and the item's digest, mode 0600, so they cannot travel with a
//! copied project and lapse when the item changes.
//!
//! [`ApprovalStore::is_approved`], [`ApprovalStore::approve`],
//! [`ApprovalStore::revoke`]; approving is refused while the policy is locked.
//! Used by map-local rules and `scripts trust` (bn-2o5i).
//! `browser/approval.rs` (bn-1a5) is the M1 precedent.
//!
//! ```text
//! <state>/approvals.json   {"version":1,"projects":{"<id>":{"<key>":["<digest>",..]}}}   0600
//! <state>/approvals.lock   serializes read-modify-write between processes
//! ```
//!
//! # Keys: kind, or kind and path (bn-2o5i)
//!
//! An approval is kept under a key. For a map-local rule the key is its
//! kind (`map-local`), and the rule's text and file are in its digest. For
//! an item that lives at a path, a project script, the key is the kind and
//! the absolute path (`script:/home/me/shop/.teapot/scripts/sign.lua`;
//! [`ApprovalStore::approve_at`] and the other `_at` calls), so the store
//! can say which revisions of which file were approved: "changed since
//! trusted" is a path with approved digests none of which is the file's,
//! and a project copied to another path is a new key, so not approved. The
//! file format is unchanged (version 1): a key is any string.
//!
//! # Hostile input
//!
//! The store is a security boundary: a map-local rule reads any file the user
//! can, and the approval is the user saying "yes". A project file must never
//! be able to supply or forge it, so every read treats the file as hostile:
//!
//! - it is opened with `O_NOFOLLOW | O_NONBLOCK`, so a symlink or a FIFO put
//!   in its place is refused, not followed or waited on;
//! - the opened handle (not the path) must be a regular file, owned by the
//!   current user, with no group or other permission bits, and at most
//!   [`MAX_LEN`] bytes;
//! - anything that fails to parse, has an unknown version, or holds a digest
//!   that is not 64 lowercase hex digits approves nothing.
//!
//! Reads fail closed: any doubt answers "not approved". Writes refuse to
//! replace a file that fails these checks (the person deletes it), so a
//! damaged store is never silently overwritten.
//!
//! Owner: bn-1f9.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::policy_lock::PolicyLock;

/// The largest approval file read or written.
pub const MAX_LEN: u64 = 1024 * 1024;

/// What an approval covers. The kind is part of the key, so an approval for
/// one kind never counts for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A `map-local` rule: its text and the file it reads (bn-g4f).
    MapLocal,
    /// A Lua script (M3 `scripts trust`).
    Script,
}

impl Kind {
    /// The name used in the file and in the digest.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MapLocal => "map-local",
            Self::Script => "script",
        }
    }
}

/// Why an approval was not recorded or read.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    /// The policy is locked: only a person at a terminal widens it (plan 13).
    #[error(
        "the policy is locked, so nothing can be approved until the engine is stopped and started again"
    )]
    PolicyLocked,
    /// The project ID or the digest is not usable.
    #[error("not a valid approval request: {0}")]
    Invalid(&'static str),
    /// The store file is not safe to trust.
    #[error("the approval file {path} is not trusted: {why}; remove it and approve again")]
    Untrusted {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        why: &'static str,
    },
    /// The file system's error.
    #[error("approval store: {0}")]
    Io(#[from] io::Error),
}

type Items = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    version: u32,
    projects: Items,
}

const VERSION: u32 = 1;

/// The digest of a list of fields, for `kind`. Each field is length-prefixed,
/// so `["ab", "c"]` and `["a", "bc"]` differ, and the kind is mixed in.
#[must_use]
pub fn digest(kind: Kind, fields: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    h.update(b"teapot-approval-v1\0");
    h.update(kind.as_str().as_bytes());
    h.update([0]);
    for f in fields {
        h.update((f.len() as u64).to_le_bytes());
        h.update(f);
    }
    hex(&h.finalize())
}

/// The digest of a map-local rule: its text and the local path it reads.
/// Changing either lapses the approval (plan 8.3).
#[must_use]
pub fn map_local_digest(rule_text: &str, target_path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt as _;
    digest(
        Kind::MapLocal,
        &[rule_text.as_bytes(), target_path.as_os_str().as_bytes()],
    )
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The key an approval is kept under: the kind, or `<kind>:<path>` for an
/// item at a path.
fn key(kind: Kind, path: Option<&str>) -> String {
    path.map_or_else(
        || kind.as_str().to_owned(),
        |p| format!("{}:{p}", kind.as_str()),
    )
}

/// A path usable in a key: absolute, with no control characters.
fn is_key_path(path: &str) -> bool {
    path.starts_with('/') && !path.chars().any(char::is_control)
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The approvals in the user's state directory.
#[derive(Debug, Clone)]
pub struct ApprovalStore {
    state: PathBuf,
}

impl ApprovalStore {
    /// A store under `state` (`dirs::state_dir`). Nothing is created until the
    /// first approval.
    #[must_use]
    pub fn new(state: impl Into<PathBuf>) -> Self {
        Self {
            state: state.into(),
        }
    }

    /// The store file.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.state.join("approvals.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.state.join("approvals.lock")
    }

    /// Whether the user approved exactly this digest for the project. Fails
    /// closed: a missing, damaged or untrusted file approves nothing.
    #[must_use]
    pub fn is_approved(&self, project_id: &str, kind: Kind, digest: &str) -> bool {
        self.is_approved_key(project_id, &key(kind, None), digest)
    }

    /// Whether the user approved exactly this digest for the item of `kind`
    /// at `path` in the project. Fails closed, as [`Self::is_approved`].
    #[must_use]
    pub fn is_approved_at(&self, project_id: &str, kind: Kind, path: &str, digest: &str) -> bool {
        is_key_path(path) && self.is_approved_key(project_id, &key(kind, Some(path)), digest)
    }

    fn is_approved_key(&self, project_id: &str, key: &str, digest: &str) -> bool {
        if project_id.is_empty() || !is_digest(digest) {
            return false;
        }
        self.load()
            .ok()
            .and_then(|items| {
                items
                    .get(project_id)?
                    .get(key)
                    .map(|set| set.contains(digest))
            })
            .unwrap_or(false)
    }

    /// Every digest approved for the item of `kind` at `path`.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Untrusted`] when the store file is not safe to read
    /// (nothing in it counts then).
    pub fn approved_at(
        &self,
        project_id: &str,
        kind: Kind,
        path: &str,
    ) -> Result<BTreeSet<String>, ApprovalError> {
        let items = self.load()?;
        Ok(items
            .get(project_id)
            .and_then(|keys| keys.get(&key(kind, Some(path))))
            .cloned()
            .unwrap_or_default())
    }

    /// The items of `kind` approved at a path in the project: each path and
    /// its approved digests, in path order.
    ///
    /// # Errors
    ///
    /// As [`Self::approved_at`].
    pub fn listing(
        &self,
        project_id: &str,
        kind: Kind,
    ) -> Result<Vec<(String, BTreeSet<String>)>, ApprovalError> {
        let prefix = format!("{}:", kind.as_str());
        let items = self.load()?;
        Ok(items
            .get(project_id)
            .into_iter()
            .flatten()
            .filter_map(|(k, set)| Some((k.strip_prefix(&prefix)?.to_owned(), set.clone())))
            .collect())
    }

    /// Records the approval of `digest` for the item of `kind` at `path`
    /// (absolute). Refused while `lock` is locked, as [`Self::approve`].
    ///
    /// # Errors
    ///
    /// As [`Self::approve`]; [`ApprovalError::Invalid`] for a path that is
    /// not absolute or holds a control character.
    pub fn approve_at(
        &self,
        lock: &PolicyLock,
        project_id: &str,
        kind: Kind,
        path: &str,
        digest: &str,
    ) -> Result<(), ApprovalError> {
        if !is_key_path(path) {
            return Err(ApprovalError::Invalid(
                "the path is not absolute or holds a control character",
            ));
        }
        self.approve_key(lock, project_id, key(kind, Some(path)), digest)
    }

    /// Withdraws approvals of the item of `kind` at `path`: `digest`, or
    /// every digest when `None`. Allowed while locked. Returns how many were
    /// withdrawn.
    ///
    /// # Errors
    ///
    /// As [`Self::revoke`].
    pub fn revoke_at(
        &self,
        project_id: &str,
        kind: Kind,
        path: &str,
        digest: Option<&str>,
    ) -> Result<usize, ApprovalError> {
        let mut removed = 0;
        self.revoke_key(project_id, &key(kind, Some(path)), |set| {
            let before = set.len();
            match digest {
                Some(d) => {
                    set.remove(d);
                }
                None => set.clear(),
            }
            removed = before - set.len();
        })?;
        Ok(removed)
    }

    /// Records the approval. Refused while `lock` is locked, as
    /// `scripts trust` is (plan 13).
    ///
    /// # Errors
    ///
    /// [`ApprovalError::PolicyLocked`], [`ApprovalError::Invalid`],
    /// [`ApprovalError::Untrusted`] or the file system's error.
    pub fn approve(
        &self,
        lock: &PolicyLock,
        project_id: &str,
        kind: Kind,
        digest: &str,
    ) -> Result<(), ApprovalError> {
        self.approve_key(lock, project_id, key(kind, None), digest)
    }

    fn approve_key(
        &self,
        lock: &PolicyLock,
        project_id: &str,
        key: String,
        digest: &str,
    ) -> Result<(), ApprovalError> {
        if lock.is_locked() {
            return Err(ApprovalError::PolicyLocked);
        }
        if project_id.is_empty() {
            return Err(ApprovalError::Invalid("empty project ID"));
        }
        if !is_digest(digest) {
            return Err(ApprovalError::Invalid("digest is not 64 hex digits"));
        }
        self.modify(|items| {
            items
                .entry(project_id.to_owned())
                .or_default()
                .entry(key)
                .or_default()
                .insert(digest.to_owned());
        })
    }

    /// Withdraws an approval. Allowed while locked: it narrows what runs.
    /// Withdrawing what was never approved is not an error.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Untrusted`] or the file system's error.
    pub fn revoke(&self, project_id: &str, kind: Kind, digest: &str) -> Result<(), ApprovalError> {
        self.revoke_key(project_id, &key(kind, None), |set| {
            set.remove(digest);
        })
    }

    fn revoke_key(
        &self,
        project_id: &str,
        key: &str,
        change: impl FnOnce(&mut BTreeSet<String>),
    ) -> Result<(), ApprovalError> {
        if !self.path().exists() && fs::symlink_metadata(self.path()).is_err() {
            return Ok(());
        }
        self.modify(|items| {
            if let Some(kinds) = items.get_mut(project_id) {
                if let Some(set) = kinds.get_mut(key) {
                    change(set);
                    if set.is_empty() {
                        kinds.remove(key);
                    }
                }
                if kinds.is_empty() {
                    items.remove(project_id);
                }
            }
        })
    }

    /// Reads the file as hostile input. A missing file is an empty store.
    fn load(&self) -> Result<Items, ApprovalError> {
        let path = self.path();
        let untrusted = |why| ApprovalError::Untrusted {
            path: path.clone(),
            why,
        };
        let Some(text) = read_trusted(&path, MAX_LEN).map_err(untrusted)? else {
            return Ok(Items::new());
        };
        let doc: Doc =
            serde_json::from_slice(&text).map_err(|_| untrusted("it is not valid JSON"))?;
        if doc.version != VERSION {
            return Err(untrusted("it has an unknown version"));
        }
        if doc
            .projects
            .values()
            .flat_map(BTreeMap::values)
            .flatten()
            .any(|d| !is_digest(d))
        {
            return Err(untrusted("it holds a malformed digest"));
        }
        Ok(doc.projects)
    }

    /// Read-modify-write under the store's lock file, replacing the file
    /// atomically.
    fn modify(&self, f: impl FnOnce(&mut Items)) -> Result<(), ApprovalError> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.state)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(nofollow())
            .open(self.lock_path())?;
        lock.lock()?;
        let mut items = self.load()?;
        f(&mut items);
        let bytes = serde_json::to_vec(&Doc {
            version: VERSION,
            projects: items,
        })
        .map_err(io::Error::other)?;
        if bytes.len() as u64 > MAX_LEN {
            return Err(ApprovalError::Invalid("the approval store is full"));
        }
        let file = self.path();
        let tmp = self
            .state
            .join(format!(".approvals.{}.tmp", std::process::id()));
        let written = (|| -> io::Result<()> {
            let mut out: File = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nofollow())
                .open(&tmp)?;
            out.write_all(&bytes)?;
            out.sync_all()?;
            fs::rename(&tmp, &file)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        Ok(written?)
    }
}

/// Reads a file that must be trustworthy, treating it as hostile input.
///
/// Opens with `O_NOFOLLOW | O_NONBLOCK` (a symlink or FIFO is refused, not
/// followed or waited on), then checks the opened handle: a regular file,
/// owned by the current user, no group or other permission bits, at most
/// `max_len` bytes. `Ok(None)` is a file that does not exist; every other
/// doubt is `Err` with what is wrong. Shared with `browser/approval.rs`.
pub(crate) fn read_trusted(path: &Path, max_len: u64) -> Result<Option<Vec<u8>>, &'static str> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nofollow_nonblock())
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        // ELOOP: a symlink in the file's place.
        Err(_) => return Err("it cannot be opened (a symlink, or no access)"),
    };
    let meta = file.metadata().map_err(|_| "it cannot be inspected")?;
    if !meta.is_file() {
        return Err("it is not a regular file");
    }
    if Some(meta.uid()) != my_uid() {
        return Err("it is not owned by the current user");
    }
    if meta.mode() & 0o077 != 0 {
        return Err("it is readable or writable by others");
    }
    if meta.len() > max_len {
        return Err("it is too large");
    }
    let mut text = Vec::new();
    file.take(max_len + 1)
        .read_to_end(&mut text)
        .map_err(|_| "it cannot be read")?;
    if text.len() as u64 > max_len {
        return Err("it is too large");
    }
    Ok(Some(text))
}

/// `O_NOFOLLOW`, for `custom_flags` (shared with `browser/approval.rs`).
pub(crate) const fn nofollow_flag() -> i32 {
    nofollow()
}

/// The current user's ID.
fn my_uid() -> Option<u32> {
    Some(rustix::process::getuid().as_raw())
}

/// `O_NOFOLLOW`, for `custom_flags`.
const fn nofollow() -> i32 {
    rustix::fs::OFlags::NOFOLLOW.bits().cast_signed()
}

/// `O_NOFOLLOW | O_NONBLOCK`: a symlink is refused and a FIFO is not waited on.
fn nofollow_nonblock() -> i32 {
    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
        .bits()
        .cast_signed()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    fn store() -> (tempfile::TempDir, ApprovalStore) {
        let tmp = tempfile::tempdir().expect("tmp");
        let s = ApprovalStore::new(tmp.path().join("state"));
        (tmp, s)
    }

    fn d(rule: &str) -> String {
        map_local_digest(rule, Path::new("/etc/hostname")) // skip-guard: test data: a path given to the code under test, never looked up here
    }

    fn unlocked() -> PolicyLock {
        PolicyLock::unlocked()
    }

    fn locked() -> PolicyLock {
        use crate::policy_lock::StartPolicy;
        use teapot_store::config::pass::Pass as PassConfig;
        PolicyLock::at_start(
            &StartPolicy {
                lock_policy: true,
                ..StartPolicy::default()
            },
            None,
            &PassConfig::default(),
        )
    }

    #[test]
    fn approve_revoke_and_per_project_per_kind() {
        let (_t, s) = store();
        let x = d("a");
        assert!(!s.is_approved("p1", Kind::MapLocal, &x));
        s.approve(&unlocked(), "p1", Kind::MapLocal, &x)
            .expect("approve");
        assert!(s.is_approved("p1", Kind::MapLocal, &x));
        assert!(!s.is_approved("p2", Kind::MapLocal, &x), "per project");
        assert!(!s.is_approved("p1", Kind::Script, &x), "per kind");
        s.revoke("p1", Kind::MapLocal, &x).expect("revoke");
        assert!(!s.is_approved("p1", Kind::MapLocal, &x));
        s.revoke("p1", Kind::MapLocal, &x).expect("again is fine");
    }

    #[test]
    fn changing_the_rule_or_the_path_lapses_the_approval() {
        let (_t, s) = store();
        // skip-guard: test data: a path given to the code under test, never looked up here
        let old = map_local_digest("map-local /a -> /srv/a", Path::new("/srv/a"));
        s.approve(&unlocked(), "p", Kind::MapLocal, &old)
            .expect("approve");
        assert!(s.is_approved("p", Kind::MapLocal, &old));
        // skip-guard: test data: a path given to the code under test, never looked up here
        let other_rule = map_local_digest("map-local /b -> /srv/a", Path::new("/srv/a"));
        // skip-guard: test data: a path given to the code under test, never looked up here
        let other_path = map_local_digest("map-local /a -> /srv/a", Path::new("/etc/shadow"));
        assert!(!s.is_approved("p", Kind::MapLocal, &other_rule));
        assert!(!s.is_approved("p", Kind::MapLocal, &other_path));
        // Field boundaries are part of the digest.
        assert_ne!(
            digest(Kind::MapLocal, &[b"ab", b"c"]),
            digest(Kind::MapLocal, &[b"a", b"bc"])
        );
        assert_ne!(
            digest(Kind::MapLocal, &[b"x"]),
            digest(Kind::Script, &[b"x"])
        );
    }

    #[test]
    fn the_store_file_is_0600_and_nothing_is_left_behind() {
        let (_t, s) = store();
        s.approve(&unlocked(), "p", Kind::MapLocal, &d("a"))
            .expect("approve");
        s.approve(&unlocked(), "p", Kind::MapLocal, &d("b"))
            .expect("approve");
        let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&s.path()), 0o600);
        assert_eq!(mode(&s.state), 0o700);
        let mut names: Vec<_> = fs::read_dir(&s.state)
            .expect("dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["approvals.json", "approvals.lock"]);
    }

    #[test]
    fn approving_is_refused_while_locked_but_revoking_is_not() {
        let (_t, s) = store();
        let x = d("a");
        s.approve(&unlocked(), "p", Kind::MapLocal, &x)
            .expect("approve");
        assert!(matches!(
            s.approve(&locked(), "p", Kind::MapLocal, &d("b")),
            Err(ApprovalError::PolicyLocked)
        ));
        assert!(!s.is_approved("p", Kind::MapLocal, &d("b")));
        s.revoke("p", Kind::MapLocal, &x).expect("revoke");
        assert!(!s.is_approved("p", Kind::MapLocal, &x));
    }

    #[test]
    fn invalid_requests_are_refused() {
        let (_t, s) = store();
        for (id, dg) in [("", d("a")), ("p", "abc".to_owned()), ("p", "G".repeat(64))] {
            assert!(matches!(
                s.approve(&unlocked(), id, Kind::MapLocal, &dg),
                Err(ApprovalError::Invalid(_))
            ));
        }
        assert!(!s.path().exists());
        assert!(!s.is_approved("", Kind::MapLocal, &d("a")));
    }

    fn write_store(s: &ApprovalStore, body: &str, mode: u32) {
        fs::create_dir_all(&s.state).expect("dir");
        fs::write(s.path(), body).expect("write");
        fs::set_permissions(s.path(), fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn body_for(project: &str, digest: &str) -> String {
        format!(r#"{{"version":1,"projects":{{"{project}":{{"map-local":["{digest}"]}}}}}}"#)
    }

    #[test]
    fn a_well_formed_file_is_read_and_then_each_defect_refuses() {
        let (_t, s) = store();
        let x = d("a");
        write_store(&s, &body_for("p", &x), 0o600);
        assert!(s.is_approved("p", Kind::MapLocal, &x), "control: accepted");

        for (why, body, mode) in [
            ("group-readable", body_for("p", &x), 0o640),
            ("world-writable", body_for("p", &x), 0o666),
            ("not json", "nope".to_owned(), 0o600),
            (
                "wrong version",
                body_for("p", &x).replace(":1,", ":2,"),
                0o600,
            ),
            (
                "extra key",
                body_for("p", &x).replace("\"version\"", "\"x\":1,\"version\""),
                0o600,
            ),
            ("short digest", body_for("p", "abc"), 0o600),
            ("upper-case digest", body_for("p", &x.to_uppercase()), 0o600),
            (
                "too large",
                format!("{}{}", body_for("p", &x), " ".repeat(2 * 1024 * 1024)),
                0o600,
            ),
        ] {
            write_store(&s, &body, mode);
            assert!(!s.is_approved("p", Kind::MapLocal, &x), "{why}");
            assert!(
                matches!(
                    s.approve(&unlocked(), "q", Kind::MapLocal, &x),
                    Err(ApprovalError::Untrusted { .. })
                ),
                "{why}: approve must not overwrite it"
            );
        }
    }

    #[test]
    fn a_symlink_in_place_of_the_file_is_not_followed() {
        let (t, s) = store();
        let x = d("a");
        // A genuine, correct-looking file elsewhere (what a project might ship).
        let elsewhere = t.path().join("copied.json");
        fs::write(&elsewhere, body_for("p", &x)).expect("write");
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::create_dir_all(&s.state).expect("dir");
        symlink(&elsewhere, s.path()).expect("link");
        assert!(!s.is_approved("p", Kind::MapLocal, &x));
        assert!(matches!(
            s.approve(&unlocked(), "p", Kind::MapLocal, &x),
            Err(ApprovalError::Untrusted { .. })
        ));
        // The target was not written through the link.
        assert_eq!(
            fs::read_to_string(&elsewhere).expect("read"),
            body_for("p", &x)
        );
    }

    #[test]
    fn a_symlinked_lock_file_is_refused_and_not_written_through() {
        let (t, s) = store();
        let victim = t.path().join("victim");
        fs::write(&victim, "keep").expect("write");
        fs::create_dir_all(&s.state).expect("dir");
        symlink(&victim, s.lock_path()).expect("link");
        assert!(
            s.approve(&unlocked(), "p", Kind::MapLocal, &d("a"))
                .is_err()
        );
        assert_eq!(fs::read_to_string(&victim).expect("read"), "keep");
        assert!(!s.is_approved("p", Kind::MapLocal, &d("a")));
    }

    #[test]
    fn a_directory_or_fifo_in_place_of_the_file_approves_nothing_and_does_not_hang() {
        let (_t, s) = store();
        fs::create_dir_all(s.path()).expect("dir in place of the file");
        assert!(!s.is_approved("p", Kind::MapLocal, &d("a")));
        fs::remove_dir(s.path()).expect("rm");
        let status = std::process::Command::new("mkfifo").arg(s.path()).status();
        if status.is_ok_and(|s| s.success()) {
            assert!(!s.is_approved("p", Kind::MapLocal, &d("a")));
        }
    }

    #[test]
    fn a_copied_project_brings_no_approval() {
        // The approval lives under the state directory, keyed by project ID;
        // a project directory holds none, whatever it contains.
        let (t, s) = store();
        let x = d("a");
        let project = t.path().join("project");
        fs::create_dir_all(project.join(".teapot")).expect("dir");
        fs::write(project.join(".teapot/approvals.json"), body_for("p", &x)).expect("write");
        assert!(!s.is_approved("p", Kind::MapLocal, &x));
    }

    #[test]
    fn an_approval_at_a_path_is_kept_per_path_and_lists_and_revokes() {
        let (_t, s) = store();
        let (a, b) = (d("a"), d("b"));
        let here = "/home/me/shop/.teapot/scripts/sign.lua"; // skip-guard: test data: a path given to the code under test, never looked up here
        let copy = "/tmp/shop-copy/.teapot/scripts/sign.lua";
        s.approve_at(&unlocked(), "p", Kind::Script, here, &a)
            .expect("approve");
        assert!(s.is_approved_at("p", Kind::Script, here, &a));
        assert!(!s.is_approved_at("p", Kind::Script, copy, &a), "per path");
        assert!(
            !s.is_approved("p", Kind::Script, &a),
            "a path key is not the kind key"
        );
        assert!(!s.is_approved_at("p", Kind::MapLocal, here, &a), "per kind");
        assert!(
            !s.is_approved_at("q", Kind::Script, here, &a),
            "per project"
        );
        s.approve_at(&unlocked(), "p", Kind::Script, here, &b)
            .expect("approve");
        assert_eq!(
            s.listing("p", Kind::Script).expect("list"),
            [(here.to_owned(), [a.clone(), b].into_iter().collect())]
        );
        assert_eq!(s.listing("p", Kind::MapLocal).expect("list"), []);
        assert_eq!(
            s.revoke_at("p", Kind::Script, here, Some(&a))
                .expect("revoke"),
            1
        );
        assert_eq!(
            s.approved_at("p", Kind::Script, here).expect("read").len(),
            1
        );
        assert_eq!(
            s.revoke_at("p", Kind::Script, here, None).expect("revoke"),
            1
        );
        assert_eq!(s.listing("p", Kind::Script).expect("list"), []);
        for bad in ["relative/x.lua", "/a\nb.lua", ""] {
            assert!(matches!(
                s.approve_at(&unlocked(), "p", Kind::Script, bad, &a),
                Err(ApprovalError::Invalid(_))
            ));
            assert!(!s.is_approved_at("p", Kind::Script, bad, &a));
        }
        assert!(matches!(
            s.approve_at(&locked(), "p", Kind::Script, here, &a),
            Err(ApprovalError::PolicyLocked)
        ));
        // Map-local approvals sit beside them untouched.
        s.approve(&unlocked(), "p", Kind::MapLocal, &a)
            .expect("approve");
        s.approve_at(&unlocked(), "p", Kind::Script, here, &a)
            .expect("approve");
        s.revoke_at("p", Kind::Script, here, None).expect("revoke");
        assert!(s.is_approved("p", Kind::MapLocal, &a));
    }

    #[test]
    fn concurrent_approvals_all_land() {
        let (_t, s) = store();
        std::thread::scope(|scope| {
            for i in 0..8 {
                let s = s.clone();
                scope.spawn(move || {
                    s.approve(&unlocked(), "p", Kind::MapLocal, &d(&i.to_string()))
                        .expect("approve");
                });
            }
        });
        for i in 0..8 {
            assert!(
                s.is_approved("p", Kind::MapLocal, &d(&i.to_string())),
                "{i}"
            );
        }
    }
}
