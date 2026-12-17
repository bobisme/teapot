//! The kept text of each project script's last trusted revision (bn-1s43),
//! so that a re-trust can show what changed (`super::diff`).
//!
//! # Where and how much
//!
//! In the user's state directory beside the approval store, never in the
//! project: `<state>/trusted-texts/<name>.bin`, the directory mode 0700 and
//! each file mode 0600, written to a temporary file and renamed. One file
//! per project and script path (the name is the SHA-256 of the project ID
//! and the approval key), holding the script and every module its digest
//! covers, at most [`MAX_TEXT`] bytes of them; a revision larger than that
//! is not kept (its re-trust then needs a person at a terminal). At most
//! [`MAX_KEPT`] files: past that the oldest are removed.
//!
//! # Why a kept text cannot lie
//!
//! It is read as the approval store is (`crate::approval::read_trusted`:
//! no link, no FIFO, the user's own file with no group or other bits,
//! bounded), and it counts only when it names this project and this path
//! and the digest of its bytes, computed again here, is one the approval
//! store holds for that path. A file put in its place, or a damaged one,
//! is not a revision that was trusted, and is ignored: the re-trust then
//! needs the level-3 form.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use teapot_lua::loader::ScriptFile;
use teapot_lua::loader::discover::Modules;

use crate::approval::{nofollow_flag, read_trusted};

/// The directory under the state directory.
pub const DIR: &str = "trusted-texts";

/// The most bytes of one revision kept: the script and its modules.
pub const MAX_TEXT: u64 = 512 * 1024;

/// The most kept files.
pub const MAX_KEPT: usize = 256;

/// The most modules one kept revision may hold (as discovery's bound).
const MAX_FILES: u64 = teapot_lua::loader::discover::MAX_MODULES as u64;

/// Bytes a kept file may hold beyond the texts: names and lengths.
const OVERHEAD: u64 = 64 * 1024;

const MAGIC: &[u8] = b"teapot-trusted-text-v1\0";

/// A kept revision, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The script file's bytes.
    pub text: Vec<u8>,
    /// Its modules, by path under the scripts directory.
    pub modules: Modules,
}

impl Kept {
    /// The digest of these bytes, as [`ScriptFile::digest`] computes it
    /// for the script `like` (whose name and place it takes).
    #[must_use]
    pub fn digest_as(&self, like: &ScriptFile) -> String {
        ScriptFile {
            id: like.id.clone(),
            text: self.text.clone(),
            modules: Some(Arc::new(self.modules.clone())),
        }
        .digest()
        .to_hex()
    }
}

/// The kept texts under one state directory.
#[derive(Debug, Clone)]
pub struct Texts {
    dir: PathBuf,
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Reads length-prefixed fields, never past the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn number(&mut self) -> Option<u64> {
        let (head, rest) = self.0.split_at_checked(8)?;
        self.0 = rest;
        Some(u64::from_le_bytes(head.try_into().ok()?))
    }

    fn field(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.number()?).ok()?;
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }
}

impl Texts {
    /// The kept texts under `state` (`dirs::state_dir`).
    #[must_use]
    pub fn new(state: &Path) -> Self {
        Self {
            dir: state.join(DIR),
        }
    }

    fn file_for(&self, project_id: &str, key: &str) -> PathBuf {
        let mut h = Sha256::new();
        h.update(b"teapot-trusted-text-v1\0");
        h.update((project_id.len() as u64).to_le_bytes());
        h.update(project_id.as_bytes());
        h.update(key.as_bytes());
        let name: String = h.finalize().iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
        self.dir.join(format!("{name}.bin"))
    }

    /// Keeps `file` as the last trusted revision of `key` in the project.
    /// Returns false when it is larger than [`MAX_TEXT`] (nothing is kept,
    /// and an older kept text of `key` is removed).
    ///
    /// # Errors
    ///
    /// The file system's error.
    pub fn keep(&self, project_id: &str, key: &str, file: &ScriptFile) -> io::Result<bool> {
        let path = self.file_for(project_id, key);
        if file.size() > MAX_TEXT {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            return Ok(false);
        }
        let mut bytes = Vec::with_capacity(usize::try_from(file.size()).unwrap_or(0) + 1024);
        bytes.extend_from_slice(MAGIC);
        field(&mut bytes, project_id.as_bytes());
        field(&mut bytes, key.as_bytes());
        field(&mut bytes, &file.text);
        let modules = file.modules.as_deref();
        bytes.extend_from_slice(&(modules.map_or(0, BTreeMap::len) as u64).to_le_bytes());
        for (rel, text) in modules.into_iter().flatten() {
            field(&mut bytes, rel.as_bytes());
            field(&mut bytes, text);
        }
        if bytes.len() as u64 > MAX_TEXT + OVERHEAD {
            return Ok(false);
        }
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        let tmp = self.dir.join(format!(
            ".{}.{}.tmp",
            path.file_stem().and_then(|s| s.to_str()).unwrap_or("text"),
            std::process::id()
        ));
        let written = (|| -> io::Result<()> {
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nofollow_flag())
                .open(&tmp)?;
            out.write_all(&bytes)?;
            out.sync_all()?;
            fs::rename(&tmp, &path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written?;
        self.trim();
        Ok(true)
    }

    /// Removes the oldest kept files past [`MAX_KEPT`].
    fn trim(&self) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut kept: Vec<(std::time::SystemTime, PathBuf)> = entries
            .flatten()
            .filter(|e| {
                e.file_name().to_str().is_some_and(|n| {
                    n.len() == 68
                        && Path::new(n)
                            .extension()
                            .is_some_and(|x| x.eq_ignore_ascii_case("bin"))
                })
            })
            .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
            .collect();
        if kept.len() <= MAX_KEPT {
            return;
        }
        kept.sort();
        let extra = kept.len() - MAX_KEPT;
        for (_, path) in kept.into_iter().take(extra) {
            let _ = fs::remove_file(path);
        }
    }

    /// The kept revision of `key` in the project, if a readable one names
    /// them. The caller still checks its digest against the approvals.
    #[must_use]
    pub fn kept(&self, project_id: &str, key: &str) -> Option<Kept> {
        let path = self.file_for(project_id, key);
        let bytes = read_trusted(&path, MAX_TEXT + OVERHEAD).ok()??;
        let rest = bytes.strip_prefix(MAGIC)?;
        let mut r = Reader(rest);
        if r.field()? != project_id.as_bytes() || r.field()? != key.as_bytes() {
            return None;
        }
        let text = r.field()?.to_vec();
        let count = r.number()?;
        if count > MAX_FILES {
            return None;
        }
        let mut modules = Modules::new();
        for _ in 0..count {
            let rel = std::str::from_utf8(r.field()?).ok()?.to_owned();
            let body = r.field()?.to_vec();
            modules.insert(rel, body);
        }
        r.0.is_empty().then_some(Kept { text, modules })
    }

    /// Removes the kept revision of `key` (after `scripts untrust`).
    pub fn forget(&self, project_id: &str, key: &str) {
        let _ = fs::remove_file(self.file_for(project_id, key));
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use teapot_lua::script::{ScriptId, Source};

    use super::*;

    fn script(text: &str, module: Option<&str>) -> ScriptFile {
        let mut modules = Modules::new();
        if let Some(m) = module {
            modules.insert("lib/m.lua".to_owned(), m.as_bytes().to_vec());
        }
        ScriptFile {
            id: ScriptId {
                name: "hook".to_owned(),
                source: Source::Project,
                path: Some(PathBuf::from("/p/.teapot/scripts/hook.lua")),
            },
            text: text.as_bytes().to_vec(),
            modules: Some(Arc::new(modules)),
        }
    }

    #[test]
    fn a_kept_text_reads_back_with_the_same_digest_and_only_for_its_key() {
        let tmp = tempfile::tempdir().expect("tmp");
        let texts = Texts::new(tmp.path());
        let file = script("return 1\n", Some("return 2\n"));
        assert!(texts.keep("p1", "/k/hook.lua", &file).expect("keep"));
        let kept = texts.kept("p1", "/k/hook.lua").expect("kept");
        assert_eq!(kept.digest_as(&file), file.digest().to_hex());
        assert!(texts.kept("p2", "/k/hook.lua").is_none(), "another project");
        assert!(texts.kept("p1", "/k/other.lua").is_none(), "another path");
        let dir = tmp.path().join(DIR);
        assert_eq!(
            fs::metadata(&dir).expect("dir").permissions().mode() & 0o777,
            0o700
        );
        for entry in fs::read_dir(&dir).expect("ls") {
            let mode = entry
                .expect("entry")
                .metadata()
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        texts.forget("p1", "/k/hook.lua");
        assert!(texts.kept("p1", "/k/hook.lua").is_none());
    }

    #[test]
    fn a_large_revision_is_not_kept_and_a_damaged_or_open_file_is_ignored() {
        let tmp = tempfile::tempdir().expect("tmp");
        let texts = Texts::new(tmp.path());
        assert!(
            texts
                .keep("p1", "/k/hook.lua", &script("a\n", None))
                .expect("keep")
        );
        let big = "x".repeat(usize::try_from(MAX_TEXT).expect("fits") + 1);
        assert!(
            !texts
                .keep("p1", "/k/hook.lua", &script(&big, None))
                .expect("keep")
        );
        assert!(
            texts.kept("p1", "/k/hook.lua").is_none(),
            "the older one went"
        );

        assert!(
            texts
                .keep("p1", "/k/hook.lua", &script("a\n", None))
                .expect("keep")
        );
        let path = texts.file_for("p1", "/k/hook.lua");
        // Readable by others: not the user's private file.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(texts.kept("p1", "/k/hook.lua").is_none());
        // Cut short.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let bytes = fs::read(&path).expect("read");
        fs::write(&path, &bytes[..bytes.len() - 1]).expect("write");
        assert!(texts.kept("p1", "/k/hook.lua").is_none());
        // A link in its place.
        fs::remove_file(&path).expect("rm");
        // skip-guard: test data: a path given to the code under test, never looked up here
        std::os::unix::fs::symlink("/etc/hostname", &path).expect("link");
        assert!(texts.kept("p1", "/k/hook.lua").is_none());
    }

    #[test]
    fn the_count_is_bounded() {
        let tmp = tempfile::tempdir().expect("tmp");
        let texts = Texts::new(tmp.path());
        for i in 0..MAX_KEPT + 3 {
            texts
                .keep("p1", &format!("/k/s{i}.lua"), &script("a\n", None))
                .expect("keep");
        }
        let n = fs::read_dir(tmp.path().join(DIR)).expect("ls").count();
        assert_eq!(n, MAX_KEPT);
    }
}
