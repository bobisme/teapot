//! `map-local`: answer from a local file, only when approved (`crate::approval`,
//! bn-1f9); an unapproved rule reads no file.
//!
//! # The approval
//!
//! The approval digest is `approval::map_local_digest(rule.text(), target)`,
//! where `target` is [`target_path`]: the rule's `path`, joined to the project
//! directory when relative, then normalized lexically (`.` dropped, `..`
//! taken back, no symlink followed, nothing read). So a copied project, or
//! an edited rule or path, needs a new approval. The set compiles a
//! `map-local` rule only when the approval is there
//! ([`super::RuleSet::compile`]); an unapproved rule is not loaded at all,
//! so no code path reaches its file. `teapot rules approve` (bn-2us)
//! computes the same digest with [`digest`].
//!
//! # The answer
//!
//! The file is read when a request matches (it may change between requests),
//! through [`LocalFiles`], at most [`MAX_FILE_BYTES`]; a regular file only.
//! The client gets the rule's `status` (200), its `content-type` when set,
//! and the bytes. A file that cannot be read is a `502` naming the rule.
//!
//! Owner: bn-g4f.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use teapot_core::flow::Headers;
use teapot_store::config::rules::Rule;

use crate::approval;
use crate::pipeline::stage::LocalReply;
use crate::relay::local_reply::{self, Problem};

/// The largest file a `map-local` rule answers with (the default buffer
/// limit).
pub const MAX_FILE_BYTES: u64 = crate::pipeline::headers_phase::DEFAULT_BUFFER_LIMIT;

/// Where `map-local` reads files. The engine reads the disk ([`Disk`]); a
/// test counts reads.
pub trait LocalFiles: Send + Sync {
    /// The whole file at `path`, at most `max` bytes.
    ///
    /// # Errors
    ///
    /// Not a regular file, larger than `max`, or the file system's error.
    fn read(&self, path: &Path, max: u64) -> io::Result<Vec<u8>>;
}

/// The disk.
#[derive(Debug, Clone, Copy, Default)]
pub struct Disk;

impl LocalFiles for Disk {
    fn read(&self, path: &Path, max: u64) -> io::Result<Vec<u8>> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        if meta.len() > max {
            return Err(io::Error::other(format!("larger than {max} bytes")));
        }
        let mut bytes = Vec::new();
        file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max {
            return Err(io::Error::other(format!("larger than {max} bytes")));
        }
        Ok(bytes)
    }
}

/// The file a rule's `path` names: joined to `project_root` when relative,
/// normalized lexically (module docs).
#[must_use]
pub fn target_path(written: &str, project_root: &Path) -> PathBuf {
    let path = Path::new(written);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        project_root.join(path)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The approval digest of a `map-local` rule (module docs); `None` for a
/// rule with no `path`.
#[must_use]
pub fn digest(rule: &Rule, project_root: &Path) -> Option<String> {
    let path = rule.path.as_deref()?;
    Some(approval::map_local_digest(
        &rule.text(),
        &target_path(path, project_root),
    ))
}

/// An approved `map-local` rule's answer.
#[derive(Debug, Clone)]
pub(crate) struct MapLocal {
    target: Arc<Path>,
    status: u16,
    content_type: Option<String>,
}

impl MapLocal {
    pub(crate) fn new(target: PathBuf, rule: &Rule) -> Self {
        Self {
            target: target.into(),
            status: rule.status.unwrap_or(200),
            content_type: rule.content_type.clone(),
        }
    }

    /// The answer, read now.
    pub(crate) fn reply(&self, files: &dyn LocalFiles, rule: &str) -> LocalReply {
        match files.read(&self.target, MAX_FILE_BYTES) {
            Ok(body) => {
                let mut headers = Headers::default();
                if let Some(ct) = &self.content_type {
                    headers.push("Content-Type", ct.as_bytes());
                }
                LocalReply {
                    status: self.status,
                    reason: reason(self.status).to_owned(),
                    headers,
                    body,
                }
            }
            Err(e) => {
                let message = format!(
                    "rule `{rule}` could not read {}: {e}",
                    self.target.display()
                );
                local_reply::reply(
                    502,
                    "Bad Gateway",
                    &Problem {
                        code: "map-local-unreadable",
                        message: &message,
                        fix: Some("check the rule's file: a regular file of at most 8 MiB"),
                    },
                )
            }
        }
    }
}

/// A reason phrase for `status`.
const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Local",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_normalized_without_touching_the_disk() {
        let root = Path::new("/p/proj");
        assert_eq!(
            target_path("a/./b.json", root),
            Path::new("/p/proj/a/b.json")
        );
        assert_eq!(target_path("../x/y", root), Path::new("/p/x/y"));
        // skip-guard: test data: a path given to the code under test, never looked up here
        assert_eq!(target_path("/etc/../srv/f", root), Path::new("/srv/f"));
        assert_eq!(target_path("/../../f", root), Path::new("/f"));
    }

    #[test]
    fn the_digest_covers_the_rule_and_the_resolved_file() {
        let mut rule = Rule::new("f", teapot_store::config::rules::Kind::MapLocal);
        rule.path = Some("a.json".to_owned());
        let here = digest(&rule, Path::new("/one")).expect("digest");
        assert_eq!(
            here,
            approval::map_local_digest(&rule.text(), Path::new("/one/a.json"))
        );
        assert_ne!(Some(here), digest(&rule, Path::new("/copy")));
    }

    #[test]
    fn disk_reads_regular_files_within_the_bound() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let file = tmp.path().join("f");
        std::fs::write(&file, b"hello").expect("write");
        assert_eq!(Disk.read(&file, 5).expect("read"), b"hello");
        assert!(Disk.read(&file, 4).is_err());
        assert!(Disk.read(tmp.path(), 100).is_err());
    }
}
