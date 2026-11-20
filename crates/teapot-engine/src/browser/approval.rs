//! The user's approval of a project's `browser.path` and `browser.args`.
//!
//! Both decide which program runs, so a copied project must not bring them
//! in silently (plan 13). The approval is kept outside the project, in the
//! user's state directory, against the project ID and the SHA-256 of the
//! exact values: it cannot arrive with a copied directory, and it lapses
//! when the values change.
//!
//! ```text
//! <state>/approvals/browser-<project id>.json   {"digest": "<hex>"}   0600
//! ```
//!
//! Owner: bn-1a5.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use teapot_store::config::browser::Browser;

/// The largest approval file read.
const MAX_LEN: u64 = 4096;

/// The digest of the values approved.
#[must_use]
pub fn digest(browser: &Browser) -> String {
    let canonical = json!({"path": browser.path, "args": browser.args}).to_string();
    hex(&Sha256::digest(canonical.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Where the approval for `project_id` is kept.
#[must_use]
pub fn path(state: &Path, project_id: &str) -> PathBuf {
    state
        .join("approvals")
        .join(format!("browser-{project_id}.json"))
}

/// Whether the user approved exactly these values for the project.
#[must_use]
pub fn is_approved(state: &Path, project_id: &str, browser: &Browser) -> bool {
    let mut text = String::new();
    let read = fs::File::open(path(state, project_id))
        .and_then(|f| f.take(MAX_LEN).read_to_string(&mut text));
    read.is_ok()
        && serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.get("digest").and_then(Value::as_str).map(str::to_owned))
            .is_some_and(|d| d == digest(browser))
}

/// Records the approval of these values for the project.
///
/// # Errors
///
/// The file system's error.
pub fn approve(state: &Path, project_id: &str, browser: &Browser) -> io::Result<()> {
    let file = path(state, project_id);
    let dir = file
        .parent()
        .ok_or_else(|| io::Error::other("approval path has no parent"))?;
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let tmp = dir.join(format!(".browser-{project_id}.{}.tmp", std::process::id()));
    {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        out.write_all(json!({"digest": digest(browser)}).to_string().as_bytes())?;
        out.sync_all()?;
    }
    fs::rename(&tmp, &file).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn approval_matches_exact_values_and_lapses_on_change() {
        let tmp = tempfile::tempdir().expect("tmp");
        let mut browser = Browser {
            path: Some("/opt/chrome/chrome".to_owned()),
            args: vec!["--lang=de".to_owned()],
            ..Browser::default()
        };
        assert!(!is_approved(tmp.path(), "p1", &browser));
        approve(tmp.path(), "p1", &browser).expect("approve");
        assert!(is_approved(tmp.path(), "p1", &browser));
        // bn-2bfz: refuse-own-traffic runs nothing; switching it keeps the
        // approval.
        browser.refuse_own_traffic = false;
        assert!(is_approved(tmp.path(), "p1", &browser));
        browser.refuse_own_traffic = true;
        assert!(!is_approved(tmp.path(), "p2", &browser), "per project");
        let file = path(tmp.path(), "p1");
        assert_eq!(
            fs::metadata(&file).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        browser.args.push("--x".to_owned());
        assert!(!is_approved(tmp.path(), "p1", &browser), "changed values");
        // No temporary file is left.
        let names: Vec<_> = fs::read_dir(file.parent().expect("dir"))
            .expect("dir")
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names.len(), 1);
    }
}
