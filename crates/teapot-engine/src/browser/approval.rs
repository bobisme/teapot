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
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use teapot_store::config::browser::Browser;

use crate::approval::{nofollow_flag, read_trusted};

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
    // Fails closed: a symlink, FIFO, foreign owner or loose mode approves
    // nothing (same checks as the approval store, bn-1f9).
    let Ok(Some(text)) = read_trusted(&path(state, project_id), MAX_LEN) else {
        return false;
    };
    serde_json::from_slice::<Value>(&text)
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
            .custom_flags(nofollow_flag())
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
            path: Some("/opt/chrome/chrome".to_owned()), // skip-guard: test data: a path given to the code under test, never looked up here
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

    fn browser() -> Browser {
        Browser {
            path: Some("/opt/chrome/chrome".to_owned()), // skip-guard: test data: a path given to the code under test, never looked up here
            ..Browser::default()
        }
    }

    fn put(state: &Path, body: &str, mode: u32) {
        let file = path(state, "p");
        fs::create_dir_all(file.parent().expect("dir")).expect("dir");
        fs::write(&file, body).expect("write");
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn good_body() -> String {
        json!({"digest": digest(&browser())}).to_string()
    }

    #[test]
    fn each_defect_refuses_and_the_control_is_accepted() {
        let tmp = tempfile::tempdir().expect("tmp");
        put(tmp.path(), &good_body(), 0o600);
        assert!(is_approved(tmp.path(), "p", &browser()), "control");
        for (why, body, mode) in [
            ("group-readable", good_body(), 0o640),
            ("world-writable", good_body(), 0o666),
            ("not json", "nope".to_owned(), 0o600),
            (
                "too large",
                format!("{}{}", good_body(), " ".repeat(8192)),
                0o600,
            ),
        ] {
            put(tmp.path(), &body, mode);
            assert!(!is_approved(tmp.path(), "p", &browser()), "{why}");
        }
    }

    #[test]
    fn a_symlink_in_place_of_the_file_is_not_followed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let elsewhere = tmp.path().join("copied.json");
        fs::write(&elsewhere, good_body()).expect("write");
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).expect("chmod");
        let file = path(tmp.path(), "p");
        fs::create_dir_all(file.parent().expect("dir")).expect("dir");
        std::os::unix::fs::symlink(&elsewhere, &file).expect("link");
        assert!(!is_approved(tmp.path(), "p", &browser()));
        // Approving replaces the link itself and never writes through it.
        approve(tmp.path(), "p", &browser()).expect("approve");
        assert_eq!(fs::read_to_string(&elsewhere).expect("read"), good_body());
        assert!(is_approved(tmp.path(), "p", &browser()));
    }

    #[test]
    fn a_directory_or_fifo_in_place_of_the_file_approves_nothing_and_does_not_hang() {
        let tmp = tempfile::tempdir().expect("tmp");
        let file = path(tmp.path(), "p");
        fs::create_dir_all(&file).expect("dir in place of the file");
        assert!(!is_approved(tmp.path(), "p", &browser()));
        fs::remove_dir(&file).expect("rm");
        let status = std::process::Command::new("mkfifo").arg(&file).status();
        if status.is_ok_and(|s| s.success()) {
            assert!(!is_approved(tmp.path(), "p", &browser()));
        }
    }
}
