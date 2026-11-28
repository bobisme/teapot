//! bn-jyc2: Smoke the extracted release archive, not Cargo's test binary.
//!
//! Ignored because it needs a clean-tree `just release` artifact. Set
//! `TEAPOT_RELEASE_ARCHIVE`, `TEAPOT_RELEASE_TARGET`, `TEAPOT_RELEASE_COMMIT`
//! and `TEAPOT_RELEASE_PREFIX` before running this one test. The prefix should
//! be under the workspace's target directory, not a shared temporary mount.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn verify_archive(archive: &Path, target: &str) -> String {
    let filename = archive
        .file_name()
        .expect("release archive filename")
        .to_str()
        .expect("release archive filename UTF-8");
    let stem = filename
        .strip_suffix(".tar.gz")
        .expect("release archive name");
    assert!(stem.starts_with("teapot-") && stem.ends_with(target));
    let sidecar = archive.with_file_name(format!("{filename}.sha256"));
    assert!(
        sidecar.is_file(),
        "missing checksum sidecar: {}",
        sidecar.display()
    );
    let calculated = Command::new("sha256sum")
        .arg(archive)
        .output()
        .expect("calculate archive SHA-256");
    assert!(
        calculated.status.success(),
        "archive SHA-256: {}",
        String::from_utf8_lossy(&calculated.stderr)
    );
    let calculated = String::from_utf8(calculated.stdout).expect("SHA-256 output UTF-8");
    let (digest, named_file) = calculated
        .trim_end_matches('\n')
        .split_once("  ")
        .expect("SHA-256 digest and archive path");
    assert_eq!(named_file, archive.to_str().expect("archive path UTF-8"));
    assert_eq!(digest.len(), 64, "SHA-256 digest length");
    assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(
        fs::read_to_string(&sidecar).expect("checksum sidecar UTF-8"),
        format!("{digest}  {filename}\n"),
        "sidecar must contain exactly this archive and its computed digest"
    );
    let parent = archive.parent().expect("release archive parent");
    let checked = Command::new("sha256sum")
        .args([
            "--check",
            sidecar
                .file_name()
                .expect("checksum filename")
                .to_str()
                .expect("checksum filename UTF-8"),
        ])
        .current_dir(parent)
        .output()
        .expect("sha256sum");
    assert!(
        checked.status.success(),
        "checksum: {}{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );

    let listing = Command::new("tar")
        .args(["-tzf"])
        .arg(archive)
        .output()
        .expect("tar list");
    assert!(
        listing.status.success(),
        "{}",
        String::from_utf8_lossy(&listing.stderr)
    );
    let entries: Vec<String> = String::from_utf8(listing.stdout)
        .expect("archive path UTF-8")
        .lines()
        .map(str::to_owned)
        .collect();
    let expected = vec![
        format!("{stem}/"),
        format!("{stem}/INSTALL"),
        format!("{stem}/LICENSE-APACHE"),
        format!("{stem}/LICENSE-MIT"),
        format!("{stem}/README.md"),
        format!("{stem}/THIRD-PARTY-NOTICES"),
        format!("{stem}/teapot"),
    ];
    assert_eq!(entries, expected, "unexpected release archive layout");

    let verbose = Command::new("tar")
        .args(["-tvzf"])
        .arg(archive)
        .output()
        .expect("tar typed list");
    assert!(
        verbose.status.success(),
        "{}",
        String::from_utf8_lossy(&verbose.stderr)
    );
    let types: Vec<char> = String::from_utf8(verbose.stdout)
        .expect("archive types UTF-8")
        .lines()
        .map(|line| line.chars().next().expect("tar member type"))
        .collect();
    assert_eq!(types, ['d', '-', '-', '-', '-', '-', '-']);
    stem.to_owned()
}

#[test]
#[ignore = "requires the clean-tree release archive and TEAPOT_RELEASE_* paths"]
fn extracted_release_runs_outside_the_checkout_with_isolated_user_dirs() {
    let archive =
        PathBuf::from(std::env::var("TEAPOT_RELEASE_ARCHIVE").expect("set TEAPOT_RELEASE_ARCHIVE"));
    let target = std::env::var("TEAPOT_RELEASE_TARGET").expect("set TEAPOT_RELEASE_TARGET");
    let commit = std::env::var("TEAPOT_RELEASE_COMMIT").expect("set TEAPOT_RELEASE_COMMIT");
    let prefix =
        PathBuf::from(std::env::var("TEAPOT_RELEASE_PREFIX").expect("set TEAPOT_RELEASE_PREFIX"));
    assert!(archive.is_absolute() && prefix.is_absolute());
    assert_eq!(commit.len(), 40);
    fs::create_dir_all(&prefix).expect("release smoke prefix");

    let stem = verify_archive(&archive, &target);

    let install = tempfile::Builder::new()
        .prefix("extracted-")
        .tempdir_in(&prefix)
        .expect("fresh installed prefix");
    let extracted = Command::new("tar")
        .arg("-xzf")
        .arg(&archive)
        .arg("-C")
        .arg(install.path())
        .output()
        .expect("tar extract");
    assert!(
        extracted.status.success(),
        "{}",
        String::from_utf8_lossy(&extracted.stderr)
    );
    let package = install.path().join(&stem);
    let binary = package.join("teapot");
    assert_ne!(
        fs::metadata(&binary)
            .expect("extracted binary")
            .permissions()
            .mode()
            & 0o111,
        0
    );
    for document in [
        "LICENSE-MIT",
        "LICENSE-APACHE",
        "README.md",
        "THIRD-PARTY-NOTICES",
        "INSTALL",
    ] {
        assert!(
            fs::metadata(package.join(document))
                .expect("extracted document")
                .len()
                > 0,
            "empty {document}"
        );
    }

    let user = install.path().join("user");
    for dir in ["home", "config", "data", "state", "run", "elsewhere"] {
        fs::create_dir_all(user.join(dir)).expect("isolated user directory");
    }
    let run = |args: &[&str]| {
        Command::new(&binary)
            .args(args)
            .current_dir(user.join("elsewhere"))
            .env("HOME", user.join("home"))
            .env("XDG_CONFIG_HOME", user.join("config"))
            .env("XDG_DATA_HOME", user.join("data"))
            .env("XDG_STATE_HOME", user.join("state"))
            .env("XDG_RUNTIME_DIR", user.join("run"))
            .output()
            .expect("extracted teapot")
    };
    let version = run(&["version", "--json"]);
    assert!(
        version.status.success(),
        "{}",
        String::from_utf8_lossy(&version.stderr)
    );
    let version: Value = serde_json::from_slice(&version.stdout).expect("version JSON");
    assert_eq!(version["version"]["profile"], "release");
    assert_eq!(version["version"]["target"], target);
    assert_eq!(version["version"]["commit"], commit);
    assert_eq!(version["version"]["features"]["impersonate"], true);
    for args in [&["--help"][..], &["doctor", "--help"], &["guide", "start"]] {
        let result = run(args);
        assert!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!result.stdout.is_empty(), "{args:?}: empty stdout");
    }
}
