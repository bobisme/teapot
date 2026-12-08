//! bn-2zcr: record, at build time, the git commit of the hallpass crate this
//! build resolved, so the test `hallpass_revision_is_the_built_crates_commit`
//! needs neither cargo nor the network when it runs (the CI slices run from a
//! nextest archive on runners with no cargo and no registry).
//!
//! The value is read from `.cargo_vcs_info.json` beside the resolved crate's
//! manifest, found with `cargo metadata` filtered to the build's target. It reaches the crate as the env var
//! `TEAPOT_BUILT_HALLPASS_REVISION`; when it cannot be read the var holds an
//! empty string and the test fails, so the check is never skipped quietly.

use std::path::{Path, PathBuf};
use std::process::Command;

fn built_revision() -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let manifest_dir =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").ok_or("no manifest dir")?);
    // Only the target's packages: a build downloads no other platform's
    // crates, and without the filter an offline `cargo metadata` fails on a
    // registry that holds only these (bn-3abn: a fresh CI cache).
    let target = std::env::var("TARGET").map_err(|error| format!("TARGET: {error}"))?;
    let out = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .args(["--filter-platform", &target])
        .current_dir(&manifest_dir)
        .output()
        .map_err(|error| format!("cargo metadata: {error}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    let meta: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|error| format!("metadata JSON: {error}"))?;
    let manifest = meta["packages"]
        .as_array()
        .and_then(|packages| packages.iter().find(|p| p["name"] == "hallpass"))
        .and_then(|p| p["manifest_path"].as_str())
        .ok_or("hallpass is not in the resolved graph")?;
    let info = Path::new(manifest).with_file_name(".cargo_vcs_info.json");
    let info: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&info).map_err(|error| format!("{}: {error}", info.display()))?,
    )
    .map_err(|error| format!("vcs info JSON: {error}"))?;
    info["git"]["sha1"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "no git sha1 in the vcs info".to_owned())
}

fn main() {
    // The resolved hallpass changes only when the lockfile does.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../Cargo.lock");
    let revision = built_revision().unwrap_or_else(|error| {
        println!("cargo:warning=cannot read the built hallpass revision: {error}");
        String::new()
    });
    println!("cargo:rustc-env=TEAPOT_BUILT_HALLPASS_REVISION={revision}");
}
