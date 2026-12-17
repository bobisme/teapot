use std::path::Path;
use std::process::Command;

use teapot_test_support::facility::{Facility, needs};

#[test]
fn default_workspace_dependency_tree_is_tokio_free() {
    let cargo = Path::new(env!("CARGO"));
    // CI's test slices run archived binaries on runners that intentionally do
    // not install Rust (ci.yml names `cargo` in TEAPOT_ALLOW_MISSING). The
    // feature jobs run this test with Cargo present.
    let found = if cargo.exists() {
        Ok(())
    } else {
        Err(format!("{} is not here", cargo.display()))
    };
    if needs(Facility::Cargo, found).is_none() {
        return;
    }
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crate is under the workspace crates directory");
    let output = Command::new(cargo)
        .current_dir(workspace)
        .args([
            "tree",
            "--locked",
            "--workspace",
            "--no-default-features",
            "--edges",
            "normal",
            "--invert",
            "tokio",
        ])
        .output()
        .expect("run cargo tree");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "default normal dependency tree contains Tokio:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}
