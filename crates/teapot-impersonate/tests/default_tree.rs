use std::path::Path;
use std::process::Command;

#[test]
fn default_workspace_dependency_tree_is_tokio_free() {
    let cargo = Path::new(env!("CARGO"));
    // CI's test slices run archived binaries on runners that intentionally do
    // not install Rust. The feature job runs this test with Cargo present; an
    // archive-only slice has no dependency graph tool to invoke.
    if !cargo.exists() {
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
