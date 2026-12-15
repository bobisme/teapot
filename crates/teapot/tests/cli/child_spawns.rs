//! bn-3mc2: a child of an engine must not inherit the engine's markers
//! (`TEAPOT_ENGINE_LOG`, `TEAPOT_DETACHED`, `TEAPOT_STARTED_BY_TUI`) or its
//! lock-bearing standard input. `teapot_core::child` is the one place that
//! says so; this fails on a file of the product that starts a process
//! (`std::process::Command::new`) at more places than it has sites that go
//! through that module or say, with an `engine-child:` comment, why they do
//! not.
//!
//! It is a count per file, so it is plain and fast. The behaviour of each
//! site is tested where it is (`teapot_core::child`, and the process tests
//! `a_child_of_a_detached_engine_...` in `proxy_mode.rs`).

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            // Tests, benches and the build's own files start processes as
            // they like.
            if !matches!(name.as_ref(), "target" | "tests" | "benches") && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" && name != "build.rs" {
            out.push(path);
        }
    }
}

/// `(starts, covered)` of a file's source: the places it starts a process,
/// and the places that are covered. Only the code before its first
/// `#[cfg(test)]` counts, and only a file that names `std::process`.
fn count(text: &str) -> (usize, usize) {
    let code = text.split("#[cfg(test)]").next().unwrap_or_default();
    if !code.contains("std::process") && !code.contains("process::{") {
        return (0, 0);
    }
    let mut starts = 0;
    let mut covered = 0;
    for line in code.lines() {
        let line = line.trim_start();
        if let Some(note) = line.strip_prefix("//") {
            covered += usize::from(note.trim_start().starts_with("engine-child:"));
            continue;
        }
        starts += line.matches("Command::new(").count();
        covered += line.matches("child::plain_child(").count();
        covered += line.matches("child::without_engine_markers(").count();
    }
    (starts, covered)
}

#[test]
fn every_process_a_file_starts_goes_through_the_child_module_or_says_why_not() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    assert!(files.len() > 100, "the walk found only {}", files.len());
    let mut bad = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .into_owned();
        // The module itself, and the test helpers whose children are the
        // tests' own.
        if rel.ends_with("teapot-core/src/child.rs")
            || rel.contains("teapot-test-support/")
            || rel.contains("teapot-lab/")
            || rel.contains("teapot-testbed/")
            || rel.ends_with("teapot-engine/src/test_owner.rs")
        {
            continue;
        }
        let text = fs::read_to_string(&file).expect("read");
        let (starts, covered) = count(&text);
        if starts > covered {
            bad.push(format!(
                "{rel}: starts {starts} process(es), {covered} go through `teapot_core::child` or carry an `engine-child:` note"
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "start a child with `teapot_core::child::plain_child` or `without_engine_markers` \
         (bn-3mc2), or say why not in a `// engine-child: ...` comment:\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_guard_counts_what_it_is_for() {
    assert_eq!(
        count("use std::process::Command;\nCommand::new(\"x\");"),
        (1, 0)
    );
    assert_eq!(
        count(
            "use std::process::Command;\n\
             teapot_core::child::plain_child(Command::new(\"x\"));"
        ),
        (1, 1)
    );
    assert_eq!(
        count("use std::process::Command;\n// engine-child: playpen\nCommand::new(\"x\");"),
        (1, 1)
    );
    // Test code after the first cfg(test), and clap's Command, are not it.
    assert_eq!(
        count("use std::process::Command;\n#[cfg(test)]\nCommand::new(\"x\");"),
        (0, 0)
    );
    assert_eq!(
        count("use clap::Command;\nCommand::new(\"teapot\");"),
        (0, 0)
    );
}
