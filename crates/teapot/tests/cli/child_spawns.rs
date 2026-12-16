//! bn-3mc2: a child of an engine must not inherit the engine's markers
//! (`TEAPOT_ENGINE_LOG`, `TEAPOT_DETACHED`, `TEAPOT_STARTED_BY_TUI`) or its
//! lock-bearing standard input. `teapot_core::child` is the one place that
//! says so; this fails on a file of the product that starts a process
//! (`std::process::Command::new`) at more places than it has sites that go
//! through that module or say, with an `engine-child:` comment, why they do
//! not.
//!
//! bn-rjsa0: nor may it inherit a descriptor teapot inherited. Every start
//! also goes through `teapot_core::child::no_inherited_fds`, or says why not
//! with an `inherited-fds:` comment. That module is also the one place that
//! may allow `unsafe_code`.
//!
//! It is a count per file, so it is plain and fast. The behaviour of each
//! site is tested where it is (`teapot_core::child`, the process tests
//! `a_child_of_a_detached_engine_...` in `proxy_mode.rs`, and
//! `no_ssh_master_or_engine_keeps_a_descriptor_teapot_inherited` in
//! `m6_5_remote.rs`).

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

/// `(starts, covered, fds)` of a file's source: the places it starts a
/// process, the places covered for the engine's markers, and those covered
/// for inherited descriptors. Only the code before its first `#[cfg(test)]`
/// counts, and only a file that names `std::process`.
fn count(text: &str) -> (usize, usize, usize) {
    let code = text.split("#[cfg(test)]").next().unwrap_or_default();
    if !code.contains("std::process") && !code.contains("process::{") {
        return (0, 0, 0);
    }
    let mut starts = 0;
    let mut covered = 0;
    let mut fds = 0;
    for line in code.lines() {
        let line = line.trim_start();
        if let Some(note) = line.strip_prefix("//") {
            let note = note.trim_start();
            covered += usize::from(note.starts_with("engine-child:"));
            fds += usize::from(note.starts_with("inherited-fds:"));
            continue;
        }
        starts += line.matches("Command::new(").count();
        covered += line.matches("child::plain_child(").count();
        covered += line.matches("child::without_engine_markers(").count();
        fds += line.matches("child::no_inherited_fds(").count();
    }
    (starts, covered, fds)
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
        let (starts, covered, fds) = count(&text);
        if starts > covered {
            bad.push(format!(
                "{rel}: starts {starts} process(es), {covered} go through `teapot_core::child` or carry an `engine-child:` note"
            ));
        }
        if starts > fds {
            bad.push(format!(
                "{rel}: starts {starts} process(es), {fds} go through `teapot_core::child::no_inherited_fds` or carry an `inherited-fds:` note"
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "start a child with `teapot_core::child::plain_child` or `without_engine_markers` \
         (bn-3mc2), or say why not in a `// engine-child: ...` comment; and with \
         `teapot_core::child::no_inherited_fds` (bn-rjsa0), or say why not in a \
         `// inherited-fds: ...` comment:\n{}",
        bad.join("\n")
    );
}

/// bn-rjsa0: the workspace denies `unsafe_code`; `teapot-core/src/child.rs`
/// is the one file that allows it. No other source file, test or crate
/// manifest names the lint.
#[test]
fn only_the_child_module_allows_unsafe_code() {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("read dir").flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if path.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    walk(&path, out);
                }
            } else if name.ends_with(".rs") || name == "Cargo.toml" {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    walk(&root.join("crates"), &mut files);
    assert!(files.len() > 100, "the walk found only {}", files.len());
    let guard = Path::new(file!()).file_name().expect("a name");
    let named: Vec<String> = files
        .iter()
        .filter(|f| !f.ends_with("teapot-core/src/child.rs") && f.file_name() != Some(guard))
        .filter(|f| fs::read_to_string(f).is_ok_and(|t| t.contains("unsafe_code")))
        .map(|f| f.strip_prefix(&root).unwrap_or(f).display().to_string())
        .collect();
    assert_eq!(
        named,
        Vec::<String>::new(),
        "only teapot-core::child may allow unsafe_code"
    );
    let child = fs::read_to_string(root.join("crates/teapot-core/src/child.rs")).expect("read");
    assert!(
        child.starts_with("#![allow(\n    unsafe_code,"),
        "{}",
        &child[..80]
    );
}

#[test]
fn the_guard_counts_what_it_is_for() {
    assert_eq!(
        count("use std::process::Command;\nCommand::new(\"x\");"),
        (1, 0, 0)
    );
    assert_eq!(
        count(
            "use std::process::Command;\n\
             teapot_core::child::plain_child(Command::new(\"x\"));"
        ),
        (1, 1, 0)
    );
    assert_eq!(
        count("use std::process::Command;\n// engine-child: playpen\nCommand::new(\"x\");"),
        (1, 1, 0)
    );
    assert_eq!(
        count(
            "use std::process::Command;\n\
             teapot_core::child::no_inherited_fds(&mut Command::new(\"x\"));"
        ),
        (1, 0, 1)
    );
    assert_eq!(
        count("use std::process::Command;\n// inherited-fds: the user's\nCommand::new(\"x\");"),
        (1, 0, 1)
    );
    // Test code after the first cfg(test), and clap's Command, are not it.
    assert_eq!(
        count("use std::process::Command;\n#[cfg(test)]\nCommand::new(\"x\");"),
        (0, 0, 0)
    );
    assert_eq!(
        count("use clap::Command;\nCommand::new(\"teapot\");"),
        (0, 0, 0)
    );
}
