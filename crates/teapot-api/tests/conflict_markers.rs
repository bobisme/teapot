//! bn-yo8i: no tracked file keeps a merge conflict marker or a maw structured
//! conflict header. Hand-resolved maw conflicts once left `// base blob:` and
//! `// side <name> blob:` lines at the top of source files; this guard keeps
//! them (and git's own `<<<<<<<` / `|||||||` / `>>>>>>>` lines) out of the tree.
//!
//! A bare `=======` line is not flagged: it is legitimate markdown (a setext
//! heading underline).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// The reason a line is a conflict marker, or `None` for an ordinary line.
fn marker_kind(line: &str) -> Option<&'static str> {
    for comment in ["// ", "# "] {
        if let Some(rest) = line.strip_prefix(comment) {
            if rest.starts_with("base blob:") {
                return Some("structured conflict base header");
            }
            if rest.starts_with("side ") && rest.contains(" blob:") {
                return Some("structured conflict side header");
            }
            if rest.starts_with("structured conflict at ") {
                return Some("structured conflict location header");
            }
        }
    }
    for (prefix, what) in [
        ("<<<<<<< ", "conflict start marker"),
        ("||||||| ", "conflict base marker"),
        (">>>>>>> ", "conflict end marker"),
    ] {
        if line.starts_with(prefix) {
            return Some(what);
        }
    }
    None
}

/// Every `line: reason` hit in `text`, one-based.
fn scan_text(text: &str) -> Vec<(usize, &'static str)> {
    text.lines()
        .enumerate()
        .filter_map(|(i, line)| marker_kind(line).map(|k| (i + 1, k)))
        .collect()
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

#[test]
fn no_tracked_file_keeps_a_conflict_marker() {
    let root = repo_root();
    let out = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["ls-files", "-z"])
        .output()
        .expect("run git ls-files");
    assert!(out.status.success(), "git ls-files failed");
    let mut hits = Vec::new();
    for name in out.stdout.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let rel = String::from_utf8_lossy(name).into_owned();
        // Unreadable (deleted in the worktree) and non-UTF-8 files are skipped.
        let Ok(text) = fs::read_to_string(root.join(&rel)) else {
            continue;
        };
        for (line, kind) in scan_text(&text) {
            hits.push(format!("{rel}:{line}: {kind}"));
        }
    }
    assert!(
        hits.is_empty(),
        "conflict markers left in tracked files:\n{}",
        hits.join("\n")
    );
}

#[test]
fn the_scan_catches_each_marker_form_and_spares_markdown() {
    let sample = [
        "// base blob: fab862bc9114a62b2461b9b7deb86faa241affa0",
        "// side epoch blob: a152a8c9e8f8a31519a11689e2a607ba217be275",
        "# base blob: 4ca2667c48ed7b24815d7ddc09a714c39ae46b4b",
        "# side bn-3o32 blob: 794e5731005a6779edb5b9572459c70c1803baa6",
        "// structured conflict at src/lib.rs",
        "# structured conflict at src/lib.rs",
        "<<<<<<< ours",
        "||||||| base",
        ">>>>>>> theirs",
        "Heading",
        "=======",
        "// side effects are fine",
        "    // base blob: indented is not a header",
        "let x = 1; // base blob: trailing",
        "<<<<<<<no-space",
    ]
    .join("\n");
    let hit_lines: Vec<usize> = scan_text(&sample).iter().map(|h| h.0).collect();
    assert_eq!(hit_lines, vec![1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(scan_text("Title\n=======\ntext\n").len(), 0);
}
