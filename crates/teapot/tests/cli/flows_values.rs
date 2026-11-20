//! CLI tests of `teapot flows values`: distinct tags, sessions and hosts,
//! counted, bounded, and escaped in text.
//!
//! Owner: bn-24ts.
//!
//! The built binary with no engine, over a project whose flows went in through
//! the real store writer (`crate::flows::project`); tags and sessions are then
//! written through the same writer as annotation records.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_core::flow::FlowId;
use teapot_store::blob::BlobConfig;
use teapot_store::project::ProjectDir;
use teapot_store::record::{Annotation, AnnotationChange, Record};
use teapot_store::writer::{Writer, WriterConfig};

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, project, spec};

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

fn json(out: &Output) -> Value {
    serde_json::from_str(stdout(out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stdout(out)))
}

/// Applies annotation changes to flows already in the project at `root`.
fn annotate(root: &Path, changes: &[(u64, AnnotationChange)]) {
    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("test").expect("acquire");
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            batch_window: Duration::from_millis(5),
            ..WriterConfig::default()
        },
        BlobConfig::default(),
    )
    .expect("writer");
    let tx = writer.sender();
    for (flow, change) in changes {
        tx.send_blocking(Record::Annotate(Annotation {
            flow: FlowId(*flow),
            change: change.clone(),
        }))
        .expect("send");
    }
    drop(tx);
    // A hang guard, not a performance bound.
    let deadline = Instant::now() + Duration::from_secs(60);
    while writer.stats().queued_records != 0 || writer.stats().oldest_uncommitted.is_some() {
        assert!(Instant::now() < deadline, "the writer did not commit");
        std::thread::sleep(Duration::from_millis(2));
    }
    writer.shutdown().expect("shutdown");
    drop(acquired);
}

fn tag(flow: u64, tag: &str) -> (u64, AnnotationChange) {
    (flow, AnnotationChange::AddTag(tag.to_owned()))
}

fn session(flow: u64, name: &str) -> (u64, AnnotationChange) {
    (flow, AnnotationChange::Session(Some(name.to_owned())))
}

fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let (tmp, root) = project(vec![
        spec("/a"),
        spec("/b"),
        Spec {
            host: "app.example.test",
            ..spec("/c")
        },
    ]);
    annotate(
        &root,
        &[
            tag(1, "todo"),
            tag(2, "todo"),
            tag(3, "todo"),
            tag(1, "login"),
            tag(2, "50%_off"),
            tag(3, "\u{1b}[2Jevil"),
            session(1, "admin"),
            session(2, "admin"),
            session(3, "guest"),
        ],
    );
    (tmp, root)
}

#[test]
fn tags_are_listed_with_counts_most_used_first_in_text() {
    let (_tmp, root) = fixture();
    let out = run(&root, &["flows", "values", "tag"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    insta::assert_snapshot!("tags_text", stdout(&out));
}

#[test]
fn tags_are_listed_with_counts_in_json() {
    let (_tmp, root) = fixture();
    let out = run(&root, &["flows", "values", "tag", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let value = json(&out);
    let rows = value["values"].as_array().expect("values");
    assert_eq!(rows[0], serde_json::json!({"value": "todo", "count": 3}));
    assert_eq!(rows.len(), 4, "{value}");
    insta::assert_snapshot!(
        "tags_json",
        serde_json::to_string_pretty(&value["values"]).expect("json")
    );
}

#[test]
fn sessions_and_hosts_are_listed() {
    let (_tmp, root) = fixture();
    let sessions = json(&run(&root, &["flows", "values", "session", "--json"]));
    assert_eq!(
        sessions["values"],
        serde_json::json!([{"value": "admin", "count": 2}, {"value": "guest", "count": 1}])
    );
    let hosts = json(&run(&root, &["flows", "values", "host", "--json"]));
    assert_eq!(
        hosts["values"],
        serde_json::json!([
            {"value": "api.example.com", "count": 2},
            {"value": "app.example.test", "count": 1}
        ])
    );
}

#[test]
fn a_prefix_matches_any_case_and_its_wildcards_are_literal() {
    let (_tmp, root) = fixture();
    let one = |prefix: &str| {
        let out = run(
            &root,
            &["flows", "values", "tag", "--prefix", prefix, "--json"],
        );
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        json(&out)["values"]
            .as_array()
            .expect("values")
            .iter()
            .map(|v| v["value"].as_str().expect("value").to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(one("TO"), ["todo"]);
    assert_eq!(one("50%"), ["50%_off"]);
    assert_eq!(one("5_"), Vec::<String>::new(), "_ is not a wildcard");
    assert_eq!(one("%"), Vec::<String>::new(), "% is not a wildcard");
    assert_eq!(one("nope"), Vec::<String>::new());
}

#[test]
fn the_list_is_bounded_and_says_when_it_was_cut() {
    let (_tmp, root) = fixture();
    let out = run(&root, &["flows", "values", "tag", "--limit", "2", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let value = json(&out);
    assert_eq!(value["values"].as_array().expect("values").len(), 2);
    let advice = value["advice"].as_array().expect("advice");
    assert!(advice.iter().any(|a| a["type"] == "truncated"), "{value}");

    let out = run(&root, &["flows", "values", "tag", "--limit", "4", "--json"]);
    let value = json(&out);
    assert!(
        !value["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "truncated"),
        "{value}"
    );
    for bad in ["0", "1001"] {
        let out = run(&root, &["flows", "values", "tag", "--limit", bad]);
        assert_eq!(code(&out), 1, "{bad}: {}", stderr(&out));
    }
}

#[test]
fn a_name_with_control_bytes_is_escaped_in_text_and_intact_in_json() {
    let (_tmp, root) = fixture();
    for format in ["text", "pretty"] {
        let out = run(&root, &["flows", "values", "tag", "--format", format]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        for (i, c) in stdout(&out).char_indices() {
            assert!(
                !(c.is_control() && c != '\n'),
                "{format}: control {c:?} at {i}"
            );
        }
        assert!(stdout(&out).contains("evil"), "{}", stdout(&out));
    }
    let json = json(&run(&root, &["flows", "values", "tag", "--json"]));
    assert!(
        json["values"]
            .as_array()
            .expect("values")
            .iter()
            .any(|v| v["value"] == "\u{1b}[2Jevil")
    );
}

#[test]
fn an_unknown_field_is_a_usage_error() {
    let (_tmp, root) = fixture();
    let out = run(&root, &["flows", "values", "colour"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
}
