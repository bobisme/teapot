//! CLI tests of `teapot flows import`, including the HAR round trip.
//!
//! Owner: bn-2p7. The built binary with no engine, over projects made with
//! the real store writer (`crate::flows::project`): a HAR that `flows export`
//! wrote imports back equal, `projects verify` passes after an import, and a
//! hostile file fails cleanly without writing.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, project, spec};

/// Runs the binary on `root`, JSON output, in `root`.
fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .args(["--format", "json"])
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

fn json_of(out: &Output) -> Value {
    serde_json::from_str(stdout(out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stdout(out)))
}

fn error_of(out: &Output) -> Value {
    serde_json::from_str(stderr(out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stderr(out)))
}

fn ok(root: &Path, args: &[&str]) -> Value {
    let out = run(root, args);
    assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
    json_of(&out)
}

/// The flows that go into the source project.
fn sources() -> Vec<Spec> {
    vec![
        Spec {
            path: b"/api/items?page=2".to_vec(),
            ..spec("/")
        },
        Spec {
            method: b"POST",
            path: b"/v1/orders".to_vec(),
            status: 201,
            content_type: b"application/json",
            body: "{\"id\":\"o-9\",\"utf8\":\"caf\u{e9}\"}"
                .as_bytes()
                .to_vec(),
            request_headers: vec![
                (b"host".to_vec(), b"api.example.com".to_vec()),
                (b"X-Dup".to_vec(), b"1".to_vec()),
                (b"Accept".to_vec(), b"*/*".to_vec()),
                (b"X-Dup".to_vec(), b"2".to_vec()),
            ],
            ..spec("/")
        },
        Spec {
            status: 404,
            content_type: b"application/octet-stream",
            body: vec![0, 1, 2, 0xff, 0xfe, 0],
            ..spec("/missing.bin")
        },
    ]
}

/// What a HAR says about its entries that an import must keep.
fn essence(har: &Path) -> Vec<Value> {
    let text = std::fs::read(har).expect("har");
    let doc: Value = serde_json::from_slice(&text).expect("json");
    doc["log"]["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| {
            json!({
                "method": e["request"]["method"],
                "url": e["request"]["url"],
                "headers": e["request"]["headers"],
                "status": e["response"]["status"],
                "response_headers": e["response"]["headers"],
                "text": e["response"]["content"]["text"],
                "encoding": e["response"]["content"]["encoding"],
            })
        })
        .collect()
}

fn export(root: &Path, to: &Path, ids: &[&str]) {
    let mut args = vec!["flows", "export"];
    args.extend_from_slice(ids);
    args.extend_from_slice(&["--no-redact", "--output", to.to_str().expect("utf-8 path")]);
    ok(root, &args);
}

fn write_har(dir: &Path, name: &str, har: &Value) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, har.to_string()).expect("write har");
    path
}

fn count(root: &Path, filter: &[&str]) -> usize {
    let mut args = vec!["flows", "list", "--limit", "1000"];
    args.extend_from_slice(filter);
    ok(root, &args)["flows"].as_array().expect("flows").len()
}

#[test]
fn an_exported_har_imports_back_equal_and_the_project_verifies() {
    let (_tmp_a, source) = project(sources());
    let (tmp_b, target) = project(Vec::new());
    let first = tmp_b.path().join("first.har");
    let second = tmp_b.path().join("second.har");
    export(&source, &first, &["1", "2", "3"]);

    let done = ok(&target, &["flows", "import", first.to_str().expect("path")]);
    let result = &done["import"];
    assert_eq!(result["imported"], 3, "{done}");
    assert_eq!(result["skipped"], 0);
    assert_eq!(result["incomplete"], 0);
    assert_eq!(
        (&result["first_flow"], &result["last_flow"]),
        (&json!(1), &json!(3))
    );
    assert_eq!(result["creator"], "teapot");
    assert_eq!(count(&target, &[]), 3);

    // The imported flows are labelled, and export the same HAR again.
    let shown = ok(&target, &["flows", "show", "2"]);
    assert_eq!(shown["flow"]["origin"], "import", "{shown}");
    export(&target, &second, &["1", "2", "3"]);
    assert_eq!(essence(&first), essence(&second));

    let verified = run(&target, &["projects", "verify"]);
    assert_eq!(
        code(&verified),
        0,
        "{}{}",
        stdout(&verified),
        stderr(&verified)
    );
}

#[test]
fn dry_run_reports_and_writes_nothing() {
    let (_tmp_a, source) = project(sources());
    let (tmp_b, target) = project(Vec::new());
    let har = tmp_b.path().join("x.har");
    export(&source, &har, &["1", "2", "3"]);
    let done = ok(
        &target,
        &["flows", "import", har.to_str().expect("path"), "--dry-run"],
    );
    assert_eq!(done["import"]["dry_run"], true);
    assert_eq!(done["import"]["imported"], 3);
    assert!(done["import"].get("first_flow").is_none());
    assert_eq!(count(&target, &[]), 0);
}

#[test]
fn every_flow_gets_the_tags() {
    let (_tmp_a, source) = project(sources());
    let (tmp_b, target) = project(Vec::new());
    let har = tmp_b.path().join("x.har");
    export(&source, &har, &["1", "2", "3"]);
    ok(
        &target,
        &[
            "flows",
            "import",
            har.to_str().expect("path"),
            "--tag",
            "browser",
            "--tag",
            "login",
        ],
    );
    assert_eq!(count(&target, &["tag:browser"]), 3);
    assert_eq!(count(&target, &["tag:login"]), 3);
    assert_eq!(count(&target, &["tag:other"]), 0);
    let bad = run(
        &target,
        &[
            "flows",
            "import",
            har.to_str().expect("path"),
            "--tag",
            "has space",
        ],
    );
    assert_eq!(code(&bad), 1);
    assert_eq!(error_of(&bad)["error"]["reason"], "invalid-tag");
    // Nothing was added by the refused run.
    assert_eq!(count(&target, &[]), 3);
}

#[test]
fn entries_without_content_are_marked_incomplete() {
    let (tmp, target) = project(Vec::new());
    let har = write_har(
        tmp.path(),
        "partial.har",
        &json!({"log": {"version": "1.2", "creator": {"name": "browser"}, "entries": [{
            "startedDateTime": "2026-11-19T10:00:00Z",
            "request": {"method": "GET", "url": "https://app.test/big.png", "httpVersion": "h2",
                "headers": [{"name": ":authority", "value": "app.test"}, {"name": "Accept", "value": "*/*"}],
                "bodySize": 0},
            "response": {"status": 200, "statusText": "", "httpVersion": "h2", "headers": [],
                "bodySize": 4096, "content": {"size": 4096, "mimeType": "image/png"}}
        }, {
            "request": {"method": "GET", "url": "https://app.test/gone", "headers": []},
            "response": {"status": 0, "statusText": "", "_error": "net::ERR_ABORTED", "headers": []}
        }]}}),
    );
    let done = ok(&target, &["flows", "import", har.to_str().expect("path")]);
    assert_eq!(done["import"]["imported"], 2, "{done}");
    assert_eq!(done["import"]["incomplete"], 1);
    assert_eq!(done["import"]["dropped_headers"], 1);
    let advice = done["advice"].to_string();
    assert!(advice.contains("incomplete-bodies"), "{advice}");

    let shown = ok(&target, &["flows", "show", "1"]);
    let info = &shown["flow"]["response_body_info"];
    assert_eq!(info["capture"], "truncated", "{shown}");
    assert_eq!(info["captured"], 0);
    assert_eq!(info["observed"], 4096);
    assert_eq!(info["whole"], false);
    // A request that got no response is an error flow that says why.
    let failed = ok(&target, &["flows", "show", "2"]);
    assert_eq!(failed["flow"]["state"], "error", "{failed}");
    assert!(
        failed["flow"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("ERR_ABORTED"),
        "{failed}"
    );
    let verified = run(&target, &["projects", "verify"]);
    assert_eq!(code(&verified), 0, "{}", stdout(&verified));
}

#[test]
fn entries_that_cannot_be_requests_are_listed_and_the_rest_imported() {
    let (tmp, target) = project(Vec::new());
    let entry = |url: &str| {
        json!({"request": {"method": "GET", "url": url, "headers": []},
            "response": {"status": 204, "headers": []}})
    };
    let har = write_har(
        tmp.path(),
        "mixed.har",
        &json!({"log": {"entries": [
            entry("https://a.test/1"), entry("ftp://a.test/2"), entry("https://a.test/3 x")
        ]}}),
    );
    let done = ok(&target, &["flows", "import", har.to_str().expect("path")]);
    let result = &done["import"];
    assert_eq!(
        (&result["imported"], &result["skipped"]),
        (&json!(1), &json!(2))
    );
    let skipped = result["skipped_entries"].as_array().expect("list");
    assert_eq!(skipped[0]["index"], 1);
    assert!(skipped[0]["reason"].as_str().unwrap_or("").contains("http"));
    assert!(done["advice"].to_string().contains("entries-skipped"));
}

#[test]
fn a_hostile_file_fails_with_a_reason_and_writes_nothing() {
    let (tmp, target) = project(Vec::new());
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "garbage.har",
            (0..=255u8).cycle().take(5000).collect(),
            "har-invalid-json",
        ),
        (
            "not-a-har.har",
            br#"{"hello":"world"}"#.to_vec(),
            "not-a-har",
        ),
        ("empty.har", Vec::new(), "har-invalid-json"),
        (
            "cut.har",
            br#"{"log":{"entries":[{"request":{"method":"GET""#.to_vec(),
            "har-invalid-json",
        ),
        (
            "deep.har",
            format!(r#"{{"log":{{"entries":[{}"#, "[".repeat(200_000)).into_bytes(),
            "har-invalid-json",
        ),
    ];
    for (name, bytes, reason) in cases {
        let path = tmp.path().join(name);
        std::fs::write(&path, bytes).expect("write");
        let out = run(&target, &["flows", "import", path.to_str().expect("path")]);
        assert_eq!(code(&out), 1, "{name}: {}", stderr(&out));
        assert_eq!(error_of(&out)["error"]["reason"], reason, "{name}");
    }
    // A file past the size limit is refused from its length alone: a sparse
    // file of 600 MiB takes no disk and is not read.
    let huge = tmp.path().join("huge.har");
    let file = std::fs::File::create(&huge).expect("create");
    file.set_len(600 * 1024 * 1024).expect("sparse");
    drop(file);
    let out = run(&target, &["flows", "import", huge.to_str().expect("path")]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert_eq!(error_of(&out)["error"]["reason"], "har-too-large");
    // No file, a directory.
    for path in [tmp.path().join("nope.har"), tmp.path().to_owned()] {
        let out = run(&target, &["flows", "import", path.to_str().expect("path")]);
        assert_eq!(code(&out), 1, "{}", stderr(&out));
        assert_eq!(error_of(&out)["error"]["reason"], "cannot-read-file");
    }
    assert_eq!(count(&target, &[]), 0);
    let verified = run(&target, &["projects", "verify"]);
    assert_eq!(code(&verified), 0, "{}", stdout(&verified));
}

#[test]
fn a_relative_path_is_the_callers_and_the_creator_is_printed_inert() {
    let (tmp, target) = project(Vec::new());
    write_har(
        tmp.path(),
        "rel.har",
        &json!({"log": {"creator": {"name": "evil\u{1b}]0;pwned\u{7}\u{1b}[2J"}, "entries": []}}),
    );
    // `run` works in the project's directory, which is `<tmp>/p`.
    std::fs::copy(tmp.path().join("rel.har"), target.join("rel.har")).expect("copy");
    let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args([
            "flows",
            "import",
            "rel.har",
            "--format",
            "text",
            "--project",
        ])
        .arg(&target)
        .env("HOME", &target)
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(&target)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    for text in [stdout(&out), stderr(&out)] {
        for (i, c) in text.char_indices() {
            assert!(
                !(c.is_control() && c != '\n'),
                "control {c:?} at {i} in {text:?}"
            );
        }
    }
    // An empty HAR imports nothing and says so.
    let out = run(&target, &["flows", "import", "rel.har"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v = json_of(&out);
    assert_eq!(v["import"]["imported"], 0);
    assert!(v["advice"].to_string().contains("nothing-imported"));
    assert!(
        !v["import"]["creator"]
            .as_str()
            .unwrap_or("")
            .contains('\u{1b}')
    );
}

#[test]
fn a_gzip_declared_response_shows_as_text_and_is_tagged() {
    let (tmp, target) = project(Vec::new());
    let har = write_har(
        tmp.path(),
        "gz.har",
        &json!({"log": {"entries": [{
            "startedDateTime": "2026-11-19T10:00:00Z",
            "request": {"method": "GET", "url": "https://app.test/page", "headers": []},
            "response": {"status": 200, "statusText": "OK",
                "headers": [{"name": "Content-Type", "value": "text/plain"},
                    {"name": "Content-Encoding", "value": "gzip"},
                    {"name": "Content-Length", "value": "31"}],
                "content": {"size": 11, "mimeType": "text/plain", "text": "hello world"}}
        }]}}),
    );
    let done = ok(&target, &["flows", "import", har.to_str().expect("path")]);
    assert_eq!(done["import"]["encodings_removed"], 1, "{done}");
    assert_eq!(count(&target, &["tag:import-decoded"]), 1);
    let shown = ok(&target, &["flows", "show", "1"]);
    assert_eq!(shown["flow"]["response_body"], "hello world", "{shown}");
    let info = &shown["flow"]["response_body_info"];
    assert_eq!(info["decoding"], "as-stored", "{shown}");
    assert_eq!(info["whole"], true);
    let head = shown["flow"]["response_head"].as_str().unwrap_or("");
    assert!(!head.to_lowercase().contains("content-encoding"), "{head}");
    assert!(head.contains("11"), "{head}");
}
