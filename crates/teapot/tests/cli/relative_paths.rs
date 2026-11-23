//! A relative path in a file argument means the caller's directory, with an
//! engine running (bn-3mhv, bn-3u0n).
//!
//! The engine has another working directory than the person, so it refuses a
//! relative path it receives (`absolute-path-needed`); the CLI makes every
//! argument the registry marks as a path (`ArgHint::path`) absolute against
//! its own directory first. Each test is one command family: a real engine
//! (`macros_run::World`, the testbed on loopback), the command run from a
//! directory of its own (`cwd`, under the world's root, neither the engine's
//! directory nor the project's) with a relative path, and the file read or
//! written there. The registry test
//! `every_marked_path_argument_is_resolved_against_the_callers_directory`
//! (`teapot-api`) covers every marked argument; these cover the whole way
//! through the binary.

use std::path::PathBuf;
use std::process::{Output, Stdio};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};
use crate::m5_guide::{SCAN_PAGES, browse_all, world};
use crate::macros_run::World;

/// The directory the commands run in.
fn cwd(w: &World) -> PathBuf {
    let dir = w.root().join("cwd");
    std::fs::create_dir_all(&dir).expect("cwd");
    dir
}

/// `teapot <args>` run in `cwd`, as JSON: the exit and the result (standard
/// output on exit 0 or 3, standard error otherwise).
fn here(w: &World, args: &[&str]) -> (i32, Value) {
    let mut all = args.to_vec();
    all.push("--json");
    let mut cmd = w.command(&all);
    cmd.current_dir(cwd(w))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out: Output = cmd.output().expect("teapot runs");
    let text = if matches!(code(&out), 0 | 3) {
        stdout(&out)
    } else {
        stderr(&out)
    };
    let last = text
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .unwrap_or_else(|| panic!("no JSON: {}{}", stdout(&out), stderr(&out)));
    (code(&out), serde_json::from_str(last).expect("JSON"))
}

/// The same, which must exit 0.
fn ok(w: &World, args: &[&str]) -> Value {
    let (exit, value) = here(w, args);
    assert_eq!(exit, 0, "{args:?}: {value:#}");
    value
}

fn har(w: &World, path: &str) -> String {
    let authority = w.tb_origin().trim_start_matches("http://").to_owned();
    format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"GET","url":"http://{authority}{path}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"{authority}"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{{"size":2,"text":"ok"}}}}}}]}}}}"#
    )
}

#[test]
fn flows_import_and_export_take_paths_relative_to_the_callers_directory() {
    let w = world();
    let dir = cwd(&w);
    std::fs::write(dir.join("capture.har"), har(&w, "/app/relative-path")).expect("har");
    ok(&w, &["flows", "import", "capture.har"]);
    let listed = ok(&w, &["flows", "list", "--limit", "1"]);
    let id = listed["flows"][0]["id"]
        .as_u64()
        .expect("the imported flow");
    ok(&w, &["flows", "export", &id.to_string(), "-o", "out.har"]);
    let text = std::fs::read_to_string(dir.join("out.har")).expect("out.har is in the cwd");
    assert!(text.contains("/app/relative-path"), "{text}");
    // Nowhere else: not the engine's directory, not the world's root.
    assert!(!w.root().join("out.har").exists());
}

#[test]
fn findings_export_and_repro_write_relative_paths_in_the_callers_directory() {
    let w = world();
    let dir = cwd(&w);
    browse_all(
        &w,
        &[SCAN_PAGES, &["/app/login?next=/app/account"]].concat(),
    );
    ok(
        &w,
        &["scan", "start", "host:127.0.0.1", "--passive", "--wait"],
    );
    let found = ok(&w, &["findings", "list", "--ungrouped"]);
    let id = found["findings"]["rows"][0]["id"].to_string();
    ok(
        &w,
        &[
            "findings",
            "export",
            "--as",
            "markdown",
            "--output",
            "report.md",
        ],
    );
    ok(
        &w,
        &[
            "findings",
            "export",
            "--as",
            "sarif",
            "--output",
            "findings.sarif",
        ],
    );
    ok(&w, &["findings", "repro", &id, "-o", "repro.txt"]);
    for file in ["report.md", "findings.sarif", "repro.txt"] {
        let text = std::fs::read_to_string(dir.join(file))
            .unwrap_or_else(|e| panic!("{file} is in the cwd: {e}"));
        assert!(!text.is_empty(), "{file}");
        assert!(!w.root().join(file).exists(), "{file} is in the root");
    }
}

#[test]
fn requests_send_reads_raw_and_body_files_in_the_callers_directory() {
    let w = world();
    let dir = cwd(&w);
    let origin = w.tb_origin();
    let authority = origin.trim_start_matches("http://");
    std::fs::write(dir.join("body.txt"), "a=1&b=2").expect("body");
    std::fs::write(
        dir.join("raw.http"),
        format!("GET /app/vuln/xss/html?q=raw HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
    )
    .expect("raw");
    let url = format!("{origin}/app/vuln/xss/html");
    ok(
        &w,
        &[
            "requests",
            "send",
            "POST",
            &url,
            "--body",
            "@body.txt",
            "--yes",
        ],
    );
    ok(
        &w,
        &[
            "requests",
            "send",
            "--raw-file",
            "raw.http",
            &origin,
            "--yes",
        ],
    );
    // Text that only looks like a path stays text.
    ok(
        &w,
        &[
            "requests", "send", "POST", &url, "--body", "body.txt", "--yes",
        ],
    );
}

#[test]
fn fuzz_payloads_and_raw_file_read_in_the_callers_directory() {
    let w = world();
    let dir = cwd(&w);
    let flows = browse_all(&w, &["/app/vuln/sqli/error?id=1"]);
    std::fs::write(dir.join("words.txt"), "1\n2\n3\n").expect("words");
    let started = ok(
        &w,
        &[
            "fuzz",
            "start",
            &flows[0].to_string(),
            "--at",
            "query:id",
            "--payloads",
            "words.txt",
            "--wait",
        ],
    );
    assert_eq!(started["fuzz"]["planned"], 3, "{started:#}");
    // A source word is not a path: `range:` still works from the cwd.
    ok(
        &w,
        &[
            "fuzz",
            "start",
            &flows[0].to_string(),
            "--at",
            "query:id",
            "--payloads",
            "range:1-2",
            "--wait",
        ],
    );
}

#[test]
fn scripts_run_and_check_read_files_in_the_callers_directory() {
    let w = world();
    let dir = cwd(&w);
    // The engine runs only the files of the script directories while its
    // pass locks the policy: the user's directory is `../config/...` from
    // the cwd, which is relative to it, with a parent step in it.
    let scripts = w.root().join("config/teapot/scripts");
    std::fs::write(scripts.join("probe.lua"), "return 7\n").expect("script");
    assert!(dir.is_dir());
    let ran = ok(
        &w,
        &["scripts", "run", "../config/teapot/scripts/probe.lua"],
    );
    assert!(ran.to_string().contains('7'), "{ran:#}");
    let checked = ok(
        &w,
        &["scripts", "check", "../config/teapot/scripts/probe.lua"],
    );
    assert!(
        checked.to_string().contains("checked 1 script"),
        "{checked:#}"
    );
    // A name is a name, not a file of the cwd.
    let (exit, value) = here(&w, &["scripts", "check", "nothere"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-such-script", "{value:#}");
}

#[test]
fn ca_export_and_projects_backup_write_relative_paths_in_the_callers_directory() {
    let w = world();
    let dir = cwd(&w);
    ok(&w, &["ca", "export", "ca.pem"]);
    let pem = std::fs::read_to_string(dir.join("ca.pem")).expect("ca.pem is in the cwd");
    assert!(pem.contains("BEGIN CERTIFICATE"), "{pem}");
    ok(&w, &["projects", "backup", "copy"]);
    let copied = std::fs::read_dir(dir.join("copy")).expect("copy is in the cwd");
    assert!(copied.count() > 0);
}
