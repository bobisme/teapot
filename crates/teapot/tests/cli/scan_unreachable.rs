//! CLI test of a scan whose target does not answer (bn-3m6r): the final
//! summary, `scan status` and the findings export say the target was
//! unreachable and how much was not tested, and `--wait` exits 3.
//!
//! The target is a loopback port nothing listens on, recorded in history
//! from a HAR (nothing is sent to record it). The scan stops work on it
//! after `[jobs] max-connect-failures` connect failures in a row.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::Value;
use teapot_test_support::refused::RefusedPort;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};

const CHECKS: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.once", title = "Sends once", severity = "low", payloads = 1,
  points = { "query" },
  run = function(ctx)
    ctx:send(ctx.point:with("o1"))
    return {}
  end,
}
"#;

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        fs::write(tmp.path().join("config/teapot/scripts/lab.lua"), CHECKS).expect("script");
        let w = Self { tmp };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        let (exit, value) = w.json(&["config", "set", "jobs.max-connect-failures", "3"]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = w.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        w
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn run(&self, args: &[&str]) -> Output {
        teapot_command(self.root(), &self.project(), args)
            .output()
            .expect("teapot runs")
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        (code(&out), value)
    }

    /// A flow of `GET path` on `port`, imported from a HAR.
    fn import(&self, port: u16, path: &str) -> String {
        let har = format!(
            r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"GET","url":"http://127.0.0.1:{port}{path}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"127.0.0.1:{port}"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{{"name":"Content-Type","value":"text/html"}}],"bodySize":2,"content":{{"size":2,"mimeType":"text/html","text":"ok"}}}}}}]}}}}"#
        );
        let file = self.root().join(format!("flow-{port}-{}.har", path.len()));
        fs::write(&file, har).expect("har");
        let (exit, value) = self.json(&["flows", "import", &file.to_string_lossy()]);
        assert_eq!(exit, 0, "{value:#}");
        value["import"]["last_flow"]
            .as_u64()
            .unwrap_or_else(|| panic!("a flow id in {value:#}"))
            .to_string()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

#[test]
fn a_scan_of_a_target_that_does_not_answer_ends_incomplete_with_the_target_named() {
    let w = World::new();
    // A loopback port nothing listens on, held for the whole test: a dropped
    // port is free for another process to answer on (bn-7cy2).
    let closed = RefusedPort::new();
    let port = closed.port();
    let target = format!("127.0.0.1:{port}");
    for n in ["a", "b", "c"] {
        w.import(port, &format!("/{n}?q=1"));
    }
    let url = format!("http://{target}/");
    let args = |extra: &[&'static str]| {
        let mut all = vec!["scan", "start"];
        all.push(url.as_str());
        all.extend(["--checks", "lab.once", "--wait", "--yes"]);
        all.extend_from_slice(extra);
        all.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()
    };
    // The record: `incomplete`, the target and the counts, exit 3.
    let line = args(&["--json"]);
    let words: Vec<&str> = line.iter().map(String::as_str).collect();
    let out = w.run(&words);
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    let value: Value = stdout(&out)
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l).ok())
        .expect("the scan's JSON");
    let scan = &value["scan"];
    assert_eq!(scan["state"], "completed", "{value:#}");
    assert_eq!(scan["complete"], false, "{value:#}");
    assert_eq!(scan["incomplete"], "target-unreachable", "{value:#}");
    assert_eq!(
        format!(
            "{}:{}",
            scan["unreachable"][0]["host"].as_str().unwrap_or(""),
            scan["unreachable"][0]["port"]
        ),
        target,
        "{value:#}"
    );
    assert!(
        scan["unreachable"][0]["untested_endpoints"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "{value:#}"
    );
    let job = scan["job"].as_u64().expect("job").to_string();
    // `scan status` carries the reason, in the summary a person reads.
    let status = w.run(&["scan", "status", &job]);
    let text = stdout(&status);
    assert_eq!(code(&status), 0, "{text}{}", stderr(&status));
    assert!(text.contains("target-unreachable"), "{text}");
    assert!(
        text.contains(&target) && text.contains("untested_endpoints=3"),
        "the record names the target and what was not tested: {text}"
    );
    // The `--wait` run in text: the gate says why it exits 3.
    let line = args(&[]);
    let words: Vec<&str> = line.iter().map(String::as_str).collect();
    let again = w.run(&words);
    let shown = format!("{}{}", stdout(&again), stderr(&again));
    assert_eq!(code(&again), 3, "{shown}");
    assert!(
        shown.contains("target-unreachable") && shown.contains("stopped answering connects"),
        "{shown}"
    );
    // So does the findings export of the scan (a scan's findings carry its job).
    let export = w.run(&["findings", "export", "--as", "markdown", "--job", &job]);
    let doc = stdout(&export);
    assert_eq!(code(&export), 0, "{doc}{}", stderr(&export));
    assert!(doc.contains("Incomplete scans"), "{doc}");
    assert!(doc.contains(&target), "{doc}");
}
