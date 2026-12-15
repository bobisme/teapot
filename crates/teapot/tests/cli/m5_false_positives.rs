//! The false-positive suite on the real binary (bn-nrr8; the engine-side
//! cases are `teapot-engine/tests/lab/m5_false_positives.rs`).
//!
//! - Every clean control of the testbed's catalogue, fetched through the
//!   proxy to one of [`LISTENERS`] testbed listeners, then for each
//!   listener, all at once, `scan start http://LISTENER/ --profile thorough
//!   --methods all --yes --wait --fail-on info`: exit 0 (the documented exit of a complete scan with no
//!   finding at or above `--fail-on`), no finding in JSON or text, every
//!   bundled active check planned. Only stable fields are asserted, from
//!   parsed JSON: no id, port or count that changes when a check is added.
//! - A project script that registers the id of a bundled check
//!   (`headers.csp-missing`) replaces it once a person trusts it: `checks
//!   show` names the project file and the bundled check as overridden, and
//!   a page with no CSP gets the project check's finding, not the bundled
//!   one's (the end-to-end half of bn-2324's registry test).
//!
//! A private HOME and XDG directories, an engine on loopback, the testbed
//! in this process. Every wait has a hang guard; each test stops its engine.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_testbed::catalogue;
use teapot_testbed::server::Testbed;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};

/// A hang guard, never a performance bound.
const GUARD: Duration = Duration::from_secs(120);

/// The built-in check that needs `--sessions`; a scan without them plans
/// it and says it does not run.
const NEEDS_SESSIONS: &str = "authz.idor";

/// The clean controls this binary-level scan leaves to the lab suite
/// (`teapot-engine/tests/lab/m5_false_positives.rs`, which scans every
/// control): they wait for real on every request (a constant 400 ms, the
/// jitter), and one scan of all of them on one host is about 70 s here.
///
/// The three cookie controls are left there too: a `SameSite=Lax` cookie can
/// cover a form only if it is accepted over the plain-http fetch, so it
/// carries no `Secure`, and `cookies.no-secure` (true over http) rightly
/// reports it; the lab suite checks them against exactly that finding.
const LEFT_TO_THE_LAB: &[&str] = &[
    "control-time-constant",
    "jitter",
    "clean-csrf-samesite",
    "clean-session-lax",
    "clean-csrf-later",
];

/// The testbed listeners (hosts) the controls are spread over, in
/// catalogue order, each scanned by its own `scan start` beside the others:
/// a scan overlaps its endpoints (bn-1b46), but the timing controls wait for
/// real on every request, so the controls are spread over hosts that scan
/// side by side.
const LISTENERS: usize = 6;

/// Clean controls that must share a host: the later page is clean because
/// of what the earlier one set there.
const SAME_HOST: &[&str] = &["clean-session-lax", "clean-csrf-later"];

struct World {
    tmp: tempfile::TempDir,
    testbeds: Vec<Testbed>,
    listener: SocketAddr,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let testbeds = (0..LISTENERS)
            .map(|_| Testbed::start().expect("testbed"))
            .collect();
        let mut w = Self {
            tmp,
            testbeds,
            listener: SocketAddr::from(([127, 0, 0, 1], 0)),
        };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        // A thorough scan of the controls sends thousands of requests, one
        // after another: the per-host job rate at its maximum (default 10 a
        // second), and a commit at most 1 ms after a record (default 50; a
        // scan send waits for its flow).
        for (key, value) in [("jobs.rate", "1000"), ("writer.batch-ms", "1")] {
            let out = w.run(&["config", "set", key, value]);
            assert_eq!(code(&out), 0, "{key}: {}{}", stdout(&out), stderr(&out));
        }
        let (exit, started) = w.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(exit, 0, "{started:#}");
        w.listener = started["proxy"]["engine"]["listener"]
            .as_str()
            .and_then(|l| l.parse().ok())
            .expect("a listener");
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

    /// With `--json`: the exit code and the envelope (stdout for 0 and 3).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if code(&out) == 0 || code(&out) == 3 {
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
                "{args:?}: not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        (code(&out), value)
    }

    /// `c`'s request through the proxy to `origin`; true when an answer
    /// came back.
    fn fetch(&self, origin: SocketAddr, c: &catalogue::Clean) -> bool {
        let mut stream = TcpStream::connect(self.listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
        let mut head = format!(
            "{} http://{origin}{} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n",
            c.method, c.path
        );
        for (n, v) in c.request {
            write!(head, "{n}: {v}\r\n").expect("a string");
        }
        if c.method != "GET" {
            write!(head, "content-length: {}\r\n", c.body.len()).expect("a string");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).expect("write");
        stream.write_all(c.body.as_bytes()).expect("write body");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        reply.starts_with(b"HTTP/1.1 ")
    }

    /// Waits until `n` flows are listed.
    fn wait_for_flows(&self, n: usize) {
        let deadline = Instant::now() + GUARD;
        loop {
            let (exit, value) = self.json(&["flows", "list", "--limit", "500"]);
            assert_eq!(exit, 0, "{value:#}");
            let have = value["flows"].as_array().map_or(0, Vec::len);
            if have >= n {
                return;
            }
            assert!(Instant::now() < deadline, "{have} of {n} flows: {value:#}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

/// `scan start TARGET` (thorough, every method, `--wait --fail-on info`)
/// for each of `targets`, all at once, one process each: the exits and
/// envelopes, in the order of `targets`.
fn scan_all(w: &World, targets: &[String]) -> Vec<(i32, Value)> {
    std::thread::scope(|s| {
        #[allow(clippy::needless_collect)] // every scan must start before the first join
        let running: Vec<_> = targets
            .iter()
            .map(|target| {
                let w = &w;
                s.spawn(move || {
                    w.json(&[
                        "scan",
                        "start",
                        target,
                        "--profile",
                        "thorough",
                        "--methods",
                        "all",
                        "--max-requests",
                        "1000000",
                        "--max-time",
                        "3600",
                        "--yes",
                        "--wait",
                        "--fail-on",
                        "info",
                    ])
                })
            })
            .collect();
        running
            .into_iter()
            .map(|t| t.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect()
    })
}

#[test]
fn a_thorough_scan_of_every_clean_control_exits_0_with_fail_on_and_finds_nothing() {
    let w = World::new();
    let all = catalogue::clean();
    for key in LEFT_TO_THE_LAB.iter().chain(SAME_HOST) {
        assert!(
            all.iter().any(|c| c.key == *key),
            "{key} is no longer a clean control"
        );
    }
    let rows: Vec<_> = all
        .into_iter()
        .filter(|c| !LEFT_TO_THE_LAB.contains(&c.key))
        .collect();
    // Contiguous runs of the catalogue, one per listener.
    let host_of = |i: usize| i * LISTENERS / rows.len();
    let same: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, c)| SAME_HOST.contains(&c.key))
        .map(|(i, _)| host_of(i))
        .collect();
    assert!(same.windows(2).all(|p| p[0] == p[1]), "{SAME_HOST:?} split");
    for (i, c) in rows.iter().enumerate() {
        assert!(w.fetch(w.testbeds[host_of(i)].http_addr(), c), "{}", c.key);
    }
    w.wait_for_flows(rows.len());

    // Every listener's scan, all at once.
    let targets: Vec<String> = w
        .testbeds
        .iter()
        .map(|t| format!("http://{}/", t.http_addr()))
        .collect();
    let scans = scan_all(&w, &targets);
    let (exit, listed) = w.json(&["checks", "list", "--kind", "active"]);
    assert_eq!(exit, 0, "{listed:#}");
    let mut endpoints = 0;
    for (target, (exit, done)) in targets.iter().zip(&scans) {
        assert_eq!(
            exit, &0,
            "{target}: a complete scan with no finding exits 0: {done:#}"
        );
        let scan = &done["scan"];
        assert_eq!(scan["state"], "completed", "{target}: {done:#}");
        assert_eq!(scan["complete"], true, "{target}: {done:#}");
        assert_eq!(scan["findings"]["reported"], 0, "{target}: {done:#}");
        assert_eq!(scan["progress"]["check_errors"], 0, "{target}: {done:#}");
        assert_eq!(scan["settings"]["fail_on"], "info", "{target}: {done:#}");
        endpoints += scan["endpoints"].as_array().map_or(0, Vec::len);
        // Every bundled active check was planned (the list is read, not
        // written here, so a new check is covered without an edit), but
        // the second-order ones, which only `--stored` runs (bn-3bhm), and
        // the blind ones, which need an `[oob]` server this project does not
        // name (bn-283t; `oob_blind.rs` runs them).
        let planned: Vec<&str> = scan["settings"]["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for check in listed["checks"].as_array().expect("rows") {
            let id = check["id"].as_str().expect("an id");
            if id != NEEDS_SESSIONS
                && check["source"] == "bundled"
                && check["stored"] != true
                && check["oob"] != true
            {
                assert!(
                    planned.contains(&id),
                    "{target}: {id} was not planned: {done:#}"
                );
            }
        }
        let job = scan["job"].as_u64().expect("a job").to_string();
        let out = w.run(&["scan", "status", &job, "--format", "text"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains("completed"), "{text}");
    }
    // Every control was planned, as an endpoint of its own.
    assert_eq!(endpoints, rows.len());

    // The findings list agrees, in JSON and in text, and --fail-on there
    // exits 0 too.
    let (exit, found) = w.json(&["findings", "list", "--fail-on", "info"]);
    if found["findings"]["total"] != 0 {
        // bn-245u: a load-only flake reported extra csrf and cookies
        // findings here. Print what the next failure needs to be traced:
        // each finding in full (its check, endpoint, point, flow evidence)
        // and the flows in the order the engine stored them.
        let mut why = String::new();
        let (_, all) = w.json(&["findings", "list", "--ungrouped", "--state", "all"]);
        for row in all["findings"]["rows"].as_array().into_iter().flatten() {
            if let Some(id) = row["id"].as_u64() {
                let (_, shown) = w.json(&["findings", "show", &id.to_string()]);
                let _ = writeln!(why, "{shown:#}");
            }
        }
        let (_, flows) = w.json(&["flows", "list", "--limit", "500"]);
        panic!("the controls reported findings:\n{found:#}\n{why}\nflows:\n{flows:#}");
    }
    assert_eq!(exit, 0, "{found:#}");
    assert_eq!(
        found["findings"]["rows"],
        serde_json::json!([]),
        "{found:#}"
    );
    let out = w.run(&["findings", "list", "--format", "text"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    for c in &rows {
        let path = c.path.split('?').next().unwrap_or(c.path);
        assert!(!text.contains(path), "{}: {text}", c.key);
    }
}

// ---- The project override, end to end (bn-2324's deferred criterion) -----------------

/// A project check that registers the bundled id `headers.csp-missing`
/// and reports every page with no CSP under its own title.
const PROJECT_CSP: &str = r#"local t = require("teapot")
t.check.passive{
  id = "headers.csp-missing", title = "Project CSP rule", severity = "info",
  run = function(flow)
    local resp = flow.response
    if resp == nil or resp.headers:get("content-security-policy") ~= nil then return nil end
    return { point = "response-header:content-security-policy", detail = { by = "project" } }
  end,
}
"#;

#[test]
fn a_trusted_project_check_with_a_bundled_id_replaces_it_end_to_end() {
    use crate::scripts_trust::World as Trust;
    let w = Trust::new();
    let file = w.scripts().join("my-headers.lua");
    fs::write(&file, PROJECT_CSP).expect("script");
    let Some(out) = w.at_terminal(&["scripts", "trust", "my-headers"], "scripts trust") else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let started = w.json(
        &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
        0,
    );
    let listener: SocketAddr = started["proxy"]["engine"]["listener"]
        .as_str()
        .and_then(|l| l.parse().ok())
        .expect("a listener");
    let stop = Stop(&w);

    // `checks show` names the project file and the replaced bundled check.
    let shown = w.json(&["checks", "show", "headers.csp-missing"], 0);
    let check = &shown["check"];
    assert_eq!(check["source"], "project", "{shown:#}");
    assert_eq!(check["state"], "enabled", "{shown:#}");
    assert_eq!(check["script"], "my-headers", "{shown:#}");
    let named = check["file"].as_str().expect("a file");
    assert_eq!(Path::new(named), file.as_path(), "{shown:#}");
    assert_eq!(check["others"][0]["source"], "bundled", "{shown:#}");
    assert_eq!(check["others"][0]["state"], "overridden", "{shown:#}");
    assert_eq!(
        check["others"][0]["replaced_by"]["script"], "my-headers",
        "{shown:#}"
    );
    // `checks list` shows the id's two registrations.
    let listed = w.json(&["checks", "list"], 0);
    let rows: Vec<&Value> = listed["checks"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|r| r["id"] == "headers.csp-missing")
        .collect();
    // Both registrations are listed: the project's runs, the bundled one is
    // overridden by it.
    assert_eq!(rows.len(), 2, "{listed:#}");
    let by = |source: &str| {
        rows.iter()
            .find(|r| r["source"] == source)
            .unwrap_or_else(|| panic!("no {source} row: {listed:#}"))
    };
    assert_eq!(by("project")["state"], "enabled", "{listed:#}");
    assert_eq!(by("project")["script"], "my-headers", "{listed:#}");
    assert_eq!(by("bundled")["state"], "overridden", "{listed:#}");

    // A page with no CSP: the project check reports it, the bundled one
    // does not run.
    let testbed = Testbed::start().expect("testbed");
    w.json(&["scope", "add", "127.0.0.1"], 0);
    let origin = testbed.http_addr();
    let mut stream = TcpStream::connect(listener).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
    write!(
        stream,
        "GET http://{origin}/app/passive/headers/bare HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    assert!(reply.starts_with(b"HTTP/1.1 200"));
    // The live passive run on the proxied flow: wait (hang guard) for its
    // finding. (`scan start --passive` is no wait for it: its replay does
    // not take a flow the live run is still on.)
    let deadline = Instant::now() + GUARD;
    let (found, csp) = loop {
        let found = w.json(
            &[
                "findings",
                "list",
                "--check",
                "headers.csp-missing",
                "--ungrouped",
            ],
            0,
        );
        let rows = found["findings"]["rows"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if !rows.is_empty() {
            break (found, rows);
        }
        assert!(Instant::now() < deadline, "no CSP finding: {found:#}");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(csp.len(), 1, "{found:#}");
    assert_eq!(csp[0]["path"], "/app/passive/headers/bare", "{csp:#?}");
    assert_eq!(csp[0]["title"], "Project CSP rule", "{csp:#?}");
    assert_eq!(csp[0]["severity"], "info", "{csp:#?}");
    drop(stop);
}

/// Stops the trust world's engine at the end of the test, pass or fail.
struct Stop<'a>(&'a crate::scripts_trust::World);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        let _ = self.0.run(&["proxy", "stop", "--timeout", "10"]);
    }
}
