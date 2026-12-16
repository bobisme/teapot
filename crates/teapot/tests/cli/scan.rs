//! CLI tests of `scan start|status|stop`, and the bone's `SURFACE`.
//!
//! The surface is read by `crate::m5_surface`. Owner: bn-8gw9 (M5,
//! notes/m5-layout.md); bn-2ouu (`--macro`) adds its tests here after it.
//!
//! Against the testbed on loopback, through the real binary: a private
//! project, an engine under a pass with a requests ceiling, a lab check
//! (`lab.gated`, needs a reaction, query points only) in the private XDG
//! config. Flows are imported from a HAR (nothing is sent to record them).
//! What the peer read is this test's own testbed recorder. The engine-side
//! properties (exact counts, the budget, the stop, methods) are in
//! `teapot-engine/tests/lab/scan.rs`; here: the JSON against the published
//! schemas, the text output, the exits.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{Value, json};
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::commands::scan::CHECK_ERRORS_LISTED;
use teapot_api::registry::error_schema;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use crate::m5_surface::Surface;
use teapot_test_support::sock::bounded_within;

/// What the shared CLI checks need from `scan start|status|stop`.
pub const SURFACE: Surface = Surface {
    bone: "bn-8gw9",
    commands: &["scan.start", "scan.status", "scan.stop"],
    structural_only: &[
        (
            "scan.start",
            "needs a running engine and history of a target that answers; scan.rs (cli) checks its real output against this schema",
        ),
        (
            "scan.stop",
            "needs a running engine and a running scan; scan.rs (cli) checks its real output against this schema",
        ),
        (
            "scan.status",
            "a result needs a scan, which needs a running engine; scan.rs (cli) checks its real output (live and ended) against this schema; offline with no scan it is the usage error `no-scan`",
        ),
    ],
    example_exits: &[
        ("teapot scan start https://app.example.test/ --dry-run", 2),
        (
            "teapot scan start https://app.example.test/ --max-requests 500 --wait --fail-on high --yes",
            2,
        ),
        // bn-3ba1: the CI gate (m6_5_ci_exit.rs runs it against the testbed).
        (
            "teapot scan start --wait --baseline main --fail-on new --yes",
            2,
        ),
        ("teapot scan start 412 --checks xss.reflected --yes", 2),
        (
            "teapot scan start 'host:app.example.test' --profile thorough --session alice --yes",
            2,
        ),
        // bn-3bhm: the second-order checks.
        (
            "teapot scan start 'host:app.example.test' --stored --methods all --yes",
            2,
        ),
        (
            "teapot scan start 'host:app.example.test' --passive --wait",
            2,
        ),
        ("teapot scan status", 1),
        ("teapot scan status 9 --json", 1),
        ("teapot scan stop", 2),
        ("teapot scan stop 9 --json", 2),
    ],
    shows_captured: &["scan.start", "scan.status", "scan.stop"],
    escape_tested_in: &[
        (
            "scan.start",
            "scan.rs (cli): a_hostile_path_is_escaped_in_text",
        ),
        (
            "scan.status",
            "scan.rs (cli): a_hostile_path_is_escaped_in_text",
        ),
        (
            "scan.stop",
            "scan.rs (cli): a_hostile_path_is_escaped_in_text (the same report)",
        ),
    ],
    printed_as_is: &[
        ("teapot scan start --help", 0),
        ("teapot checks list", 0),
        ("teapot pass show", 0),
        ("teapot config list", 0),
        ("teapot jobs list --kind scan", 0),
        ("teapot projects verify", 0),
        // bn-3ba1: the fix of `--fail-on new` without `--baseline`.
        ("teapot baselines list", 0),
        // bn-283t: the fix of blind checks named with no `[oob]` server.
        ("teapot guide oob", 0),
    ],
    printed_templates: &[
        ("teapot crawl start {}", "teapot-engine/tests/lab/scan.rs"),
        ("teapot scope add {}", "teapot-engine/tests/lab/scan.rs"),
        ("teapot scan status {}", "teapot/tests/cli/scan.rs"),
        ("teapot findings list --job {}", "teapot/tests/cli/scan.rs"),
    ],
    not_printed: &[(
        "teapot scan stop",
        "the stop's message in the job row and the stop record, not a command line",
    )],
    ..Surface::EMPTY
};

/// The lab check: a reaction is needed, query points only, four payloads.
const CHECK: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.gated", title = "Needs a reaction", severity = "info", payloads = 4,
  points = { "query" }, needs_reaction = true,
  run = function(ctx)
    for i = 1, 4 do ctx:send(ctx.point:with("g" .. i)) end
    return {}
  end,
}
"#;

const BROKEN_CHECKS: &str = r#"local t = require("teapot")
local function add_check(id, run)
  t.check.active{
    id = id, title = id, severity = "info", payloads = 1, points = { "query" },
    run = run,
  }
end
local function fail()
  error("private-lua-message")
end
add_check("lab.broken", fail)
add_check("lab.direct", function()
  t.http.send{ method = "GET", url = "http://127.0.0.1:1/private-refused-url" }
end)
for i = 1, {count} do
  add_check(string.format("overflow.check-%02d", i), fail)
end
"#;

struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
}

impl World {
    /// A project, the lab check, and an engine under a pass for the
    /// testbed with a requests ceiling of `ceiling`, the testbed in scope.
    fn new(ceiling: u64) -> Self {
        Self::with_script(ceiling, CHECK)
    }

    fn with_script(ceiling: u64, script: &str) -> Self {
        Self::with_config(ceiling, script, "")
    }

    /// `config` is appended to the project's `config.toml` before the
    /// engine starts.
    fn with_config(ceiling: u64, script: &str, config: &str) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        fs::write(tmp.path().join("config/teapot/scripts/lab.lua"), script).expect("script");
        let testbed = Testbed::start().expect("testbed");
        let w = Self { tmp, testbed };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        if !config.is_empty() {
            let file = w.project().join(".teapot/config.toml");
            let mut text = fs::read_to_string(&file).unwrap_or_default();
            text.push_str(config);
            fs::write(&file, text).expect("config");
        }
        w.write_pass(ceiling);
        w.start();
        let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        w
    }

    fn start(&self) {
        let pass = self.pass_path();
        let (exit, value) = self.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass.to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    fn port(&self) -> u16 {
        self.testbed.http_addr().port()
    }

    fn write_pass(&self, ceiling: u64) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-scan-cli\"\nname = \"teapot scan cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-8gw9\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = {ceiling}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn run(&self, args: &[&str]) -> Output {
        teapot_command(self.root(), &self.project(), args)
            .output()
            .expect("teapot runs")
    }

    /// With `--json`: the exit code and the envelope.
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
                "not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        (code(&out), value)
    }

    /// `scan <args>` as JSON, checked against the published schema (the
    /// result's, or the error's).
    fn scan(&self, args: &[&str]) -> (i32, Value) {
        let mut words = vec!["scan"];
        words.extend_from_slice(args);
        let (exit, value) = self.json(&words);
        let infos = all().expect("registry");
        let line = format!("teapot {}", words.join(" "));
        let info = command_of(&infos, &line).expect("a command");
        let schema = if exit == 0 || exit == 3 {
            info.schema().result.clone()
        } else {
            error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
        (exit, value)
    }

    /// A `GET path` flow imported from a HAR: nothing is sent.
    fn import(&self, path: &str) -> u64 {
        import_get(self.root(), self.port(), path, |args| self.json(args))
    }

    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
    }
}

/// Imports the seed for a stalled replay without sending its request.
pub fn import_get(
    root: &Path,
    port: u16,
    path: &str,
    json: impl Fn(&[&str]) -> (i32, Value),
) -> u64 {
    let har = format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"GET","url":"http://127.0.0.1:{port}{path}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"127.0.0.1:{port}"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{{"size":2,"text":"ok"}}}}}}]}}}}"#
    );
    let file = root.join("flow.har");
    fs::write(&file, har).expect("har");
    let (exit, value) = json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = json(&["flows", "list", "--limit", "1"]);
    assert_eq!(exit, 0, "{value:#}");
    value["flows"][0]["id"].as_u64().expect("an id")
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

/// The printed `Next:` line without the `--project` the CLI adds.
fn next_of(value: &Value) -> Option<String> {
    value["advice"].as_array()?.iter().find_map(|a| {
        (a["type"] == "next")
            .then(|| a["command"].as_str())
            .flatten()
            .map(|l| l.split(" --project ").next().unwrap_or(l).to_owned())
    })
}

#[test]
fn a_silent_endpoint_scan_reports_skipped_silent_in_json_and_status_reads_it() {
    let w = World::new(1_000);
    let flow = w.import("/app/vuln/xss/html?page=1").to_string();
    let before = w.requests();
    let (exit, dry) = w.scan(&["start", &flow, "--checks", "lab.gated", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    assert_eq!(w.requests(), before, "a dry run sends nothing");
    let plan = &dry["scan"]["plan"];
    assert_eq!(plan["requests"]["exact_if_silent"], 6, "{dry:#}");
    assert!(plan["units_left"].as_u64() == Some(1_000), "{dry:#}");
    let (exit, done) = w.scan(&["start", &flow, "--checks", "lab.gated", "--wait", "--yes"]);
    assert_eq!(exit, 0, "{done:#}");
    let scan = &done["scan"];
    assert_eq!(scan["probe"]["skipped_silent"], 1, "{done:#}");
    assert_eq!(scan["state"], "completed", "{done:#}");
    assert!(scan.get("check_error_details").is_none(), "{done:#}");
    assert!(scan.get("check_errors_omitted").is_none(), "{done:#}");
    assert!(!advice_types(&done).iter().any(|a| a == "check-errors"));
    assert_eq!(w.requests() - before, 6, "the peer's count: {done:#}");
    let id = scan["job"].as_u64().expect("a job");
    // The Next: line runs as printed.
    let next = next_of(&done).expect("a next line");
    assert_eq!(next, format!("teapot findings list --job {id}"));
    let (exit, status) = w.scan(&["status", &id.to_string()]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["scan"]["probe"], scan["probe"]);
    assert!(status["scan"].get("check_error_details").is_none());
    let status_text = stdout(&w.run(&["scan", "status", &id.to_string(), "--format", "text"]));
    assert!(
        !status_text.contains("check_error_details"),
        "{status_text}"
    );
    assert!(
        !status_text.contains("teapot scripts check"),
        "{status_text}"
    );
    // Stopping an ended scan is a no-op that says how it ended.
    let (exit, stopped) = w.scan(&["stop", &id.to_string()]);
    assert_eq!(exit, 0, "{stopped:#}");
    assert_eq!(stopped["scan"]["state"], "completed");
    assert!(
        advice_types(&stopped).contains(&"already-ended".to_owned()),
        "{stopped:#}"
    );
    // bn-3mhv: with no id and no scan running, the latest scan's no-op (exit
    // 0, how it ended): a stop that races the scan's end has one exit.
    let (exit, latest) = w.scan(&["stop"]);
    assert_eq!(exit, 0, "{latest:#}");
    assert_eq!(latest["scan"]["job"], id);
    assert_eq!(latest["scan"]["state"], "completed");
    assert!(
        advice_types(&latest).contains(&"already-ended".to_owned()),
        "{latest:#}"
    );
    // An id that is no job is the usage error crawl and fuzz give.
    let (exit, none) = w.scan(&["stop", "9999"]);
    assert_eq!(exit, 1, "{none:#}");
    assert_eq!(none["error"]["reason"], "no-such-job");
}

#[test]
fn scan_reports_the_checks_that_errored_in_json_and_text() {
    let script = BROKEN_CHECKS.replace("{count}", &(CHECK_ERRORS_LISTED + 1).to_string());
    let w = World::with_script(1_000, &script);
    let flow = w.import("/app/vuln/xss/html?page=1&other=2").to_string();
    let start = [
        "start",
        &flow,
        "--checks",
        "lab.broken,lab.direct",
        "--wait",
        "--yes",
    ];
    let (exit, done) = w.scan(&start);
    assert_eq!(exit, 0, "{done:#}");
    let check_errors = json!([
        {"check": "lab.broken", "reason": "error", "runs": 2},
        {"check": "lab.direct", "reason": "not-in-check", "runs": 2}
    ]);
    let id = done["scan"]["job"].as_u64().expect("a job").to_string();
    let (exit, status) = w.scan(&["status", &id]);
    assert_eq!(exit, 0, "{status:#}");
    for reply in [done, status] {
        let scan = &reply["scan"];
        assert_eq!(scan["progress"]["check_errors"], 4, "{reply:#}");
        assert_eq!(scan["check_error_details"], check_errors, "{reply:#}");
        assert!(scan.get("check_errors_omitted").is_none(), "{reply:#}");
        assert!(advice_types(&reply).iter().any(|a| a == "check-errors"));
        assert!(!reply.to_string().contains("private-lua-message"));
        assert!(!reply.to_string().contains("private-refused-url"));
    }
    for args in [start.as_slice(), &["status", &id]] {
        let out = w.run(&[&["scan"], args, &["--format", "text"]].concat());
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        let text = stdout(&out);
        assert!(
            text.contains("check=lab.broken, reason=error, runs=2"),
            "{text}"
        );
        assert!(
            text.contains("check=lab.direct, reason=not-in-check, runs=2"),
            "{text}"
        );
        assert!(format!("{text}{}", stderr(&out)).contains("teapot scripts check <file>"));
        assert!(!text.contains("private-lua-message"), "{text}");
        assert!(!text.contains("private-refused-url"), "{text}");
    }

    let (exit, overflow) = w.scan(&["start", &flow, "--checks", "overflow", "--wait", "--yes"]);
    assert_eq!(exit, 0, "{overflow:#}");
    let scan = &overflow["scan"];
    let listed = scan["check_error_details"]
        .as_array()
        .expect("error details");
    assert_eq!(listed.len(), CHECK_ERRORS_LISTED, "{overflow:#}");
    assert!(listed.iter().all(|row| row["runs"] == 2), "{overflow:#}");
    assert_eq!(scan["check_errors_omitted"], 2, "{overflow:#}");
    assert_eq!(
        scan["progress"]["check_errors"],
        2 * (CHECK_ERRORS_LISTED + 1)
    );
}

/// bn-3mhv: a project that never ran a scan has nothing to stop: `no-scan`.
#[test]
fn stop_with_no_scan_ever_run_is_the_usage_error() {
    let w = World::new(1_000);
    let (exit, none) = w.scan(&["stop"]);
    assert_eq!(exit, 1, "{none:#}");
    assert_eq!(none["error"]["reason"], "no-scan");
}

fn advice_types(value: &Value) -> Vec<String> {
    value["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a["type"].as_str().map(str::to_owned))
        .collect()
}

#[test]
fn a_started_scan_answers_its_job_and_status_follows_it() {
    let w = World::new(1_000);
    let flow = w.import("/app/vuln/xss/html?page=1").to_string();
    let (exit, started) = w.scan(&["start", &flow, "--checks", "lab.gated", "--yes"]);
    assert_eq!(exit, 0, "{started:#}");
    let id = started["scan"]["job"].as_u64().expect("a job");
    assert_eq!(next_of(&started), Some(format!("teapot scan status {id}")));
    let (exit, status) = w.scan(&["status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["scan"]["job"], id);
}

/// bn-2i7m: a running scan's `sent` and `units` are the job's live account,
/// not the last periodic write of its row (every 100 sends) and not the
/// report kept between tests: after the peer has read a few requests
/// `scan status` shows sends, and never fewer than before.
#[test]
fn scan_status_of_a_running_scan_counts_sends_as_they_happen() {
    let w = World::new(1_000);
    let flow = w.import("/slow?chunk=64&delay_ms=100&x=1").to_string();
    let (exit, started) = w.scan(&["start", &flow, "--checks", "lab.gated", "--yes"]);
    assert_eq!(exit, 0, "{started:#}");
    let id = started["scan"]["job"].as_u64().expect("a job");
    // The peer has read three requests (counted, not timed); the scan has
    // 4 requests of its check still to send at 250 ms each.
    for _ in 0..200 {
        if w.requests() >= 3 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(w.requests() >= 3, "the scan never got going");
    let mut last = 0;
    for _ in 0..3 {
        let (exit, status) = w.scan(&["status", &id.to_string()]);
        assert_eq!(exit, 0, "{status:#}");
        let report = &status["scan"];
        assert_eq!(report["state"], "running", "{status:#}");
        let (sent, units) = (
            report["sent"].as_u64().unwrap_or(0),
            report["units"].as_u64().unwrap_or(0),
        );
        assert!((1..100).contains(&sent), "sent {sent}: {status:#}");
        assert_eq!(units, sent, "{status:#}");
        assert!(sent >= last, "sent went back from {last} to {sent}");
        last = sent;
    }
    let (exit, stopped) = w.scan(&["stop", &id.to_string()]);
    assert_eq!(exit, 0, "{stopped:#}");
}

#[test]
fn a_scan_without_yes_off_a_terminal_is_refused_and_a_dry_run_is_not() {
    let w = World::new(1_000);
    let flow = w.import("/app/vuln/xss/html?page=1").to_string();
    let before = w.requests();
    let (exit, refused) = w.json(&["scan", "start", &flow, "--checks", "lab.gated"]);
    assert_ne!(exit, 0, "{refused:#}");
    assert_eq!(w.requests(), before, "nothing was sent");
    let (exit, _) = w.json(&["scan", "start", &flow, "--dry-run"]);
    assert_eq!(exit, 0);
}

#[test]
fn headed_and_no_solve_are_rejected_together_for_scan() {
    let w = World::new(1_000);
    let flow = w.import("/app/vuln/xss/html?page=1").to_string();
    let (exit, error) = w.scan(&["start", &flow, "--headed", "--no-solve", "--dry-run"]);
    assert_eq!(exit, 1, "{error:#}");
    assert_eq!(error["error"]["reason"], "headed-without-solve");
}

#[test]
fn a_url_with_no_history_exits_1_naming_crawl_start() {
    let w = World::new(1_000);
    let url = format!("http://127.0.0.1:{}/app/never/", w.port());
    let (exit, value) = w.scan(&["start", &url, "--yes"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-history", "{value:#}");
    let fix = value["error"]["fix"].as_str().expect("a fix");
    assert!(
        fix.starts_with(&format!("teapot crawl start {url}")),
        "{fix}"
    );
}

#[test]
fn a_passive_scan_replays_in_scope_history_and_explains_zero() {
    let w = World::new(1_000);
    let before = w.requests();
    let (exit, empty) = w.scan(&["start", "--passive", "--wait"]);
    assert_eq!(exit, 0, "{empty:#}");
    assert_eq!(empty["scan"]["passive"]["checked"], 0, "{empty:#}");
    assert_eq!(empty["scan"]["passive"]["skipped"], 0, "{empty:#}");
    let note = empty["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "passive-no-flows")
        .expect("empty replay advice");
    let message = note["message"].as_str().expect("message");
    assert!(message.contains("No flows matched"), "{message}");
    assert!(message.contains("run on capture"), "{message}");

    let status = w.run(&["scan", "status", "--format", "text"]);
    assert_eq!(code(&status), 0, "{}", stderr(&status));
    assert!(
        format!("{}{}", stdout(&status), stderr(&status)).contains("No flows matched"),
        "{}",
        stdout(&status)
    );

    w.import("/hello");
    let (exit, replayed) = w.scan(&["start", "--passive", "--wait"]);
    assert_eq!(exit, 0, "{replayed:#}");
    assert_eq!(replayed["scan"]["passive"]["checked"], 1, "{replayed:#}");
    assert_eq!(replayed["scan"]["passive"]["skipped"], 0, "{replayed:#}");
    assert!(
        !replayed["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "passive-no-flows"),
        "{replayed:#}"
    );
    assert_eq!(w.requests(), before, "the passive replay sent nothing");
}

#[test]
fn passive_replay_reports_unreadable_history_across_pages() {
    let w = World::new(1_000);
    let before = w.requests();
    let stop = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&stop), 0, "{}", stderr(&stop));
    let unreadable = i64::try_from(teapot_store::query::DEFAULT_SCAN_FLOWS).expect("limit") + 1;
    {
        let dir = teapot_store::project::ProjectDir::new(w.project());
        let acquired = dir.acquire("test").expect("stopped project");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        // This version cannot decode this origin. Put a full residual
        // evaluation page of these rows before any readable match.
        conn.execute(
            "WITH RECURSIVE rows(n) AS (
                VALUES(1) UNION ALL SELECT n + 1 FROM rows WHERE n < ?1
             )
             INSERT INTO flows (state, origin, provenance, started_at, scheme, host, host_rev,
                                port, method, path)
             SELECT 'complete', 'future-origin', 'recorded', n, 'http', '127.0.0.1', '1.0.0.721',
                    ?2, 'GET', '/hello' FROM rows",
            [unreadable, i64::from(w.port())],
        )
        .expect("insert unreadable rows");
    }
    w.start();

    let check_history = |report: &Value, checked: u64| {
        assert_eq!(
            report["scan"]["incomplete"], "passive-history",
            "{report:#}"
        );
        let passive = &report["scan"]["passive"];
        assert_eq!(passive["checked"], checked, "{report:#}");
        assert_eq!(passive["history"]["unreadable"], unreadable, "{report:#}");
        assert_eq!(passive["history"]["stopped_pages"], 1, "{report:#}");
        assert_eq!(passive["history"]["exhausted"], true, "{report:#}");
        let advice = report["advice"].as_array().expect("advice");
        assert!(!advice.iter().any(|a| a["type"] == "passive-no-flows"));
        let warning = advice
            .iter()
            .find(|a| a["type"] == "unreadable-flows")
            .expect("unreadable warning");
        assert_eq!(warning["level"], "warn", "{warning:#}");
        assert!(
            warning["command"]
                .as_str()
                .is_some_and(|command| command.starts_with("teapot projects verify")),
            "{warning:#}"
        );
    };
    let (exit, defaults) = w.scan(&["start", "--passive", "--wait"]);
    assert_eq!(exit, 3, "{defaults:#}");
    check_history(&defaults, 0);

    w.import("/hello");
    let (exit, mixed) = w.scan(&["start", "path~/hello/", "--passive", "--wait"]);
    assert_eq!(exit, 3, "{mixed:#}");
    check_history(&mixed, 1);
    let (exit, status) = w.scan(&["status"]);
    assert_eq!(exit, 0, "{status:#}");
    check_history(&status, 1);
    assert_eq!(w.requests(), before, "passive replays sent nothing");
}

#[test]
fn a_hostile_path_is_escaped_in_text() {
    let w = World::new(1_000);
    let flow = w
        .import("/app/vuln/xss/html/%1B%5B31mred%07?page=1")
        .to_string();
    let out = w.run(&["scan", "start", &flow, "--checks", "lab.gated", "--dry-run"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let text = stdout(&out);
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{7}'),
        "no control byte reaches the terminal: {text:?}"
    );
    let out = w.run(&["scan", "start", "\u{1b}[31mhost:x", "--dry-run"]);
    let both = format!("{}{}", stdout(&out), stderr(&out));
    assert!(!both.contains('\u{1b}'), "{both:?}");
}

/// Start a real socket call whose connection the test can close after observing its job.
pub fn waiting_caller(
    socket: &Path,
    command: &'static str,
    args: Value,
) -> (std::os::unix::net::UnixStream, std::thread::JoinHandle<()>) {
    use teapot_api::registry::{ClientKind, Confirmation, NoItems};
    use teapot_api::socket::client::{ClientConfig, Connection};
    use teapot_api::socket::protocol::Hello;
    let stream = std::os::unix::net::UnixStream::connect(socket).expect("socket");
    let control = stream.try_clone().expect("clone socket");
    let mut conn = Connection::handshake(
        stream,
        socket,
        &Hello::new(ClientKind::Cli, None),
        &ClientConfig {
            request_timeout: Some(std::time::Duration::from_secs(30)),
            ..ClientConfig::default()
        },
    )
    .expect("handshake");
    let task = std::thread::spawn(move || {
        let result = conn.invoke(command, &args, Confirmation::Yes, &mut NoItems);
        assert!(result.is_err(), "caller should disconnect: {result:?}");
    });
    (control, task)
}

pub fn wait_for_job(mut list: impl FnMut() -> Value, kind: &str, state: &str) -> u64 {
    let start = std::time::Instant::now();
    loop {
        let value = list();
        if let Some(row) = value["jobs"].as_array().and_then(|rows| {
            rows.iter()
                .find(|row| row["kind"] == kind && row["state"] == state)
        }) {
            return row["id"].as_u64().expect("job id");
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(30),
            "no {kind} job in state {state}: {value:#}"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

fn assert_caller_gone(project: &Path, id: u64, listed: &Value) -> teapot_store::jobs::JobRow {
    let dir = teapot_store::project::ProjectDir::new(project);
    let conn = teapot_store::open::open_read(&dir).expect("reader");
    let row = teapot_store::jobs::get(&conn, id)
        .expect("read job")
        .expect("job row");
    assert_eq!(row.state, "stopped");
    assert_eq!(row.end_reason.as_deref(), Some("caller-gone"));
    let public = listed["jobs"]
        .as_array()
        .expect("jobs")
        .iter()
        .find(|item| item["id"] == id)
        .expect("listed job");
    assert_eq!(public["reason"], "caller-gone", "{listed:#}");
    assert_eq!(public["sent"], 1, "{listed:#}");
    assert_eq!(public["units"], 1, "{listed:#}");
    assert_eq!(row.counters.sent, 1, "one request was written");
    assert_eq!(row.counters.units, 1, "one pass unit was used");
    row
}

pub fn wait_for_first_request(requests: impl Fn() -> u64) {
    let began = std::time::Instant::now();
    while requests() == 0 {
        assert!(
            began.elapsed() < std::time::Duration::from_secs(30),
            "the peer never read the request"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

/// Waits until a row-backed parent and its Lua compute child are both on the
/// stop path. The child has no job row: only the parent is public.
pub fn wait_for_compute_child(id: u64, kind: &str, json: impl Fn(&[&str]) -> (i32, Value)) {
    let began = std::time::Instant::now();
    loop {
        let (_, listed) = json(&["jobs", "list"]);
        let rows = listed["jobs"].as_array().expect("jobs");
        let parent = rows
            .iter()
            .find(|row| row["id"] == id)
            .unwrap_or_else(|| panic!("parent {id} missing: {listed:#}"));
        assert_eq!(parent["kind"], kind, "{listed:#}");
        assert_eq!(parent["state"], "running", "{listed:#}");
        assert_eq!(
            rows.iter().filter(|row| row["live"] == true).count(),
            1,
            "the Lua compute is not a second public job: {listed:#}"
        );
        let (_, status) = json(&["proxy", "status"]);
        if status["proxy"]["health"]["stop"]["in_flight"]
            .as_u64()
            .is_some_and(|n| n >= 2)
        {
            return;
        }
        assert!(
            began.elapsed() < std::time::Duration::from_secs(30),
            "the parent and its Lua compute child did not become live: {status:#}"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

/// Proves a caller-gone parent stop drained its Lua compute child without a
/// second `jobs stop`, kept the parent's reason, and left no hidden work.
pub fn assert_compute_child_stopped_with_parent(
    project: &Path,
    id: u64,
    kind: &str,
    json: impl Fn(&[&str]) -> (i32, Value),
) {
    let began = std::time::Instant::now();
    let (listed, status) = loop {
        let (_, listed) = json(&["jobs", "list"]);
        let (_, status) = json(&["proxy", "status"]);
        let stopped = listed["jobs"].as_array().is_some_and(|rows| {
            rows.iter().any(|row| {
                row["id"] == id
                    && row["kind"] == kind
                    && row["state"] == "stopped"
                    && row["reason"] == "caller-gone"
            })
        });
        if stopped && status["proxy"]["health"]["stop"]["in_flight"] == 0 {
            break (listed, status);
        }
        assert!(
            began.elapsed() < std::time::Duration::from_secs(30),
            "parent or compute child did not drain: jobs={listed:#} status={status:#}"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    };
    let rows = listed["jobs"].as_array().expect("jobs");
    assert!(
        rows.iter().all(|row| row["live"] != true),
        "no parent or compute lifetime remains live: {listed:#}"
    );
    let dir = teapot_store::project::ProjectDir::new(project);
    let conn = teapot_store::open::open_read(&dir).expect("reader");
    let row = teapot_store::jobs::get(&conn, id)
        .expect("read job")
        .expect("job row");
    assert_eq!(row.state, "stopped");
    assert_eq!(row.end_reason.as_deref(), Some("caller-gone"));

    let history: Vec<_> = status["proxy"]["health"]["stop"]["history"]
        .as_array()
        .expect("stop history")
        .iter()
        .filter(|stop| stop["job"] == id)
        .collect();
    assert_eq!(history.len(), 1, "{history:#?}");
    assert_eq!(history[0]["reason"], "caller-gone", "{history:#?}");
    assert!(
        history[0]["cancelled"]
            .as_array()
            .expect("cancelled work")
            .iter()
            .any(|work| work["work"]["label"]
                .as_str()
                .is_some_and(|label| label.starts_with("lua job "))),
        "the parent's one stop must include its Lua compute child: {history:#?}"
    );
}

fn stop_evidence(project: &Path, id: u64) -> (Vec<String>, i64, i64) {
    let dir = teapot_store::project::ProjectDir::new(project);
    let conn = teapot_store::open::open_read(&dir).expect("reader");
    let stops = teapot_store::audit::recent(&conn, 1000)
        .expect("audit")
        .into_iter()
        .filter(|event| event.command == "stop")
        .filter_map(|event| {
            let args: Value = serde_json::from_str(&event.args).expect("audit args");
            (args["job"] == id).then(|| event.reason.expect("stop reason"))
        })
        .collect();
    let (flows, interrupted): (i64, i64) = conn
        .query_row(
            "SELECT count(*), count(t.tag) FROM flows f
             LEFT JOIN flow_tags t ON t.flow_id = f.id AND t.tag = 'caller-gone'
                                   AND f.state = 'interrupted'
             WHERE f.job = ?1",
            [i64::try_from(id).expect("SQLite job id")],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("job flow tags");
    (stops, flows, interrupted)
}

pub fn assert_waited_job_stop_survives_restart(
    project: &Path,
    pass: &Path,
    id: u64,
    kind: &str,
    json: impl Fn(&[&str]) -> (i32, Value),
) {
    let list = || json(&["jobs", "list", "--kind", kind]).1;
    assert_eq!(wait_for_job(list, kind, "stopped"), id);
    let row = assert_caller_gone(project, id, &list());
    let (_, status) = json(&["proxy", "status"]);
    let history: Vec<_> = status["proxy"]["health"]["stop"]["history"]
        .as_array()
        .expect("stop history")
        .iter()
        .filter(|stop| stop["job"] == id)
        .collect();
    assert_eq!(history.len(), 1, "{history:#?}");
    assert_eq!(history[0]["reason"], "caller-gone", "{history:#?}");
    assert!(
        history[0]["cancelled"]
            .as_array()
            .expect("cancelled work")
            .iter()
            .any(|work| work["sent_before_stop"]
                .as_u64()
                .is_some_and(|bytes| bytes > 0)),
        "{history:#?}"
    );
    let expected = (vec!["caller-gone".to_owned()], 1, 1);
    let began = std::time::Instant::now();
    loop {
        let evidence = stop_evidence(project, id);
        if evidence == expected {
            break;
        }
        assert!(
            began.elapsed() < std::time::Duration::from_secs(10),
            "{kind} stop audit and interrupted flow evidence: {evidence:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let (exit, stopped) = json(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(exit, 0, "{stopped:#}");
    let (exit, started) = json(&[
        "proxy",
        "start",
        "--detach",
        "--listen",
        "127.0.0.1:0",
        "--pass",
        &pass.to_string_lossy(),
    ]);
    assert_eq!(exit, 0, "{started:#}");
    assert_eq!(assert_caller_gone(project, id, &list()), row);
    assert_eq!(stop_evidence(project, id), expected);
}

#[test]
fn waiting_scan_ends_when_caller_disconnects() {
    let w = World::new(1_000);
    let flow = w.import("/stall?phase=head&x=1");
    let (_, status) = w.json(&["proxy", "status"]);
    let socket = PathBuf::from(
        status["proxy"]["engine"]["control_socket"]
            .as_str()
            .expect("socket"),
    );
    let (control, caller) = waiting_caller(
        &socket,
        "scan.start",
        serde_json::json!({"target": flow.to_string(), "checks": "lab.gated", "wait": true, "rate": 1}),
    );
    let list = || w.json(&["jobs", "list", "--kind", "scan"]).1;
    let id = wait_for_job(list, "scan", "running");
    wait_for_first_request(|| w.requests());
    control.shutdown(std::net::Shutdown::Both).expect("hang up");
    caller.join().expect("caller");
    assert_waited_job_stop_survives_restart(&w.project(), &w.pass_path(), id, "scan", |args| {
        w.json(args)
    });
    assert_eq!(w.requests(), 1, "no later request reached the peer");
}

/// bn-2boh: `scan start --wait --json` is one envelope on stdout and nothing
/// on stderr (no progress), and a scan that left out an endpoint for its
/// method says how many and gives the command that includes it.
#[test]
fn a_waited_scan_in_json_is_one_envelope_and_says_which_endpoints_it_skipped() {
    let w = World::new(1_000);
    let port = w.port();
    let entry = |method: &str, path: &str| {
        format!(
            r#"{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"{method}","url":"http://127.0.0.1:{port}{path}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"127.0.0.1:{port}"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{{"size":2,"text":"ok"}}}}}}"#
        )
    };
    let har = format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[{},{}]}}}}"#,
        entry("GET", "/app/vuln/xss/html?page=1"),
        entry("POST", "/app/vuln/xss/form?name=a"),
    );
    let file = w.root().join("two.har");
    fs::write(&file, har).expect("har");
    let (exit, value) = w.json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{value:#}");

    let out = w.run(&[
        "scan",
        "start",
        "--checks",
        "lab.gated",
        "--wait",
        "--yes",
        "--json",
    ]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert_eq!(stderr(&out), "", "no progress with --json");
    let text = stdout(&out);
    assert_eq!(text.trim_end().lines().count(), 1, "one envelope: {text}");
    let done: Value = serde_json::from_str(text.trim()).expect("one JSON value");
    let methods = &done["scan"]["methods"];
    assert_eq!(methods["endpoints"], 1, "{done:#}");
    // bn-1fva: the line holds `--checks lab.gated`, a registered check the
    // record keeps, so the result read from the job row has the line.
    let stored = methods["command"].as_str().expect("a stored line");
    assert!(
        stored.contains("--checks lab.gated --methods all --yes"),
        "{done:#}"
    );
    let advice = done["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "methods-skipped")
        .unwrap_or_else(|| panic!("methods-skipped: {done:#}"));
    let message = advice["message"].as_str().expect("message");
    assert!(
        message.starts_with("1 endpoint(s) were skipped because their method is not GET or HEAD"),
        "{message}"
    );
    assert!(message.contains("--methods all"), "{message}");

    // Text off a terminal: no progress line either, and the same advice.
    let out = w.run(&["scan", "start", "--checks", "lab.gated", "--wait", "--yes"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(!stderr(&out).contains("requests sent,"), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("1 endpoint(s) were skipped"),
        "{}",
        stdout(&out)
    );
}

/// bn-29t8: one check at each body point of a POST.
const BODY_CHECK: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.body", title = "Sends once at a body point", severity = "info", payloads = 1,
  points = { "body" },
  run = function(ctx)
    ctx:send(ctx.point:with("b1"))
    return {}
  end,
}
"#;

/// bn-29t8: one request to the testbed through the proxy at `listener`;
/// the whole answer.
fn through_proxy(listener: &str, port: u16, request: &str) -> String {
    use std::io::{Read as _, Write as _};
    let mut stream = bounded_within(
        std::net::TcpStream::connect(listener).expect("connect"),
        std::time::Duration::from_secs(60),
    );
    let request = request.replace("ORIGIN", &format!("127.0.0.1:{port}"));
    stream.write_all(request.as_bytes()).expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    String::from_utf8_lossy(&reply).into_owned()
}

/// bn-29t8: `scan start --methods all --session bob` over a history that
/// holds bob's login POST. Every send of the POST carries `csrf_token`, so
/// it takes the session's turn and fetches a fresh token from the login
/// page while it holds its own turn of the per-host limiter. That fetch
/// asked the limiter for a second turn: with one slot per host (the same
/// wait a timing hold made at the default four) it waited for the slot its
/// own send held, nothing more was sent, and the scan idled to its time
/// budget (`budget-time`). Now it runs to its end.
#[test]
fn an_all_methods_scan_as_a_session_over_its_login_post_runs_to_its_end() {
    let w = World::with_config(
        1_000,
        BODY_CHECK,
        "\n[jobs]\nrate = 1000\nconcurrency = 1\n",
    );
    let (exit, status) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    let listener = status["proxy"]["engine"]["listener"]
        .as_str()
        .expect("listener")
        .to_owned();
    let port = w.port();
    // bob logs in through the proxy, as a browser does: the form, then the
    // POST with its token and the page it was posted from.
    let page = through_proxy(
        &listener,
        port,
        "GET http://ORIGIN/app/login HTTP/1.1\r\nhost: ORIGIN\r\nconnection: close\r\n\r\n",
    );
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    let needle = "name=\"csrf_token\" value=\"";
    let at = page.find(needle).expect("a token") + needle.len();
    let token = &page[at..at + page[at..].find('"').expect("end")];
    let form = format!("username=bob&password=bob-pass-1&csrf_token={token}&next=%2Fapp%2Faccount");
    let login_post = format!(
        "POST http://ORIGIN/app/login HTTP/1.1\r\nhost: ORIGIN\r\nreferer: http://ORIGIN/app/login\r\n\
         content-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{form}",
        form.len()
    );
    let answer = through_proxy(&listener, port, &login_post);
    assert!(answer.starts_with("HTTP/1.1 302"), "{answer}");
    let (exit, value) = w.json(&["sessions", "capture", "bob", "--from", "@last"]);
    assert_eq!(exit, 0, "{value:#}");

    let before = w.requests();
    let (exit, value) = w.scan(&[
        "start",
        "--checks",
        "lab.body",
        "--session",
        "bob",
        "--methods",
        "all",
        "--max-time",
        "20",
        "--wait",
        "--yes",
    ]);
    let scan = &value["scan"];
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(scan["state"], "completed", "{value:#}");
    assert_eq!(scan["complete"], true, "{value:#}");
    let login = scan["endpoints"]
        .as_array()
        .expect("endpoints")
        .iter()
        .find(|e| e["method"] == "POST" && e["template"] == "/app/login")
        .unwrap_or_else(|| panic!("the login POST is planned: {value:#}"));
    assert_eq!(login["state"], "done", "{value:#}");
    assert!(login["ran"].as_u64() > Some(0), "{value:#}");
    // Every send is the scan's, and the peer read each one: the token
    // fetches included, none left waiting.
    let sent = scan["sent"].as_u64().expect("sent");
    assert!(sent > login["work"].as_u64().expect("work"), "{value:#}");
    assert_eq!(w.requests() - before, sent, "{value:#}");
    assert!(scan.get("waiting").is_none(), "{value:#}");
}

/// bn-3a33 (third-party validation, bug 6): a scan with a filter reads the
/// newest matching flows from history, at most `MAX_FLOWS * 2` of them.
/// teapot's own scan flows match the same filter. When they were dropped
/// after that read, a history a large scan had filled held only scan flows,
/// and the second scan with the same filter planned 0 endpoints
/// (`nothing-to-scan`). Now they are left out before the limit: the second
/// scan plans the endpoint the first one did.
#[test]
fn a_second_scan_with_the_same_filter_plans_the_same_endpoints_after_a_large_scan() {
    let w = World::new(1_000);
    let seed = w.import("/app/vuln/xss/html?page=1");
    let filter = "host:127.0.0.1";
    let (exit, first) = w.scan(&["start", filter, "--checks", "lab.gated", "--wait", "--yes"]);
    assert_eq!(exit, 0, "{first:#}");
    assert_eq!(first["scan"]["plan"]["endpoints"], 1, "{first:#}");
    assert_eq!(first["scan"]["endpoints"][0]["flow"], seed, "{first:#}");
    // The rest of a large scan: more scan flows on the same endpoint, newer
    // than the seed, than the selection reads.
    let out = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let many = teapot_engine::commands::scan::MAX_FLOWS * 2 + 1;
    let port = w.port();
    let flows: Vec<_> = (0..many)
        .map(|i| {
            let mut flow =
                crate::flows::flow(crate::flows::spec(&format!("/app/vuln/xss/html?page=g{i}")));
            flow.origin = teapot_core::flow::Origin::Scan;
            flow.destination = Some(teapot_core::flow::Destination {
                scheme: teapot_core::flow::Scheme::Http,
                host: "127.0.0.1".to_owned(),
                port,
            });
            flow
        })
        .collect();
    crate::flows::write_flows(&w.project(), &flows);
    w.start();
    let (exit, listed) = w.json(&["flows", "list", filter, "--limit", "1"]);
    assert_eq!(exit, 0, "{listed:#}");
    assert_eq!(listed["flows"][0]["origin"], "scan", "{listed:#}");
    let (exit, second) = w.scan(&["start", filter, "--checks", "lab.gated", "--dry-run"]);
    assert_eq!(exit, 0, "the second scan found its seed: {second:#}");
    assert_eq!(second["scan"]["plan"]["endpoints"], 1, "{second:#}");
    assert_eq!(second["scan"]["endpoints"][0]["flow"], seed, "{second:#}");
}

/// bn-36jp: the demo history (an HTTP crawl of the practice app's landing
/// page) planned with the bundled checks. Most of its points are silent:
/// in `standard` the checks whose class the probe stage can show send their
/// payloads only where it saw a reaction, and the timing checks screen with
/// one delay before the lane, so a silent scan sends at most half of what
/// `thorough` (every payload everywhere) sends.
#[test]
fn the_demo_history_at_standard_sends_at_most_half_of_thorough_when_silent() {
    let w = World::with_script(100_000, "local t = require(\"teapot\")\n");
    let seed = format!("http://127.0.0.1:{}/app/demo", w.port());
    let (exit, crawl) = w.json(&["crawl", "start", &seed, "--mode", "http", "--wait", "--yes"]);
    assert_eq!(exit, 0, "{crawl:#}");
    let exact = |profile: &str| {
        let (exit, dry) = w.scan(&["start", "--profile", profile, "--dry-run"]);
        assert_eq!(exit, 0, "{dry:#}");
        let plan = &dry["scan"]["plan"];
        let n = plan["requests"]["exact_if_silent"].as_u64().expect("exact");
        eprintln!(
            "demo history, {profile}: {} endpoints, {} points, exact_if_silent {n}, at_most {}",
            plan["endpoints"], plan["points"], plan["requests"]["at_most"]
        );
        (n, plan["endpoints"].as_u64().expect("endpoints"))
    };
    let (standard, endpoints) = exact("standard");
    let (thorough, _) = exact("thorough");
    assert!(
        endpoints >= 5,
        "the crawl reached the demo's pages: {crawl:#}"
    );
    assert!(
        standard * 2 <= thorough,
        "standard {standard} against thorough {thorough}"
    );
}

/// bn-s7kt3: a passive check whose detail strings are each over four times
/// the cleaner's 4 KiB string bound, with a secret where the old rough cut
/// fell (the 16384th byte): a URL password just before its `@`, the same
/// before `%40`, and an AWS key cut in half. Before them a long URL
/// password the rules mask, so what is left once it is masked fits the
/// bound and a piece cut from what the redactor needs would be kept.
const SECRET_AT_THE_CUT: &str = r#"local t = require("teapot")
local function at_cut(tail, into)
  local n = 16384 - into - 100 - 13
  return "https://u:" .. string.rep("c", n) .. "@h\n" .. string.rep("x", 100) .. tail
end
t.check.passive{
  id = "lab.cut", title = "A secret at the cut", severity = "info",
  run = function(flow)
    return { detail = {
      url_at = at_cut("/https://alice:TopSecret123@host/", 27),
      url_pct = at_cut("/https://alice:TopSecret123%40host/", 27),
      aws = at_cut("=AKIAIOSFODNN7EXAMPLE&", 11),
      short = "/https://alice:TopSecret123@host/",
    } }
  end,
}
"#;

/// bn-s7kt3: a detail string too long to scrub whole is withheld whole,
/// never cut first and then scrubbed, so no piece of a secret at the cut is
/// in the stored detail, `findings show` (JSON and text) or any export.
#[test]
fn a_detail_secret_at_the_cut_is_in_no_view_of_the_finding() {
    let w = World::with_script(1_000, SECRET_AT_THE_CUT);
    w.import("/hello");
    let (exit, scanned) = w.scan(&["start", "--passive", "--wait"]);
    assert_eq!(exit, 0, "{scanned:#}");
    let (exit, found) = w.json(&["findings", "list", "--check", "lab.cut", "--ungrouped"]);
    assert_eq!(exit, 0, "{found:#}");
    let rows = found["findings"]["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "{found:#}");
    let id = rows[0]["id"].as_i64().expect("an id").to_string();
    let pieces = ["TopS", "Secr", "t123", "IOSF", "ODNN", "EXAM"];
    let hidden = |what: &str, text: &str| {
        for piece in pieces {
            assert!(!text.contains(piece), "{what} shows {piece}: {text}");
        }
    };
    let (exit, shown) = w.json(&["findings", "show", &id]);
    assert_eq!(exit, 0, "{shown:#}");
    hidden("findings show --json", &shown.to_string());
    // Not vacuous: each long field is there, withheld; the short one is
    // scrubbed whole and kept.
    let detail = &shown["finding"]["detail"];
    for field in ["url_at", "url_pct", "aws"] {
        assert_eq!(detail[field], "[withheld: too long]", "{shown:#}");
    }
    assert_eq!(detail["short"], "/https:[REDACTED]@host/", "{shown:#}");
    let out = w.run(&["findings", "show", &id]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    hidden("findings show", &stdout(&out));
    for format in ["json", "sarif", "markdown"] {
        let out = w.run(&["findings", "export", "--as", format]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains("lab.cut"), "{format}: {text}");
        hidden(format, &text);
    }
}
