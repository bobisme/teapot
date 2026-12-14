//! CLI tests of `scan start --wait --baseline NAME --fail-on new` (bn-3ba1,
//! M6.5, notes/m6-5-layout.md, plan 9.15), and the regression tests of the
//! ordinary `--wait` and `--fail-on SEVERITY` contract.
//!
//! Against the testbed on loopback, through the real binary: a private
//! project, an engine under a pass, lab checks in the private XDG config.
//! Flows are imported from a HAR. Every scan is real; the outcomes a
//! loopback scan cannot be made to have (a pass stop, a host that
//! challenged and was not cleared, an interrupted write) are fixture job
//! outcomes in `teapot-engine`'s `commands/scan_baseline/tests.rs`.
//!
//! Covered: a complete comparable clean run exits 0; a new finding exits 3
//! (`new-findings`) whatever `--allow-unevaluated` says; a cancelled run and
//! a run cut by its budget exit 3 (`incomplete`); a cancelled run that found
//! something new exits 3 with both causes in order; another check set exits
//! 3 (`incomparable`); an errored check leaves its point unevaluated, and
//! `--allow-unevaluated` passes it at its edge and not below it; a run
//! narrowed to part of the baseline's work exits 3 (`incomplete`,
//! `baseline-not-retested`) whatever the allowance (review th-3295kn); a
//! gated check the probe stage decided not to run at a silent point has a
//! recorded outcome (review th-38zkag); a passive-only run is incomparable
//! with an active baseline (review th-vhtyz3); an unknown,
//! invalid or damaged baseline and the flag rules are usage errors that
//! send nothing; every JSON output matches the published schema.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::registry::error_schema;
use teapot_store::project::ProjectDir;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use crate::scan::import_get;

/// A hang guard for the waits on a running scan, not a performance bound.
const GUARD: Duration = Duration::from_secs(120);

/// The lab checks, version 1 (the baseline's run) or 2 (the CI run).
///
/// - `lab.new` sends once; in 2 it reports at every point.
/// - `lab.slow` sends once in 1; in 2 it sends 300 times (30 s at the
///   default rate), so the test stops it.
/// - `lab.long` is `lab.slow` that, in 2, reports before its sends.
/// - `lab.err` errors at the point `b`, in both.
/// - `lab.found` reports at every point, in both.
/// - `lab.gated` needs a reaction: at a silent point it never runs.
fn checks(version: u32) -> String {
    let (report, sends) = if version == 1 {
        ("", 1)
    } else {
        (
            r#"ctx:report{ confidence = "firm", evidence = { r } }"#,
            300,
        )
    };
    format!(
        r#"local t = require("teapot")
t.check.active{{
  id = "lab.new", title = "Reports later", severity = "medium", payloads = 1,
  points = {{ "query" }},
  run = function(ctx)
    local r = ctx:send(ctx.point:with("n1"))
    {report}
    return {{}}
  end,
}}
t.check.active{{
  id = "lab.slow", title = "Sends many later", severity = "low", payloads = 300,
  points = {{ "query" }},
  run = function(ctx)
    for i = 1, {sends} do ctx:send(ctx.point:with("s" .. i)) end
    return {{}}
  end,
}}
t.check.active{{
  id = "lab.long", title = "Reports, then sends many, later", severity = "low", payloads = 300,
  points = {{ "query" }},
  run = function(ctx)
    local r = ctx:send(ctx.point:with("l0"))
    {report}
    for i = 2, {sends} do ctx:send(ctx.point:with("l" .. i)) end
    return {{}}
  end,
}}
t.check.active{{
  id = "lab.err", title = "Errors at b", severity = "low", payloads = 1,
  points = {{ "query" }},
  run = function(ctx)
    ctx:send(ctx.point:with("e1"))
    if ctx.point.name == "b" then error("lab error") end
    return {{}}
  end,
}}
t.check.active{{
  id = "lab.found", title = "Reports always", severity = "medium", payloads = 1,
  points = {{ "query" }},
  run = function(ctx)
    local r = ctx:send(ctx.point:with("f1"))
    ctx:report{{ confidence = "firm", evidence = {{ r }} }}
    return {{}}
  end,
}}
t.check.active{{
  id = "lab.gated", title = "Needs a reaction", severity = "medium", payloads = 1,
  points = {{ "query" }}, needs_reaction = true,
  run = function(ctx)
    local r = ctx:send(ctx.point:with("g1"))
    ctx:report{{ confidence = "firm", evidence = {{ r }} }}
    return {{}}
  end,
}}
"#
    )
}

const PAGE: &str = "/app/vuln/xss/html?page=1";
const TWO: &str = "/hello?a=1&b=2";

struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
}

impl World {
    /// A project, the lab checks of version 1, and an engine under a pass
    /// for the testbed, the testbed in scope.
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let w = Self {
            tmp,
            testbed: Testbed::start().expect("testbed"),
        };
        w.write_checks(1);
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        w.write_pass();
        w.start();
        w.ok(&["scope", "add", "127.0.0.1"]);
        w
    }

    fn port(&self) -> u16 {
        self.testbed.http_addr().port()
    }

    /// Requests the testbed received (its own counter).
    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
    }

    fn write_checks(&self, version: u32) {
        fs::write(
            self.root().join("config/teapot/scripts/lab.lua"),
            checks(version),
        )
        .expect("script");
    }

    /// The checks of `version`, read by a new engine.
    fn checks_now(&self, version: u32) {
        self.ok(&["proxy", "stop", "--timeout", "10"]);
        self.write_checks(version);
        self.start();
    }

    fn start(&self) {
        let pass = self.root().join("engagement.pass.toml");
        self.ok(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass.to_string_lossy(),
        ]);
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn write_pass(&self) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-ci-exit-cli\"\nname = \"teapot ci exit cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-3ba1\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = 20000\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.port(),
        );
        let path = self.root().join("engagement.pass.toml");
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn command(&self, args: &[&str]) -> Command {
        teapot_command(self.root(), &self.project(), args)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// With `--json`: the exit code and the envelope, checked against the
    /// published schema (the result's, or the error's).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all_args = args.to_vec();
        all_args.push("--json");
        envelope(args, &self.run(&all_args))
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (exit, value) = self.json(args);
        assert_eq!(exit, 0, "{args:?}: {value:#}");
        value
    }

    fn import(&self, path: &str) -> String {
        import_get(self.root(), self.port(), path, |args| self.json(args)).to_string()
    }

    /// A finished scan of `flow` with `checks`, saved as the baseline
    /// `name`.
    fn baseline(&self, name: &str, flow: &str, checks: &str) {
        let value = self.ok(&["scan", "start", flow, "--checks", checks, "--wait", "--yes"]);
        let job = value["scan"]["job"].as_u64().expect("a job").to_string();
        self.ok(&["baselines", "save", name, "--job", &job]);
    }

    /// `scan start FLOW --checks CHECKS --wait --yes` and `extra`.
    fn scan(&self, flow: &str, checks: &str, extra: &[&str]) -> (i32, Value) {
        let mut args = vec!["scan", "start", flow, "--checks", checks, "--wait", "--yes"];
        args.extend(extra);
        self.json(&args)
    }

    /// The same, judged against the baseline `name`.
    fn ci(&self, flow: &str, checks: &str, name: &str, extra: &[&str]) -> (i32, Value) {
        let mut args = vec!["--baseline", name, "--fail-on", "new"];
        args.extend(extra);
        self.scan(flow, checks, &args)
    }

    /// The CI scan's text output (stdout) and its exit.
    fn text(&self, flow: &str, checks: &str, name: &str) -> (i32, String) {
        let out = self.run(&[
            "scan",
            "start",
            flow,
            "--checks",
            checks,
            "--wait",
            "--yes",
            "--baseline",
            name,
            "--fail-on",
            "new",
        ]);
        (code(&out), format!("{}{}", stdout(&out), stderr(&out)))
    }

    /// The CI scan in the background: stopped with `scan stop` once its
    /// status says `stop_when`; its exit and envelope.
    fn ci_stopped(
        &self,
        flow: &str,
        checks: &str,
        name: &str,
        stop_when: impl Fn(&Self, &Value) -> bool,
    ) -> (i32, Value) {
        let args = [
            "scan",
            "start",
            flow,
            "--checks",
            checks,
            "--wait",
            "--yes",
            "--baseline",
            name,
            "--fail-on",
            "new",
            "--json",
        ];
        let child = self
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("teapot runs");
        let deadline = Instant::now() + GUARD;
        loop {
            let (exit, status) = self.json(&["scan", "status"]);
            if exit == 0 && status["scan"]["state"] == "running" && stop_when(self, &status["scan"])
            {
                break;
            }
            assert!(Instant::now() < deadline, "never ready to stop: {status:#}");
            std::thread::sleep(Duration::from_millis(50));
        }
        self.ok(&["scan", "stop"]);
        let out = child.wait_with_output().expect("the wait ends");
        envelope(&args[..args.len() - 1], &out)
    }

    /// One count from the project's store, read beside the engine.
    fn count(&self, sql: &str) -> i64 {
        let conn = teapot_store::open::open_read(&ProjectDir::new(self.project())).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql)
    }

    /// Runs `sql` with the engine stopped (it holds the project), then
    /// starts it again.
    fn write_sql(&self, sql: &str) {
        self.ok(&["proxy", "stop", "--timeout", "10"]);
        {
            let dir = ProjectDir::new(self.project());
            let acquired = dir.acquire("test").expect("acquire");
            let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
            conn.execute_batch(sql).expect("sql");
        }
        self.start();
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

/// The exit and the last JSON line of `out`, checked against the schema of
/// `args`' command (its result, or the error's).
fn envelope(args: &[&str], out: &Output) -> (i32, Value) {
    let text = if code(out) == 0 || code(out) == 3 {
        stdout(out)
    } else {
        stderr(out)
    };
    let last = text
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .unwrap_or("null");
    let value: Value = serde_json::from_str(last).unwrap_or_else(|e| {
        panic!(
            "not JSON ({e}): stdout {} stderr {}",
            stdout(out),
            stderr(out)
        )
    });
    if matches!(args.first(), Some(&("scan" | "baselines"))) {
        let infos = all().expect("registry");
        let line = format!("teapot {}", args.join(" "));
        let info = command_of(&infos, &line).expect("a command");
        let schema = if code(out) == 0 || code(out) == 3 {
            info.schema().result.clone()
        } else {
            error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
    }
    (code(out), value)
}

/// The summary line of `key`, trimmed.
fn line_of<'t>(text: &'t str, key: &str) -> &'t str {
    text.lines()
        .find(|l| l.split_whitespace().next() == Some(key))
        .unwrap_or_else(|| panic!("no {key} in {text}"))
        .trim_end()
}

/// The verdict's causes.
fn reason(value: &Value) -> Vec<String> {
    value["scan"]["baseline"]["reason"]
        .as_array()
        .unwrap_or_else(|| panic!("no verdict: {value:#}"))
        .iter()
        .map(|r| r.as_str().expect("a word").to_owned())
        .collect()
}

/// The `gate-failed` entries' reason words, in order.
fn gates(value: &Value) -> Vec<String> {
    value["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == "gate-failed")
        .map(|a| {
            let m = a["message"].as_str().expect("a message");
            m.split(':').next().unwrap_or(m).to_owned()
        })
        .collect()
}

fn words(w: &[&str]) -> Vec<String> {
    w.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn a_clean_comparable_run_exits_0_and_a_new_finding_exits_3_whatever_the_allowance() {
    let w = World::new();
    let flow = w.import(PAGE);
    w.baseline("main", &flow, "lab.new");

    let (exit, v) = w.ci(&flow, "lab.new", "main", &[]);
    assert_eq!(exit, 0, "{v:#}");
    let verdict = &v["scan"]["baseline"];
    assert_eq!(verdict["passed"], true, "{v:#}");
    assert_eq!(verdict["name"], "main");
    assert!(reason(&v).is_empty(), "{v:#}");
    assert_eq!(verdict["diff"]["status"], "comparable", "{v:#}");
    assert_eq!(
        verdict["coverage"]["unevaluated"], 0,
        "every planned point evaluated: {v:#}"
    );
    assert!(gates(&v).is_empty(), "{v:#}");
    assert_eq!(v["scan"]["settings"]["fail_on"], "new");
    // The text summary says the verdict too.
    let (exit, text) = w.text(&flow, "lab.new", "main");
    assert_eq!(exit, 0, "{text}");
    assert!(
        line_of(&text, "baseline.passed").ends_with("true"),
        "{text}"
    );
    assert!(
        line_of(&text, "baseline.diff.status").ends_with("comparable"),
        "{text}"
    );

    // The app changed: the check now reports.
    w.checks_now(2);
    let (exit, v) = w.ci(&flow, "lab.new", "main", &[]);
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(reason(&v), words(&["new-findings"]), "{v:#}");
    assert_eq!(gates(&v), words(&["new-findings"]), "{v:#}");
    assert_eq!(v["scan"]["baseline"]["new_findings"], 1, "{v:#}");
    let new = &v["scan"]["baseline"]["diff"]["findings"][0];
    assert_eq!(new["class"], "new", "{v:#}");
    assert_eq!(new["check"], "lab.new", "{v:#}");
    let (exit, text) = w.text(&flow, "lab.new", "main");
    assert_eq!(exit, 3, "{text}");
    assert!(
        line_of(&text, "baseline.reason").ends_with("new-findings"),
        "{text}"
    );
    assert!(text.contains("new-findings: scan "), "{text}");
    // The allowance never passes a new finding.
    let (exit, v) = w.ci(&flow, "lab.new", "main", &["--allow-unevaluated", "1000"]);
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(reason(&v), words(&["new-findings"]), "{v:#}");
}

#[test]
fn the_ordinary_wait_and_the_severity_gate_keep_their_contract() {
    let w = World::new();
    w.checks_now(2);
    let flow = w.import(PAGE);
    // --wait alone: a complete scan exits 0 whatever it found.
    let (exit, v) = w.scan(&flow, "lab.new", &[]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["scan"]["complete"], true, "{v:#}");
    assert!(v["scan"].get("baseline").is_none(), "{v:#}");
    // --fail-on SEVERITY: an open finding at or above it exits 3 with
    // reason `findings`; below it, 0.
    let (exit, v) = w.scan(&flow, "lab.new", &["--fail-on", "medium"]);
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(gates(&v), words(&["findings"]), "{v:#}");
    assert!(v["scan"].get("baseline").is_none(), "{v:#}");
    let (exit, v) = w.scan(&flow, "lab.new", &["--fail-on", "high"]);
    assert_eq!(exit, 0, "{v:#}");
    // An incomplete scan exits 3 with reason `incomplete`.
    let (exit, v) = w.scan(&flow, "lab.slow", &["--max-requests", "20"]);
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(v["scan"]["incomplete"], "budget", "{v:#}");
    assert_eq!(gates(&v), words(&["incomplete"]), "{v:#}");
    // --fail-on without --wait is still refused.
    let (exit, v) = w.json(&["scan", "start", &flow, "--fail-on", "high", "--yes"]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "fail-on-without-wait", "{v:#}");
}

#[test]
fn a_cancelled_or_cut_run_is_incomplete_and_one_that_also_found_something_says_both() {
    let w = World::new();
    let flow = w.import(PAGE);
    w.baseline("slow", &flow, "lab.slow");
    w.baseline("long", &flow, "lab.long");
    w.checks_now(2);

    // Cancellation: `scan stop` while the CI run waits.
    // Past the 7 requests of the baseline's run: inside the check.
    let (exit, v) = w.ci_stopped(&flow, "lab.slow", "slow", |_, s| {
        s["sent"].as_u64() > Some(10)
    });
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(reason(&v), words(&["incomplete"]), "{v:#}");
    assert_eq!(gates(&v), words(&["incomplete"]), "{v:#}");
    assert_eq!(v["scan"]["state"], "stopped", "{v:#}");
    assert_eq!(
        v["scan"]["baseline"]["diff"]["b"]["state"], "stopped",
        "{v:#}"
    );

    // The budget ends it before the plan does.
    let (exit, v) = w.ci(&flow, "lab.slow", "slow", &["--max-requests", "20"]);
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(reason(&v), words(&["incomplete"]), "{v:#}");
    // The allowance does not pass a run that did not complete.
    let (exit, v) = w.ci(
        &flow,
        "lab.slow",
        "slow",
        &["--max-requests", "20", "--allow-unevaluated", "1000"],
    );
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(reason(&v), words(&["incomplete"]), "{v:#}");

    // Partial with a new finding: both causes, in the fixed order. The
    // report counts findings as endpoints finish, so the stop waits for the
    // finding's row.
    let (exit, v) = w.ci_stopped(&flow, "lab.long", "long", |w, _| {
        w.count("SELECT count(*) FROM findings WHERE check_id = 'lab.long'") > 0
    });
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(reason(&v), words(&["new-findings", "incomplete"]), "{v:#}");
    assert_eq!(gates(&v), words(&["new-findings", "incomplete"]), "{v:#}");
}

#[test]
fn a_run_of_another_check_set_is_incomparable() {
    let w = World::new();
    let flow = w.import(PAGE);
    w.baseline("main", &flow, "lab.new");
    let (exit, v) = w.ci(&flow, "lab.new,lab.slow", "main", &[]);
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(reason(&v), words(&["incomparable"]), "{v:#}");
    assert_eq!(gates(&v), words(&["incomparable"]), "{v:#}");
    let differences = &v["scan"]["baseline"]["diff"]["differences"];
    assert_eq!(*differences, serde_json::json!(["check-set"]), "{v:#}");
}

#[test]
fn an_errored_point_is_unevaluated_and_the_allowance_passes_it_at_its_edge() {
    let w = World::new();
    let flow = w.import(TWO);
    w.baseline("main", &flow, "lab.err");
    let (exit, v) = w.ci(&flow, "lab.err", "main", &[]);
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(reason(&v), words(&["incomplete"]), "{v:#}");
    assert_eq!(
        v["scan"]["baseline"]["incomplete"],
        serde_json::json!(["unevaluated-work"]),
        "{v:#}"
    );
    let coverage = &v["scan"]["baseline"]["coverage"];
    assert_eq!(coverage["planned_work"], 2, "{v:#}");
    assert_eq!(coverage["evaluated_work"], 1, "{v:#}");
    assert_eq!(coverage["unfinished_work"], 1, "{v:#}");
    assert_eq!(coverage["unevaluated"], 1, "{v:#}");
    assert_eq!(coverage["allowed"], 0, "{v:#}");
    let (exit, v) = w.ci(&flow, "lab.err", "main", &["--allow-unevaluated", "1"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["scan"]["baseline"]["passed"], true, "{v:#}");
    assert_eq!(v["scan"]["baseline"]["coverage"]["allowed"], 1, "{v:#}");
}

#[test]
fn a_run_narrowed_to_part_of_the_baseline_is_incomplete_whatever_the_allowance() {
    // Review th-3295kn: the baseline scanned both flows and holds findings
    // at both; the CI run selects only one of them.
    let w = World::new();
    let page = w.import(PAGE);
    let two = w.import(TWO);
    w.baseline("main", "host:127.0.0.1", "lab.found");
    let (exit, v) = w.ci("host:127.0.0.1", "lab.found", "main", &[]);
    assert_eq!(exit, 0, "the same selection passes: {v:#}");
    for allowed in ["0", "1000"] {
        let (exit, v) = w.ci(&two, "lab.found", "main", &["--allow-unevaluated", allowed]);
        assert_eq!(exit, 3, "{allowed}: {v:#}");
        assert_eq!(reason(&v), words(&["incomplete"]), "{v:#}");
        let verdict = &v["scan"]["baseline"];
        let want: &[&str] = if allowed == "0" {
            &["baseline-not-retested", "unevaluated-work"]
        } else {
            &["baseline-not-retested"]
        };
        assert_eq!(verdict["incomplete"], serde_json::json!(want), "{v:#}");
        assert_eq!(verdict["not_retested"], 1, "{v:#}");
        assert_eq!(verdict["new_findings"], 0, "{v:#}");
        assert_eq!(verdict["coverage"]["planned_work"], 2, "{v:#}");
        assert_eq!(verdict["coverage"]["evaluated_work"], 2, "{v:#}");
        assert_eq!(verdict["coverage"]["baseline_unplanned_work"], 1, "{v:#}");
        let message = v["advice"]
            .as_array()
            .and_then(|a| a.iter().find(|a| a["type"] == "gate-failed"))
            .and_then(|a| a["message"].as_str())
            .unwrap_or_default()
            .to_owned();
        assert!(
            message.contains("baseline-not-retested: 1 finding(s) of the baseline"),
            "{message}"
        );
    }
    // The other flow alone: the same, the other way round.
    let (exit, v) = w.ci(&page, "lab.found", "main", &["--allow-unevaluated", "1000"]);
    assert_eq!(exit, 3, "{v:#}");
    assert_eq!(v["scan"]["baseline"]["not_retested"], 2, "{v:#}");
}

#[test]
fn a_gated_check_the_scan_decided_not_to_run_has_a_recorded_outcome() {
    // Review th-38zkag: `page` is silent, so the gated check never runs
    // there; the scan records that decision, and the item is evaluated.
    let w = World::new();
    let flow = w.import(PAGE);
    w.baseline("main", &flow, "lab.gated");
    let (exit, v) = w.ci(&flow, "lab.gated", "main", &[]);
    assert_eq!(exit, 0, "{v:#}");
    let coverage = &v["scan"]["baseline"]["coverage"];
    assert_eq!(coverage["planned_work"], 1, "{v:#}");
    assert_eq!(coverage["evaluated_work"], 1, "{v:#}");
    assert_eq!(coverage["decided_work"], 1, "{v:#}");
    assert_eq!(coverage["unevaluated"], 0, "{v:#}");
    let job = v["scan"]["job"].as_u64().expect("job");
    assert_eq!(
        w.count(&format!(
            "SELECT count(*) FROM endpoint_tests WHERE job = {job} \
             AND json_extract(detail, '$.skipped') = 'silent'"
        )),
        1
    );
}

#[test]
fn a_passive_only_run_is_incomparable_with_an_active_baseline() {
    // Review th-vhtyz3: without the active checks the run tests nothing
    // the baseline did.
    let w = World::new();
    let flow = w.import(PAGE);
    w.baseline("main", &flow, "lab.new");
    let (exit, v) = w.json(&[
        "scan",
        "start",
        &flow,
        "--passive",
        "--wait",
        "--yes",
        "--baseline",
        "main",
        "--fail-on",
        "new",
    ]);
    assert_eq!(exit, 3, "{v:#}");
    assert!(reason(&v).contains(&"incomparable".to_owned()), "{v:#}");
    let differences = &v["scan"]["baseline"]["diff"]["differences"];
    for field in ["active", "passive"] {
        assert!(
            differences
                .as_array()
                .is_some_and(|d| d.iter().any(|x| x == field)),
            "{field}: {v:#}"
        );
    }
}

#[test]
fn a_baseline_that_cannot_be_read_and_the_flag_rules_are_usage_errors_that_send_nothing() {
    let w = World::new();
    let flow = w.import(PAGE);
    let before = w.requests();
    let refused = |extra: &[&str], why: &str| {
        let mut args = vec!["scan", "start", &flow, "--checks", "lab.new", "--yes"];
        args.extend(extra);
        let (exit, v) = w.json(&args);
        assert_eq!(exit, 1, "{extra:?}: {v:#}");
        assert_eq!(v["error"]["reason"], why, "{extra:?}: {v:#}");
        v
    };
    let wait = ["--wait", "--fail-on", "new"];
    let v = refused(
        &[&wait[..], &["--baseline", "main"]].concat(),
        "unknown-baseline",
    );
    let fix = v["error"]["fix"].as_str().expect("a fix");
    assert!(fix.starts_with("teapot baselines list"), "{v:#}");
    refused(
        &[&wait[..], &["--baseline", "bad/name"]].concat(),
        "invalid-baseline-name",
    );
    refused(&wait, "fail-on-new-without-baseline");
    refused(
        &["--wait", "--baseline", "main"],
        "baseline-without-fail-on-new",
    );
    refused(
        &["--wait", "--fail-on", "high", "--baseline", "main"],
        "baseline-without-fail-on-new",
    );
    refused(
        &["--wait", "--allow-unevaluated", "1"],
        "baseline-without-fail-on-new",
    );
    refused(
        &["--fail-on", "new", "--baseline", "main"],
        "fail-on-without-wait",
    );
    refused(&["--wait", "--fail-on", "newer"], "bad-severity");
    assert_eq!(w.requests(), before, "nothing was sent");

    // A baseline whose stored content no longer matches its digest.
    w.baseline("main", &flow, "lab.new");
    w.write_sql(&format!(
        "UPDATE run_baselines SET digest = 'sha256:{}' WHERE name = 'main'",
        "0".repeat(64)
    ));
    let before = w.requests();
    refused(
        &[&wait[..], &["--baseline", "main"]].concat(),
        "baseline-digest-mismatch",
    );
    assert_eq!(w.requests(), before, "nothing was sent");
}
