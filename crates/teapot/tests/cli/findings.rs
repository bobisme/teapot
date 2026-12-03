//! CLI tests of `findings list|show|dismiss`, and its `SURFACE`
//! (`crate::m5_surface`). Owner: bn-2abw (M5, notes/m5-layout.md).
//!
//! No check produces a finding yet, so the findings are put in through the
//! store's `record` (what the recorder calls), in a project made in a
//! private temporary directory with private HOME and XDG directories. The
//! binary then runs over it with no engine, and once against a real engine
//! on loopback (dismiss through the store writer). Every wait has a hang
//! guard of at least 30 s; each test stops its engine.
//!
//! The lines the commands print run as printed: `teapot findings show`,
//! `teapot findings list --group ... --ungrouped` and `teapot flows show`
//! are executed from the advice of a real answer.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, Finding, FindingSource, PointRef, Severity,
};
use teapot_core::flow::FlowId;
use teapot_store::annotate::Connection;
use teapot_store::findings::{Report, record};
use teapot_store::project::ProjectDir;
use time::OffsetDateTime;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{project, spec};
use crate::m5_surface::{Case, Surface};
use crate::test_support::LockedWrongEngine;

/// The surface of `findings list|show|dismiss` (`m5_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-2abw",
    commands: &["findings.list", "findings.show", "findings.dismiss"],
    structural_only: &[
        (
            "findings.show",
            "a scratch project holds no finding and no check produces one yet; findings.rs runs it over findings put in through the store",
        ),
        (
            "findings.dismiss",
            "a scratch project holds no finding and no check produces one yet; findings.rs runs it over findings put in through the store",
        ),
    ],
    example_exits: &[
        // An empty scratch project has no finding 4.
        ("teapot findings show 4", 1),
        ("teapot findings show 4 --json", 1),
        ("teapot findings show 4 --values --yes", 1),
        (
            "teapot findings dismiss 4 --reason \"test account, not a real user\"",
            1,
        ),
        (
            "teapot findings dismiss 4 --reason \"accepted risk\" --json",
            1,
        ),
        ("teapot findings dismiss 4 --reason \"test account\"", 1),
    ],
    shows_captured: &["findings.list", "findings.show"],
    no_captured: &[(
        "findings.dismiss",
        "the finding's id, fingerprint and check id, and the reason the caller typed (escaped); no byte a peer sent",
    )],
    escape_tested_in: &[
        (
            "findings.list",
            "findings.rs: a_hostile_title_is_escaped_in_the_list_and_on_the_page",
        ),
        (
            "findings.show",
            "findings.rs: a_hostile_title_is_escaped_in_the_list_and_on_the_page",
        ),
    ],
    real_output,
    printed_as_is: &[
        ("teapot findings list", 0),
        ("teapot findings list --help", 0),
        ("teapot projects verify", 0),
        ("teapot proxy stop", 0),
    ],
    printed_templates: &[
        ("teapot findings show {}", "teapot/tests/cli/findings.rs"),
        (
            "teapot findings list --group {} --ungrouped",
            "teapot/tests/cli/findings.rs",
        ),
        ("teapot flows show {}", "teapot/tests/cli/findings.rs"),
        ("teapot proxy capture resume", "teapot/tests/cli/proxy.rs"),
    ],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    case(&["findings", "list"], &[0]);
    case(
        &["findings", "list", "--fail-on", "high", "--ungrouped"],
        &[0],
    );
    case(&["findings", "show", "1"], &[1]);
    case(
        &["findings", "dismiss", "1", "--reason", "not a problem"],
        &[1],
    );
}

// ---- The world ----------------------------------------------------------------

const SHOP: &str = "s1-0123456789abcdef0123456789abcdef";
const SHOP_OTHER: &str = "s1-1123456789abcdef0123456789abcdef";
const API: &str = "s1-2123456789abcdef0123456789abcdef";
const API_LOGIN: &str = "s1-3123456789abcdef0123456789abcdef";
const BANNER: &str = "s1-4123456789abcdef0123456789abcdef";
const COOKIE_MARK: &str = "MARK-cookie-7c1e9a";
const AUTH_MARK: &str = "MARK-bearer-4d2b8f";

fn at(minute: i64) -> OffsetDateTime {
    time::macros::datetime!(2026-11-22 10:00:00 UTC) + time::Duration::minutes(minute)
}

pub struct World {
    _tmp: tempfile::TempDir,
    pub root: PathBuf,
}

impl World {
    /// A project with flows 1 and 2.
    pub fn new() -> Self {
        let (tmp, root) = project(vec![spec("/search?q=a"), spec("/other?q=b")]);
        fs::create_dir_all(tmp.path().join("run")).expect("run dir");
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        Self { _tmp: tmp, root }
    }

    fn command(&self, args: &[&str]) -> Command {
        let base = self.root.parent().expect("parent");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(&self.root)
            .env("HOME", base)
            .env("XDG_RUNTIME_DIR", base.join("run"))
            .env("XDG_DATA_HOME", base.join("data"))
            .env("XDG_STATE_HOME", base.join("state"))
            .env("XDG_CONFIG_HOME", base.join("config"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env("NO_COLOR", "1")
            .env("TERM", "xterm")
            .current_dir(base)
            .stdin(Stdio::null());
        cmd
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// Runs with `--json`: the exit code and the envelope (on stdout, or
    /// stderr for an error).
    pub fn json(&self, args: &[&str]) -> (i32, Value) {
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

    /// Runs `f` on a write connection with no engine running.
    pub fn seed<R>(&self, f: impl FnOnce(&mut Connection) -> R) -> R {
        let dir = ProjectDir::new(&self.root);
        let acquired = dir.acquire("test").expect("acquire");
        let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        f(&mut conn)
    }

    pub fn start(&self) {
        let (exit, v) = self.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(exit, 0, "{v:#}");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

/// What a test puts in.
struct Spec {
    check: &'static str,
    severity: Severity,
    shape: &'static str,
    host: &'static str,
    path: &'static str,
    point: Option<&'static str>,
    group: Option<&'static str>,
    evidence: Vec<(u64, EvidenceRole, Value)>,
}

fn finding(s: &Spec) -> Finding {
    Finding {
        check_id: s.check.to_owned(),
        severity: s.severity,
        confidence: Confidence::Firm,
        source: FindingSource::Active,
        endpoint: Endpoint {
            shape_key: s.shape.to_owned(),
            scheme: "https".to_owned(),
            host: s.host.to_owned(),
            port: 443,
            method: "GET".to_owned(),
            template: s.path.to_owned(),
        },
        point: s.point.map(|p| PointRef {
            id: format!("p1-{p}"),
            point: json!({"location": "query", "name": p, "class": "reflected"}),
        }),
        title: format!("{} on {}", s.check, s.path),
        description: "The parameter is reflected without escaping.".to_owned(),
        remediation: "Escape output for its context.".to_owned(),
        detail: json!({"authorization": format!("Bearer {AUTH_MARK}"), "context": "html"}),
        group_key: s.group.map(str::to_owned),
        session: None,
        evidence: s
            .evidence
            .iter()
            .map(|(flow, role, note)| Evidence {
                flow: Some(FlowId(*flow)),
                role: *role,
                note: note.clone(),
            })
            .collect(),
    }
}

fn put(conn: &mut Connection, f: &Finding, job: Option<u64>, minute: i64) -> i64 {
    record(
        conn,
        &Report {
            finding: f,
            job,
            at: at(minute),
        },
        &[],
    )
    .expect("record")
    .id
}

const fn basic(
    check: &'static str,
    severity: Severity,
    shape: &'static str,
    host: &'static str,
) -> Spec {
    Spec {
        check,
        severity,
        shape,
        host,
        path: "/x",
        point: None,
        group: None,
        evidence: Vec::new(),
    }
}

/// Five findings: ids 1 and 2 are one group (the same check and point on two
/// endpoints), 3 is a passive low, 4 an info, 5 a critical.
pub fn seed_five(w: &World) {
    w.seed(|conn| {
        conn.execute_batch(
            "INSERT INTO jobs (id, kind, state, instance, started_at) VALUES \
             (1, 'scan', 'completed', 'i-1', 1), (2, 'scan', 'completed', 'i-1', 2);",
        )
        .expect("jobs");
        let ev = |flow, role| {
            (
                flow,
                role,
                json!({"cookie": format!("sid={COOKIE_MARK}"), "excerpt": "<b>x</b>"}),
            )
        };
        let xss_a = Spec {
            path: "/search",
            point: Some("q"),
            group: Some("xss.reflected#q"),
            evidence: vec![ev(1, EvidenceRole::Evidence), ev(2, EvidenceRole::Baseline)],
            ..basic("xss.reflected", Severity::High, SHOP, "shop.example")
        };
        let xss_b = Spec {
            path: "/other",
            point: Some("q"),
            group: Some("xss.reflected#q"),
            evidence: vec![ev(2, EvidenceRole::Evidence)],
            ..basic(
                "xss.reflected",
                Severity::Medium,
                SHOP_OTHER,
                "shop.example",
            )
        };
        let csp = Spec {
            path: "/",
            group: Some("headers.csp"),
            ..basic("headers.csp", Severity::Low, API, "api.example")
        };
        let banner = Spec {
            path: "/banner",
            ..basic("info.banner", Severity::Info, BANNER, "shop.example")
        };
        let sqli = Spec {
            path: "/login",
            point: Some("user"),
            group: Some("sqli.error#user"),
            ..basic("sqli.error", Severity::Critical, API_LOGIN, "api.example")
        };
        assert_eq!(put(conn, &finding(&xss_a), Some(1), 1), 1);
        assert_eq!(put(conn, &finding(&xss_b), Some(1), 2), 2);
        assert_eq!(put(conn, &finding(&csp), Some(2), 3), 3);
        assert_eq!(put(conn, &finding(&banner), Some(2), 4), 4);
        assert_eq!(put(conn, &finding(&sqli), Some(2), 5), 5);
    });
}

pub fn advice<'a>(v: &'a Value, kind: &str) -> Vec<&'a Value> {
    v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == kind)
        .collect()
}

/// The command of the first advice of `kind`, without the `--project` the
/// CLI adds.
pub fn command_of(v: &Value, kind: &str) -> Option<String> {
    advice(v, kind).first().and_then(|a| {
        let line = a["command"].as_str().or_else(|| a["message"].as_str())?;
        Some(line.split(" --project ").next().unwrap_or(line).to_owned())
    })
}

/// Runs a printed command line as printed.
pub fn run_printed(w: &World, line: &str) -> (i32, Value) {
    let words = teapot_api::commands::guide::split_command_line(line);
    assert_eq!(words[0], "teapot", "{line}");
    let args: Vec<&str> = words[1..].iter().map(String::as_str).collect();
    w.json(&args)
}

/// The open counts by severity somewhere in a `proxy status` answer.
fn counts_in(v: &Value) -> Option<&Value> {
    match v {
        Value::Object(map) => map
            .get("findings")
            .filter(|f| f.get("critical").is_some())
            .or_else(|| map.values().find_map(counts_in)),
        Value::Array(items) => items.iter().find_map(counts_in),
        _ => None,
    }
}

fn rows(v: &Value) -> &Vec<Value> {
    v["findings"]["rows"].as_array().expect("rows")
}

pub fn ids(v: &Value) -> Vec<i64> {
    rows(v).iter().filter_map(|r| r["id"].as_i64()).collect()
}

// ---- list ---------------------------------------------------------------------

#[test]
fn list_groups_duplicates_and_counts_by_severity() {
    let w = World::new();
    seed_five(&w);
    let (exit, v) = w.json(&["findings", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    let f = &v["findings"];
    assert_eq!(f["grouped"], true);
    assert_eq!(
        (f["total"].as_u64(), f["groups"].as_u64()),
        (Some(5), Some(4))
    );
    assert_eq!(
        f["counts"],
        json!({"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1})
    );
    // One row per group, by the group's first finding; the worst severity.
    assert_eq!(ids(&v), [1, 3, 4, 5]);
    let first = &rows(&v)[0];
    assert_eq!(first["findings"], 2);
    assert_eq!(first["endpoints"], 2);
    assert_eq!(first["ids"], json!([1, 2]));
    assert_eq!(first["severity"], "high");
    assert_eq!(first["point"], "q");
    assert_eq!(first["group"], "xss.reflected#q");
    assert_eq!(f["more"], false);

    // Ungrouped: every finding.
    let (_, v) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(v["findings"]["grouped"], false);
    assert_eq!(v["findings"]["groups"], Value::Null);
    assert_eq!(ids(&v), [1, 2, 3, 4, 5]);

    // The group's own Next, run as printed, lists its members.
    let (_, v) = w.json(&["findings", "list"]);
    let line = command_of(&v, "group").expect("a group line");
    assert_eq!(
        line,
        "teapot findings list --group 'xss.reflected#q' --ungrouped"
    );
    let (exit, members) = run_printed(&w, &line);
    assert_eq!((exit, ids(&members)), (0, vec![1, 2]));
}

#[test]
fn list_reports_successful_show_and_export_actions() {
    let w = World::new();
    seed_five(&w);

    let (_, before) = w.json(&["findings", "list"]);
    assert_eq!(
        before["findings"]["activity"],
        json!({"shown": false, "exported": false})
    );

    let (exit, shown) = w.json(&["findings", "show", "1"]);
    assert_eq!(exit, 0, "{shown:#}");
    let (_, after_show) = w.json(&["findings", "list"]);
    assert_eq!(
        after_show["findings"]["activity"],
        json!({"shown": true, "exported": false})
    );

    let (exit, exported) = w.json(&["findings", "export"]);
    assert_eq!(exit, 0, "{exported:#}");
    let (_, after_export) = w.json(&["findings", "list"]);
    assert_eq!(
        after_export["findings"]["activity"],
        json!({"shown": true, "exported": true})
    );
}

#[test]
fn list_filters_map_to_the_store_query() {
    let w = World::new();
    seed_five(&w);
    let list = |args: &[&str]| {
        let mut all = vec!["findings", "list", "--ungrouped"];
        all.extend_from_slice(args);
        let (exit, v) = w.json(&all);
        assert_eq!(exit, 0, "{args:?}: {v:#}");
        v
    };
    assert_eq!(ids(&list(&["--severity", "high"])), [1]);
    assert_eq!(ids(&list(&["--severity", "high,critical"])), [1, 5]);
    assert_eq!(
        ids(&list(&["--severity", "low", "--severity", "info"])),
        [3, 4]
    );
    assert_eq!(ids(&list(&["--min-severity", "medium"])), [1, 2, 5]);
    assert_eq!(ids(&list(&["--check", "xss.reflected"])), [1, 2]);
    assert_eq!(ids(&list(&["--check", "headers.csp,info.banner"])), [3, 4]);
    assert_eq!(ids(&list(&["--host", "API.example"])), [3, 5]);
    assert_eq!(ids(&list(&["--job", "2"])), [3, 4, 5]);
    assert_eq!(ids(&list(&["--job", "1"])), [1, 2]);
    assert_eq!(ids(&list(&["--group", "headers.csp"])), [3]);
    assert_eq!(ids(&list(&["--state", "dismissed"])), Vec::<i64>::new());
    assert_eq!(ids(&list(&["--state", "all"])), [1, 2, 3, 4, 5]);
    // Counts follow the filters, not the page.
    let v = list(&["--host", "shop.example", "-n", "1"]);
    assert_eq!(v["findings"]["total"], 3);
    assert_eq!(
        v["findings"]["counts"],
        json!({"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 1})
    );
}

#[test]
fn a_bad_filter_value_names_the_allowed_values_and_the_nearest() {
    let w = World::new();
    let cases: [(&[&str], &str, &str); 5] = [
        (
            &["--severity", "hgih"],
            "bad-severity",
            "did you mean `high`?",
        ),
        (
            &["--min-severity", "mediu"],
            "bad-min-severity",
            "did you mean `medium`?",
        ),
        (
            &["--fail-on", "crit"],
            "bad-fail-on",
            "did you mean `critical`?",
        ),
        (&["--state", "opne"], "bad-state", "did you mean `open`?"),
        (
            &["--severity", "nonsense-word"],
            "bad-severity",
            "allowed: info, low, medium, high, critical",
        ),
    ];
    for (args, reason, text) in cases {
        let mut all = vec!["findings", "list"];
        all.extend_from_slice(args);
        let (exit, v) = w.json(&all);
        assert_eq!(exit, 1, "{args:?}: {v:#}");
        assert_eq!(v["error"]["reason"], *reason, "{v:#}");
        let message = v["error"]["message"].as_str().expect("message");
        assert!(message.contains(text), "{args:?}: {message}");
        assert!(message.contains("allowed: "), "{message}");
    }
    let (exit, v) = w.json(&["findings", "list", "--limit", "0"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &Value::from("bad-limit")),
        "{v:#}"
    );
}

#[test]
fn pages_follow_the_cursor_and_the_next_line_runs_as_printed() {
    let w = World::new();
    seed_five(&w);
    // Grouped pages never split a group.
    let (_, mut v) = w.json(&["findings", "list", "-n", "1"]);
    let mut seen = ids(&v);
    assert_eq!(seen, [1]);
    let mut pages = 1;
    while v["findings"]["more"] == true {
        let line = command_of(&v, "next-page").expect("a cursor");
        assert!(line.starts_with("teapot findings list"), "{line}");
        let (exit, next) = run_printed(&w, &line);
        assert_eq!(exit, 0, "{next:#}");
        seen.extend(ids(&next));
        v = next;
        pages += 1;
        assert!(pages < 10, "the cursor does not end");
    }
    assert_eq!(seen, [1, 3, 4, 5]);
    assert_eq!(pages, 4);

    // Ungrouped, two at a time, with a filter that must survive the cursor.
    let (_, v) = w.json(&[
        "findings",
        "list",
        "--ungrouped",
        "-n",
        "2",
        "--check",
        "xss.reflected,headers.csp",
    ]);
    assert_eq!(ids(&v), [1, 2]);
    let line = command_of(&v, "next-page").expect("a cursor");
    assert!(
        line.contains("--check xss.reflected,headers.csp") && line.contains("--after 2"),
        "{line}"
    );
    let (_, next) = run_printed(&w, &line);
    assert_eq!(ids(&next), [3]);
    assert_eq!(next["findings"]["more"], false);
    assert!(command_of(&next, "next-page").is_none());

    // The first row's Next is `findings show`, and it runs.
    let (_, v) = w.json(&["findings", "list"]);
    let line = command_of(&v, "next").expect("a next line");
    assert_eq!(line, "teapot findings show 1");
    let (exit, shown) = run_printed(&w, &line);
    assert_eq!((exit, shown["finding"]["id"].as_i64()), (0, Some(1)));
}

#[test]
fn text_has_a_header_row_and_the_next_line() {
    let w = World::new();
    seed_five(&w);
    let out = w.run(&["findings", "list", "--format", "text"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    let header = text
        .lines()
        .find(|l| l.starts_with("id "))
        .unwrap_or_else(|| panic!("no header row in:\n{text}"));
    for column in ["severity", "check", "path", "state"] {
        assert!(header.contains(column), "{header}");
    }
    assert!(text.contains("xss.reflected"), "{text}");
    assert!(text.contains("Next: teapot findings show 1"), "{text}");
    // The counts by severity are printed.
    assert!(text.contains("counts"), "{text}");
}

#[test]
fn fail_on_exits_3_with_reason_findings_only_for_an_open_finding_at_or_above() {
    let w = World::new();
    // No finding at all: 0.
    let (exit, v) = w.json(&["findings", "list", "--fail-on", "high"]);
    assert_eq!(exit, 0, "{v:#}");
    seed_five(&w);

    let (exit, v) = w.json(&["findings", "list", "--fail-on", "high"]);
    assert_eq!(exit, 3, "{v:#}");
    let gate = advice(&v, "gate-failed");
    assert_eq!(gate.len(), 1, "{v:#}");
    assert!(
        gate[0]["message"]
            .as_str()
            .is_some_and(|m| m.starts_with("findings: 2 open finding(s) of severity high or worse")),
        "{v:#}"
    );
    // The result is still printed.
    assert_eq!(v["findings"]["failing"], 2);
    assert_eq!(ids(&v), [1, 3, 4, 5]);

    let (exit, v) = w.json(&["findings", "list", "--fail-on", "critical"]);
    assert_eq!(
        (exit, &v["findings"]["failing"]),
        (3, &Value::from(1)),
        "{v:#}"
    );
    // Filters narrow the gate: no high among the lows.
    let (exit, _) = w.json(&["findings", "list", "--severity", "low", "--fail-on", "high"]);
    assert_eq!(exit, 0);
    let (exit, _) = w.json(&[
        "findings",
        "list",
        "--host",
        "shop.example",
        "--fail-on",
        "critical",
    ]);
    assert_eq!(exit, 0);

    // A dismissed critical no longer fails the run.
    let (exit, _) = w.json(&["findings", "dismiss", "5", "--reason", "accepted"]);
    assert_eq!(exit, 0);
    let (exit, v) = w.json(&["findings", "list", "--fail-on", "critical"]);
    assert_eq!(
        (exit, &v["findings"]["failing"]),
        (0, &Value::from(0)),
        "{v:#}"
    );
    // Even when the listing includes dismissed findings.
    let (exit, _) = w.json(&[
        "findings",
        "list",
        "--state",
        "all",
        "--fail-on",
        "critical",
    ]);
    assert_eq!(exit, 0);
    let (exit, _) = w.json(&["findings", "list", "--state", "all", "--fail-on", "high"]);
    assert_eq!(exit, 3);
}

// ---- show ---------------------------------------------------------------------

#[test]
fn race_findings_show_the_original_job_and_recorded_outcomes() {
    let w = World::new();
    let mut race = finding(&basic(
        "race.condition",
        Severity::High,
        SHOP,
        "shop.example",
    ));
    race.source = FindingSource::Builtin;
    race.evidence.push(Evidence {
        flow: Some(FlowId(1)),
        role: EvidenceRole::Evidence,
        note: json!({}),
    });
    let groups = json!([
        {"state": "answered", "status": 200, "length": 31, "success": true, "count": 2},
        {"state": "answered", "status": 409, "length": 12, "success": false, "count": 1}
    ]);
    race.detail = json!({
        "released": 3, "successes": 2, "release_spread_ns": 168_574,
        "groups": groups, "protocol": "http1-last-byte",
    });
    w.seed(|conn| {
        conn.execute_batch(
            "INSERT INTO jobs (id, kind, state, instance, started_at, result) VALUES
             (17, 'race', 'completed', 'test', 1, '{\"finding\":{\"id\":1,\"new\":true}}'),
             (18, 'race', 'completed', 'test', 2, '{\"finding\":{\"id\":1,\"new\":false}}');",
        )
        .expect("jobs");
        assert_eq!(put(conn, &race, Some(17), 1), 1);
        let mut later = race.clone();
        later.detail["release_spread_ns"] = json!(900_000);
        assert_eq!(put(conn, &later, Some(18), 2), 1);
    });
    let (exit, shown) = w.json(&["findings", "show", "1"]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(shown["finding"]["jobs"], json!([17, 18]));
    assert_eq!(
        shown["finding"]["race_evidence"],
        json!({
            "job": 17, "released": 3, "successes": 2, "release_spread_ns": 168_574, "groups": groups,
        })
    );
    let text = shown["finding"]["text"].as_str().expect("page");
    for expected in [
        "Recorded race evidence (first observation)",
        "168574 ns",
        "2 x answered, HTTP 200, 31 bytes, counted as success",
        "1 x answered, HTTP 409, 12 bytes",
        "protocol=http1-last-byte",
    ] {
        assert!(text.contains(expected), "{text}");
    }

    let (exit, sample) = w.json(&["findings", "repro", "1"]);
    assert_eq!(exit, 0, "{sample:#}");
    assert_eq!(
        command_of(&sample, "recorded-race-evidence").as_deref(),
        Some("teapot findings show 1")
    );

    // Losing the original job can cause the next observation to be assigned
    // as the first job, while the first observation's details are retained.
    w.seed(|conn| {
        conn.execute("DELETE FROM jobs WHERE id = 17", [])
            .expect("remove fixture job");
        assert_eq!(put(conn, &race, Some(18), 3), 1);
    });
    let (exit, shown) = w.json(&["findings", "show", "1"]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(shown["finding"]["race_evidence"]["job"], Value::Null);
    assert_eq!(
        shown["finding"]["race_evidence"]["release_spread_ns"],
        168_574
    );
}

#[test]
fn show_prints_the_finding_with_its_evidence_flows_as_ids() {
    let w = World::new();
    seed_five(&w);
    let (exit, v) = w.json(&["findings", "show", "1"]);
    assert_eq!(exit, 0, "{v:#}");
    let f = &v["finding"];
    assert_eq!(f["id"], 1);
    assert_eq!(f["check"], "xss.reflected");
    assert_eq!(
        (&f["severity"], &f["confidence"], &f["state"]),
        (&json!("high"), &json!("firm"), &json!("open"))
    );
    assert_eq!(f["endpoint"]["host"], "shop.example");
    assert_eq!(f["endpoint"]["path"], "/search");
    assert_eq!(f["endpoint"]["shape"], SHOP);
    // The point's id and name, never a value.
    assert_eq!(f["point"]["id"], "p1-q");
    assert_eq!(f["point"]["name"], "q");
    assert_eq!(f["seen"], 1);
    assert_eq!(f["jobs"], json!([1]));
    assert_eq!(
        f["description"],
        "The parameter is reflected without escaping."
    );
    assert_eq!(f["remediation"], "Escape output for its context.");
    assert_eq!(f["reproduction"]["state"], "none");
    let evidence = f["evidence"].as_array().expect("evidence");
    let roles: Vec<(&Value, &Value)> = evidence.iter().map(|e| (&e["flow"], &e["role"])).collect();
    assert_eq!(
        roles,
        [
            (&json!(1), &json!("evidence")),
            (&json!(2), &json!("baseline"))
        ]
    );

    // By fingerprint: the same finding.
    let fingerprint = f["fingerprint"].as_str().expect("fingerprint").to_owned();
    assert!(fingerprint.starts_with("f1-"), "{fingerprint}");
    let (exit, by) = w.json(&["findings", "show", &fingerprint]);
    assert_eq!((exit, by["finding"]["id"].as_i64()), (0, Some(1)), "{by:#}");

    // The Next line names the evidence flow and runs as printed.
    let line = command_of(&v, "next").expect("a next line");
    assert_eq!(line, "teapot flows show 1");
    let (exit, flow) = run_printed(&w, &line);
    assert_eq!(
        (exit, flow["flow"]["id"].as_i64()),
        (0, Some(1)),
        "{flow:#}"
    );

    // Errors.
    let (exit, v) = w.json(&["findings", "show", "99"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("no-such-finding")),
        "{v:#}"
    );
    assert!(
        v["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot findings list")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["findings", "show", "not-a-finding"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("bad-finding")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["findings", "show", "f1-00000000000000000000000000000000"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("no-such-finding")),
        "{v:#}"
    );
}

#[test]
fn the_text_page_fits_80_columns_and_prints_plain_ascii() {
    let w = World::new();
    seed_five(&w);
    let out = w.run(&["findings", "show", "1", "--format", "text"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let page = stdout(&out);
    for line in page.lines() {
        assert!(
            line.chars().count() <= 80,
            "{} columns: {line}",
            line.chars().count()
        );
        assert!(line.chars().all(|c| (' '..='~').contains(&c)), "{line:?}");
    }
    for want in [
        "Finding 1",
        "high (firm)",
        "xss.reflected",
        "GET https://shop.example:443/search",
        "q (query)",
        "p1-q",
        "Description",
        "Remediation",
        "Evidence",
        "flow 1  evidence",
        "flow 2  baseline",
    ] {
        assert!(page.contains(want), "{want}\n{page}");
    }
    // The advice is not part of the page: it goes to stderr.
    assert!(
        stderr(&out).contains("Next: teapot flows show 1"),
        "{}",
        stderr(&out)
    );
    assert!(!page.contains("Next:"), "{page}");
}

#[test]
fn show_masks_a_cookie_value_in_the_evidence_unless_values() {
    let w = World::new();
    seed_five(&w);
    // Text and JSON never hold the stored credential values.
    let (_, v) = w.json(&["findings", "show", "1"]);
    let all = v.to_string();
    assert!(
        !all.contains(COOKIE_MARK) && !all.contains(AUTH_MARK),
        "{all}"
    );
    assert_eq!(v["finding"]["evidence"][0]["note"]["cookie"], "[REDACTED]");
    assert_eq!(v["finding"]["evidence"][0]["note"]["excerpt"], "<b>x</b>");
    assert_eq!(v["finding"]["detail"]["authorization"], "[REDACTED]");
    assert_eq!(v["finding"]["detail"]["context"], "html");
    assert_eq!(v["finding"]["values_shown"], false);
    let text = w.run(&["findings", "show", "1", "--format", "text"]);
    assert!(!stdout(&text).contains(COOKIE_MARK) && !stderr(&text).contains(COOKIE_MARK));
    assert!(!stdout(&text).contains(AUTH_MARK));
    let list = w.run(&["findings", "list", "--format", "text"]);
    assert!(!stdout(&list).contains(COOKIE_MARK));

    // `--values` is level 2: off a terminal it needs `--yes`.
    let (exit, v) = w.json(&["findings", "show", "1", "--values"]);
    assert_eq!(exit, 1, "{v:#}");
    assert!(!v.to_string().contains(COOKIE_MARK), "{v:#}");
    let (exit, v) = w.json(&["findings", "show", "1", "--values", "--yes"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["finding"]["values_shown"], true);
    assert_eq!(
        v["finding"]["evidence"][0]["note"]["cookie"],
        format!("sid={COOKIE_MARK}")
    );
    assert_eq!(
        v["finding"]["detail"]["authorization"],
        format!("Bearer {AUTH_MARK}")
    );
    assert_eq!(advice(&v, "sensitive-output").len(), 1, "{v:#}");
}

#[test]
fn a_hostile_title_is_escaped_in_the_list_and_on_the_page() {
    let w = World::new();
    w.seed(|conn| {
        let mut f = finding(&Spec {
            path: "/\u{1b}[2Jpath",
            ..basic("evil.check", Severity::Low, BANNER, "evil\u{202e}.example")
        });
        f.title = "\u{1b}]0;pwned\u{7}red\u{202e}live\u{0}\r".to_owned();
        f.description = "line one\nline two \u{1b}[31m done\u{9b}".to_owned();
        f.remediation = "fix\u{7f}".to_owned();
        put(conn, &f, None, 1);
    });
    let inert = |text: &str| {
        for (i, c) in text.char_indices() {
            assert!(
                !(c.is_control() && c != '\n') && c != '\u{202e}',
                "{c:?} at {i} in {text:?}"
            );
        }
    };
    for args in [
        &["findings", "list", "--format", "text"][..],
        &["findings", "list", "--format", "pretty"],
        &["findings", "show", "1", "--format", "text"],
        &["findings", "show", "1", "--format", "pretty"],
    ] {
        let out = w.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        inert(&stdout(&out));
        inert(&stderr(&out));
    }
    let page = stdout(&w.run(&["findings", "show", "1", "--format", "text"]));
    assert!(page.contains("\\u{1b}"), "{page}");
    for line in page.lines() {
        assert!(line.chars().count() <= 80, "{line}");
    }
    let list = stdout(&w.run(&["findings", "list", "--format", "text", "--fields", "title"]));
    assert!(
        list.contains("\\x1b") || list.contains("\\u{202e}"),
        "{list}"
    );
    // JSON keeps the bytes, escaped as JSON.
    let (_, v) = w.json(&["findings", "list"]);
    assert!(
        rows(&v)[0]["title"]
            .as_str()
            .is_some_and(|t| t.contains('\u{1b}'))
    );
}

// ---- dismiss ------------------------------------------------------------------

#[test]
fn dismiss_writes_is_idempotent_and_a_refound_finding_stays_dismissed() {
    let w = World::new();
    seed_five(&w);
    let (exit, v) = w.json(&["findings", "dismiss", "3", "--reason", "test account"]);
    assert_eq!(exit, 0, "{v:#}");
    let d = &v["finding"];
    assert_eq!(
        (&d["id"], &d["state"], &d["changed"]),
        (&json!(3), &json!("dismissed"), &json!(true))
    );
    assert_eq!(
        (&d["reason"], &d["result"]),
        (&json!("test account"), &json!("dismissed"))
    );
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot findings list")
    );

    // Gone from the default list, there with --state dismissed.
    let (_, v) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(ids(&v), [1, 2, 4, 5]);
    assert_eq!(v["findings"]["counts"]["low"], 0);
    let (_, v) = w.json(&["findings", "list", "--state", "dismissed"]);
    assert_eq!(ids(&v), [3]);
    let (_, v) = w.json(&["findings", "show", "3"]);
    assert_eq!(v["finding"]["state"], "dismissed");
    assert_eq!(v["finding"]["dismissed_reason"], "test account");
    assert!(v["finding"]["dismissed_at"].is_string());

    // Again: an honest answer, the first reason kept, nothing changed.
    let (exit, v) = w.json(&["findings", "dismiss", "3", "--reason", "another reason"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["finding"]["changed"], false);
    assert_eq!(v["finding"]["result"], "already dismissed");
    assert_eq!(v["finding"]["reason"], "test account");
    assert_eq!(advice(&v, "already-dismissed").len(), 1, "{v:#}");
    let text = w.run(&[
        "findings", "dismiss", "3", "--reason", "x", "--format", "text",
    ]);
    assert_eq!(code(&text), 0);
    assert!(
        stdout(&text).contains("already dismissed"),
        "{}",
        stdout(&text)
    );

    // A re-scan finds it again: it stays dismissed and the count grows.
    w.seed(|conn| {
        let csp = Spec {
            path: "/",
            group: Some("headers.csp"),
            ..basic("headers.csp", Severity::Low, API, "api.example")
        };
        assert_eq!(put(conn, &finding(&csp), Some(2), 10), 3);
    });
    let (_, v) = w.json(&["findings", "show", "3"]);
    assert_eq!(v["finding"]["state"], "dismissed", "{v:#}");
    assert_eq!(v["finding"]["seen"], 2);
    let (_, v) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(ids(&v), [1, 2, 4, 5]);

    // By fingerprint, too.
    let (_, shown) = w.json(&["findings", "show", "4"]);
    let fingerprint = shown["finding"]["fingerprint"]
        .as_str()
        .expect("fp")
        .to_owned();
    let (exit, v) = w.json(&[
        "findings",
        "dismiss",
        &fingerprint,
        "--reason",
        "by fingerprint",
    ]);
    assert_eq!((exit, v["finding"]["id"].as_i64()), (0, Some(4)), "{v:#}");

    // Errors: no reason, an empty reason, no such finding, a bad target.
    let (exit, v) = w.json(&["findings", "dismiss", "1"]);
    assert_eq!(exit, 1, "{v:#}");
    let (exit, v) = w.json(&["findings", "dismiss", "1", "--reason", "  "]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("no-reason")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["findings", "dismiss", "99", "--reason", "x"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("no-such-finding")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["findings", "dismiss", "x1", "--reason", "x"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("bad-finding")),
        "{v:#}"
    );
    let (_, v) = w.json(&["findings", "show", "1"]);
    assert_eq!(v["finding"]["state"], "open");
}

#[test]
fn a_held_project_lock_stops_the_write_and_changes_nothing() {
    let w = World::new();
    seed_five(&w);
    // A mismatched engine answers while the real project lock stays held:
    // the CLI does not take a second path to the database.
    let held = LockedWrongEngine::start(
        &w.root,
        &w.root.parent().expect("project parent").join("run"),
    );
    let (exit, v) = w.json(&["findings", "dismiss", "1", "--reason", "x"]);
    assert_eq!(exit, 2, "{v:#}");
    assert_eq!(v["error"]["reason"], "wrong-engine", "{v:#}");
    drop(held);
    let (_, v) = w.json(&["findings", "show", "1"]);
    assert_eq!(v["finding"]["state"], "open");
}

#[test]
fn with_an_engine_dismiss_goes_through_the_store_writer() {
    let w = World::new();
    seed_five(&w);
    w.start();
    let (exit, v) = w.json(&["findings", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(ids(&v), [1, 3, 4, 5]);
    // The header count (the engine's open counts by severity) before.
    let critical = |w: &World| {
        let (exit, status) = w.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{status:#}");
        counts_in(&status).expect("open counts in proxy status")["critical"].clone()
    };
    assert_eq!(critical(&w), json!(1));
    let (exit, v) = w.json(&["findings", "dismiss", "5", "--reason", "from the engine"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["finding"]["changed"], true);
    // ... and after: it follows the dismissal.
    assert_eq!(critical(&w), json!(0));
    let (exit, v) = w.json(&["findings", "dismiss", "5", "--reason", "again"]);
    assert_eq!(
        (exit, &v["finding"]["result"]),
        (0, &json!("already dismissed")),
        "{v:#}"
    );
    let (_, v) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(ids(&v), [1, 2, 3, 4]);
    let (_, v) = w.json(&["findings", "show", "5"]);
    assert_eq!(v["finding"]["dismissed_reason"], "from the engine");
    let (exit, v) = w.json(&["findings", "list", "--fail-on", "critical"]);
    assert_eq!(exit, 0, "{v:#}");
}
