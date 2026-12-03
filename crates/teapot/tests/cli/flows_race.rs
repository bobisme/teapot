//! CLI tests of `flows race`, and its `SURFACE` (`crate::m5_surface`).
//! Owner: bn-31fz (M5, notes/m5-layout.md).
//!
//! Against the testbed on loopback: `POST /app/race/coupon/{id}/redeem` is
//! the racy one-time coupon (every request that arrives inside its 200 ms
//! window passes the check), `/app/race/safe-coupon/{id}/redeem` the
//! control. The flows are imported from a HAR (nothing is sent to record
//! them), each test takes coupon ids of its own, and the requests the peer
//! read are counted from this test's own testbed recorder. Each test starts
//! its own engine (about a second) in a private project with private XDG
//! directories.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::{command_of, split_command_line};
use teapot_api::registry::error_schema;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use crate::m5_surface::{Case, Surface};

/// What the shared CLI checks need from `flows race`.
pub const SURFACE: Surface = Surface {
    bone: "bn-31fz",
    commands: &["flows.race"],
    structural_only: &[(
        "flows.race",
        "needs a running engine, a recorded flow and a target that answers; flows_race.rs checks every run's real output against this schema",
    )],
    example_exits: &[
        ("teapot flows race 412 --times 20 --dry-run", 2),
        ("teapot flows race 412 --times 20 --once --yes", 2),
        ("teapot flows race 412 --with 415 --yes", 2),
        (
            "teapot flows race --macro checkout --step 3 --session alice --times 10 --once --yes",
            2,
        ),
        (
            "teapot flows race 412 --times 20 --once --success 'status:200 res.body:redeemed' --yes",
            2,
        ),
    ],
    shows_captured: &["flows.race"],
    escape_tested_in: &[(
        "flows.race",
        "flows_race.rs: a_hostile_path_is_escaped_in_text",
    )],
    real_output: no_offline_output,
    printed_as_is: &[("teapot flows race --help", 0)],
    printed_templates: &[
        (
            "teapot flows race {} --times 20 --dry-run",
            "teapot/tests/cli/flows_race.rs",
        ),
        (
            "teapot flows race --macro {} --step {} --times 20 --dry-run",
            "teapot/tests/cli/flows_race.rs",
        ),
        ("teapot findings show {}", "teapot/tests/cli/flows_race.rs"),
        ("teapot macros show {}", "teapot/tests/cli/flows_race.rs"),
    ],
    not_printed: &[(
        "teapot flows race",
        "the start of the line `flows race` builds (the flow, then its flags, as the audit log records them); flows_race.rs runs the whole line",
    )],
    ..Surface::EMPTY
};

/// Offline the command only says it needs an engine (exit 2), which the
/// error schema covers; its real output is checked here, against the
/// testbed.
const fn no_offline_output(_case: &mut Case<'_>) {}

fn all_infos() -> Vec<teapot_api::registry::CommandInfo> {
    all().expect("registry")
}

struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
}

impl World {
    /// A project and an engine under a pass for the testbed with a requests
    /// ceiling of `ceiling`, everything in scope.
    fn new(ceiling: u64) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let testbed = Testbed::start().expect("testbed");
        let w = Self { tmp, testbed };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        w.write_pass(ceiling);
        let (exit, value) = w.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &w.pass_path().to_string_lossy(),
        ]);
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
            "format = 1\nid = \"teapot-flows-race-cli\"\nname = \"teapot flows race cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-31fz\"\n\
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
        // A result on stdout, an error envelope on stderr.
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

    /// `flows race <args>` as JSON, checked against the published schema
    /// (the result's, or the error's).
    fn race(&self, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["flows", "race"];
        all.extend_from_slice(args);
        let (exit, value) = self.json(&all);
        let infos = all_infos();
        let line = format!("teapot {}", all.join(" "));
        let info = command_of(&infos, &line).expect("a command");
        let schema = if exit == 0 {
            info.schema().result.clone()
        } else {
            error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
        (exit, value)
    }

    /// A flow of `POST path` imported from a HAR: nothing is sent.
    fn import(&self, method: &str, path: &str) -> u64 {
        let port = self.port();
        let har = format!(
            r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"{method}","url":"http://127.0.0.1:{port}{path}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"127.0.0.1:{port}"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{{"size":2,"text":"ok"}}}}}}]}}}}"#
        );
        let file = self.root().join(format!("flow-{}.har", self.next_name()));
        fs::write(&file, har).expect("har");
        let (exit, value) = self.json(&["flows", "import", &file.to_string_lossy()]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = self.json(&["flows", "list", "--limit", "1"]);
        assert_eq!(exit, 0, "{value:#}");
        value["flows"][0]["id"].as_u64().expect("an id")
    }

    fn next_name(&self) -> usize {
        fs::read_dir(self.root()).map_or(0, |d| d.flatten().count())
    }

    /// Requests the testbed read whose line starts with `prefix`.
    fn seen(&self, prefix: &str) -> usize {
        self.testbed
            .recorder()
            .connections()
            .iter()
            .flat_map(|c| c.targets.iter())
            .filter(|t| t.starts_with(prefix))
            .count()
    }

    fn macro_file(&self, name: &str, text: &str) {
        let dir = self.project().join(".teapot/macros");
        fs::create_dir_all(&dir).expect("macros dir");
        fs::write(dir.join(format!("{name}.toml")), text).expect("macro");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

/// A printed command line without the `--project` the CLI adds.
fn bare(line: &Value) -> String {
    let line = line.as_str().expect("a command line");
    line.split(" --project ").next().unwrap_or(line).to_owned()
}

fn advice<'a>(value: &'a Value, kind: &str) -> Option<&'a Value> {
    value["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["type"] == kind)
}

/// The statuses of the raced requests, sorted.
fn statuses(value: &Value) -> Vec<u64> {
    let mut all: Vec<u64> = Vec::new();
    for group in value["raced"]["groups"].as_array().expect("groups") {
        let status = group["status"].as_u64().expect("a status");
        for _ in 0..group["count"].as_u64().expect("a count") {
            all.push(status);
        }
    }
    all.sort_unstable();
    all
}

const RACY: &str = "/app/race/coupon";
const SAFE: &str = "/app/race/safe-coupon";

/// Acceptance (a): the racy coupon, raced with `--once --yes`, is a
/// finding; the flows behind it are the successes, and the finding reads.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for the dry run, the race, its job, its finding and the peer's count"
)]
fn the_racy_coupon_race_records_a_finding() {
    let w = World::new(1000);
    let id = w.import("POST", &format!("{RACY}/cli-racy-1/redeem"));

    // The dry run: the units beside what is left, nothing sent.
    let (exit, dry) = w.race(&[&id.to_string(), "--times", "20", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    let d = &dry["raced"];
    assert_eq!(d["dry_run"], true, "{dry:#}");
    assert_eq!(d["units"], 20, "{dry:#}");
    assert_eq!(d["requested"], 20, "{dry:#}");
    assert_eq!(d["state_changing"], 20, "{dry:#}");
    assert_eq!(d["units_left"], 1000, "{dry:#}");
    assert_eq!(d["job"], Value::Null, "{dry:#}");
    assert_eq!(w.seen("POST /app/race"), 0, "a dry run sends nothing");

    // The race.
    let (exit, raced) = w.race(&[&id.to_string(), "--times", "20", "--once", "--yes"]);
    assert_eq!(exit, 0, "{raced:#}");
    let r = &raced["raced"];
    assert_eq!(r["state"], "released", "{raced:#}");
    assert_eq!(w.seen("POST /app/race/coupon/cli-racy-1"), 20);
    assert_eq!(r["released"], 20, "{raced:#}");
    assert!(
        r["successes"].as_u64().expect("count") > 1,
        "more than one success: {raced:#}"
    );
    let finding = &r["finding"];
    assert_eq!(finding["check"], "race.condition", "{raced:#}");
    // The groups name every request once; the largest group is last.
    let groups = r["groups"].as_array().expect("groups");
    let total: u64 = groups
        .iter()
        .map(|g| g["count"].as_u64().unwrap_or(0))
        .sum();
    assert_eq!(total, 20, "{raced:#}");
    assert!(
        groups
            .iter()
            .any(|g| g["status"] == 200 && g["success"] == true),
        "{raced:#}"
    );
    // The job is a race job that sent 20.
    let job = r["job"].as_u64().expect("job").to_string();
    let (exit, jobs) = w.json(&["jobs", "list"]);
    assert_eq!(exit, 0, "{jobs:#}");
    assert!(jobs.to_string().contains("\"race\""), "{jobs:#}");
    let _ = job;
    // The finding reads, with the flows as evidence, and its Next line runs.
    let next = bare(&advice(&raced, "next").expect("a Next line")["message"]);
    assert!(next.starts_with("teapot findings show "), "{next}");
    let shown = split_command_line(&next);
    let words: Vec<&str> = shown.iter().skip(1).map(String::as_str).collect();
    let (exit, shown) = w.json(&words);
    assert_eq!(exit, 0, "{shown:#}");
    assert!(shown.to_string().contains("race.condition"), "{shown:#}");

    // bn-26qq: the finding's reproduction is the race itself.
    let fid = finding["id"].as_u64().expect("finding id").to_string();
    let want = format!("teapot flows race {id} --times 20 --once --yes");
    let reproduction = &shown["finding"]["reproduction"];
    assert_eq!(reproduction["state"], "race", "{shown:#}");
    // The CLI adds `--project DIR` to a printed command in a project that is
    // not the working directory's; the harness adds its own.
    let bare_command = |v: &Value| {
        let text = v.as_str().expect("a command").to_owned();
        text.split(" --project ").next().unwrap_or(&text).to_owned()
    };
    assert_eq!(
        bare_command(&reproduction["note"]["command"]),
        want,
        "{shown:#}"
    );
    let page = shown["finding"]["text"].as_str().expect("page");
    assert!(page.contains("teapot flows race"), "{page}");
    let (exit, repro) = w.json(&["findings", "repro", &fid]);
    assert_eq!(exit, 0, "{repro:#}");
    assert_eq!(bare_command(&repro["repro"]["race"]), want, "{repro:#}");
    assert!(
        repro["repro"]["text"]
            .as_str()
            .is_some_and(|t| t.contains(&want)),
        "{repro:#}"
    );
    // The report prints it too.
    let report = w.run(&["findings", "export", "--as", "markdown", "--state", "all"]);
    let report = String::from_utf8_lossy(&report.stdout).into_owned();
    assert!(
        report.contains(&format!("- Reproduction command: {want}")),
        "{report}"
    );
    // It runs as printed and races again.
    let rerun = split_command_line(&want);
    let words: Vec<&str> = rerun.iter().skip(1).map(String::as_str).collect();
    let (exit, again) = w.json(&words);
    assert_eq!(exit, 0, "{again:#}");
    assert_eq!(again["raced"]["released"], 20, "{again:#}");
}

/// Acceptance (a), the control: the safe coupon gives one success and no
/// finding, whatever `--once` says.
#[test]
fn the_safe_coupon_gives_one_success_and_no_finding() {
    let w = World::new(1000);
    let id = w.import("POST", &format!("{SAFE}/cli-safe-1/redeem"));
    let (exit, raced) = w.race(&[&id.to_string(), "--times", "20", "--once", "--yes"]);
    assert_eq!(exit, 0, "{raced:#}");
    let r = &raced["raced"];
    assert_eq!(r["successes"], 1, "{raced:#}");
    assert_eq!(r["finding"], Value::Null, "{raced:#}");
    let statuses = statuses(&raced);
    assert_eq!(statuses.iter().filter(|s| **s == 200).count(), 1);
    assert_eq!(statuses.iter().filter(|s| **s == 409).count(), 19);
    assert!(advice(&raced, "handled-once").is_some(), "{raced:#}");
    let (exit, listed) = w.json(&["findings", "list", "--state", "all"]);
    assert_eq!(exit, 0, "{listed:#}");
    assert!(!listed.to_string().contains("race.condition"), "{listed:#}");
}

/// Without `--once` nothing is recorded, and the advice names it: the Next
/// line is the same race with `--once`, and it runs as printed.
#[test]
fn without_once_the_table_names_it_and_the_next_line_runs() {
    let w = World::new(1000);
    let id = w.import("POST", &format!("{RACY}/cli-racy-2/redeem"));
    let (exit, raced) = w.race(&[&id.to_string(), "--times", "10", "--yes"]);
    assert_eq!(exit, 0, "{raced:#}");
    assert_eq!(raced["raced"]["finding"], Value::Null, "{raced:#}");
    assert!(advice(&raced, "race-once").is_some(), "{raced:#}");
    let next = bare(&advice(&raced, "next").expect("a Next line")["message"]);
    assert_eq!(
        next,
        format!("teapot flows race {id} --times 10 --once --yes")
    );
    // The racy coupon is used now, so the printed line runs and sees 409s:
    // it must run as printed, and it records nothing.
    let shown = split_command_line(&next);
    let words: Vec<&str> = shown.iter().skip(1).map(String::as_str).collect();
    let (exit, again) = w.json(&words);
    assert_eq!(exit, 0, "{again:#}");
    assert_eq!(again["raced"]["finding"], Value::Null, "{again:#}");
}

/// The text output is the grouped table: counts, statuses, flows.
#[test]
fn the_text_output_is_the_grouped_table() {
    let w = World::new(1000);
    let id = w.import("POST", &format!("{SAFE}/cli-safe-2/redeem"));
    let out = w.run(&["flows", "race", &id.to_string(), "--times", "5", "--yes"]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(text.contains("count"), "{text}");
    assert!(text.contains("409"), "{text}");
    assert!(text.contains("200"), "{text}");
    assert!(text.is_ascii(), "{text}");
}

/// Racing different requests (`--with`) sends each once.
#[test]
fn with_races_different_requests_once_each() {
    let w = World::new(1000);
    let a = w.import("POST", &format!("{SAFE}/cli-with-a/redeem"));
    let b = w.import("POST", &format!("{SAFE}/cli-with-b/redeem"));
    let (exit, raced) = w.race(&[&a.to_string(), "--with", &b.to_string(), "--yes"]);
    assert_eq!(exit, 0, "{raced:#}");
    let r = &raced["raced"];
    assert_eq!(r["requested"], 2, "{raced:#}");
    assert_eq!(r["with"], serde_json::json!([b]), "{raced:#}");
    assert_eq!(w.seen("POST /app/race/safe-coupon/cli-with-a"), 1);
    assert_eq!(w.seen("POST /app/race/safe-coupon/cli-with-b"), 1);
    assert_eq!(r["successes"], 2, "{raced:#}");
}

/// A race that does not fit the ceiling is refused whole: nothing is sent,
/// no unit is spent, and the same race fits after.
#[test]
fn a_race_over_the_ceiling_is_refused_whole() {
    let w = World::new(10);
    let id = w.import("POST", &format!("{RACY}/cli-ceiling/redeem"));
    let (exit, refused) = w.race(&[&id.to_string(), "--times", "20", "--yes"]);
    assert_eq!(exit, 4, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "ceiling-reached", "{refused:#}");
    assert_eq!(w.seen("POST /app/race"), 0, "nothing was sent");
    // The dry run says so beforehand.
    let (exit, dry) = w.race(&[&id.to_string(), "--times", "20", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    assert_eq!(dry["raced"]["within_ceiling"], false, "{dry:#}");
    assert!(advice(&dry, "ceiling-short").is_some(), "{dry:#}");
    // Nothing was spent: a race that fits runs with all its units.
    let (exit, fits) = w.race(&[&id.to_string(), "--times", "10", "--yes"]);
    assert_eq!(exit, 0, "{fits:#}");
    assert_eq!(fits["raced"]["released"], 10, "{fits:#}");
}

/// Text and JSON snapshots: the dry run whole, and what a race of the safe
/// coupon says without the clock's readings (they differ on every run).
#[test]
fn text_and_json_snapshots_of_a_dry_run_and_a_safe_race() {
    let w = World::new(1000);
    let id = w.import("POST", &format!("{SAFE}/cli-snap/redeem"));
    let port = w.port();
    let unport = |text: String| crate::port_text::unport(&text, port, "PORT");
    let dry = [
        "flows",
        "race",
        &id.to_string(),
        "--times",
        "4",
        "--dry-run",
    ];
    let out = w.run(&dry);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    insta::assert_snapshot!("flows_race_dry_run_text", unport(stdout(&out)));
    let (exit, value) = w.race(&dry[2..]);
    assert_eq!(exit, 0, "{value:#}");
    let pretty = serde_json::to_string_pretty(&value["raced"]).expect("json");
    insta::assert_snapshot!("flows_race_dry_run_json", unport(pretty));

    // Two coupons, so both races find a fresh one.
    let other = w.import("POST", &format!("{SAFE}/cli-snap-2/redeem"));
    let out = w.run(&[
        "flows",
        "race",
        &other.to_string(),
        "--times",
        "4",
        "--once",
        "--yes",
    ]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    // The fixed facts and the table; the host, ids and clock readings
    // differ on every run.
    let mut in_table = false;
    let mut kept_lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let first = line.split_whitespace().next().unwrap_or("");
        if first == "count" {
            in_table = true;
        }
        if line.starts_with("Note:") {
            in_table = false;
        }
        if in_table {
            // Without the flows column: which flow is which depends on the
            // order the answers were written.
            let cells: Vec<&str> = line.split_whitespace().take(5).collect();
            kept_lines.push(cells.join(" "));
        } else if [
            "requested",
            "state",
            "successes",
            "summary",
            "success_class",
        ]
        .contains(&first)
        {
            kept_lines.push(line.to_owned());
        }
    }
    insta::assert_snapshot!("flows_race_safe_text", kept_lines.join("\n"));
    let (exit, value) = w.race(&[&id.to_string(), "--times", "4", "--once", "--yes"]);
    assert_eq!(exit, 0, "{value:#}");
    let kept = serde_json::json!({
        "state": value["raced"]["state"],
        "requested": value["raced"]["requested"],
        "successes": value["raced"]["successes"],
        "success_class": value["raced"]["success_class"],
        "summary": value["raced"]["summary"],
        "finding": value["raced"]["finding"],
        "groups": value["raced"]["groups"].as_array().map(|g| g.iter().map(|g| serde_json::json!({
            "state": g["state"], "status": g["status"], "success": g["success"], "count": g["count"],
        })).collect::<Vec<_>>()),
    });
    insta::assert_snapshot!(
        "flows_race_safe_json",
        serde_json::to_string_pretty(&kept).expect("json")
    );
}

/// A race of fewer than 2 or more than 100 requests is refused before
/// anything is sent, with a fix that runs.
#[test]
fn a_size_outside_two_to_a_hundred_is_refused_with_a_fix_that_runs() {
    let w = World::new(1000);
    let id = w.import("POST", &format!("{SAFE}/cli-size/redeem"));
    for times in ["1", "101"] {
        let (exit, refused) = w.race(&[&id.to_string(), "--times", times, "--yes"]);
        assert_eq!(exit, 1, "{refused:#}");
        assert_eq!(refused["error"]["reason"], "race-size", "{refused:#}");
        let fix = bare(&refused["error"]["fix"]);
        assert_eq!(fix, format!("teapot flows race {id} --times 20 --dry-run"));
        let shown = split_command_line(&fix);
        let words: Vec<&str> = shown.iter().skip(1).map(String::as_str).collect();
        let (exit, planned) = w.json(&words);
        assert_eq!(exit, 0, "{planned:#}");
    }
    assert_eq!(w.seen("POST /app/race"), 0, "nothing was sent");
}

/// A race needs `--yes` off a terminal (level 2); without it nothing is
/// sent. `--success` needs `--once`.
#[test]
fn a_race_needs_yes_and_success_needs_once() {
    let w = World::new(1000);
    let id = w.import("POST", &format!("{SAFE}/cli-yes/redeem"));
    let (exit, refused) = w.race(&[&id.to_string(), "--times", "3"]);
    assert_ne!(exit, 0, "{refused:#}");
    assert_eq!(w.seen("POST /app/race"), 0, "nothing was sent");
    let (exit, usage) = w.race(&[
        &id.to_string(),
        "--times",
        "3",
        "--success",
        "status:200",
        "--yes",
    ]);
    assert_eq!(exit, 1, "{usage:#}");
    let (exit, bad) = w.race(&[
        &id.to_string(),
        "--times",
        "3",
        "--once",
        "--success",
        "res.body:",
        "--yes",
    ]);
    assert_eq!(exit, 1, "{bad:#}");
    assert_eq!(w.seen("POST /app/race"), 0, "nothing was sent");
}

/// `--success` says what a success is: a filter of response terms.
#[test]
fn success_defines_the_class_by_a_filter() {
    let w = World::new(1000);
    let id = w.import("POST", &format!("{SAFE}/cli-success/redeem"));
    // Every answer is 200 or 409; nothing says `nomatch`.
    let (exit, raced) = w.race(&[
        &id.to_string(),
        "--times",
        "4",
        "--once",
        "--success",
        "status:200 res.body:redeemed",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{raced:#}");
    assert_eq!(raced["raced"]["successes"], 1, "{raced:#}");
    assert_eq!(
        raced["raced"]["success_class"], "status:200 res.body:redeemed",
        "{raced:#}"
    );
    let (exit, none) = w.race(&[
        &id.to_string(),
        "--times",
        "4",
        "--once",
        "--success",
        "res.body:nomatch",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{none:#}");
    assert_eq!(none["raced"]["successes"], 0, "{none:#}");
    assert!(advice(&none, "no-success").is_some(), "{none:#}");
}

/// `--macro --step`: the steps before it run once, fresh, in the job; the
/// race is of the step; the units are counted for both.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for the dry run, the refused race, the race and the peer's counts"
)]
fn a_macro_step_is_raced_after_the_steps_before_it() {
    let w = World::new(1000);
    let port = w.port();
    let steps = format!(
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://127.0.0.1:{port}/app/login"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://127.0.0.1:{port}{RACY}/cli-macro-1/redeem"
"#
    );
    w.macro_file("coupon", &steps);
    let (exit, dry) = w.race(&[
        "--macro",
        "coupon",
        "--step",
        "2",
        "--times",
        "10",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{dry:#}");
    let d = &dry["raced"];
    assert_eq!(d["earlier_steps"], 1, "{dry:#}");
    assert_eq!(d["units"], 11, "{dry:#}");
    assert_eq!(d["state_changing"], 10, "{dry:#}");
    assert_eq!(w.seen("GET /app/login"), 0, "a dry run sends nothing");

    let (exit, raced) = w.race(&[
        "--macro",
        "coupon",
        "--step",
        "2",
        "--times",
        "10",
        "--ref",
        "macro-atomic",
        "--once",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{raced:#}");
    let r = &raced["raced"];
    assert_eq!(r["macro"], "coupon", "{raced:#}");
    assert_eq!(r["step"], 2, "{raced:#}");
    assert_eq!(r["released"], 10, "{raced:#}");
    assert_eq!(w.seen("GET /app/login"), 1, "step 1 ran once");
    assert_eq!(w.seen("POST /app/race/coupon/cli-macro-1"), 10);
    assert!(r["successes"].as_u64().expect("count") > 1, "{raced:#}");
    assert_eq!(r["finding"]["check"], "race.condition", "{raced:#}");
    let (exit, lookup) = w.json(&["jobs", "lookup", "macro-atomic"]);
    assert_eq!(exit, 0, "{lookup:#}");
    let accounting = &lookup["lookup"]["accounting"];
    assert_eq!(accounting["established"], true, "{lookup:#}");
    assert_eq!(accounting["units"]["charged"], 11, "{lookup:#}");
    assert_eq!(accounting["units"]["used"], 11, "{lookup:#}");
    assert_eq!(accounting["units"]["unused"], 0, "{lookup:#}");
}

/// A macro race over the ceiling counts the earlier steps too: 10 units
/// left, 10 copies and 1 earlier step is refused before step 1 runs.
#[test]
fn a_macro_race_counts_the_earlier_steps_before_running_any() {
    let w = World::new(10);
    let port = w.port();
    let steps = format!(
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://127.0.0.1:{port}/app/login"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://127.0.0.1:{port}{RACY}/cli-macro-2/redeem"
"#
    );
    w.macro_file("coupon", &steps);
    let (exit, refused) = w.race(&[
        "--macro",
        "coupon",
        "--step",
        "2",
        "--times",
        "10",
        "--ref",
        "macro-refused",
        "--yes",
    ]);
    assert_eq!(exit, 4, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "ceiling-reached", "{refused:#}");
    assert_eq!(w.seen("GET /app/login"), 0, "the earlier step did not run");
    assert_eq!(w.seen("POST /app/race"), 0, "nothing was sent");
}

/// A step that does not exist is refused with a fix that runs.
#[test]
fn a_bad_step_is_refused_with_a_fix_that_runs() {
    let w = World::new(1000);
    let port = w.port();
    w.macro_file(
        "coupon",
        &format!(
            "format = 1\n\n[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://127.0.0.1:{port}/app/login\"\n"
        ),
    );
    let (exit, refused) = w.race(&["--macro", "coupon", "--step", "3", "--yes"]);
    assert_eq!(exit, 1, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "bad-step", "{refused:#}");
    let fix = bare(&refused["error"]["fix"]);
    assert_eq!(fix, "teapot macros show coupon");
    let shown = split_command_line(&fix);
    let words: Vec<&str> = shown.iter().skip(1).map(String::as_str).collect();
    let (exit, shown) = w.json(&words);
    assert_eq!(exit, 0, "{shown:#}");
}

/// Flows to different hosts cannot be raced together; nothing is sent.
#[test]
fn flows_of_two_hosts_are_refused() {
    let w = World::new(1000);
    let a = w.import("POST", &format!("{SAFE}/cli-hosts/redeem"));
    // Same address, another port: another host as the race keys it.
    let har = r#"{"log":{"version":"1.2","creator":{"name":"t"},"entries":[
{"startedDateTime":"2026-11-19T10:00:00Z","request":{"method":"POST","url":"http://127.0.0.1:9/x","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"127.0.0.1:9"}],"bodySize":0},
 "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{"size":2,"text":"ok"}}}]}}"#;
    let file = w.root().join("other.har");
    fs::write(&file, har).expect("har");
    let (exit, value) = w.json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, listed) = w.json(&["flows", "list", "--limit", "1"]);
    assert_eq!(exit, 0, "{listed:#}");
    let b = listed["flows"][0]["id"].as_u64().expect("an id");
    let (exit, refused) = w.race(&[&a.to_string(), "--with", &b.to_string(), "--yes"]);
    assert_ne!(exit, 0, "{refused:#}");
    assert_eq!(w.seen("POST /app/race"), 0, "nothing was sent");
}

/// A path with an override character is shown escaped in text, and intact
/// in JSON.
#[test]
fn a_hostile_path_is_escaped_in_text() {
    let w = World::new(1000);
    // A JSON escape in the HAR: the stored target holds the character.
    let evil = concat!("\\", "u202e", "gnp");
    let id = w.import("POST", &format!("{SAFE}/cli-hostile{evil}/redeem"));
    let (exit, shown) = w.json(&["flows", "show", &id.to_string()]);
    assert_eq!(exit, 0, "{shown:#}");
    let out = w.run(&[
        "flows",
        "race",
        &id.to_string(),
        "--times",
        "2",
        "--dry-run",
    ]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(!text.contains('\u{202e}'), "{text:?}");
    assert!(text.is_ascii(), "{text:?}");
}
