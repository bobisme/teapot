//! CLI tests of `baselines diff` (bn-3rkk, M6.5, notes/m6-5-layout.md, plan
//! 9.15), and the bone's `SURFACE`.
//!
//! Against the testbed on loopback, through the real binary: a private
//! project, an engine under a pass, lab checks in the private XDG config.
//! Flows are imported from a HAR. The scans are real; the outcomes a
//! loopback scan cannot be made to have (a cut run, a skipped item, a host
//! that challenged and was not cleared) are written into the stored rows
//! before the save, as the stored outcomes the save reads.
//!
//! Covered: a rescan after a fix (each class: new, gone, unchanged,
//! unevaluated) with a check error and a refused request kept unevaluated;
//! a cut run, a skipped item and a challenged host never mark a finding
//! gone; another run's evaluation does not count; a changed scope or check
//! set is incomparable; two projects whose rows have other IDs diff as
//! unchanged; the text and JSON of constructed baselines are snapshots and
//! the same bytes twice; every JSON output matches the published schema.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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
use crate::m5_surface::{Case, Surface};
use crate::scan::import_get;

/// The surface of `baselines diff` (`m6_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-3rkk",
    commands: &["baselines.diff"],
    structural_only: &[(
        "baselines.diff",
        "a scratch project has no baseline; m6_5_baselines_diff.rs checks every diff against the schema",
    )],
    example_exits: &[
        // The scratch project of the examples has no baseline.
        ("teapot baselines diff main ci", 1),
    ],
    no_captured: &[(
        "baselines.diff",
        "shape keys, point IDs, fingerprints, check IDs and redacted templates and titles from two sealed baselines; never a byte a peer sent",
    )],
    real_output,
    printed_as_is: &[("teapot baselines list", 0)],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    case(&["baselines", "diff", "main", "ci"], &[1]);
    case(&["baselines", "diff", "-bad", "ci"], &[1]);
}

/// The lab checks, version 1 (A's run) or 2 (B's: the app was changed).
///
/// - `lab.report` reports at every query point, in both.
/// - `lab.flip` reports at `page` in 1 and at `x` in 2.
/// - `lab.err` reports at `page` in 1; in 2 its run there errors.
/// - `lab.ref` reports at `page` in 1; in 2 it sends past its payload
///   ceiling there, so a request is refused, and reports nothing.
fn checks(version: u32) -> String {
    let flip = if version == 1 { "page" } else { "x" };
    let err = if version == 1 {
        r#"ctx:report{ confidence = "firm", evidence = { r } }"#
    } else {
        r#"error("lab error")"#
    };
    let refused = if version == 1 {
        r#"ctx:report{ confidence = "firm", evidence = { r } }"#
    } else {
        r#"pcall(function() return ctx:send(ctx.point:with("r2")) end)"#
    };
    format!(
        r#"local t = require("teapot")
t.check.active{{
  id = "lab.report", title = "Reports at every point", severity = "medium", payloads = 1,
  points = {{ "query" }},
  run = function(ctx)
    local r = ctx:send(ctx.point:with("v1"))
    ctx:report{{ confidence = "firm", evidence = {{ r }} }}
    return {{}}
  end,
}}
t.check.active{{
  id = "lab.flip", title = "Flips", severity = "high", payloads = 1,
  points = {{ "query" }},
  run = function(ctx)
    local r = ctx:send(ctx.point:with("f1"))
    if ctx.point.name == "{flip}" then
      ctx:report{{ confidence = "firm", evidence = {{ r }} }}
    end
    return {{}}
  end,
}}
t.check.active{{
  id = "lab.err", title = "Errors later", severity = "low", payloads = 1,
  points = {{ "query" }},
  run = function(ctx)
    local r = ctx:send(ctx.point:with("e1"))
    if ctx.point.name == "page" then
      {err}
    end
    return {{}}
  end,
}}
t.check.active{{
  id = "lab.ref", title = "Is refused later", severity = "low", payloads = 1,
  points = {{ "query" }},
  run = function(ctx)
    local r = ctx:send(ctx.point:with("r1"))
    if ctx.point.name == "page" then
      {refused}
    end
    return {{}}
  end,
}}
"#
    )
}

const ALL: &str = "lab.report,lab.flip,lab.err,lab.ref";
const PAGE: &str = "/app/vuln/xss/html?page=1";
const OTHER: &str = "/hello?x=1";

struct World {
    tmp: tempfile::TempDir,
    port: u16,
}

impl World {
    /// A project with no engine and no testbed.
    fn offline() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let w = Self { tmp, port: 0 };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        w
    }

    /// A project, the lab checks of version 1, and an engine under a pass
    /// for the testbed at `port`, the testbed in scope.
    fn new(port: u16) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let w = Self { tmp, port };
        w.write_checks(1);
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        w.write_pass();
        w.start();
        w.ok(&["scope", "add", "127.0.0.1"]);
        w
    }

    fn write_checks(&self, version: u32) {
        fs::write(
            self.root().join("config/teapot/scripts/lab.lua"),
            checks(version),
        )
        .expect("script");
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

    fn stop(&self) {
        self.ok(&["proxy", "stop", "--timeout", "10"]);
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
            "format = 1\nid = \"teapot-baselines-diff-cli\"\nname = \"teapot baselines diff cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-3rkk\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = 2000\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.port,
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
        let out = self.run(&all_args);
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
        let value: Value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        if args.first() == Some(&"baselines") {
            let infos = all().expect("registry");
            let line = format!("teapot {}", args.join(" "));
            let info = command_of(&infos, &line).expect("a command");
            let schema = if code(&out) == 0 {
                info.schema().result.clone()
            } else {
                error_schema()
            };
            let errors = check(&schema, &value);
            assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
        }
        (code(&out), value)
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (exit, value) = self.json(args);
        assert_eq!(exit, 0, "{args:?}: {value:#}");
        value
    }

    fn import(&self, path: &str) -> u64 {
        import_get(self.root(), self.port, path, |args| self.json(args))
    }

    /// A finished scan of `target` (every in-scope flow when `None`) with
    /// `checks`: its job.
    fn scan(&self, target: Option<&str>, checks: &str) -> u64 {
        let mut args = vec!["scan", "start"];
        args.extend(target);
        args.extend(["--checks", checks, "--wait", "--yes"]);
        let value = self.ok(&args);
        value["scan"]["job"].as_u64().expect("a job")
    }

    fn save(&self, name: &str, job: u64) {
        self.ok(&["baselines", "save", name, "--job", &job.to_string()]);
    }

    fn diff(&self, a: &str, b: &str) -> Value {
        self.ok(&["baselines", "diff", a, b])["diff"].clone()
    }

    /// Runs `sql` with the engine stopped (it holds the project).
    fn write_sql(&self, sql: &str) {
        let dir = ProjectDir::new(self.project());
        let acquired = dir.acquire("test").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        conn.execute_batch(sql).expect("sql");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

/// The finding of `check` at the query point `name` of the diff.
fn finding<'d>(diff: &'d Value, check: &str, name: &str) -> &'d Value {
    let point = format!("p1:query:{name}");
    diff["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|f| f["check"] == check && f["point"] == point.as_str())
        .unwrap_or_else(|| panic!("no {check} at {name} in {diff:#}"))
}

/// The class and reason of that finding.
fn class(diff: &Value, check: &str, name: &str) -> (String, Value) {
    let f = finding(diff, check, name);
    (
        f["class"].as_str().expect("a class").to_owned(),
        f["reason"].clone(),
    )
}

fn is(class: &str, reason: Option<&str>) -> (String, Value) {
    (class.to_owned(), reason.map_or(Value::Null, Value::from))
}

/// The endpoint of the diff whose template starts with `path`.
fn endpoint<'d>(diff: &'d Value, path: &str) -> &'d Value {
    diff["endpoints"]
        .as_array()
        .expect("endpoints")
        .iter()
        .find(|e| e["template"].as_str().is_some_and(|t| t.starts_with(path)))
        .unwrap_or_else(|| panic!("no endpoint {path} in {diff:#}"))
}

/// The row of job `job`'s `check` at the query point `name`.
fn row(job: u64, check: &str, name: &str) -> String {
    format!(
        "job = {job} AND kind = 'scanned' AND json_extract(detail, '$.check') = '{check}' \
         AND point_id = 'p1:query:{name}'"
    )
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one world, its scans and every diff of them"
)]
fn a_rescan_classifies_each_item_and_only_a_comparable_evaluation_marks_it_gone() {
    let testbed = Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr().port());
    let page = w.import(PAGE).to_string();
    w.import(OTHER);

    // A: version 1 of the checks, every flow.
    let job_a = w.scan(None, ALL);
    w.save("a", job_a);
    // B: the app changed (version 2), the same scan.
    w.write_checks(2);
    w.ok(&["scripts", "reload"]);
    let job_b = w.scan(None, ALL);
    w.save("b", job_b);

    let d = w.diff("a", "b");
    assert_eq!(d["status"], "comparable", "{d:#}");
    assert_eq!(d["differences"], serde_json::json!([]));
    assert_eq!(class(&d, "lab.report", "page"), is("unchanged", None));
    assert_eq!(class(&d, "lab.report", "x"), is("unchanged", None));
    // B evaluated lab.flip at page cleanly and did not find it.
    assert_eq!(class(&d, "lab.flip", "page"), is("gone", None));
    // A evaluated lab.flip at x cleanly and did not find it.
    assert_eq!(class(&d, "lab.flip", "x"), is("new", None));
    // A check error and a refused request are no evaluation.
    assert_eq!(
        class(&d, "lab.err", "page"),
        is("unevaluated", Some("unfinished"))
    );
    assert_eq!(
        class(&d, "lab.ref", "page"),
        is("unevaluated", Some("unfinished"))
    );
    assert_eq!(
        d["counts"]["findings"],
        serde_json::json!({"new": 1, "gone": 1, "unchanged": 2, "unevaluated": 2})
    );
    assert_eq!(
        d["counts"]["endpoints"],
        serde_json::json!({"new": 0, "gone": 0, "unchanged": 2, "unevaluated": 0})
    );
    assert_eq!(d["counts"]["points"]["unchanged"], 2, "{d:#}");
    let text = stdout(&w.run(&["baselines", "diff", "a", "b"]));
    assert!(text.contains("status  comparable"), "{text}");
    assert!(text.lines().any(|l| l.starts_with("- finding")), "{text}");
    assert!(text.lines().any(|l| l.starts_with("+ finding")), "{text}");
    assert!(
        text.contains("[b: unfinished: its check did not finish cleanly there"),
        "{text}"
    );

    // C: B's checks, PAGE alone. B, another run, evaluated OTHER; C did
    // not, so what A found there is unevaluated, never gone.
    let job_c = w.scan(Some(&page), ALL);
    w.save("c", job_c);
    let d = w.diff("a", "c");
    assert_eq!(
        class(&d, "lab.report", "x"),
        is("unevaluated", Some("no-evidence"))
    );
    let other = endpoint(&d, "/hello");
    assert_eq!(
        (&other["class"], &other["reason"]),
        (&Value::from("unevaluated"), &Value::from("no-evidence")),
        "{d:#}"
    );
    assert_eq!(d["counts"]["findings"]["gone"], 1, "{d:#}");

    // A changed check set: what only A's set checked is not compared.
    let job_set = w.scan(None, "lab.report,lab.flip");
    w.save("b-set", job_set);
    let d = w.diff("a", "b-set");
    assert_eq!(d["status"], "incomparable");
    assert_eq!(d["differences"], serde_json::json!(["check-set"]));
    for check in ["lab.err", "lab.ref"] {
        assert_eq!(
            class(&d, check, "page"),
            is("unevaluated", Some("check-set-changed"))
        );
    }

    // A changed scope: no finding of A is gone, and what B found is new
    // with the reason.
    w.ok(&["scope", "add", "127.0.0.2"]);
    let job_scope = w.scan(None, ALL);
    w.save("b-scope", job_scope);
    w.ok(&["scope", "remove", "127.0.0.2"]);
    let d = w.diff("a", "b-scope");
    assert_eq!(d["status"], "incomparable");
    assert_eq!(d["differences"], serde_json::json!(["scope"]));
    assert_eq!(d["counts"]["findings"]["gone"], 0, "{d:#}");
    assert_eq!(
        class(&d, "lab.flip", "page"),
        is("unevaluated", Some("scope-changed"))
    );
    assert_eq!(class(&d, "lab.flip", "x"), is("new", Some("scope-changed")));

    // Stored outcomes the loopback scan cannot be made to have, written
    // into B's rows before a save reads them.
    w.stop();
    // A run the job's stop cut (an interrupted write).
    w.write_sql(&format!(
        "UPDATE endpoint_tests SET detail = json_set(detail, '$.cut', 1) WHERE {};",
        row(job_b, "lab.flip", "page")
    ));
    w.save("b-cut", job_b);
    assert_eq!(
        class(&w.diff("a", "b-cut"), "lab.flip", "page"),
        is("unevaluated", Some("unfinished"))
    );
    // A skipped item: a skip writes no row.
    w.write_sql(&format!(
        "DELETE FROM endpoint_tests WHERE {};",
        row(job_b, "lab.flip", "page")
    ));
    w.save("b-skip", job_b);
    assert_eq!(
        class(&w.diff("a", "b-skip"), "lab.flip", "page"),
        is("unevaluated", Some("no-evidence"))
    );
    // The host challenged the scan and was not cleared (bn-dmw5): its clean
    // rows are no evaluation either.
    w.write_sql(&format!(
        "UPDATE jobs SET result = json_set(result, '$.challenged_not_cleared', \
         json('[{{\"host\":\"127.0.0.1\",\"reason\":\"the contained solve timed out\"}}]')) \
         WHERE id = {job_b};"
    ));
    w.save("b-challenged", job_b);
    let d = w.diff("a", "b-challenged");
    assert_eq!(
        class(&d, "lab.flip", "page"),
        is("unevaluated", Some("challenged"))
    );
    assert_eq!(class(&d, "lab.report", "page"), is("unchanged", None));
    assert_eq!(d["counts"]["findings"]["gone"], 0, "{d:#}");
    assert_eq!(d["counts"]["endpoints"]["unevaluated"], 2, "{d:#}");
    assert_eq!(d["coverage"]["evaluated_points"], 0, "{d:#}");
    assert_eq!(d["status"], "incomplete");
    // The hosts travel in the file, and an import of it diffs the same.
    let file = w.root().join("b-challenged.json");
    w.ok(&[
        "baselines",
        "export",
        "b-challenged",
        "--output",
        &file.to_string_lossy(),
    ]);
    let bytes = fs::read_to_string(&file).expect("file");
    assert!(
        bytes.contains(r#""challenged":{"hosts":["127.0.0.1"]}"#),
        "{bytes}"
    );
    w.ok(&[
        "baselines",
        "import",
        &file.to_string_lossy(),
        "--name",
        "b-imported",
    ]);
    let again = w.diff("a", "b-imported");
    assert_eq!(again["findings"], d["findings"]);
    assert_eq!(again["counts"], d["counts"]);
}

#[test]
fn two_projects_whose_rows_have_other_ids_diff_as_unchanged() {
    let testbed = Testbed::start().expect("testbed");
    let port = testbed.http_addr().port();
    let a = World::new(port);
    let b = World::new(port);
    // Project b holds other flows first: every row ID differs.
    b.import("/hello");
    b.import("/hello?y=2");
    let flow_a = a.import(PAGE);
    let flow_b = b.import(PAGE);
    assert_ne!(flow_a, flow_b);
    a.import("/noise");
    let job_a = a.scan(Some(&flow_a.to_string()), ALL);
    let job_b = b.scan(Some(&flow_b.to_string()), ALL);
    a.save("main", job_a);
    b.save("main", job_b);
    let file = b.root().join("main.json");
    b.ok(&[
        "baselines",
        "export",
        "main",
        "--output",
        &file.to_string_lossy(),
    ]);
    a.ok(&[
        "baselines",
        "import",
        &file.to_string_lossy(),
        "--name",
        "from-b",
    ]);
    let d = a.diff("main", "from-b");
    assert_eq!(d["status"], "comparable", "{d:#}");
    for kind in ["endpoints", "points", "findings"] {
        let c = &d["counts"][kind];
        assert_eq!(
            (&c["new"], &c["gone"], &c["unevaluated"]),
            (&Value::from(0), &Value::from(0), &Value::from(0)),
            "{kind}: {d:#}"
        );
        assert!(c["unchanged"].as_u64() > Some(0), "{kind}: {d:#}");
    }
}

/// `MANY` lab checks, `lab.n00` up; each reports at every query point,
/// except that in version 2 the last one does not.
fn many_checks(version: u32) -> String {
    let mut out = String::from("local t = require(\"teapot\")\n");
    for i in 0..MANY {
        let report = if version == 2 && i == MANY - 1 {
            ""
        } else {
            r#"ctx:report{ confidence = "firm", evidence = { r } }"#
        };
        let _ = write!(
            out,
            r#"t.check.active{{
  id = "lab.n{i:02}", title = "Check {i}", severity = "low", payloads = 1,
  points = {{ "query" }},
  run = function(ctx)
    local r = ctx:send(ctx.point:with("n{i}"))
    {report}
    return {{}}
  end,
}}
"#
        );
    }
    out
}

/// More than the scan report lists (`LISTED`, 50).
const MANY: usize = 55;

/// th-3kjdw9: a baseline records the scan's whole check set, not the
/// report's first 50, so a check sorted past them is compared; a job that
/// did not record the whole set is partial and no finding of it is gone.
#[test]
fn a_scan_of_more_checks_than_the_report_lists_keeps_its_whole_check_set() {
    let testbed = Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr().port());
    fs::write(
        w.root().join("config/teapot/scripts/lab.lua"),
        many_checks(1),
    )
    .expect("script");
    w.ok(&["scripts", "reload"]);
    let page = w.import(PAGE).to_string();
    let ids: Vec<String> = (0..MANY).map(|i| format!("lab.n{i:02}")).collect();
    let all = ids.join(",");
    let last = ids.last().expect("a check").clone();

    let job_a = w.scan(Some(&page), &all);
    w.save("a", job_a);
    fs::write(
        w.root().join("config/teapot/scripts/lab.lua"),
        many_checks(2),
    )
    .expect("script");
    w.ok(&["scripts", "reload"]);
    let job_b = w.scan(Some(&page), &all);
    w.save("b", job_b);

    let file = w.root().join("a.json");
    w.ok(&[
        "baselines",
        "export",
        "a",
        "--output",
        &file.to_string_lossy(),
    ]);
    let exported: Value = serde_json::from_slice(&fs::read(&file).expect("file")).expect("json");
    assert_eq!(exported["run"]["checks"], serde_json::json!(ids));
    assert_eq!(
        exported["run"]["checks_partial"], false,
        "a new save says the set is whole: {exported:#}"
    );

    let d = w.diff("a", "b");
    assert_eq!(d["status"], "comparable", "{d:#}");
    assert_eq!(class(&d, &last, "page"), is("gone", None));
    assert_eq!(class(&d, "lab.n00", "page"), is("unchanged", None));
    assert_eq!(d["counts"]["findings"]["unchanged"], MANY - 1, "{d:#}");

    // A job row without the whole set (a scan of an older teapot): the
    // report's first 50, marked partial, and no finding is compared.
    w.stop();
    w.write_sql(&format!(
        "UPDATE jobs SET settings = json_remove(settings, '$.checks_all') WHERE id = {job_b};"
    ));
    w.save("b-partial", job_b);
    let d = w.diff("a", "b-partial");
    assert_eq!(d["status"], "incomparable", "{d:#}");
    assert_eq!(d["differences"], serde_json::json!(["check-set"]));
    assert_eq!(d["counts"]["findings"]["gone"], 0, "{d:#}");
    assert_eq!(
        class(&d, &last, "page"),
        is("unevaluated", Some("check-set-unknown"))
    );
    let file = w.root().join("b-partial.json");
    w.ok(&[
        "baselines",
        "export",
        "b-partial",
        "--output",
        &file.to_string_lossy(),
    ]);
    let exported: Value = serde_json::from_slice(&fs::read(&file).expect("file")).expect("json");
    assert_eq!(exported["run"]["checks_partial"], true, "{exported:#}");
    assert_eq!(
        exported["run"]["checks"].as_array().map(Vec::len),
        Some(50),
        "{exported:#}"
    );
}

/// A baseline of 55 checks with a clean evaluation of the 55th at one
/// point, and its finding there when `found`. `whole`: written as a save
/// that recorded the whole check set does; otherwise as an older build
/// wrote one, with the first 50 checks and no `checks_partial` key.
fn of_many_checks(name: &str, whole: bool, found: bool) -> Vec<u8> {
    use teapot_core::findings::{Confidence, FindingState, Severity, fingerprint};
    use teapot_core::redact::Redactor;
    use teapot_core::run_baseline::{
        Endpoint, Finding, Identities, Limits, Planned, Point, Run, RunBaseline, Source,
    };
    const KEY: &str = "s1-0123456789abcdef0123456789abcdef";
    const POINT: &str = "p1:query:page";
    let ids: Vec<String> = (0..MANY).map(|i| format!("lab.n{i:02}")).collect();
    let last = ids[MANY - 1].clone();
    let (checks, checks_partial) = if whole {
        (ids.clone(), Some(false))
    } else {
        (ids[..50].to_vec(), None)
    };
    let findings = if found {
        vec![Finding {
            fingerprint: fingerprint(&last, KEY, Some(POINT)).as_str().to_owned(),
            check: last.clone(),
            endpoint: KEY.to_owned(),
            point: Some(POINT.to_owned()),
            severity: Severity::Low,
            confidence: Confidence::Firm,
            state: FindingState::Open,
            title: "Check 54".to_owned(),
        }]
    } else {
        Vec::new()
    };
    RunBaseline {
        name: name.to_owned(),
        saved: "2026-12-14T00:00:00Z".to_owned(),
        teapot: "0.1.0".to_owned(),
        digest: String::new(),
        source: Source::default(),
        run: Run {
            kind: "scan".to_owned(),
            state: "completed".to_owned(),
            complete: true,
            profile: "standard".to_owned(),
            methods: "get".to_owned(),
            active: true,
            checks,
            checks_partial,
            classes: vec!["query".to_owned()],
            scope: vec!["127.0.0.1".to_owned()],
            planned: Planned {
                endpoints: 1,
                points: 1,
                work: MANY as u64,
            },
            ..Run::default()
        },
        identities: Identities::CURRENT,
        endpoints: vec![Endpoint {
            key: KEY.to_owned(),
            method: "GET".to_owned(),
            origin: "http://127.0.0.1:8080".to_owned(),
            template: "/app".to_owned(),
            checks: Vec::new(),
            unfinished: Vec::new(),
            points: vec![Point {
                id: POINT.to_owned(),
                checks: vec![ids[0].clone(), last],
                unfinished: Vec::new(),
            }],
        }],
        findings,
    }
    .seal(&Redactor::standard(), &Limits::DEFAULT)
    .expect("seals")
    .bytes()
    .to_vec()
}

/// th-2ch40b: a baseline an older build saved of more than 50 checks has
/// evidence for checks past its `run.checks` and no `checks_partial`. It
/// still imports, shows, exports the same bytes and diffs; its set is
/// unknown, so none of its findings is gone.
#[test]
fn a_baseline_an_older_build_saved_of_more_than_50_checks_still_reads_and_marks_nothing_gone() {
    let w = World::offline();
    let old = of_many_checks("old", false, true);
    let text = String::from_utf8(old.clone()).expect("utf-8");
    assert!(
        !text.contains("checks_partial"),
        "as an older build wrote it"
    );
    assert!(text.contains("lab.n54"), "{text}");
    let file = w.root().join("old.json");
    fs::write(&file, &old).expect("file");
    w.ok(&["baselines", "import", &file.to_string_lossy()]);

    let shown = &w.ok(&["baselines", "show", "old"])["baseline"];
    assert_eq!(shown["checks_partial"], true, "{shown:#}");
    assert_eq!(shown["checks"].as_array().map(Vec::len), Some(50));
    let out = w.root().join("old-again.json");
    w.ok(&[
        "baselines",
        "export",
        "old",
        "--output",
        &out.to_string_lossy(),
    ]);
    assert_eq!(fs::read(&out).expect("export"), old, "the same bytes");

    let new = w.root().join("new.json");
    fs::write(&new, of_many_checks("new", true, false)).expect("file");
    w.ok(&["baselines", "import", &new.to_string_lossy()]);
    for (a, b) in [("old", "new"), ("new", "old")] {
        let d = w.diff(a, b);
        assert_eq!(d["counts"]["findings"]["gone"], 0, "{a} {b}: {d:#}");
        assert_eq!(d["differences"], serde_json::json!(["check-set"]));
    }
    let d = w.diff("old", "new");
    assert_eq!(
        class(&d, "lab.n54", "page"),
        is("unevaluated", Some("check-set-unknown"))
    );
}

// ---- Constructed baselines: the snapshots ---------------------------------------

/// A sealed baseline with this build's identities, made without a scan.
#[expect(clippy::too_many_lines, reason = "the two fixtures, field by field")]
fn constructed(name: &str, version: u32) -> Vec<u8> {
    use teapot_core::findings::{Confidence, FindingState, Severity, fingerprint};
    use teapot_core::redact::Redactor;
    use teapot_core::run_baseline::{
        Challenged, Endpoint, Finding, Identities, Limits, Planned, Point, Run, RunBaseline, Source,
    };
    const ONE: &str = "s1-0123456789abcdef0123456789abcdef";
    const TWO: &str = "s1-fedcba9876543210fedcba9876543210";
    const THREE: &str = "s1-00112233445566778899aabbccddeeff";
    let words = |w: &[&str]| w.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let point = |id: &str, checks: &[&str], unfinished: &[&str]| Point {
        id: id.to_owned(),
        checks: words(checks),
        unfinished: words(unfinished),
    };
    let endpoint = |key: &str, host: &str, path: &str, points: Vec<Point>| Endpoint {
        key: key.to_owned(),
        method: "GET".to_owned(),
        origin: format!("http://{host}:8080"),
        template: path.to_owned(),
        checks: Vec::new(),
        unfinished: Vec::new(),
        points,
    };
    let finding = |check: &str, key: &str, id: &str, title: &str| Finding {
        fingerprint: fingerprint(check, key, Some(id)).as_str().to_owned(),
        check: check.to_owned(),
        endpoint: key.to_owned(),
        point: Some(id.to_owned()),
        severity: Severity::High,
        confidence: Confidence::Firm,
        state: FindingState::Open,
        title: title.to_owned(),
    };
    let both = ["lab.flip", "lab.report"];
    let (endpoints, findings, challenged) = if version == 1 {
        (
            vec![
                endpoint(
                    ONE,
                    "app.example.test",
                    "/one",
                    vec![
                        point("p1:query:page", &both, &[]),
                        point("p1:query:x", &both, &[]),
                    ],
                ),
                endpoint(
                    TWO,
                    "cdn.example.test",
                    "/two",
                    vec![point("p1:query:q", &both, &[])],
                ),
                endpoint(
                    THREE,
                    "app.example.test",
                    "/three",
                    vec![point("p1:query:id", &both, &[])],
                ),
            ],
            vec![
                finding("lab.report", ONE, "p1:query:page", "Reflected at page"),
                finding("lab.flip", ONE, "p1:query:page", "Flips at page"),
                finding("lab.flip", ONE, "p1:query:x", "Errors at x later"),
                finding("lab.report", TWO, "p1:query:q", "Reflected at q"),
                finding("lab.report", THREE, "p1:query:id", "Reflected at id"),
            ],
            Challenged::default(),
        )
    } else {
        (
            vec![
                endpoint(
                    ONE,
                    "app.example.test",
                    "/one",
                    vec![
                        point("p1:query:page", &both, &[]),
                        point("p1:query:x", &["lab.report"], &["lab.flip"]),
                        point("p1:query:y", &both, &[]),
                    ],
                ),
                endpoint(
                    TWO,
                    "cdn.example.test",
                    "/two",
                    vec![point("p1:query:q", &both, &[])],
                ),
            ],
            vec![
                finding("lab.report", ONE, "p1:query:page", "Reflected at page"),
                finding("lab.flip", ONE, "p1:query:y", "Flips at y"),
            ],
            Challenged {
                hosts: words(&["cdn.example.test"]),
                partial: false,
            },
        )
    };
    let baseline = RunBaseline {
        name: name.to_owned(),
        saved: "2026-12-14T00:00:00Z".to_owned(),
        teapot: "0.1.0".to_owned(),
        digest: String::new(),
        source: Source {
            job: u64::from(version) * 100,
            ..Source::default()
        },
        run: Run {
            kind: "scan".to_owned(),
            state: "completed".to_owned(),
            complete: true,
            profile: "standard".to_owned(),
            methods: "get".to_owned(),
            active: true,
            checks: words(&both),
            checks_partial: Some(false),
            classes: words(&["query"]),
            scope: words(&["app.example.test", "cdn.example.test"]),
            planned: Planned {
                endpoints: 3,
                points: 4,
                work: 8,
            },
            challenged,
            ..Run::default()
        },
        identities: Identities::CURRENT,
        endpoints,
        findings,
    };
    baseline
        .seal(&Redactor::standard(), &Limits::DEFAULT)
        .expect("seals")
        .bytes()
        .to_vec()
}

#[test]
fn the_diff_of_two_constructed_baselines_is_the_same_text_and_json_every_time() {
    let w = World::offline();
    for (name, version) in [("main", 1), ("ci", 2)] {
        let file = w.root().join(format!("{name}.json"));
        fs::write(&file, constructed(name, version)).expect("file");
        w.ok(&["baselines", "import", &file.to_string_lossy()]);
    }
    let out = w.run(&["baselines", "diff", "main", "ci"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert_eq!(
        stdout(&w.run(&["baselines", "diff", "main", "ci"])),
        text,
        "the same bytes twice"
    );
    insta::assert_snapshot!("baselines_diff_text", text);
    let json = stdout(&w.run(&["baselines", "diff", "main", "ci", "--json"]));
    assert_eq!(
        stdout(&w.run(&["baselines", "diff", "main", "ci", "--json"])),
        json
    );
    let (_, value) = w.json(&["baselines", "diff", "main", "ci"]);
    insta::assert_snapshot!(
        "baselines_diff_json",
        serde_json::to_string_pretty(&value).expect("json")
    );
    let d = &value["diff"];
    assert_eq!(class(d, "lab.report", "page"), is("unchanged", None));
    assert_eq!(class(d, "lab.flip", "page"), is("gone", None));
    assert_eq!(
        class(d, "lab.flip", "x"),
        is("unevaluated", Some("unfinished"))
    );
    assert_eq!(class(d, "lab.flip", "y"), is("new", Some("no-evidence")));
    assert_eq!(
        class(d, "lab.report", "q"),
        is("unevaluated", Some("challenged"))
    );
    assert_eq!(
        class(d, "lab.report", "id"),
        is("unevaluated", Some("no-evidence"))
    );
}

#[test]
fn an_unknown_or_invalid_name_is_refused_with_a_fix() {
    let w = World::offline();
    let (exit, value) = w.json(&["baselines", "diff", "main", "ci"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "unknown-baseline", "{value:#}");
    let (exit, value) = w.json(&["baselines", "diff", "main", "a/b"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "invalid-baseline-name",
        "{value:#}"
    );
}
