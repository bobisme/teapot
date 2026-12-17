//! CLI tests of `baselines save|list|show|export|import` (bn-i3c1, M6.5,
//! notes/m6-5-layout.md, plan 9.15), and the bone's `SURFACE`.
//!
//! Against the testbed on loopback, through the real binary: a private
//! project, an engine under a pass, two lab checks in the private XDG
//! config (`lab.report` reports at every query point, `lab.quiet` sends one
//! request and reports nothing). Flows are imported from a HAR, so nothing
//! is sent to record them.
//!
//! Covered: two projects whose flows have other IDs save the same baseline
//! (same digest, same endpoints and findings); a baseline of one scan keeps
//! out the endpoints, checks and findings only a later scan saw; an export
//! cut off by the file size limit leaves the last whole file; a file of an
//! unsupported version, a changed file and a file that is no baseline are
//! refused with a fix and write nothing; a secret in a template, a finding
//! title or a scope entry is in no stored row and no exported byte; the
//! JSON of every command matches the published schema.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::registry::error_schema;
use teapot_core::run_baseline::Limits;
use teapot_store::project::ProjectDir;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use crate::m5_surface::{Case, Surface};
use crate::scan::import_get;

/// The surface of `baselines` (`m6_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-i3c1",
    commands: &[
        "baselines.save",
        "baselines.list",
        "baselines.show",
        "baselines.export",
        "baselines.import",
    ],
    structural_only: &[
        (
            "baselines.save",
            "a scratch project has no finished scan; m6_5_baselines.rs checks every save against the schema",
        ),
        (
            "baselines.show",
            "a scratch project has no baseline; m6_5_baselines.rs checks every show against the schema",
        ),
        (
            "baselines.export",
            "a scratch project has no baseline; m6_5_baselines.rs checks every export against the schema",
        ),
        (
            "baselines.import",
            "a scratch project has no baseline file; m6_5_baselines.rs checks every import against the schema",
        ),
    ],
    example_exits: &[
        // The scratch project of the examples has no job and no baseline.
        ("teapot baselines save main --job 7", 1),
        ("teapot baselines save main --job 9 --replace", 1),
        ("teapot baselines show main", 1),
        ("teapot baselines export main --output baseline.json", 1),
        ("teapot baselines import ./baseline.json", 1),
        (
            "teapot baselines import ./baseline.json --name main-old --replace",
            1,
        ),
    ],
    no_captured: &[
        (
            "baselines.save",
            "names, counts, check IDs, shape keys, digests and redacted templates and titles; never a byte a peer sent",
        ),
        (
            "baselines.list",
            "names, counts, digests and times; never a byte a peer sent",
        ),
        (
            "baselines.show",
            "shape keys, point IDs, fingerprints, check IDs and redacted templates and titles; never a byte a peer sent",
        ),
        (
            "baselines.export",
            "the file's name, path, digest and size; the file holds no request or response",
        ),
        (
            "baselines.import",
            "names, counts, check IDs, shape keys, digests and redacted templates and titles; never a byte a peer sent",
        ),
    ],
    real_output,
    printed_as_is: &[
        // The testbed world has no baseline and no job 7.
        ("teapot baselines save main --job 7", 1),
        ("teapot baselines list", 0),
        ("teapot baselines export main --output baseline.json", 1),
        (
            "teapot baselines export main --output /absolute/path/baseline.json",
            1,
        ),
        ("teapot baselines import ./baseline.json", 1),
        ("teapot baselines import /absolute/path/baseline.json", 1),
        ("teapot jobs list --kind scan", 0),
        ("teapot projects verify", 0),
        ("teapot sitemap show", 0),
        ("teapot version", 0),
    ],
    printed_templates: &[
        (
            "teapot baselines export {} --output baseline.json",
            "teapot/tests/cli/m6_5_baselines.rs",
        ),
        (
            "teapot baselines import {}",
            "teapot/tests/cli/m6_5_baselines.rs",
        ),
        (
            "teapot baselines save {} --job {} --allow-incomplete",
            "teapot/tests/cli/m6_5_baselines.rs",
        ),
        (
            "teapot scan status {}",
            "teapot/tests/cli/m6_5_baselines.rs",
        ),
    ],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    case(&["baselines", "list"], &[0]);
    case(&["baselines", "show", "main"], &[1]);
    case(&["baselines", "save", "main", "--job", "1"], &[1]);
    case(&["baselines", "save", "-bad", "--job", "1"], &[1]);
}

/// `lab.report` reports a firm finding at every query point; `lab.quiet`
/// sends one request and reports nothing.
const CHECKS: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.report", title = "Reports at every point", severity = "medium", payloads = 1,
  points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("v1"))
    ctx:report{ confidence = "firm", evidence = { r } }
    return {}
  end,
}
t.check.active{
  id = "lab.quiet", title = "Reports nothing", severity = "info", payloads = 1,
  points = { "query" },
  run = function(ctx)
    ctx:send(ctx.point:with("q1"))
    return {}
  end,
}
"#;

const PAGE: &str = "/app/vuln/xss/html?page=1";
const OTHER: &str = "/hello?x=1";

/// A compact JWT: the redaction rules mask it wherever it is.
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2VjcmV0bWFya2Vyc2lnbmF0dXJl";

struct World {
    tmp: tempfile::TempDir,
    port: u16,
}

impl World {
    /// A project with no engine and no testbed: what an import needs.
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

    /// A project, the lab checks, and an engine under a pass for the
    /// testbed at `port`, the testbed in scope.
    fn new(port: u16) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        fs::write(tmp.path().join("config/teapot/scripts/lab.lua"), CHECKS).expect("script");
        let w = Self { tmp, port };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        w.write_pass();
        w.start();
        w.ok(&["scope", "add", "127.0.0.1"]);
        w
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
            "format = 1\nid = \"teapot-baselines-cli\"\nname = \"teapot baselines cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-i3c1\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = 1000\n",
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

    /// The error of a command that must fail with `exit`.
    fn fails(&self, args: &[&str], exit: i32) -> Value {
        let (got, value) = self.json(args);
        assert_eq!(got, exit, "{args:?}: {value:#}");
        value["error"].clone()
    }

    /// A `GET path` flow imported from a HAR: nothing is sent.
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

    /// `baselines save name --job job` and its baseline summary.
    fn save(&self, name: &str, job: u64) -> Value {
        let value = self.ok(&["baselines", "save", name, "--job", &job.to_string()]);
        body(&value)["baseline"].clone()
    }

    fn show(&self, name: &str) -> Value {
        body(&self.ok(&["baselines", "show", name])).clone()
    }

    fn export(&self, name: &str, file: &Path) -> Value {
        let value = self.ok(&[
            "baselines",
            "export",
            name,
            "--output",
            &file.to_string_lossy(),
        ]);
        body(&value).clone()
    }

    fn names(&self) -> Vec<String> {
        body(&self.ok(&["baselines", "list"]))["baselines"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|b| b["name"].as_str().expect("a name").to_owned())
            .collect()
    }

    /// Every stored row of the two baseline tables, as text.
    fn rows(&self) -> String {
        let conn = teapot_store::open::open_read(&ProjectDir::new(self.project())).expect("open");
        let mut out = String::new();
        for table in ["run_baselines", "run_baseline_items"] {
            let mut stmt = conn
                .prepare(&format!("SELECT * FROM {table}"))
                .expect("prepare");
            let columns = stmt.column_count();
            let mut rows = stmt.query([]).expect("query");
            while let Some(row) = rows.next().expect("row") {
                for c in 0..columns {
                    let _ = write!(out, "{:?} ", row.get_ref(c).expect("cell"));
                }
                out.push('\n');
            }
        }
        out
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

/// The value under the envelope's one collection key.
fn body(value: &Value) -> &Value {
    let map = value.as_object().expect("an envelope");
    map.iter()
        .find(|(k, _)| *k != "advice")
        .map(|(_, v)| v)
        .expect("a collection key")
}

/// The printed `Next:` line without the `--project` the CLI adds.
fn next_of(value: &Value) -> String {
    value["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "next")
        .and_then(|a| a["command"].as_str())
        .map_or_else(
            || panic!("no next line in {value:#}"),
            |c| c.split(" --project ").next().unwrap_or(c).to_owned(),
        )
}

/// The parts of a baseline file the digest covers.
fn content(file: &Path) -> Value {
    let v: Value = serde_json::from_slice(&fs::read(file).expect("file")).expect("JSON");
    serde_json::json!({
        "digest": v["digest"],
        "identities": v["identities"],
        "run": v["run"],
        "endpoints": v["endpoints"],
        "findings": v["findings"],
    })
}

#[test]
fn two_projects_whose_flows_have_other_ids_save_the_same_baseline() {
    let testbed = Testbed::start().expect("testbed");
    let port = testbed.http_addr().port();
    let a = World::new(port);
    let b = World::new(port);
    // Project b imports two other flows first: its flow of PAGE has another ID.
    b.import("/hello");
    b.import("/hello?y=2");
    let flow_a = a.import(PAGE);
    let flow_b = b.import(PAGE);
    assert_ne!(flow_a, flow_b);
    let job_a = a.scan(Some(&flow_a.to_string()), "lab.report,lab.quiet");
    let job_b = b.scan(Some(&flow_b.to_string()), "lab.report,lab.quiet");
    let saved_a = a.save("main", job_a);
    let saved_b = b.save("main", job_b);
    assert_eq!(saved_a["endpoints"], 1, "{saved_a:#}");
    assert!(saved_a["points"].as_u64() >= Some(1), "{saved_a:#}");
    assert!(saved_a["findings"].as_u64() >= Some(1), "{saved_a:#}");
    assert_eq!(saved_a["checks"], 2, "{saved_a:#}");
    assert_eq!(saved_a["complete"], true, "{saved_a:#}");
    assert_eq!(saved_a["origin"], "saved");
    assert_eq!(saved_a["job"], job_a);
    assert_eq!(
        saved_a["digest"], saved_b["digest"],
        "{saved_a:#}\n{saved_b:#}"
    );

    let file_a = a.root().join("a.json");
    let file_b = b.root().join("b.json");
    let exported = a.export("main", &file_a);
    b.export("main", &file_b);
    assert_eq!(exported["mode"], "0600");
    assert_eq!(exported["version"], 1);
    assert_eq!(exported["digest"], saved_a["digest"]);
    let mode = fs::metadata(&file_a).expect("file").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(content(&file_a), content(&file_b));
    let text = fs::read_to_string(&file_a).expect("file");
    assert!(
        text.starts_with(r#"{"format":"teapot-baseline","version":1,"#),
        "{text}"
    );

    // The file loads back into the other project, under another name.
    let imported = body(&b.ok(&[
        "baselines",
        "import",
        &file_a.to_string_lossy(),
        "--name",
        "from-a",
    ]))
    .clone();
    assert_eq!(imported["result"], "saved");
    assert_eq!(imported["baseline"]["origin"], "imported");
    assert_eq!(imported["baseline"]["job"], Value::Null);
    assert_eq!(imported["baseline"]["digest"], saved_a["digest"]);
    assert_eq!(b.names(), ["from-a", "main"]);
    let shown_a = a.show("main");
    let shown_b = b.show("from-a");
    assert_eq!(shown_a["endpoints"], shown_b["endpoints"]);
    assert_eq!(shown_a["findings"], shown_b["findings"]);
    assert_eq!(
        shown_a["checks"],
        serde_json::json!(["lab.quiet", "lab.report"])
    );
    assert_eq!(shown_a["scope"], serde_json::json!(["127.0.0.1"]));

    // A name in use is refused unless --replace, which replaces it.
    let file = file_a.to_string_lossy();
    let error = b.fails(&["baselines", "import", &file, "--name", "from-a"], 1);
    assert_eq!(error["reason"], "baseline-exists", "{error:#}");
    let replaced = b.ok(&[
        "baselines",
        "import",
        &file,
        "--name",
        "from-a",
        "--replace",
    ]);
    assert_eq!(body(&replaced)["result"], "replaced");
    // Its Next: line runs as printed.
    let next = next_of(&replaced);
    assert_eq!(
        next,
        "teapot baselines export from-a --output baseline.json"
    );
    let exported = a.ok(&["baselines", "export", "main", "--output", "baseline.json"]);
    assert_eq!(
        next_of(&exported),
        format!(
            "teapot baselines import {}",
            fs::canonicalize(a.root())
                .expect("root")
                .join("baseline.json")
                .display()
        )
    );
}

#[test]
fn a_baseline_of_one_scan_keeps_out_what_a_later_scan_saw() {
    let testbed = Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr().port());
    let page = w.import(PAGE);
    w.import(OTHER);
    // The first scan: one flow, one check. The second: both flows, both
    // checks, so it tests PAGE's endpoint again and reports its finding again.
    let first = w.scan(Some(&page.to_string()), "lab.report");
    let second = w.scan(None, "lab.report,lab.quiet");
    let one = w.save("first", first);
    let two = w.save("second", second);
    assert_eq!(one["endpoints"], 1, "{one:#}");
    assert_eq!(two["endpoints"], 2, "{two:#}");
    assert_eq!(one["checks"], 1);
    assert_eq!(two["checks"], 2);
    assert!(one["evaluations"].as_u64() < two["evaluations"].as_u64());

    let shown_one = w.show("first");
    let shown_two = w.show("second");
    let keys = |v: &Value, field: &str, key: &str| -> Vec<String> {
        v[field]
            .as_array()
            .expect("rows")
            .iter()
            .map(|e| e[key].as_str().expect("a key").to_owned())
            .collect()
    };
    let endpoints_one = keys(&shown_one, "endpoints", "key");
    let endpoints_two = keys(&shown_two, "endpoints", "key");
    assert_eq!(endpoints_one.len(), 1);
    assert!(endpoints_two.contains(&endpoints_one[0]));
    // The finding the second scan reported again is in both; the one only
    // the second scan reported (at OTHER) is only in the second.
    let found_one = keys(&shown_one, "findings", "endpoint");
    let found_two = keys(&shown_two, "findings", "endpoint");
    assert_eq!(found_one, endpoints_one, "{shown_one:#}");
    assert_eq!(found_two.len(), 2, "{shown_two:#}");
    assert_eq!(
        keys(&shown_one, "findings", "fingerprint")[0],
        keys(&shown_two, "findings", "fingerprint")
            .into_iter()
            .find(|f| shown_two["findings"]
                .as_array()
                .expect("rows")
                .iter()
                .any(|r| r["fingerprint"] == *f && r["endpoint"] == *endpoints_one[0]))
            .expect("the shared finding")
    );
    // The first baseline saw lab.report only, even at the shared endpoint.
    assert_eq!(shown_one["checks"], serde_json::json!(["lab.report"]));
    let shared = |v: &Value| {
        v["endpoints"]
            .as_array()
            .expect("rows")
            .iter()
            .find(|e| e["key"] == *endpoints_one[0])
            .expect("the shared endpoint")["evaluations"]
            .as_u64()
            .expect("a count")
    };
    assert_eq!(shared(&shown_two), 2 * shared(&shown_one));

    // A job that is no scan, or no job, is refused and writes nothing.
    let before = w.rows();
    let error = w.fails(&["baselines", "save", "third", "--job", "99"], 1);
    assert_eq!(error["reason"], "no-such-job", "{error:#}");
    let error = w.fails(&["baselines", "save", ".hidden", "--job", "1"], 1);
    assert_eq!(error["reason"], "invalid-baseline-name", "{error:#}");
    let error = w.fails(
        &["baselines", "save", "first", "--job", &second.to_string()],
        1,
    );
    assert_eq!(error["reason"], "baseline-exists", "{error:#}");
    assert_eq!(w.rows(), before);
    // --replace saves the later scan under the name.
    let replaced = body(&w.ok(&[
        "baselines",
        "save",
        "first",
        "--job",
        &second.to_string(),
        "--replace",
    ]))
    .clone();
    assert_eq!(replaced["result"], "replaced");
    assert_eq!(replaced["baseline"]["digest"], two["digest"]);
}

/// The fix of a refused import, without `--project`.
fn fix_of(error: &Value) -> &str {
    let fix = error["fix"].as_str().expect("a fix");
    fix.split(" --project ").next().unwrap_or(fix)
}

#[test]
fn a_file_of_another_version_a_changed_file_and_no_baseline_are_refused_and_write_nothing() {
    let testbed = Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr().port());
    let flow = w.import(PAGE);
    let job = w.scan(Some(&flow.to_string()), "lab.report");
    w.save("main", job);
    let good = w.root().join("good.json");
    w.export("main", &good);
    let text = fs::read_to_string(&good).expect("file");
    let before = w.rows();
    let refused = |name: &str, bytes: &str| {
        let file = w.root().join(name);
        fs::write(&file, bytes).expect("file");
        let error = w.fails(
            &[
                "baselines",
                "import",
                &file.to_string_lossy(),
                "--name",
                "other",
            ],
            1,
        );
        assert_eq!(w.rows(), before, "{name} wrote a row");
        error
    };

    let error = refused(
        "v2.json",
        &text.replacen("\"version\":1,", "\"version\":2,", 1),
    );
    assert_eq!(error["reason"], "baseline-version-unsupported", "{error:#}");
    let message = error["message"].as_str().expect("a message");
    assert!(message.contains("version 2"), "{message}");
    assert!(message.contains("version 1"), "{message}");
    assert!(message.contains("nothing was written"), "{message}");
    assert_eq!(fix_of(&error), "teapot version");

    let error = refused(
        "identity.json",
        &text.replacen("\"fingerprint\":1", "\"fingerprint\":9", 1),
    );
    assert_eq!(
        error["reason"], "baseline-identity-unsupported",
        "{error:#}"
    );

    let changed = text.replacen("\"active\":true", "\"active\":false", 1);
    assert_ne!(changed, text);
    let error = refused("changed.json", &changed);
    assert_eq!(error["reason"], "baseline-digest-mismatch", "{error:#}");

    let error = refused("other.json", "{\"log\": {\"version\": \"1.2\"}}");
    assert_eq!(error["reason"], "not-a-baseline", "{error:#}");
    assert_eq!(
        fix_of(&error),
        "teapot baselines export main --output baseline.json"
    );

    let error = refused("cut.json", &text[..text.len() / 2]);
    assert_eq!(error["reason"], "baseline-malformed", "{error:#}");

    let error = refused(
        "unknown.json",
        &text.replacen("\"version\":1,", "\"version\":1,\"extra\":1,", 1),
    );
    assert_eq!(error["reason"], "baseline-malformed", "{error:#}");

    // No such file; a directory.
    let error = w.fails(&["baselines", "import", "missing.json"], 1);
    assert_eq!(error["reason"], "cannot-read-file", "{error:#}");
    let error = w.fails(&["baselines", "import", &w.root().to_string_lossy()], 1);
    assert_eq!(error["reason"], "cannot-read-file", "{error:#}");
    assert_eq!(w.rows(), before);

    // Its own file loads, and its Next: line runs as printed.
    let imported = w.ok(&[
        "baselines",
        "import",
        &good.to_string_lossy(),
        "--name",
        "other",
    ]);
    assert_eq!(body(&imported)["baseline"]["origin"], "imported");
    let next = next_of(&imported);
    assert_eq!(next, "teapot baselines export other --output baseline.json");
    w.ok(&["baselines", "export", "other", "--output", "baseline.json"]);
}

#[test]
fn a_secret_in_a_template_a_title_or_the_scope_is_in_no_row_and_no_exported_byte() {
    let testbed = Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr().port());
    let flow = w.import(PAGE);
    let job = w.scan(Some(&flow.to_string()), "lab.report");
    // What a scan cannot be given on loopback, written in: a token in the
    // endpoint's template, the finding's title and the scan's scope.
    w.stop();
    w.write_sql(&format!(
        "UPDATE sitemap_nodes SET template = template || '/{JWT}';\n\
         UPDATE findings SET title = 'leaked Bearer {JWT}';\n\
         UPDATE jobs SET scope = json_insert(scope, '$[#]', json('{{\"host\":\"app.example.test\",\"path\":\"/t/{JWT}\"}}')) WHERE id = {job};"
    ));
    let saved = w.ok(&["baselines", "save", "main", "--job", &job.to_string()]);
    assert!(body(&saved)["masked"].as_u64() >= Some(2), "{saved:#}");
    assert!(
        saved["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "masked"),
        "{saved:#}"
    );
    let file = w.root().join("main.json");
    w.export("main", &file);
    let text = fs::read_to_string(&file).expect("file");
    assert!(!text.contains(JWT), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    let rows = w.rows();
    assert!(!rows.contains(JWT), "{rows}");
    let shown = w.ok(&["baselines", "show", "main"]).to_string();
    assert!(!shown.contains(JWT), "{shown}");
    let out = w.run(&["baselines", "show", "main"]);
    assert!(!stdout(&out).contains(JWT));

    // A file made elsewhere with the token in it and a digest that matches
    // its content: the export rules run over it again before a row is
    // written.
    let mut b =
        teapot_core::run_baseline::read(text.as_bytes(), &Limits::DEFAULT).expect("a baseline");
    b.name = "hostile".to_owned();
    b.endpoints[0].template = format!("/reset/{JWT}");
    b.findings[0].title = format!("leaked Bearer {JWT}");
    b.digest = b.content_digest();
    let bytes = b.to_bytes();
    assert!(String::from_utf8_lossy(&bytes).contains(JWT));
    let path = w.root().join("hostile.json");
    fs::write(&path, bytes).expect("file");
    let value = w.ok(&["baselines", "import", &path.to_string_lossy()]);
    assert!(!value.to_string().contains(JWT), "{value:#}");
    assert!(body(&value)["masked"].as_u64() >= Some(2), "{value:#}");
    assert!(!w.rows().contains(JWT));
    let shown = w.ok(&["baselines", "show", "hostile"]).to_string();
    assert!(!shown.contains(JWT), "{shown}");
    assert!(shown.contains("[REDACTED]"), "{shown}");
}

/// `file`'s baseline with `n` endpoints like its first, under `name`: a
/// file of a few hundred KiB, as a large project's would be.
fn grown(file: &Path, name: &str, n: u32) -> Vec<u8> {
    let mut b = teapot_core::run_baseline::read(&fs::read(file).expect("file"), &Limits::DEFAULT)
        .expect("a baseline");
    let first = b.endpoints[0].clone();
    for i in 0..n {
        let mut e = first.clone();
        e.key = format!("s1-{i:032x}");
        e.template = format!("/grown/{i}");
        b.endpoints.push(e);
    }
    name.clone_into(&mut b.name);
    b.seal(&teapot_core::redact::Redactor::standard(), &Limits::DEFAULT)
        .expect("seals")
        .bytes()
        .to_vec()
}

#[test]
fn an_export_cut_off_partway_leaves_the_last_whole_file() {
    let testbed = Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr().port());
    let page = w.import(PAGE);
    let job = w.scan(Some(&page.to_string()), "lab.report");
    w.save("small", job);
    let file = w.root().join("out").join("baseline.json");
    fs::create_dir_all(file.parent().expect("dir")).expect("dir");
    w.export("small", &file);
    let whole = fs::read(&file).expect("file");
    // A large baseline, through a file: it is checked and stored whole.
    let large = w.root().join("large.json");
    fs::write(&large, grown(&file, "large", 2000)).expect("file");
    let imported = w.ok(&["baselines", "import", &large.to_string_lossy()]);
    assert_eq!(
        body(&imported)["baseline"]["endpoints"],
        2001,
        "{imported:#}"
    );
    // The engine writes an export itself: offline, the CLI process does.
    w.stop();
    // 128 blocks of the shell's `ulimit -f` (512 or 1024 bytes) is above the
    // 32 KiB `-shm` file SQLite needs to read, and below the large export:
    // that export is cut off partway, and SIGXFSZ ends the process.
    let size = w.export("large", &w.root().join("again.json"))["bytes"]
        .as_u64()
        .expect("a size");
    assert!(size > 2 * 128 * 1024, "{size}");
    let output = file.to_string_lossy();
    let cut = teapot_command(
        w.root(),
        &w.project(),
        &["baselines", "export", "large", "--output", &output],
    );
    let mut sh = Command::new("/bin/sh"); // skip-guard: a fixture program, run with expect: the test fails without it
    sh.args(["-c", "ulimit -c 0; ulimit -f 128; exec \"$0\" \"$@\""])
        .arg(cut.get_program())
        .args(cut.get_args())
        .current_dir(w.root());
    for (key, value) in cut.get_envs() {
        match value {
            Some(v) => sh.env(key, v),
            None => sh.env_remove(key),
        };
    }
    let out = sh.output().expect("sh runs");
    // SIGXFSZ (25 on Linux) ended it.
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&out.status),
        Some(25),
        "{:?} {}{}",
        out.status,
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(fs::read(&file).expect("file"), whole);
    // The write began: the cut-off temporary file is beside it, at the limit.
    let temps: Vec<_> = fs::read_dir(file.parent().expect("dir"))
        .expect("dir")
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".baseline.json.tmp-")
        })
        .map(|e| e.metadata().expect("meta").len())
        .collect();
    assert_eq!(temps.len(), 1, "{temps:?}");
    assert!(temps[0] >= 64 * 1024 && temps[0] < size, "{temps:?}");
    // The file that is left is whole: it loads.
    let imported = w.ok(&[
        "baselines",
        "import",
        &file.to_string_lossy(),
        "--name",
        "again",
    ]);
    assert_eq!(body(&imported)["baseline"]["endpoints"], 1);
}

#[test]
fn an_incomplete_or_running_scan_is_not_saved_unless_asked() {
    let testbed = Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr().port());
    let flow = w.import(PAGE);
    let job = w.scan(Some(&flow.to_string()), "lab.report");
    // The scan's stored state as a stopped scan's.
    w.stop();
    w.write_sql(&format!(
        "UPDATE jobs SET state = 'stopped', end_reason = 'stop' WHERE id = {job};"
    ));
    w.start();
    let error = w.fails(&["baselines", "save", "main", "--job", &job.to_string()], 1);
    assert_eq!(error["reason"], "run-incomplete", "{error:#}");
    assert_eq!(
        fix_of(&error),
        format!("teapot baselines save main --job {job} --allow-incomplete")
    );
    let saved = w.ok(&[
        "baselines",
        "save",
        "main",
        "--job",
        &job.to_string(),
        "--allow-incomplete",
    ]);
    assert_eq!(body(&saved)["baseline"]["complete"], false, "{saved:#}");
    assert!(
        saved["advice"].to_string().contains("baseline-incomplete"),
        "{saved:#}"
    );
    // A job that has not ended (an engine would end it when it starts, so
    // the save runs offline).
    w.stop();
    w.write_sql(&format!(
        "UPDATE jobs SET state = 'running', end_reason = NULL, ended_at = NULL WHERE id = {job};"
    ));
    let error = w.fails(
        &["baselines", "save", "again", "--job", &job.to_string()],
        1,
    );
    assert_eq!(error["reason"], "job-running", "{error:#}");
    assert!(
        fix_of(&error) == format!("teapot scan status {job}"),
        "{error:#}"
    );
}

#[test]
fn the_baselines_guide_runs_as_printed_after_a_scan() {
    let testbed = Testbed::start().expect("testbed");
    let w = World::new(testbed.http_addr().port());
    let flow = w.import(PAGE);
    let lines = crate::m6_surface::guide_commands("baselines");
    assert_eq!(lines[0], "teapot scan start --wait --yes --json");
    // The first step scans with every check of the profile; here the lab
    // check stands in for them, so the job is this test's own.
    let job = w.scan(Some(&flow.to_string()), "lab.report").to_string();
    for line in &lines[1..] {
        let mut words: Vec<String> = crate::m6_surface::command_args(line)
            .into_iter()
            .map(|word| if word == "7" { job.clone() } else { word })
            .collect();
        // bn-3ba1's CI steps scan as the first step does: the lab check
        // stands in for the profile's, at the flow of the baseline's scan.
        if line.starts_with("teapot scan start") {
            let at = words.iter().position(|w| w == "start").expect("start") + 1;
            let fixed = [
                flow.to_string(),
                "--checks".to_owned(),
                "lab.report".to_owned(),
            ];
            words.splice(at..at, fixed);
        }
        let args: Vec<&str> = words.iter().map(String::as_str).collect();
        let (exit, value) = w.json(&args);
        assert_eq!(exit, 0, "{line}: {value:#}");
    }
    // bn-3rkk's steps save `ci` from the same job and compare the two.
    assert_eq!(w.names(), ["ci", "main"]);
    assert_eq!(w.show("main")["baseline"]["origin"], "imported");
}

// ---- Review round 1 (cr-28i2zc): canaries and diagnostics -------------------------

const AKIA: &str = "AKIAIOSFODNN7EXAMPLE";
const CANARY_JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.Y2FuYXJ5c2lnbmF0dXJlY2FuYXJ5";

/// A valid baseline with every list filled: an endpoint check, a point and
/// a finding at it. Made with the product's own `assemble`, no scan.
fn base() -> teapot_core::run_baseline::RunBaseline {
    use teapot_core::findings::{Confidence, FindingState, Severity, fingerprint};
    use teapot_core::run_baseline::{
        EndpointFacts, Evidence, Finding, Head, Run, Source, Test, assemble,
    };
    const SHAPE: &str = "s1-0123456789abcdef0123456789abcdef";
    let words = |w: &[&str]| w.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let head = Head {
        name: "main".to_owned(),
        saved: "2026-12-14T00:00:00Z".to_owned(),
        teapot: "0.1.0".to_owned(),
        source: Source {
            job: 7,
            ..Source::default()
        },
        run: Run {
            kind: "scan".to_owned(),
            state: "completed".to_owned(),
            complete: true,
            profile: "standard".to_owned(),
            methods: "get".to_owned(),
            active: true,
            checks: words(&["lab.report"]),
            classes: words(&["query"]),
            scope: words(&["127.0.0.1"]),
            ..Run::default()
        },
    };
    let test = |point: Option<&str>| Test {
        shape_key: SHAPE.to_owned(),
        point_id: point.map(str::to_owned),
        check: "lab.report".to_owned(),
        clean: true,
    };
    let evidence = Evidence {
        tests: vec![test(Some("p1:query:page")), test(None)],
        endpoints: vec![EndpointFacts {
            shape_key: SHAPE.to_owned(),
            method: "GET".to_owned(),
            origin: "http://127.0.0.1:8080".to_owned(),
            template: "/a".to_owned(),
        }],
        findings: vec![Finding {
            fingerprint: fingerprint("lab.report", SHAPE, Some("p1:query:page"))
                .as_str()
                .to_owned(),
            check: "lab.report".to_owned(),
            endpoint: SHAPE.to_owned(),
            point: Some("p1:query:page".to_owned()),
            severity: Severity::High,
            confidence: Confidence::Firm,
            state: FindingState::Open,
            title: "Found".to_owned(),
        }],
    };
    assemble(
        head,
        evidence,
        &teapot_core::redact::Redactor::standard(),
        &Limits::DEFAULT,
    )
    .expect("builds")
    .into_baseline()
}

type Edit = fn(&mut teapot_core::run_baseline::RunBaseline, &str);

/// Every string field of the format with a way to put `c` in it (the
/// field-class list of review th-3sqdct; the enums are edited as text in
/// [`enum_cases`]).
const FIELDS: &[(&str, Edit)] = &[
    ("name", |b, c| c.clone_into(&mut b.name)),
    ("saved", |b, c| {
        b.saved = format!("token={c}");
    }),
    ("teapot", |b, c| {
        b.teapot = format!("0.1.0-{c}");
    }),
    ("digest", |b, c| {
        b.digest = format!("sha256:{c}");
    }),
    ("source.accounting_run", |b, c| {
        b.source.accounting_run = Some(c.to_owned());
    }),
    ("source.started", |b, c| {
        b.source.started = Some(format!("token={c}"));
    }),
    ("source.ended", |b, c| {
        b.source.ended = Some(c.to_owned());
    }),
    ("run.kind", |b, c| c.clone_into(&mut b.run.kind)),
    ("run.state", |b, c| c.clone_into(&mut b.run.state)),
    ("run.end_reason", |b, c| {
        b.run.end_reason = Some(c.to_owned());
    }),
    ("run.incomplete", |b, c| {
        b.run.complete = false;
        b.run.incomplete = Some(c.to_owned());
    }),
    ("run.profile", |b, c| c.clone_into(&mut b.run.profile)),
    ("run.checks", |b, c| b.run.checks.push(c.to_owned())),
    ("run.classes", |b, c| b.run.classes.push(c.to_owned())),
    ("run.methods", |b, c| c.clone_into(&mut b.run.methods)),
    ("run.session", |b, c| {
        b.run.session = Some(format!("token={c}"));
    }),
    ("run.scope", |b, c| {
        b.run.scope.push(format!("api.example.test key {c}"));
    }),
    ("endpoints.key", |b, c| {
        c.clone_into(&mut b.endpoints[0].key);
    }),
    ("endpoints.method", |b, c| {
        c.clone_into(&mut b.endpoints[0].method);
    }),
    ("endpoints.origin", |b, c| {
        b.endpoints[0].origin = format!("http://{c}@127.0.0.1:1");
    }),
    ("endpoints.template", |b, c| {
        b.endpoints[0].template = format!("/x?token={c}");
    }),
    ("endpoints.checks", |b, c| {
        b.endpoints[0].checks.push(c.to_owned());
    }),
    ("endpoints.unfinished", |b, c| {
        b.endpoints[0].unfinished.push(c.to_owned());
    }),
    ("points.id", |b, c| {
        b.endpoints[0].points[0].id = format!("p1:query:{c}");
    }),
    ("points.checks", |b, c| {
        b.endpoints[0].points[0].checks.push(c.to_owned());
    }),
    ("points.unfinished", |b, c| {
        b.endpoints[0].points[0].unfinished.push(c.to_owned());
    }),
    ("findings.fingerprint", |b, c| {
        c.clone_into(&mut b.findings[0].fingerprint);
    }),
    ("findings.check", |b, c| {
        c.clone_into(&mut b.findings[0].check);
    }),
    ("findings.endpoint", |b, c| {
        c.clone_into(&mut b.findings[0].endpoint);
    }),
    ("findings.point", |b, c| {
        b.findings[0].point = Some(format!("p1:query:{c}"));
    }),
    ("findings.title", |b, c| {
        b.findings[0].title = format!("leaked {c}");
    }),
];

/// The enum fields, with `c` as their value in the file's text.
fn enum_cases(file: &str, c: &str) -> Vec<String> {
    ["severity\":\"high", "confidence\":\"firm", "state\":\"open"]
        .iter()
        .map(|from| {
            let key = from.split('"').next().unwrap_or_default();
            file.replacen(from, &format!("{key}\":\"{c}"), 1)
        })
        .collect()
}

/// Runs `args` in text and in JSON mode: the exit of the JSON run, its
/// envelope, and everything both runs printed.
fn both_modes(w: &World, args: &[&str]) -> (i32, Value, String) {
    let text = w.run(args);
    let (exit, value) = w.json(args);
    let printed = format!("{}{}{value}", stdout(&text), stderr(&text));
    (exit, value, printed)
}

#[test]
fn a_canary_in_any_string_field_is_refused_or_masked_everywhere() {
    let w = World::offline();
    let mut accepted = 0;
    for canary in [AKIA, CANARY_JWT] {
        let mut files: Vec<(String, Vec<u8>)> = FIELDS
            .iter()
            .map(|(field, edit)| {
                let mut b = base();
                edit(&mut b, canary);
                if *field != "digest" {
                    b.digest = b.content_digest();
                }
                ((*field).to_owned(), b.to_bytes())
            })
            .collect();
        let text = String::from_utf8(base().to_bytes()).expect("utf-8");
        for (k, file) in enum_cases(&text, canary).into_iter().enumerate() {
            files.push((format!("enum-{k}"), file.into_bytes()));
        }
        for (n, (field, bytes)) in files.iter().enumerate() {
            assert!(
                String::from_utf8_lossy(bytes).contains(canary),
                "{field}: no canary in the file"
            );
            let path = w.root().join(format!("case-{n}.json"));
            fs::write(&path, bytes).expect("file");
            let path = path.to_string_lossy().into_owned();
            let name = format!("case-{n}");
            let mut args = vec!["baselines", "import", &path, "--replace"];
            if field != "name" {
                args.extend(["--name", &name]);
            }
            let (exit, value, printed) = both_modes(&w, &args);
            assert!(!printed.contains(canary), "{field}: {printed}");
            if exit != 0 {
                continue;
            }
            accepted += 1;
            let name = body(&value)["baseline"]["name"]
                .as_str()
                .expect("a name")
                .to_owned();
            let (_, _, shown) = both_modes(&w, &["baselines", "show", &name]);
            assert!(!shown.contains(canary), "{field}: {shown}");
            let out = w.root().join(format!("out-{n}.json"));
            w.export(&name, &out);
            let exported = fs::read_to_string(&out).expect("export");
            assert!(!exported.contains(canary), "{field}: {exported}");
        }
    }
    // The free-text fields were taken, masked.
    assert!(accepted >= 12, "{accepted}");
    let (_, _, listed) = both_modes(&w, &["baselines", "list"]);
    assert!(
        !listed.contains(AKIA) && !listed.contains(CANARY_JWT),
        "{listed}"
    );
    let rows = w.rows();
    assert!(!rows.contains(AKIA) && !rows.contains(CANARY_JWT), "{rows}");
}

#[test]
fn a_refused_file_never_shows_its_text_in_text_or_json() {
    let w = World::offline();
    let good = String::from_utf8(base().to_bytes()).expect("utf-8");
    let cases = [
        // The reviewer's: an unknown top key; a stated digest.
        format!(r#"{{"format":"teapot-baseline","version":1,"{AKIA}":0}}"#),
        good.replacen(
            "\"digest\":\"sha256:",
            &format!("\"digest\":\"sha256:{AKIA}"),
            1,
        ),
        // A key two levels down and three levels down; an enum value.
        good.replacen("\"planned\":{", &format!("\"planned\":{{\"{AKIA}\":1,"), 1),
        good.replacen("\"id\":\"p1:", &format!("\"{AKIA}\":[],\"id\":\"p1:"), 1),
        good.replacen(
            "\"severity\":\"high\"",
            &format!("\"severity\":\"{AKIA}\""),
            1,
        ),
        // A bad check ID, a repeat, a bad shape key, a bad header.
        good.replacen(
            "\"checks\":[\"lab.report\"]",
            &format!("\"checks\":[\"{AKIA}\"]"),
            1,
        ),
        good.replacen(
            "\"scope\":[\"127.0.0.1\"]",
            &format!("\"scope\":[\"{AKIA}\",\"{AKIA}\"]"),
            1,
        ),
        good.replacen(
            "s1-0123456789abcdef0123456789abcdef",
            &format!("s1-{AKIA}"),
            1,
        ),
        good.replacen(
            "\"format\":\"teapot-baseline\"",
            &format!("\"format\":\"{AKIA}\""),
            1,
        ),
        good.replacen("\"version\":1", &format!("\"version\":\"{AKIA}\""), 1),
        format!("{{\"format\":\"teapot-baseline\",\"version\":1,\"name\":\"{AKIA}"),
        format!("{AKIA} is not JSON"),
    ];
    for (n, file) in cases.iter().enumerate() {
        assert!(file.contains(AKIA), "case {n}");
        let path = w.root().join(format!("bad-{n}.json"));
        fs::write(&path, file).expect("file");
        let (exit, value, printed) =
            both_modes(&w, &["baselines", "import", &path.to_string_lossy()]);
        assert_eq!(exit, 1, "case {n}: {value:#}");
        assert!(!printed.contains("AKIA"), "case {n}: {printed}");
        assert!(
            value["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("nothing was written")),
            "case {n}: {value:#}"
        );
    }
    assert!(!w.rows().contains("AKIA"));
}

// ---- bn-1wmp: the published file schema and the reader agree ------------------------

/// Every mutation of `value` that removes one object key or sets one value
/// (an object member or a list element) to `null`, with where it was made.
fn mutants(value: &Value, at: &str) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let here = format!("{at}.{key}");
                let mut removed = map.clone();
                removed.remove(key);
                out.push((format!("{here} removed"), Value::Object(removed)));
                let mut nulled = map.clone();
                nulled.insert(key.clone(), Value::Null);
                out.push((format!("{here} = null"), Value::Object(nulled)));
                for (what, changed) in mutants(child, &here) {
                    let mut whole = map.clone();
                    whole.insert(key.clone(), changed);
                    out.push((what, Value::Object(whole)));
                }
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                let here = format!("{at}[{i}]");
                let mut nulled = items.clone();
                nulled[i] = Value::Null;
                out.push((format!("{here} = null"), Value::Array(nulled)));
                for (what, changed) in mutants(child, &here) {
                    let mut whole = items.clone();
                    whole[i] = changed;
                    out.push((what, Value::Array(whole)));
                }
            }
        }
        _ => {}
    }
    out
}

/// `value` as a file: the reader wants `format` and `version` first, and
/// `serde_json` sorts the keys of a `Value`.
fn file_bytes(value: &Value) -> Vec<u8> {
    let map = value.as_object().expect("the file is an object");
    let mut keys = vec!["format", "version"];
    keys.extend(
        map.keys()
            .map(String::as_str)
            .filter(|k| !matches!(*k, "format" | "version")),
    );
    let members: Vec<String> = keys
        .into_iter()
        .filter_map(|k| map.get(k).map(|v| format!("\"{k}\":{v}")))
        .collect();
    format!("{{{}}}\n", members.join(",")).into_bytes()
}

/// A baseline with every optional field set, so each key is in the file.
fn full() -> teapot_core::run_baseline::RunBaseline {
    let mut b = base();
    b.source.accounting_run = Some("nightly".to_owned());
    b.source.started = Some("2026-12-14T00:00:00Z".to_owned());
    b.source.ended = Some("2026-12-14T00:01:00Z".to_owned());
    b.run.end_reason = Some("stopped".to_owned());
    "stopped".clone_into(&mut b.run.state);
    b.run.complete = false;
    b.run.incomplete = Some("stopped".to_owned());
    b.run.checks_partial = Some(false);
    b.run.session = Some("alice".to_owned());
    b.run.challenged.hosts = vec!["blocked.example.test".to_owned()];
    b.run.challenged.partial = true;
    b.endpoints[0].unfinished = vec!["lab.report".to_owned()];
    b.endpoints[0].points[0].unfinished = vec!["lab.report".to_owned()];
    b.digest = b.content_digest();
    b
}

/// Whether the reader takes the file's structure: it reads it, or goes on
/// to refuse a rule of the format or the digest, rather than refusing the
/// shape.
fn reader_takes(bytes: &[u8]) -> bool {
    use teapot_core::run_baseline::{FileError, read};
    match read(bytes, &Limits::DEFAULT) {
        Ok(_) | Err(FileError::DigestMismatch | FileError::Invalid { .. }) => true,
        Err(
            FileError::Malformed { .. }
            | FileError::NotABaseline
            | FileError::UnsupportedVersion { .. },
        ) => false,
        Err(other) => panic!("a refusal this test does not expect: {other:?}"),
    }
}

/// The schema `teapot_core::run_baseline::file_schema` publishes accepts a
/// file exactly when the reader takes its shape: for every key of a file
/// with every field set, removing it or setting it to `null` gets the same
/// answer from both. A key the schema calls nullable but the reader refuses
/// (the `checks_partial` of bn-1wmp), required but the reader defaults, or
/// the reverse, shows here.
#[test]
fn the_file_schema_and_the_reader_take_the_same_files() {
    let schema = serde_json::to_value(teapot_core::run_baseline::file_schema()).expect("schema");
    let bytes = full().to_bytes();
    let file: Value = serde_json::from_slice(&bytes).expect("json");
    assert!(
        check(&schema, &file).is_empty(),
        "the file this build writes: {:?}",
        check(&schema, &file)
    );
    assert!(reader_takes(&bytes), "the file this build writes");
    let all = mutants(&file, "$");
    assert!(all.len() > 100, "{} mutations", all.len());
    let mut drift = Vec::new();
    for (what, value) in &all {
        let text = file_bytes(value);
        let schema_takes = check(&schema, value).is_empty();
        if schema_takes != reader_takes(&text) {
            drift.push(format!(
                "{what}: schema {} it, reader {} it",
                if schema_takes { "takes" } else { "refuses" },
                if schema_takes { "refuses" } else { "takes" },
            ));
        }
    }
    assert!(drift.is_empty(), "{}", drift.join("\n"));
}

/// The case of bn-1wmp by name: `checks_partial` absent and boolean are in
/// the schema and the reader, `null` is in neither.
#[test]
fn a_null_checks_partial_is_refused_by_the_schema_and_the_reader() {
    let schema = serde_json::to_value(teapot_core::run_baseline::file_schema()).expect("schema");
    let file: Value = serde_json::from_slice(&full().to_bytes()).expect("json");
    for (shown, edit, takes) in [
        ("false", Some(Value::Bool(false)), true),
        ("true", Some(Value::Bool(true)), true),
        ("absent", None, true),
        ("null", Some(Value::Null), false),
        ("\"yes\"", Some(Value::from("yes")), false),
    ] {
        let mut value = file.clone();
        let run = value["run"].as_object_mut().expect("run");
        match edit {
            Some(v) => {
                run.insert("checks_partial".to_owned(), v);
            }
            None => {
                run.remove("checks_partial");
            }
        }
        let bytes = file_bytes(&value);
        assert_eq!(check(&schema, &value).is_empty(), takes, "schema: {shown}");
        assert_eq!(reader_takes(&bytes), takes, "reader: {shown}");
    }
}
