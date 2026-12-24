//! CLI tests of `fuzz start|status|results|stop`, and their `SURFACE`
//! (`crate::m5_surface`). Owner: bn-1hcj (M5, notes/m5-layout.md); bn-2b2e
//! (`--preset content`) and bn-2ouu (`--macro`) add their tests here after
//! it.
//!
//! Against the testbed on loopback: `GET /status?code=N` answers with status
//! N (200 to 599) and an empty body, `GET /echo` answers with what the origin
//! received, `GET /slow?chunk=64&delay_ms=D` drips its answer in two pieces
//! with D milliseconds after each.
//! Requests the peer read are counted from this test's own testbed recorder,
//! so other tests' traffic never counts. Each test starts its own engine
//! (about a second) in a private project with private XDG directories, with
//! `[jobs] rate` raised so a hundred requests do not wait on the per-host
//! limiter (the limiter itself is tested in `job_lanes`).

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::registry::error_schema;
use teapot_core::fuzz::payloads::bundled;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use crate::m5_surface::{Case, Surface};

/// What the shared CLI checks need from `fuzz`.
pub const SURFACE: Surface = Surface {
    bone: "bn-1hcj",
    commands: &["fuzz.start", "fuzz.status", "fuzz.results", "fuzz.stop"],
    structural_only: &[
        (
            "fuzz.start",
            "needs a running engine, a recorded flow and a target that answers; fuzz.rs checks every run's real output against this schema",
        ),
        (
            "fuzz.status",
            "a scratch project holds no fuzz run; fuzz.rs checks every run's real output against this schema, with and without an engine",
        ),
        (
            "fuzz.results",
            "a scratch project holds no fuzz run; fuzz.rs checks every run's real output against this schema, with and without an engine",
        ),
        (
            "fuzz.stop",
            "needs a running engine and a run in flight; fuzz.rs stops one and checks the output against this schema",
        ),
    ],
    example_exits: &[
        // No engine: `start` and `stop` need one; no run is stored.
        (
            "teapot fuzz start 412 --at query:id --payloads range:1-1000 --dry-run",
            2,
        ),
        (
            "teapot fuzz start 412 --at query:id --payloads range:1-1000 --match status:200 --wait",
            2,
        ),
        (
            "teapot fuzz start 77 --at json:user --at json:pass --payloads users.txt --payloads passwords.txt --mode pitchfork",
            2,
        ),
        (
            "teapot fuzz start 412 --raw-file login.req --payloads list:passwords --extract token=json:token",
            2,
        ),
        (
            "teapot fuzz start 412 --at query:id --payloads range:1-1000 --dry-run --json",
            2,
        ),
        (
            "teapot fuzz start 412 --at query:id --payloads range:1-1000 --match status:200 --json",
            2,
        ),
        (
            "teapot fuzz start 412 --at query:id --payloads range:1-1000",
            2,
        ),
        // bn-2b2e: the preset.
        (
            "teapot fuzz start http://app.example.test/app/ --preset content --dry-run",
            2,
        ),
        (
            "teapot fuzz start http://app.example.test/app/ --preset content --wait",
            2,
        ),
        ("teapot fuzz status", 1),
        ("teapot fuzz status 9 --json", 1),
        ("teapot fuzz status --json", 1),
        ("teapot fuzz results", 1),
        ("teapot fuzz results 9 --sort similarity", 1),
        ("teapot fuzz results 9 --sort similarity --json", 1),
        ("teapot fuzz results 9 --sort length --desc --matched", 1),
        ("teapot fuzz results 9 --sort status --json", 1),
        ("teapot fuzz results --matched", 1),
        ("teapot fuzz stop", 2),
        ("teapot fuzz stop 9 --json", 2),
        ("teapot fuzz stop --json", 2),
    ],
    shows_captured: &["fuzz.start", "fuzz.status", "fuzz.results", "fuzz.stop"],
    escape_tested_in: &[
        (
            "fuzz.start",
            "fuzz.rs: hostile_text_is_escaped_in_every_fuzz_output_and_secrets_are_redacted",
        ),
        (
            "fuzz.status",
            "fuzz.rs: hostile_text_is_escaped_in_every_fuzz_output_and_secrets_are_redacted",
        ),
        (
            "fuzz.results",
            "fuzz.rs: hostile_text_is_escaped_in_every_fuzz_output_and_secrets_are_redacted",
        ),
        (
            "fuzz.stop",
            "fuzz.rs: hostile_text_is_escaped_in_every_fuzz_output_and_secrets_are_redacted",
        ),
    ],
    real_output,
    printed_as_is: &[
        ("teapot fuzz start --help", 0),
        ("teapot jobs list --kind fuzz", 0),
        ("teapot projects verify", 0),
    ],
    printed_templates: &[
        // bn-3o32: the refusal's `teapot fuzz start ...` fix is built by
        // `call_command` from the recorded arguments, not a template
        // (run in `a_post_base_needs_methods_all_and_yes...`).
        ("teapot fuzz status {}", "teapot/tests/cli/fuzz.rs"),
        ("teapot fuzz results {}", "teapot/tests/cli/fuzz.rs"),
        (
            "teapot fuzz results {} --offset {}",
            "teapot/tests/cli/fuzz.rs",
        ),
        (
            "teapot fuzz results {} --limit 100",
            "teapot/tests/cli/fuzz.rs",
        ),
        ("teapot flows show {}", "teapot/tests/cli/fuzz.rs"),
        ("teapot params list --host {}", "teapot/tests/cli/fuzz.rs"),
    ],
    ..Surface::EMPTY
};

/// A scratch project with no fuzz run: the errors every read command makes.
fn real_output(case: &mut Case<'_>) {
    case(&["fuzz", "status"], &[1]);
    case(&["fuzz", "status", "9"], &[1]);
    case(&["fuzz", "results"], &[1]);
    case(&["fuzz", "results", "9", "--sort", "similarity"], &[1]);
}

/// Hang guard of one exchange or wait.
const GUARD: Duration = Duration::from_secs(60);

struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
    /// The pass, under the world's root.
    pass: &'static str,
}

impl World {
    /// A project, an engine under a pass for the testbed with a requests
    /// ceiling of 5000, the testbed's address in scope.
    fn new() -> Self {
        Self::with_ceiling(5000)
    }

    fn with_ceiling(ceiling: u64) -> Self {
        Self::with_pass("engagement.pass.toml", ceiling)
    }

    fn with_pass(pass: &'static str, ceiling: u64) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let testbed = Testbed::start().expect("testbed");
        let w = Self { tmp, testbed, pass };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        let (exit, value) = w.json(&["config", "set", "jobs.rate", "1000"]);
        assert_eq!(exit, 0, "{value:#}");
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

    fn addr(&self) -> SocketAddr {
        self.testbed.http_addr()
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr())
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join(self.pass)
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
            "format = 1\nid = \"teapot-fuzz-cli\"\nname = \"teapot fuzz cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-1hcj\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = {ceiling}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.addr().port(),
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

    /// A `fuzz` command as JSON, checked against the published schema (the
    /// result's, or the error's).
    fn fuzz(&self, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["fuzz"];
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

    /// `requests send` with `extra` arguments: the new flow's id.
    fn record(&self, method: &str, path: &str, extra: &[&str]) -> u64 {
        let url = self.url(path);
        let mut args = vec!["requests", "send", method, url.as_str()];
        args.extend_from_slice(extra);
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        value["sent"]["flow"].as_u64().expect("a flow")
    }

    /// Requests the testbed read whose line starts with `prefix`, in order.
    fn seen(&self, prefix: &str) -> Vec<String> {
        self.testbed
            .recorder()
            .connections()
            .iter()
            .flat_map(|c| c.targets.iter())
            .filter(|t| t.starts_with(prefix))
            .cloned()
            .collect()
    }

    /// Writes a file in the directory the commands run in.
    fn file(&self, name: &str, text: &[u8]) {
        fs::write(self.root().join(name), text).expect("file");
    }

    /// Waits (counted in polls, never in time) until the testbed has read
    /// three `GET /slow` requests: the recording and two of run `job`'s
    /// payloads. `fuzz status` must still answer for the job meanwhile.
    fn until_under_way(&self, job: u64) {
        for _ in 0..(GUARD.as_millis() / 50) {
            if self.seen("GET /slow").len() >= 3 {
                return;
            }
            let (exit, status) = self.fuzz(&["status", &job.to_string()]);
            assert_eq!(exit, 0, "{status:#}");
            assert_eq!(status["fuzz"]["state"], "running", "{status:#}");
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the run never got going");
    }

    /// The report of job `id` (`fuzz status`), once it is not running.
    fn until_ended(&self, id: u64) -> Value {
        for _ in 0..(GUARD.as_millis() / 50) {
            let (exit, value) = self.fuzz(&["status", &id.to_string()]);
            assert_eq!(exit, 0, "{value:#}");
            if value["fuzz"]["state"] != "running" && value["fuzz"]["state"] != "ending" {
                return value["fuzz"].clone();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("fuzz run {id} did not end");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

fn all_infos() -> Vec<teapot_api::registry::CommandInfo> {
    all().expect("registry")
}

fn advice<'a>(value: &'a Value, kind: &str) -> Option<&'a Value> {
    value["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["type"] == kind)
}

/// A printed command line without the `--project` the CLI adds.
fn bare(line: &Value) -> String {
    let line = line.as_str().expect("a command line");
    line.split(" --project ").next().unwrap_or(line).to_owned()
}

/// Every row of `fuzz results`, in the order given.
fn rows(w: &World, job: u64, extra: &[&str]) -> Vec<Value> {
    let id = job.to_string();
    let mut args = vec!["results", id.as_str(), "--limit", "1000"];
    args.extend_from_slice(extra);
    let (exit, value) = w.fuzz(&args);
    assert_eq!(exit, 0, "{value:#}");
    value["results"]["rows"].as_array().expect("rows").clone()
}

const STATUS: &str = "/status?code=200";

/// Acceptance 1: a hundred payloads at `query:code` give a hundred rows with
/// status, length, time and similarity; `--match status:450` marks the
/// planted one. Also: the dry run first (nothing sent), the sorts, `--matched`
/// and the `Next:` line run as printed.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for the dry run, the run, its rows in every order, its Next line and its text"
)]
fn a_hundred_payloads_give_a_hundred_rows_and_the_match_marks_the_planted_one() {
    let w = World::new();
    let id = w.record("GET", STATUS, &[]);
    let id_text = id.to_string();
    let before = w.seen("GET /status").len();

    // The dry run: the count beside the ceiling left, nothing sent.
    let (exit, dry) = w.fuzz(&[
        "start",
        &id_text,
        "--at",
        "query:code",
        "--payloads",
        "range:400-499",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{dry:#}");
    let d = &dry["fuzz"];
    assert_eq!(
        (d["state"].as_str(), d["planned"].as_u64()),
        (Some("planned"), Some(100))
    );
    assert_eq!(
        d["units"], 103,
        "3 answers to the original and 100 payloads"
    );
    assert_eq!(d["units_left"], 4999, "the pass's 5000, less the recording");
    assert_eq!(d["within_ceiling"], true);
    assert_eq!(d["state_changing"], 0);
    assert_eq!(d["positions"][0]["at"], "p1:query:code");
    assert_eq!(d["job"], Value::Null);
    assert!(advice(&dry, "dry-run").is_some(), "{dry:#}");
    assert_eq!(
        w.seen("GET /status").len(),
        before,
        "a dry run sends nothing"
    );

    // The run.
    let (exit, run) = w.fuzz(&[
        "start",
        &id_text,
        "--at",
        "query:code",
        "--payloads",
        "range:400-499",
        "--match",
        "status:450",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{run:#}");
    let r = &run["fuzz"];
    assert_eq!(r["state"], "completed", "{run:#}");
    assert_eq!(
        (r["planned"].as_u64(), r["rows"].as_u64()),
        (Some(100), Some(100))
    );
    assert_eq!(
        (r["sent"].as_u64(), r["units"].as_u64()),
        (Some(103), Some(103))
    );
    assert_eq!(
        (r["matched"].as_u64(), r["unknown"].as_u64()),
        (Some(1), Some(0))
    );
    assert_eq!(r["match"], "status:450");
    let job = r["job"].as_u64().expect("a job");
    let peer = w.seen("GET /status");
    assert_eq!(
        peer.len(),
        before + 103,
        "the peer read exactly the units spent"
    );
    assert_eq!(
        peer[before + 3],
        "GET /status?code=400",
        "in the order of the list"
    );
    assert_eq!(peer[before + 102], "GET /status?code=499");

    // The rows: a hundred, each with status, length, time and similarity.
    let all = rows(&w, job, &[]);
    assert_eq!(all.len(), 100);
    for (i, row) in all.iter().enumerate() {
        assert_eq!(row["seq"], i as u64);
        assert_eq!(row["payloads"][0], (400 + i).to_string());
        assert_eq!(row["status"], 400 + i as u64, "{row}");
        assert!(row["length"].is_u64(), "{row}");
        assert!(row["time_ms"].is_f64(), "{row}");
        let similarity = row["similarity"].as_f64().expect("a similarity");
        assert!((0.0..=1.0).contains(&similarity), "{row}");
        assert_eq!(row["outcome"], "sent");
        assert_eq!(
            row["diff"], "different",
            "a status the baseline never had: {row}"
        );
        assert!(row["flow"].is_u64(), "{row}");
    }
    // Only the planted one is marked.
    let marked: Vec<&Value> = all.iter().filter(|r| r["matched"] == true).collect();
    assert_eq!(marked.len(), 1);
    assert_eq!(marked[0]["payloads"][0], "450");
    let (exit, only) = w.fuzz(&["results", &job.to_string(), "--matched"]);
    assert_eq!(exit, 0, "{only:#}");
    assert_eq!(only["results"]["total"], 1);
    assert_eq!(only["results"]["rows"][0]["status"], 450);

    // Sorted by any column; ties in the order sent.
    let by_status_desc = rows(&w, job, &["--sort", "status", "--desc"]);
    assert_eq!(by_status_desc[0]["status"], 499);
    assert_eq!(by_status_desc[99]["status"], 400);
    let by_length = rows(&w, job, &["--sort", "length"]);
    assert_eq!(by_length[0]["seq"], 0, "equal lengths keep the order sent");
    let by_similarity = rows(&w, job, &["--sort", "similarity"]);
    assert_eq!(by_similarity.len(), 100);
    let by_time = rows(&w, job, &["--sort", "time", "--desc"]);
    let first = by_time[0]["time_ms"].as_f64().expect("a time");
    let last = by_time[99]["time_ms"].as_f64().expect("a time");
    assert!(first >= last, "{first} {last}");

    // A page, and the Next line to the next one, run as printed.
    let (exit, page) = w.fuzz(&["results", &job.to_string(), "--limit", "30"]);
    assert_eq!(exit, 0, "{page:#}");
    assert_eq!(page["results"]["rows"].as_array().map(Vec::len), Some(30));
    assert_eq!(page["results"]["more"], true);
    let next = bare(&advice(&page, "next").expect("a Next line")["message"]);
    assert_eq!(
        next,
        format!("teapot fuzz results {job} --offset 30 --limit 30")
    );
    let words: Vec<&str> = next.split(' ').skip(1).collect();
    let (exit, second) = w.json(&words);
    assert_eq!(exit, 0, "{second:#}");
    assert_eq!(second["results"]["rows"][0]["seq"], 30);

    // The flows are the job's: origin fuzz, and `flows show` runs as printed
    // from the last page.
    let (exit, last_page) = w.fuzz(&["results", &job.to_string(), "--offset", "99"]);
    assert_eq!(exit, 0, "{last_page:#}");
    let show = bare(&advice(&last_page, "next").expect("a Next line")["message"]);
    assert!(show.starts_with("teapot flows show "), "{show}");
    let shown = w.json(&show.split(' ').skip(1).collect::<Vec<_>>());
    assert_eq!(shown.0, 0, "{:#}", shown.1);
    assert_eq!(shown.1["flow"]["origin"], "fuzz", "{:#}", shown.1);

    // The text form names the planted row's payload and no control byte.
    let text = stdout(&w.run(&["fuzz", "results", &job.to_string(), "--matched"]));
    assert!(text.contains("450"), "{text}");
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "{text:?}"
    );
}

/// Acceptance 2: `--max-requests 50` stops at 50 with `budget` and the peer
/// reads 50; `--dry-run` sends nothing; a budget that leaves no payload is
/// refused before any send.
#[test]
fn a_budget_of_fifty_ends_the_run_at_fifty_and_a_dry_run_sends_nothing() {
    let w = World::new();
    let id = w.record("GET", STATUS, &[]).to_string();
    let before = w.seen("GET /status").len();

    let (exit, dry) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:code",
        "--payloads",
        "range:200-399",
        "--max-requests",
        "50",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{dry:#}");
    assert_eq!(
        dry["fuzz"]["units"], 50,
        "the budget caps the units: {dry:#}"
    );
    assert_eq!(dry["fuzz"]["planned"], 200);
    assert_eq!(w.seen("GET /status").len(), before);

    let (exit, run) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:code",
        "--payloads",
        "range:200-399",
        "--max-requests",
        "50",
        "--wait",
    ]);
    assert_eq!(exit, 0, "a budget is an end, not a failure: {run:#}");
    let r = &run["fuzz"];
    assert_eq!(r["state"], "budget", "{run:#}");
    assert_eq!(r["sent"], 50, "{run:#}");
    assert_eq!(r["rows"], 47, "3 answers to the original and 47 payloads");
    assert_eq!(w.seen("GET /status").len(), before + 50);
    // The job's own row says so.
    let job = r["job"].as_u64().expect("a job");
    let (exit, jobs) = w.json(&["jobs", "list", "--kind", "fuzz"]);
    assert_eq!(exit, 0, "{jobs:#}");
    assert!(
        jobs.to_string().contains(&format!("\"id\":{job}")),
        "{jobs:#}"
    );

    // A budget that leaves no payload: refused, nothing sent.
    let (exit, small) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:code",
        "--payloads",
        "range:200-399",
        "--max-requests",
        "3",
    ]);
    assert_eq!(exit, 1, "{small:#}");
    assert_eq!(small["error"]["reason"], "budget-too-small");
    let fix = bare(&small["error"]["fix"]);
    assert!(fix.contains(" --baseline 0"), "{fix}");
    let words: Vec<&str> = fix.split(' ').skip(1).collect();
    let (exit, again) = w.json(&words);
    assert_eq!(exit, 0, "the fix runs as printed: {again:#}");
    // It runs in the engine: wait for its end, then count the peer's reads.
    let ended = w.until_ended(again["fuzz"]["job"].as_u64().expect("a job"));
    assert_eq!(ended["sent"], 3, "{ended:#}");
    assert_eq!(w.seen("GET /status").len(), before + 50 + 3);
}

#[test]
fn headed_and_no_solve_are_rejected_for_flow_and_macro_fuzz() {
    let w = World::new();
    let id = w.record("GET", STATUS, &[]).to_string();
    let (exit, error) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:id",
        "--payloads",
        "range:1-2",
        "--headed",
        "--no-solve",
        "--dry-run",
    ]);
    assert_eq!(exit, 1, "{error:#}");
    assert_eq!(error["error"]["reason"], "headed-without-solve");

    let macro_world = crate::macros_run::World::new(&[]);
    macro_world.macro_file("checkout", crate::macros_run::CHECKOUT);
    let (exit, error) = macro_world.json(&[
        "fuzz",
        "start",
        "--macro",
        "checkout",
        "--headed",
        "--no-solve",
    ]);
    assert_eq!(exit, 1, "{error:#}");
    assert_eq!(error["error"]["reason"], "headed-without-solve");
}

/// Acceptance 2: a POST base without `--methods all --yes` is refused before
/// any send; with both it runs and every request repeats the action.
#[test]
fn a_post_base_needs_methods_all_and_yes_and_nothing_is_sent_before() {
    let w = World::new();
    let id = w
        .record(
            "POST",
            "/echo",
            &[
                "--header",
                "Content-Type: application/x-www-form-urlencoded",
                "--body",
                "item=1&qty=2",
            ],
        )
        .to_string();
    let before = w.seen("POST /echo").len();
    assert_eq!(before, 1);

    let base = [
        "start",
        &id,
        "--at",
        "form:qty",
        "--payloads",
        "range:1-5",
        "--baseline",
        "0",
    ];
    // Without --methods all: refused, the fix is the exact command.
    let (exit, refused) = w.fuzz(&base);
    assert_eq!(exit, 1, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "state-changing");
    let fix = bare(&refused["error"]["fix"]);
    assert_eq!(
        fix,
        format!(
            "teapot fuzz start {id} --at form:qty --baseline 0 --payloads range:1-5 --methods all --yes"
        ),
        "the fix keeps the arguments"
    );
    // With --methods all and no --yes, off a terminal: still refused.
    let mut with_methods = base.to_vec();
    with_methods.extend(["--methods", "all"]);
    let (exit, unconfirmed) = w.fuzz(&with_methods);
    assert_eq!(exit, 1, "{unconfirmed:#}");
    assert_eq!(unconfirmed["error"]["reason"], "confirmation-required");
    assert_eq!(w.seen("POST /echo").len(), before, "nothing was sent");
    // The dry run needs no confirmation and counts the state-changing sends.
    let mut dry = with_methods.clone();
    dry.push("--dry-run");
    let (exit, counted) = w.fuzz(&dry);
    assert_eq!(exit, 0, "{counted:#}");
    assert_eq!(counted["fuzz"]["state_changing"], 5);
    assert_eq!(counted["fuzz"]["method"], "POST");
    assert_eq!(w.seen("POST /echo").len(), before);
    // With both: it runs, five POSTs.
    let mut yes = with_methods.clone();
    yes.extend(["--yes", "--wait"]);
    let (exit, ran) = w.fuzz(&yes);
    assert_eq!(exit, 0, "{ran:#}");
    assert_eq!(ran["fuzz"]["state"], "completed");
    assert_eq!(ran["fuzz"]["state_changing"], 5);
    assert_eq!(w.seen("POST /echo").len(), before + 5);
    let job = ran["fuzz"]["job"].as_u64().expect("a job");
    let all = rows(&w, job, &[]);
    assert_eq!(all.len(), 5);
    assert_eq!(all[4]["payloads"][0], "5");
}

/// Acceptance 3: `teapot stop` in the middle of a run: the job ends
/// `stopped`, and the peer reads nothing more.
#[test]
fn teapot_stop_in_the_middle_of_a_run_leaves_the_peer_with_no_more_bytes() {
    let w = World::new();
    // Each request takes about 250 ms at the peer: the run is long enough to
    // stop whatever the machine's speed.
    let id = w
        .record("GET", "/slow?chunk=64&delay_ms=100&x=0", &[])
        .to_string();
    let (exit, started) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:x",
        "--payloads",
        "range:1-10000",
        "--baseline",
        "0",
    ]);
    assert_eq!(exit, 0, "{started:#}");
    let job = started["fuzz"]["job"].as_u64().expect("a job");
    assert_eq!(started["fuzz"]["state"], "running");
    assert!(advice(&started, "fuzz-started").is_some(), "{started:#}");
    // Wait for the run to be under way (counted in polls, never in time):
    // the peer has read the recording and two payloads. bn-2358: counted at
    // the peer, not by `fuzz status`, whose `sent` of a running job is the
    // last counters write (every 100 sends, so 10 s here); bn-2i7m.
    w.until_under_way(job);

    let (exit, stopped) = w.json(&["stop"]);
    assert_eq!(exit, 0, "{stopped:#}");
    let ended = w.until_ended(job);
    assert_eq!(ended["state"], "stopped", "{ended:#}");
    let after_stop = w.seen("GET /slow").len();
    assert!(after_stop >= 3, "the recording and at least two payloads");
    // No bytes after the stop: the peer's count does not move over many polls.
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            w.seen("GET /slow").len(),
            after_stop,
            "a request went out after the stop"
        );
    }
    let rows_after = rows(&w, job, &[]);
    // A row for each request sent, and one for the send the stop refused.
    let (sent, refused) = (
        ended["sent"].as_u64().unwrap_or(0),
        ended["refused"].as_u64().unwrap_or(0),
    );
    assert!(
        !rows_after.is_empty() && (rows_after.len() as u64) <= sent + refused,
        "{} row(s) of a run that sent {sent} and had {refused} refused: {ended:#}",
        rows_after.len(),
    );
    // `fuzz stop` on a run that already ended is a no-op that says so.
    let (exit, again) = w.fuzz(&["stop", &job.to_string()]);
    assert_eq!(exit, 0, "{again:#}");
    assert!(advice(&again, "already-ended").is_some(), "{again:#}");
    let _ = w.json(&["resume"]);
}

/// bn-2i7m: a running run's `sent`, `units` and `rows` come from the job's
/// live account, not from the last periodic write of its row (every 100
/// sends, so about 10 s here): well before 100 sends `sent` is above zero
/// and never below the rows beside it, and it never goes back.
#[test]
fn fuzz_status_of_a_running_run_counts_sends_as_they_happen() {
    let w = World::new();
    let id = w
        .record("GET", "/slow?chunk=64&delay_ms=100&x=0", &[])
        .to_string();
    let (exit, started) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:x",
        "--payloads",
        "range:1-10000",
        "--baseline",
        "0",
    ]);
    assert_eq!(exit, 0, "{started:#}");
    let job = started["fuzz"]["job"].as_u64().expect("a job");
    // The peer has read the recording and five payloads (counted, not timed).
    for _ in 0..(GUARD.as_millis() / 50) {
        if w.seen("GET /slow").len() >= 6 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(w.seen("GET /slow").len() >= 6, "the run never got going");
    let mut last = 0;
    for _ in 0..3 {
        let (exit, status) = w.fuzz(&["status", &job.to_string()]);
        assert_eq!(exit, 0, "{status:#}");
        let report = &status["fuzz"];
        assert_eq!(report["state"], "running", "{status:#}");
        let (sent, units, rows) = (
            report["sent"].as_u64().unwrap_or(0),
            report["units"].as_u64().unwrap_or(0),
            report["rows"].as_u64().unwrap_or(0),
        );
        assert!(
            (1..100).contains(&sent),
            "sent {sent} of a run the peer read 5 payloads of: {status:#}"
        );
        assert_eq!(units, sent, "{status:#}");
        assert!(rows <= sent, "{rows} rows of {sent} sends: {status:#}");
        assert!(sent >= last, "sent went back from {last} to {sent}");
        last = sent;
    }
    let (exit, stopped) = w.fuzz(&["stop", &job.to_string()]);
    assert_eq!(exit, 0, "{stopped:#}");
    // The ended run shows exactly the counters of its end row.
    let ended = w.until_ended(job);
    let (_, listed) = w.json(&["jobs", "list", "--kind", "fuzz"]);
    let row = listed["jobs"]
        .as_array()
        .and_then(|jobs| jobs.iter().find(|j| j["id"] == job))
        .expect("the job listed");
    assert_eq!(row["sent"], ended["sent"], "{listed:#}\n{ended:#}");
    assert!(
        ended["sent"].as_u64().unwrap_or(0) >= last,
        "the end went back: {ended:#}"
    );
    let _ = w.json(&["resume"]);
}

/// `fuzz stop` stops one run and says how it ended; the rows stay.
#[test]
fn fuzz_stop_ends_one_run_and_keeps_its_rows() {
    let w = World::new();
    let id = w
        .record("GET", "/slow?chunk=64&delay_ms=100&x=0", &[])
        .to_string();
    let (exit, started) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:x",
        "--payloads",
        "range:1-10000",
        "--baseline",
        "0",
    ]);
    assert_eq!(exit, 0, "{started:#}");
    let job = started["fuzz"]["job"].as_u64().expect("a job");
    // bn-2358: under way at the peer (`fuzz status` counts lag: rows are
    // stored 32 at a time, `sent` every 100 sends).
    w.until_under_way(job);
    let (exit, stopped) = w.fuzz(&["stop"]);
    assert_eq!(exit, 0, "{stopped:#}");
    assert_eq!(stopped["fuzz"]["state"], "stopped");
    assert_eq!(stopped["fuzz"]["reason"], "operator");
    let seen = w.seen("GET /slow").len();
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(w.seen("GET /slow").len(), seen);
    // bn-3mhv: with no id and no run going, the latest run's no-op (exit 0,
    // how it ended), as `crawl stop` answers: a stop that races the run's
    // end has one exit.
    let (exit, latest) = w.fuzz(&["stop"]);
    assert_eq!(exit, 0, "nothing is running: {latest:#}");
    assert_eq!(latest["fuzz"]["job"], job);
    assert_eq!(latest["fuzz"]["state"], "stopped");
    assert!(advice(&latest, "already-ended").is_some(), "{latest:#}");
    let (exit, none) = w.fuzz(&["stop", "9999"]);
    assert_eq!(exit, 1, "{none:#}");
    assert_eq!(none["error"]["reason"], "no-such-job");
}

/// bn-v362f: a run that goes on after its project moved is charged to the
/// pass in the project, whether a copy is at the old path or nothing.
#[test]
fn a_run_of_a_moved_project_is_charged_where_the_project_is() {
    for copy in [true, false] {
        let w = World::with_pass("p/own.pass.toml", 5000);
        let id = w
            .record("GET", "/slow?chunk=64&delay_ms=10&x=0", &[])
            .to_string();
        let (exit, started) = w.fuzz(&[
            "start",
            &id,
            "--at",
            "query:x",
            "--payloads",
            "range:1-4000",
            "--baseline",
            "0",
        ]);
        assert_eq!(exit, 0, "{started:#}");
        w.until_under_way(started["fuzz"]["job"].as_u64().expect("a job"));

        let (old, moved) = (w.project(), w.root().join("moved"));
        fs::rename(&old, &moved).expect("move the project");
        let ledger = |dir: &Path| fs::read(dir.join("own.pass.toml.ledger")).ok();
        let at_move = ledger(&moved).expect("the project's ledger");
        if copy {
            fs::create_dir(&old).expect("the copy");
            for name in ["own.pass.toml", "own.pass.toml.ledger"] {
                fs::copy(moved.join(name), old.join(name)).expect("copy");
            }
        }
        let copied = ledger(&old);
        assert_eq!(copied.is_some(), copy);
        // The units in hand at the move, then two more blocks.
        let seen = w.seen("GET /slow").len();
        for _ in 0..(GUARD.as_millis() / 50) {
            if w.seen("GET /slow").len() > seen + 300 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let sent = w.seen("GET /slow").len() - seen;
        let stop = teapot_command(w.root(), &moved, &["proxy", "stop"])
            .output()
            .expect("teapot runs");
        assert_eq!(code(&stop), 0, "{}", stderr(&stop));
        assert!(sent > 300, "copy {copy}: only {sent} requests went out");
        let now = ledger(&moved).expect("the project's ledger");
        assert!(now.len() > at_move.len(), "copy {copy}: not charged");
        assert!(ledger(&old) == copied, "copy {copy}: the copy was charged");
    }
}

/// bn-3mhv: a project that never ran a fuzz run has nothing to stop.
#[test]
fn fuzz_stop_with_no_run_ever_started_is_the_usage_error() {
    let w = World::new();
    let (exit, none) = w.fuzz(&["stop"]);
    assert_eq!(exit, 1, "{none:#}");
    assert_eq!(none["error"]["reason"], "no-fuzz");
}

/// The modes and the positions: pitchfork, cluster and sniper over two
/// points from relative files, and a raw template written exactly.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for four runs and the order of every request the peer read"
)]
fn the_modes_write_each_payload_where_it_belongs_from_relative_files_and_a_raw_template() {
    let w = World::new();
    w.file("a.txt", b"A1\nA2\nA3\n");
    w.file("b.txt", b"B1\nB2\n");
    let id = w.record("GET", "/echo?a=1&b=2", &[]).to_string();
    let before = w.seen("GET /echo").len();
    let run = |extra: &[&str]| -> Value {
        let mut args = vec!["start", id.as_str(), "--baseline", "0", "--wait"];
        args.extend_from_slice(extra);
        let (exit, value) = w.fuzz(&args);
        assert_eq!(exit, 0, "{value:#}");
        value
    };
    let targets = |from: usize| -> Vec<String> {
        w.seen("GET /echo")[from..]
            .iter()
            .map(|t| t.trim_start_matches("GET ").to_owned())
            .collect()
    };

    // Pitchfork: one list per position, walked together; the shortest ends it.
    let pitchfork = run(&[
        "--at",
        "query:a",
        "--at",
        "query:b",
        "--payloads",
        "a.txt",
        "--payloads",
        "b.txt",
        "--mode",
        "pitchfork",
    ]);
    assert_eq!(pitchfork["fuzz"]["planned"], 2);
    assert_eq!(targets(before), ["/echo?a=A1&b=B1", "/echo?a=A2&b=B2"]);

    // Cluster: every combination, the last position fastest.
    let mark = w.seen("GET /echo").len();
    let cluster = run(&[
        "--at",
        "query:a",
        "--at",
        "query:b",
        "--payloads",
        "a.txt",
        "--payloads",
        "b.txt",
        "--mode",
        "cluster",
    ]);
    assert_eq!(cluster["fuzz"]["planned"], 6);
    assert_eq!(
        targets(mark),
        [
            "/echo?a=A1&b=B1",
            "/echo?a=A1&b=B2",
            "/echo?a=A2&b=B1",
            "/echo?a=A2&b=B2",
            "/echo?a=A3&b=B1",
            "/echo?a=A3&b=B2",
        ]
    );

    // Sniper: one list, one position at a time, the others as recorded.
    let mark = w.seen("GET /echo").len();
    let sniper = run(&["--at", "query:a", "--at", "query:b", "--payloads", "a.txt"]);
    assert_eq!(sniper["fuzz"]["planned"], 6);
    assert_eq!(
        targets(mark),
        [
            "/echo?a=A1&b=2",
            "/echo?a=A2&b=2",
            "/echo?a=A3&b=2",
            "/echo?a=1&b=A1",
            "/echo?a=1&b=A2",
            "/echo?a=1&b=A3",
        ]
    );
    // A row of a sniper run holds an entry per position, empty for the
    // positions it left alone.
    let job = sniper["fuzz"]["job"].as_u64().expect("a job");
    let all = rows(&w, job, &[]);
    assert_eq!(all[0]["payloads"], serde_json::json!(["A1", ""]));
    assert_eq!(all[3]["payloads"], serde_json::json!(["", "A1"]));

    // A list that does not fit the mode is refused with the reason.
    let (exit, bad) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:a",
        "--at",
        "query:b",
        "--payloads",
        "a.txt",
        "--payloads",
        "b.txt",
    ]);
    assert_eq!(exit, 1, "{bad:#}");
    assert_eq!(bad["error"]["reason"], "bad-mode");

    // A raw template: written exactly, positions from the § marks, the
    // destination from a URL. One list is used at both positions.
    let template = format!(
        "GET /echo?q=§x§&r=§y§ HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        w.addr()
    );
    w.file("t.req", template.as_bytes());
    let mark = w.seen("GET /echo").len();
    let url = w.url("/");
    let (exit, raw) = w.fuzz(&[
        "start",
        &url,
        "--raw-file",
        "t.req",
        "--payloads",
        "a.txt",
        "--mode",
        "pitchfork",
        "--baseline",
        "0",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{raw:#}");
    assert_eq!(raw["fuzz"]["source"], "raw");
    assert_eq!(raw["fuzz"]["flow"], Value::Null);
    assert_eq!(raw["fuzz"]["positions"][1]["at"], "§2");
    assert_eq!(
        targets(mark),
        ["/echo?q=A1&r=A1", "/echo?q=A2&r=A2", "/echo?q=A3&r=A3"]
    );
    // The same template over a flow's destination, with the baseline (the
    // defaults) sent first.
    let mark = w.seen("GET /echo").len();
    let (exit, with_flow) = w.fuzz(&[
        "start",
        &id,
        "--raw-file",
        "t.req",
        "--payloads",
        "b.txt",
        "--mode",
        "cluster",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{with_flow:#}");
    assert_eq!(with_flow["fuzz"]["planned"], 4);
    let sent = targets(mark);
    assert_eq!(sent.len(), 3 + 4);
    assert_eq!(
        sent[0], "/echo?q=x&r=y",
        "the baseline is the template's defaults"
    );
    assert_eq!(sent[3], "/echo?q=B1&r=B1");
    assert_eq!(sent[6], "/echo?q=B2&r=B2");
    // `--at` and `--raw-file` are two ways to name positions.
    let (exit, both) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:a",
        "--raw-file",
        "t.req",
        "--payloads",
        "a.txt",
    ]);
    assert_eq!(exit, 1, "{both:#}");
    assert_eq!(both["error"]["reason"], "bad-option");
}

/// Hostile bytes: payload text, a response header the target reflects and an
/// extracted value never reach a terminal as control bytes; an extract rule
/// named like a secret keeps nothing of its value; a JWT and a cookie value
/// do not appear; a payload that cannot be written is a row, not a send.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, one hostile list, and every output the run has"
)]
fn hostile_text_is_escaped_in_every_fuzz_output_and_secrets_are_redacted() {
    let w = World::new();
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let cookie = "sid=SECRET-COOKIE-VALUE-7731";
    w.file(
        "evil.txt",
        // An escape sequence, a plain word, a C1 control (CSI) the origin can
        // reflect, bytes that are not UTF-8, and a NUL no header can carry.
        b"\x1b[2J\x1b]0;pwned\x07evil\nplain\n\xc2\x9b[2Jc1\n\xff\xfe-not-utf8\na\x00b\n",
    );
    let id = w
        .record(
            "GET",
            "/echo?x=1",
            &[
                "--header",
                &format!("Cookie: {cookie}"),
                "--header",
                &format!("X-Auth: {jwt}"),
                "--header",
                "X-T: one",
            ],
        )
        .to_string();
    let before = w.seen("GET /echo").len();
    let (exit, run) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "header:X-T",
        "--payloads",
        "evil.txt",
        "--baseline",
        "1",
        "--extract",
        "reflected=regex:X-T: (.*)",
        "--extract",
        "session_cookie=regex:Cookie: (.*)",
        "--extract",
        "auth=regex:X-Auth: (.*)",
        "--extract",
        "who=regex:target: (.*)",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{run:#}");
    let job = run["fuzz"]["job"].as_u64().expect("a job");
    // Five payloads; the NUL one is a row that was never sent.
    assert_eq!(run["fuzz"]["rows"], 5, "{run:#}");
    assert_eq!(run["fuzz"]["skipped"], 1, "{run:#}");
    assert_eq!(run["fuzz"]["sent"], 5, "1 original and 4 payloads: {run:#}");
    // The testbed's parser may refuse some of the bytes: the peer read at
    // most what was sent, and never the skipped NUL payload.
    let peer = w.seen("GET /echo").len() - before;
    assert!((3..=5).contains(&peer), "{peer} requests at the peer");
    let all = rows(&w, job, &[]);
    let skipped = all
        .iter()
        .find(|r| r["outcome"] == "skipped")
        .expect("a skip");
    assert_eq!(skipped["reason"], "unwritable-bytes");
    assert_eq!(skipped["status"], Value::Null);
    assert_eq!(skipped["flow"], Value::Null);
    // The redactor: the rule named like a secret keeps nothing; a JWT is
    // masked wherever it sits; a plain target is kept.
    let first = all
        .iter()
        .find(|r| r["payloads"][0] == "plain")
        .expect("the plain row");
    assert_eq!(
        first["extracted"]["session_cookie"], "[REDACTED]",
        "{first}"
    );
    let auth = first["extracted"]["auth"].as_str().expect("a value");
    assert!(!auth.contains("dBjftJeZ4CVPmB92K27uhbUJU1p1r"), "{auth}");
    assert_eq!(first["extracted"]["who"], "/echo?x=1");

    // No output of any command holds a secret or a control byte.
    let outputs: Vec<(String, Output)> = [
        vec!["fuzz", "results", "--limit", "1000"],
        vec!["fuzz", "status"],
        vec!["fuzz", "results", "--format", "pretty"],
        vec!["fuzz", "status", "--format", "pretty"],
        vec!["jobs", "list", "--kind", "fuzz"],
    ]
    .into_iter()
    .map(|a| (a.join(" "), w.run(&a)))
    .collect();
    for (what, out) in &outputs {
        let all_text = format!("{}{}", stdout(out), stderr(out));
        for secret in [
            "SECRET-COOKIE-VALUE-7731",
            "dBjftJeZ4CVPmB92K27uhbUJU1p1r",
            jwt,
        ] {
            assert!(!all_text.contains(secret), "{what}: {secret} was printed");
        }
        assert!(
            !all_text.chars().any(|c| c.is_control() && c != '\n'),
            "{what}: a control byte in {all_text:?}"
        );
    }
    // The text form shows the payload escaped; JSON keeps the bytes as
    // JSON escapes (no raw control byte either).
    let text = stdout(&w.run(&["fuzz", "results", "--limit", "1000"]));
    assert!(text.contains("evil") && text.contains("plain"), "{text}");
    let json = stdout(&w.run(&["fuzz", "results", "--limit", "1000", "--json"]));
    assert!(!json.contains('\u{1b}'), "a raw ESC in the JSON");
    // The origin reflected a real C1 control (CSI) from the header: it is in
    // the stored value as the bytes the origin sent, and no output above
    // held it raw.
    assert!(
        all.iter()
            .filter_map(|r| r["extracted"]["reflected"].as_str())
            .any(|v| v.contains('\u{9b}')),
        "the target reflected the control character: {all:?}"
    );
}

/// Refusals name their reason and send nothing; a run whose target left the
/// scope sends nothing and ends `failed` with the scope's own reason.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for every refusal and the out-of-scope run"
)]
fn refusals_name_the_reason_and_send_nothing() {
    let w = World::new();
    let id = w.record("GET", "/echo?id=7", &[]).to_string();
    let before = w.seen("GET /echo").len();
    let reason = |args: &[&str]| -> (i32, String, Value) {
        let mut all = vec!["start", id.as_str()];
        all.extend_from_slice(args);
        let (exit, value) = w.fuzz(&all);
        let reason = value["error"]["reason"].as_str().unwrap_or("").to_owned();
        (exit, reason, value)
    };
    // No position, no payloads, bad sources.
    assert_eq!(reason(&["--payloads", "range:1-3"]).1, "no-position");
    assert_eq!(reason(&["--at", "query:id"]).1, "bad-payloads");
    assert_eq!(
        reason(&["--at", "query:id", "--payloads", "range:9-1"]).1,
        "bad-payloads"
    );
    assert_eq!(
        reason(&["--at", "query:id", "--payloads", "list:nonesuch"]).1,
        "bad-payloads"
    );
    assert_eq!(
        reason(&["--at", "query:id", "--payloads", "nonesuch.txt"]).1,
        "bad-payloads"
    );
    // A payload file inside .teapot/ is refused: the project's secrets.
    let secret = w.root().join("p").join(".teapot");
    fs::create_dir_all(&secret).expect("dir");
    fs::write(secret.join("words.txt"), "a\n").expect("file");
    let inside = secret.join("words.txt");
    let (exit, name, value) =
        reason(&["--at", "query:id", "--payloads", &inside.to_string_lossy()]);
    assert_eq!((exit, name.as_str()), (1, "bad-payloads"), "{value:#}");
    // A spec that matches no point names the nearest.
    let (exit, name, value) = reason(&["--at", "query:idd", "--payloads", "range:1-3"]);
    assert_eq!((exit, name.as_str()), (1, "bad-at"), "{value:#}");
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("p1:query:id")),
        "{value:#}"
    );
    assert_eq!(
        reason(&["--at", "nonsense:x", "--payloads", "range:1-3"]).1,
        "bad-at"
    );
    // A match that reads the request, an extract that is no rule.
    assert_eq!(
        reason(&[
            "--at",
            "query:id",
            "--payloads",
            "range:1-3",
            "--match",
            "method:POST"
        ])
        .1,
        "bad-match"
    );
    assert_eq!(
        reason(&[
            "--at",
            "query:id",
            "--payloads",
            "range:1-3",
            "--extract",
            "x"
        ])
        .1,
        "bad-extract"
    );
    assert_eq!(
        reason(&[
            "--at",
            "query:id",
            "--payloads",
            "range:1-3",
            "--extract",
            "x=regex:("
        ])
        .1,
        "bad-extract"
    );
    // A target that is no flow.
    let (exit, value) = w.fuzz(&[
        "start",
        "99999",
        "--at",
        "query:id",
        "--payloads",
        "range:1-3",
    ]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "bad-target");
    // A raw template with no mark, and with an unclosed one.
    w.file("none.req", b"GET /echo HTTP/1.1\r\nHost: x\r\n\r\n");
    w.file("open.req", "GET /echo?q=§a HTTP/1.1\r\n\r\n".as_bytes());
    let (_, name, _) = reason(&["--raw-file", "none.req", "--payloads", "range:1-3"]);
    assert_eq!(name, "no-position");
    let (_, name, _) = reason(&["--raw-file", "open.req", "--payloads", "range:1-3"]);
    assert_eq!(name, "bad-raw");
    assert_eq!(w.seen("GET /echo").len(), before, "a refusal sends nothing");

    // The target leaves the scope: the run starts, its first send is refused
    // (no unit), and it ends failed with the scope's reason; --wait is exit 4.
    let (exit, value) = w.json(&["scope", "remove", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, run) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:id",
        "--payloads",
        "range:1-3",
        "--wait",
    ]);
    assert_eq!(exit, 4, "{run:#}");
    assert_eq!(run["error"]["reason"], "send-refused");
    assert_eq!(
        w.seen("GET /echo").len(),
        before,
        "nothing reached the peer"
    );
    let (exit, status) = w.fuzz(&["status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["fuzz"]["state"], "failed");
    assert_eq!(status["fuzz"]["reason"], "out-of-scope");
    assert_eq!(status["fuzz"]["units"], 0, "a refused send costs no unit");
    // The refused send was an answer to the original: no payload was tried,
    // so no row.
    let all = rows(&w, status["fuzz"]["job"].as_u64().expect("a job"), &[]);
    assert!(all.is_empty(), "{all:?}");
    // Without a baseline the refused payload is the first send: it is a row.
    let (exit, run) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:id",
        "--payloads",
        "range:1-3",
        "--baseline",
        "0",
        "--wait",
    ]);
    assert_eq!(exit, 4, "{run:#}");
    let (_, status) = w.fuzz(&["status"]);
    assert_eq!(status["fuzz"]["units"], 0);
    let all = rows(&w, status["fuzz"]["job"].as_u64().expect("a job"), &[]);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0]["outcome"], "refused");
    assert_eq!(all[0]["reason"], "out-of-scope");
    assert_eq!(all[0]["payloads"][0], "1");
    assert_eq!(
        w.seen("GET /echo").len(),
        before,
        "nothing reached the peer"
    );
}

/// bn-1iab: `--raw-payloads` is the only way to raw payload mode. Without
/// it a `;` goes out as `%3B`; with it the origin reads the `;` as written,
/// the report says so, and the payload flow is tagged `raw-payload`. It is
/// for `--at` positions only.
#[test]
fn raw_payloads_is_an_explicit_opt_in_that_writes_the_bytes_as_given() {
    let w = World::new();
    let id = w.record("GET", "/echo?id=7", &[]).to_string();
    w.file("semi.txt", b"a;is_admin=true\n");
    let run = |extra: &[&str]| -> (i32, Value) {
        let mut all = vec![
            "start",
            id.as_str(),
            "--at",
            "query:id",
            "--payloads",
            "semi.txt",
            "--baseline",
            "0",
            "--wait",
        ];
        all.extend_from_slice(extra);
        w.fuzz(&all)
    };
    let mark = w.seen("GET /echo").len();
    let (exit, plain) = run(&[]);
    assert_eq!(exit, 0, "{plain:#}");
    assert!(plain["fuzz"].get("raw_payloads").is_none(), "{plain:#}");
    let (exit, raw) = run(&["--raw-payloads"]);
    assert_eq!(exit, 0, "{raw:#}");
    assert_eq!(raw["fuzz"]["raw_payloads"], true, "{raw:#}");
    assert!(
        raw["fuzz"]["notes"].as_array().is_some_and(|n| n
            .iter()
            .any(|t| t.as_str().is_some_and(|t| t.contains("raw payload mode")))),
        "{raw:#}"
    );
    let sent = w.seen("GET /echo");
    assert_eq!(
        sent[mark..],
        [
            "GET /echo?id=a%3Bis_admin=true".to_owned(),
            "GET /echo?id=a;is_admin=true".to_owned()
        ],
        "{sent:?}"
    );
    let (exit, tagged) = w.json(&["flows", "list", "tag:raw-payload"]);
    assert_eq!(exit, 0, "{tagged:#}");
    let listed = tagged["flows"].as_array().map_or(0, Vec::len);
    assert_eq!(listed, 1, "only the raw payload flow: {tagged:#}");
    // The tag is reserved: a person can neither add nor remove it.
    for args in [
        &["flows", "tag", "@last", "raw-payload", "--remove"][..],
        &["flows", "tag", &id, "raw-payload"],
    ] {
        let (exit, refused) = w.json(args);
        assert_eq!(exit, 1, "{args:?}: {refused:#}");
    }
    let (_, still) = w.json(&["flows", "list", "tag:raw-payload"]);
    assert_eq!(
        still["flows"].as_array().map_or(0, Vec::len),
        1,
        "{still:#}"
    );
    // Only with --at.
    let (exit, value) = w.fuzz(&[
        "start",
        &id,
        "--raw-file",
        "semi.txt",
        "--payloads",
        "semi.txt",
        "--raw-payloads",
    ]);
    assert_eq!(
        (exit, value["error"]["reason"].as_str()),
        (1, Some("bad-option")),
        "{value:#}"
    );
    let (exit, value) = w.fuzz(&["start", &id, "--preset", "content", "--raw-payloads"]);
    assert_eq!(
        (exit, value["error"]["reason"].as_str()),
        (1, Some("bad-option")),
        "{value:#}"
    );
}

/// `status` and `results` read the store: a finished run reads the same with
/// no engine, and a run left running reads as interrupted.
#[test]
fn status_and_results_read_the_store_with_no_engine() {
    let w = World::new();
    let id = w.record("GET", STATUS, &[]).to_string();
    let (exit, run) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:code",
        "--payloads",
        "range:300-309",
        "--match",
        "status:305",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{run:#}");
    let job = run["fuzz"]["job"].as_u64().expect("a job");
    let live = w.fuzz(&["results", &job.to_string()]).1;
    let status_live = w.fuzz(&["status", &job.to_string()]).1;
    let out = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let (exit, offline) = w.fuzz(&["results", &job.to_string()]);
    assert_eq!(exit, 0, "{offline:#}");
    assert_eq!(offline["results"]["rows"], live["results"]["rows"]);
    assert_eq!(offline["results"]["total"], 10);
    let (exit, status) = w.fuzz(&["status", &job.to_string()]);
    assert_eq!(exit, 0, "{status:#}");
    for key in ["state", "planned", "sent", "rows", "matched", "units"] {
        assert_eq!(status["fuzz"][key], status_live["fuzz"][key], "{key}");
    }
    // Without an engine nothing can start or stop.
    let (exit, none) = w.fuzz(&[
        "start",
        &id,
        "--at",
        "query:code",
        "--payloads",
        "range:1-3",
    ]);
    assert_eq!(exit, 2, "{none:#}");
    let (exit, none) = w.fuzz(&["stop"]);
    assert_eq!(exit, 2, "{none:#}");
    // A job that is not a fuzz run, and one that is not there.
    let (exit, missing) = w.fuzz(&["status", "99999"]);
    assert_eq!(exit, 1, "{missing:#}");
    assert_eq!(missing["error"]["reason"], "no-such-job");
    assert_eq!(
        w.fuzz(&["results", "99999"]).1["error"]["reason"],
        "no-such-job"
    );
}

// ---- --preset content (bn-2b2e) ------------------------------------------------------
//
// The testbed's `/app/vuln/` holds four planted paths nobody links (`.env`,
// `.git/HEAD`, `administrator`, `backup.zip`, all in `common-paths`);
// `/app/vuln/soft/` answers 200 and the same page to any path. The peer is
// the testbed's own recorder.

/// Names in the bundled `common-paths` list.
fn common_paths() -> u64 {
    bundled("common-paths").expect("the bundled list").len() as u64
}

/// The planted paths of `/app/vuln/` that are in `common-paths`.
const PLANTED: [&str; 4] = [".env", ".git/HEAD", "administrator", "backup.zip"];

/// The payloads of the rows `--matched` shows, sorted.
fn found_names(w: &World, job: u64) -> Vec<String> {
    let mut names: Vec<String> = rows(w, job, &["--matched"])
        .iter()
        .map(|r| r["payloads"][0].as_str().expect("a payload").to_owned())
        .collect();
    names.sort();
    names
}

/// Acceptance: the preset finds the planted hidden paths and reports none of
/// the other answers (a 404 like the two made-up names' is `same`, not found);
/// the dry run shows the list size as the estimate and sends nothing; the
/// peer reads exactly the two made-up names and the list; the flows are the
/// job's, so found paths are in history.
#[test]
fn content_discovery_finds_the_planted_paths_and_marks_nothing_else() {
    let w = World::new();
    let n = common_paths();
    let dir = w.url("/app/vuln/");
    let before = w.seen("GET /app/vuln/").len();

    let (exit, dry) = w.fuzz(&["start", &dir, "--preset", "content", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    let d = &dry["fuzz"];
    assert_eq!(d["state"], "planned");
    assert_eq!(d["planned"], n, "the list size is the estimate");
    assert_eq!(d["units"], n + 2, "two made-up names and the list");
    assert_eq!(d["baseline_samples"], 2);
    assert_eq!(d["source"], "content");
    assert_eq!(
        (d["method"].as_str(), d["state_changing"].as_u64()),
        (Some("GET"), Some(0))
    );
    assert_eq!(d["flow"], Value::Null);
    assert_eq!(d["payloads"][0], "list:common-paths");
    assert_eq!(d["path"], "/app/vuln/");
    let message = advice(&dry, "dry-run").expect("a dry-run line")["message"]
        .as_str()
        .expect("text")
        .to_owned();
    assert!(message.contains("made-up names"), "{message}");
    assert_eq!(
        w.seen("GET /app/vuln/").len(),
        before,
        "a dry run sends nothing"
    );

    let (exit, run) = w.fuzz(&["start", &dir, "--preset", "content", "--wait"]);
    assert_eq!(exit, 0, "{run:#}");
    let r = &run["fuzz"];
    assert_eq!(r["state"], "completed", "{run:#}");
    assert_eq!(
        (r["rows"].as_u64(), r["sent"].as_u64()),
        (Some(n), Some(n + 2))
    );
    assert_eq!(r["matched"], 4, "{run:#}");
    let job = r["job"].as_u64().expect("a job");

    let peer = w.seen("GET /app/vuln/");
    assert_eq!(
        peer.len() as u64,
        before as u64 + n + 2,
        "the peer read the units spent"
    );
    assert!(
        peer[before..before + 2]
            .iter()
            .all(|t| t.starts_with("GET /app/vuln/tp")),
        "the baseline is two made-up names: {peer:?}"
    );

    assert_eq!(found_names(&w, job), PLANTED);
    let all = rows(&w, job, &[]);
    assert_eq!(all.len() as u64, n);
    for row in &all {
        let name = row["payloads"][0].as_str().expect("a payload");
        if PLANTED.contains(&name) {
            assert_eq!(
                (row["status"].as_u64(), row["diff"].as_str()),
                (Some(200), Some("different")),
                "{row}"
            );
        } else {
            assert_eq!(row["matched"], false, "{row}");
            assert_eq!(
                (row["status"].as_u64(), row["diff"].as_str()),
                (Some(404), Some("same")),
                "{row}"
            );
        }
        assert!(row["flow"].is_u64(), "{row}");
    }

    // A found path is a flow of the run, in history (and so the site map).
    let admin = all
        .iter()
        .find(|r| r["payloads"][0] == "administrator")
        .expect("a row");
    let flow = admin["flow"].as_u64().expect("a flow").to_string();
    let (exit, shown) = w.json(&["flows", "show", &flow]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(shown["flow"]["origin"], "fuzz", "{shown:#}");
    assert!(
        shown.to_string().contains("/app/vuln/administrator"),
        "{shown:#}"
    );

    // The status says what the run was and how a row is found.
    let (exit, status) = w.fuzz(&["status", &job.to_string()]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["fuzz"]["source"], "content");
    assert!(
        status["fuzz"]["match"]
            .as_str()
            .is_some_and(|m| m.starts_with("content: ")),
        "{status:#}"
    );
}

/// A site that answers 200 and one page to every path: nothing is found, and
/// the run is the made-up names and the list, no more.
#[test]
fn content_discovery_marks_no_row_on_a_site_that_answers_every_path_with_200() {
    let w = World::new();
    let n = common_paths();
    let dir = w.url("/app/vuln/soft/");
    let (exit, run) = w.fuzz(&["start", &dir, "--preset", "content", "--wait"]);
    assert_eq!(exit, 0, "{run:#}");
    let r = &run["fuzz"];
    assert_eq!(r["state"], "completed", "{run:#}");
    assert_eq!(
        (
            r["matched"].as_u64(),
            r["rows"].as_u64(),
            r["sent"].as_u64()
        ),
        (Some(0), Some(n), Some(n + 2))
    );
    assert_eq!(w.seen("GET /app/vuln/soft/").len() as u64, n + 2);
    let job = r["job"].as_u64().expect("a job");
    let mut same = 0;
    for row in rows(&w, job, &[]) {
        assert_eq!(row["matched"], false, "{row}");
        if row["status"] == 200 {
            assert_eq!(row["diff"], "same", "{row}");
            same += 1;
        } else {
            // The testbed's soft route has no form with a trailing slash: such
            // a name is a plain 404, which is different from the baseline's
            // 200 and still not found (a 404 never is).
            let name = row["payloads"][0].as_str().expect("a payload");
            assert!(name.ends_with('/') && row["status"] == 404, "{row}");
        }
    }
    assert!(same > 80, "the soft page answered most of the list: {same}");
    assert_eq!(found_names(&w, job), Vec::<String>::new());
}

/// What the site map shows exists is not asked for again, a flow is a target
/// too, and the run says how many names it left out.
#[test]
fn content_discovery_leaves_out_what_the_site_map_shows_exists() {
    let w = World::new();
    let n = common_paths();
    let dir = w.url("/app/vuln/");
    let (exit, first) = w.fuzz(&["start", &dir, "--preset", "content", "--wait"]);
    assert_eq!(exit, 0, "{first:#}");
    assert_eq!(first["fuzz"]["matched"], 4, "{first:#}");
    // The site map follows the flows a moment after the run; the dry run
    // costs nothing and shows when it has them.
    let known = PLANTED.len() as u64;
    let mut planned = n;
    for _ in 0..(GUARD.as_millis() / 50) {
        let (exit, dry) = w.fuzz(&["start", &dir, "--preset", "content", "--dry-run"]);
        assert_eq!(exit, 0, "{dry:#}");
        planned = dry["fuzz"]["planned"].as_u64().expect("a count");
        if planned == n - known {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(planned, n - known, "the site map shows the four paths");
    let before = w.seen("GET /app/vuln/").len();
    let (exit, second) = w.fuzz(&["start", &dir, "--preset", "content", "--wait"]);
    assert_eq!(exit, 0, "{second:#}");
    let r = &second["fuzz"];
    assert_eq!(
        (
            r["rows"].as_u64(),
            r["sent"].as_u64(),
            r["matched"].as_u64()
        ),
        (Some(n - known), Some(n - known + 2), Some(0))
    );
    assert_eq!(
        w.seen("GET /app/vuln/").len() - before,
        usize::try_from(n - known + 2).expect("a small count")
    );
    let job = r["job"].as_u64().expect("a job");
    assert!(
        rows(&w, job, &[])
            .iter()
            .all(|row| !PLANTED.contains(&row["payloads"][0].as_str().unwrap_or(""))),
        "a known path was asked for again"
    );
    let note = second["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter_map(|a| a["message"].as_str())
        .find(|m| m.contains("already known"))
        .expect("a note that says what was left out");
    assert!(note.contains("4 already known"), "{note}");

    // A recorded flow names the directory too: its path up to the last slash.
    let flow = w.record("GET", "/app/vuln/index", &[]);
    let (exit, dry) = w.fuzz(&[
        "start",
        &flow.to_string(),
        "--preset",
        "content",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{dry:#}");
    assert_eq!(dry["fuzz"]["flow"], flow);
    assert_eq!(dry["fuzz"]["path"], "/app/vuln/");
    assert_eq!(dry["fuzz"]["planned"], n - known);
}

/// The options that make no run are refused before anything is sent; a list
/// of the person's own replaces the bundled one, and hostile text in it, in
/// a path or in an answer never reaches a terminal as a control byte.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for every refusal, the person's own list and the escaped text"
)]
fn content_discovery_refuses_what_makes_no_run_and_escapes_what_it_prints() {
    let w = World::new();
    let dir = w.url("/app/vuln/");
    let reason = |args: &[&str]| -> (i32, String) {
        let mut all = vec!["start", dir.as_str()];
        all.extend_from_slice(args);
        let (exit, value) = w.fuzz(&all);
        (
            exit,
            value["error"]["reason"].as_str().unwrap_or("").to_owned(),
        )
    };
    for args in [
        &["--preset", "nope"][..],
        &["--preset", "content", "--at", "query:id"],
        &["--preset", "content", "--raw-file", "x.req"],
        &["--preset", "content", "--mode", "pitchfork"],
        &["--preset", "content", "--baseline", "1"],
        &["--preset", "content", "--baseline", "0"],
        &[
            "--preset",
            "content",
            "--payloads",
            "range:1-3",
            "--payloads",
            "range:1-3",
        ],
    ] {
        assert_eq!(reason(args), (1, "bad-option".to_owned()), "{args:?}");
    }
    assert_eq!(
        reason(&["--preset", "content", "--payloads", "list:nonesuch"]),
        (1, "bad-payloads".to_owned())
    );
    let (exit, bad) = w.fuzz(&["start", "ftp://x/", "--preset", "content"]);
    assert_eq!(
        (exit, bad["error"]["reason"].as_str()),
        (1, Some("bad-target")),
        "{bad:#}"
    );
    // A budget with no room for a name: the fix is a line that runs.
    let (exit, small) = w.fuzz(&["start", &dir, "--preset", "content", "--max-requests", "2"]);
    assert_eq!(
        (exit, small["error"]["reason"].as_str()),
        (1, Some("budget-too-small")),
        "{small:#}"
    );
    let fix = bare(&small["error"]["fix"]);
    assert!(
        fix.contains("--preset content") && fix.contains("--max-requests 3"),
        "{fix}"
    );
    assert!(
        !fix.contains("--baseline 0") && fix.matches("--max-requests").count() == 1,
        "{fix}"
    );
    assert!(w.seen("").is_empty(), "nothing was sent: {:?}", w.seen(""));

    // The person's own list, with a control sequence in a name, and a path
    // with one in the URL: the text output holds none.
    w.file("names.txt", b"administrator\nev\x1b[2Jil\n");
    let evil = w.url("/app/vuln/a%1bb/../");
    let out = w.run(&[
        "fuzz",
        "start",
        &evil,
        "--preset",
        "content",
        "--payloads",
        "names.txt",
        "--dry-run",
    ]);
    let text = stdout(&out) + &stderr(&out);
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "{text:?}"
    );
    let (exit, run) = w.fuzz(&[
        "start",
        &dir,
        "--preset",
        "content",
        "--payloads",
        "names.txt",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{run:#}");
    let r = &run["fuzz"];
    assert_eq!(
        (
            r["planned"].as_u64(),
            r["sent"].as_u64(),
            r["matched"].as_u64()
        ),
        (Some(2), Some(4), Some(1))
    );
    assert!(
        r["payloads"][0]
            .as_str()
            .unwrap_or("")
            .ends_with("names.txt"),
        "the person's list replaced the bundled one: {run:#}"
    );
    let job = r["job"].as_u64().expect("a job");
    assert_eq!(found_names(&w, job), ["administrator"]);
    let text = stdout(&w.run(&["fuzz", "results", &job.to_string()]));
    assert!(text.contains("administrator"), "{text}");
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "{text:?}"
    );
}

// ---- --macro NAME --step N (bn-2ouu) --------------------------------------
//
// A step of a recorded macro is the base request that is fuzzed; the steps
// before it run inside the fuzz job (its admit, budget and session) and bind
// the single-use values that step needs. These tests use the testbed checkout
// macro from `macros_run` (its own `World`, testbed, alice session and pass),
// fuzzing step 4 (`POST /app/api/basket`, body `…"qty":1…`). Steps 2, 4 and 5
// change state, so step 2 runs before the fuzzed one.

/// With `--macro-each request` the earlier steps re-run for every tested
/// request, so each basket carries a fresh checkout token and the peer answers
/// `200` every time — a reused (stale) token would be a `409`. The run's own
/// `sent` counter shows the earlier steps spent their units: `(3 + 1) * 5`.
#[test]
fn a_macro_step_is_fuzzed_with_a_fresh_token_each_request() {
    let world = crate::macros_run::World::new(&[]);
    world.macro_file("checkout", crate::macros_run::CHECKOUT);
    let (exit, run) = world.json(&[
        "fuzz",
        "start",
        "--macro",
        "checkout",
        "--step",
        "4",
        "--at",
        "json:qty",
        "--payloads",
        "range:1-5",
        "--baseline",
        "0",
        "--methods",
        "all",
        "--macro-each",
        "request",
        "--session",
        "alice",
        "--max-requests",
        "1000",
        "--yes",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{run:#}");
    let r = &run["fuzz"];
    assert_eq!(r["state"], "completed", "{run:#}");
    assert_eq!(r["source"], "macro", "{run:#}");
    assert_eq!(r["macro_name"], "checkout", "{run:#}");
    assert_eq!(r["step"].as_u64(), Some(4), "{run:#}");
    assert_eq!(r["macro_each"], "request", "{run:#}");
    assert_eq!(r["earlier_steps"].as_u64(), Some(3), "{run:#}");
    // Three earlier steps re-run for each of the five tested requests, then the
    // basket itself: (3 + 1) * 5 sends in all.
    assert_eq!(r["sent"].as_u64(), Some(20), "{run:#}");
    assert_eq!(r["rows"].as_u64(), Some(5), "{run:#}");

    let job = r["job"].as_u64().expect("a job");
    let (exit, results) = world.json(&["fuzz", "results", &job.to_string(), "--limit", "1000"]);
    assert_eq!(exit, 0, "{results:#}");
    let all = results["results"]["rows"].as_array().expect("rows");
    assert_eq!(all.len(), 5, "{results:#}");
    for (i, row) in all.iter().enumerate() {
        assert_eq!(row["outcome"], "sent", "{row}");
        // A fresh token each time; a reused one would be 409 stale_checkout_token.
        assert_eq!(row["status"], 200, "a fresh token each request: {row}");
        assert_eq!(
            row["payloads"][0],
            (i + 1).to_string(),
            "the qty payload: {row}"
        );
    }
}

/// `--dry-run` counts the earlier steps alongside the payload requests, and
/// `--macro-each request` multiplies the earlier steps into the estimate. The
/// earlier state-changing step is still enforced, so `--methods all` is given
/// even though a dry run sends nothing.
#[test]
fn a_macro_dry_run_counts_the_earlier_steps_and_macro_each_multiplies() {
    let world = crate::macros_run::World::new(&[]);
    world.macro_file("checkout", crate::macros_run::CHECKOUT);
    let base = [
        "fuzz",
        "start",
        "--macro",
        "checkout",
        "--step",
        "4",
        "--at",
        "json:qty",
        "--payloads",
        "range:1-5",
        "--baseline",
        "0",
        "--methods",
        "all",
        "--session",
        "alice",
        "--max-requests",
        "1000",
        "--yes",
        "--dry-run",
    ];
    let (exit, once) = world.json(&base);
    assert_eq!(exit, 0, "{once:#}");
    assert_eq!(once["fuzz"]["state"], "planned", "{once:#}");
    assert!(once["fuzz"]["job"].is_null(), "{once:#}");
    assert_eq!(once["fuzz"]["earlier_steps"].as_u64(), Some(3), "{once:#}");
    // Three earlier steps run once, plus five payload requests.
    assert_eq!(once["fuzz"]["units"].as_u64(), Some(8), "{once:#}");

    let mut each = base.to_vec();
    each.extend(["--macro-each", "request"]);
    let (exit, req) = world.json(&each);
    assert_eq!(exit, 0, "{req:#}");
    // The three earlier steps now run for every payload request: 3 * 5 + 5.
    assert_eq!(req["fuzz"]["units"].as_u64(), Some(20), "{req:#}");
    assert!(
        req["fuzz"]["units"].as_u64() > once["fuzz"]["units"].as_u64(),
        "--macro-each request multiplies the earlier steps into the estimate: {req:#}",
    );
}

/// A state-changing step before the fuzzed one is refused without
/// `--methods all` — before any request is sent, because the check is in the
/// plan, not the run.
#[test]
fn a_macro_earlier_state_changing_step_is_refused_without_methods_all() {
    let world = crate::macros_run::World::new(&[]);
    world.macro_file("checkout", crate::macros_run::CHECKOUT);
    // Step 2 (the login POST) changes state and runs before the fuzzed step 4.
    let (exit, err) = world.json(&[
        "fuzz",
        "start",
        "--macro",
        "checkout",
        "--step",
        "4",
        "--at",
        "json:qty",
        "--payloads",
        "range:1-5",
        "--baseline",
        "0",
        "--session",
        "alice",
        "--max-requests",
        "1000",
        "--yes",
    ]);
    assert_ne!(exit, 0, "{err:#}");
    assert_eq!(err["error"]["reason"], "macro-state-changing", "{err:#}");
    assert!(
        err["error"]["job"].is_null(),
        "refused before any job: {err:#}"
    );
}

#[test]
fn waiting_fuzz_ends_when_caller_disconnects() {
    let w = World::new();
    let flow =
        crate::scan::import_get(w.root(), w.addr().port(), "/stall?phase=head&x=0", |args| {
            w.json(args)
        });
    let (_, status) = w.json(&["proxy", "status"]);
    let socket = PathBuf::from(
        status["proxy"]["engine"]["control_socket"]
            .as_str()
            .expect("socket"),
    );
    let (control, caller) = crate::scan::waiting_caller(
        &socket,
        "fuzz.start",
        serde_json::json!({"target": flow.to_string(), "at": ["query:x"], "payloads": ["range:1-10000"], "baseline": 0, "wait": true}),
    );
    let list = || w.json(&["jobs", "list", "--kind", "fuzz"]).1;
    let id = crate::scan::wait_for_job(list, "fuzz", "running");
    crate::scan::wait_for_first_request(|| w.testbed.recorder().request_count());
    control.shutdown(std::net::Shutdown::Both).expect("hang up");
    caller.join().expect("caller");
    crate::scan::assert_waited_job_stop_survives_restart(
        &w.project(),
        &w.pass_path(),
        id,
        "fuzz",
        |args| w.json(args),
    );
    assert_eq!(w.testbed.recorder().request_count(), 1, "no later send");
}

#[test]
fn macro_fuzz_ends_when_the_caller_disconnects_without_wait_flag() {
    let w = crate::macros_run::World::new(&[]);
    w.macro_file(
        "stall",
        r#"format = 1
[[steps]]
state_changing = false
[steps.request]
method = "GET"
url = "http://TB/stall?phase=head&x=0"
"#,
    );
    let before = w.testbed().recorder().request_count();
    let (exit, status) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    let socket = PathBuf::from(
        status["proxy"]["engine"]["control_socket"]
            .as_str()
            .expect("socket"),
    );
    let (control, caller) = crate::scan::waiting_caller(
        &socket,
        "fuzz.start",
        serde_json::json!({
            "macro": "stall", "step": 1, "at": ["query:x"],
            "payloads": ["range:1-10000"], "baseline": 0, "session": "alice"
        }),
    );
    let list = || w.json(&["jobs", "list", "--kind", "fuzz"]).1;
    let id = crate::scan::wait_for_job(list, "fuzz", "running");
    crate::scan::wait_for_first_request(|| w.testbed().recorder().request_count() - before);
    control.shutdown(std::net::Shutdown::Both).expect("hang up");
    caller.join().expect("caller");
    crate::scan::assert_waited_job_stop_survives_restart(
        &w.project(),
        &w.pass_path(),
        id,
        "fuzz",
        |args| w.json(args),
    );
    assert_eq!(w.testbed().recorder().request_count(), before + 1);
}

#[test]
fn macro_fuzz_disconnect_cancels_its_lua_compute_child() {
    let w = crate::macros_run::World::with_scripts(
        &[],
        &[(
            "stall-compute",
            r#"local t = require("teapot")
t.command("macro.stall", { mutates = false, level = 1 }, function()
  while true do t.flows.list("path:/compute-never-finishes") end
end)
"#,
        )],
    );
    w.macro_file(
        "compute-stall",
        r#"format = 1
[[steps]]
state_changing = false
[steps.compute]
command = "macro.stall"
sets = ["token"]
[steps.request]
method = "GET"
url = "http://TB/hello?token={{token}}"

[[steps]]
state_changing = false
[steps.request]
method = "GET"
url = "http://TB/hello?x=0"
"#,
    );
    let (_, status) = w.json(&["proxy", "status"]);
    let socket = PathBuf::from(
        status["proxy"]["engine"]["control_socket"]
            .as_str()
            .expect("socket"),
    );
    let (control, caller) = crate::scan::waiting_caller(
        &socket,
        "fuzz.start",
        serde_json::json!({
            "macro": "compute-stall", "step": 2, "at": ["query:x"],
            "payloads": ["range:1-10000"], "baseline": 0, "session": "alice"
        }),
    );
    let list = || w.json(&["jobs", "list", "--kind", "fuzz"]).1;
    let id = crate::scan::wait_for_job(list, "fuzz", "running");
    crate::scan::wait_for_compute_child(id, "fuzz", |args| w.json(args));
    control.shutdown(std::net::Shutdown::Both).expect("hang up");
    caller.join().expect("caller");
    crate::scan::assert_compute_child_stopped_with_parent(&w.project(), id, "fuzz", |args| {
        w.json(args)
    });
    assert_eq!(
        w.testbed().recorder().request_count(),
        0,
        "compute sent no request"
    );
}

/// bn-1u5ys: a cookie that is a JWT with a key twice gives no nested point,
/// and `fuzz start --at` into it says why with the reader's word
/// (`jwt-refused-duplicate-key`) instead of a bare "matches no point"; a
/// run at another point warns the same. The same token with each key once
/// gives the point and no warning. Dry runs: nothing is sent.
#[test]
fn an_at_into_a_refused_jwt_says_why_with_the_readers_word() {
    use base64::Engine as _;
    let b64 = |t: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t);
    let token = |claims: &str| {
        format!(
            "{}.{}.{}",
            b64(r#"{"alg":"HS256"}"#),
            b64(claims),
            b64("sig")
        )
    };
    let w = World::new();
    let twice = token(r#"{"sub":"alice","sub":"admin"}"#);
    let once = token(r#"{"sub":"alice"}"#);
    let refused = w
        .record(
            "GET",
            "/echo?id=7",
            &["--header", &format!("Cookie: d={twice}")],
        )
        .to_string();
    let read = w
        .record(
            "GET",
            "/echo?id=7",
            &["--header", &format!("Cookie: d={once}")],
        )
        .to_string();
    let before = w.seen("GET /echo").len();
    let at = [
        "--at",
        "cookie:d>jwt>json:$.sub",
        "--payloads",
        "range:1-3",
        "--dry-run",
    ];
    let start = |id: &str, args: &[&str]| {
        let mut all = vec!["start", id];
        all.extend_from_slice(args);
        w.fuzz(&all)
    };
    let (exit, value) = start(&refused, &at);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "bad-at", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("matches no point")
            && message.contains("a value is a JWT the token reader refuses: the token's payload has a duplicate key in an object, so no point inside it is listed; a server may read either of two keys (jwt-refused-duplicate-key)"),
        "{message}"
    );
    // Another point of the same request: the run plans, and warns.
    let other = ["--at", "query:id", "--payloads", "range:1-3", "--dry-run"];
    let (exit, value) = start(&refused, &other);
    assert_eq!(exit, 0, "{value:#}");
    let warned = advice(&value, "jwt-refused-duplicate-key").expect("a warning");
    assert_eq!(warned["level"], "warn", "{value:#}");
    assert!(
        warned["message"]
            .as_str()
            .is_some_and(|m| m.contains("the token's payload has a duplicate key in an object")),
        "{value:#}"
    );
    // Each key once: the nested point is there, and nothing is said.
    for args in [&at, &other] {
        let (exit, value) = start(&read, args);
        assert_eq!(exit, 0, "{value:#}");
        assert!(!value.to_string().contains("jwt-refused"), "{value:#}");
    }
    assert_eq!(w.seen("GET /echo").len(), before, "a dry run sends nothing");
    // th-2tt9ze: nesting too deep is said as itself, with its own word;
    // no key is twice, so no choice between two keys is said.
    let deep = token(&format!(
        r#"{{"sub":{}1{}}}"#,
        r#"{"a":"#.repeat(40),
        "}".repeat(40)
    ));
    let deep = w
        .record(
            "GET",
            "/echo?id=7",
            &["--header", &format!("Cookie: d={deep}")],
        )
        .to_string();
    let before = w.seen("GET /echo").len();
    let (exit, value) = start(&deep, &at);
    assert_eq!(exit, 1, "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains(
            "a value is a JWT the token reader refuses: the token's payload is nested deeper than 32 levels, so no point inside it is listed (jwt-refused-too-deep)"
        ),
        "{message}"
    );
    let (exit, value) = start(&deep, &other);
    assert_eq!(exit, 0, "{value:#}");
    let warned = advice(&value, "jwt-refused-too-deep").expect("a warning");
    assert!(!value.to_string().contains("two keys"), "{value:#}");
    assert_eq!(warned["level"], "warn", "{value:#}");
    assert_eq!(w.seen("GET /echo").len(), before, "a dry run sends nothing");
}
