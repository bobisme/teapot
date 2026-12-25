//! CLI tests of `findings repro` and `--verify`, and its `SURFACE`
//! (`crate::m5_surface`). Owner: bn-29js (M5, notes/m5-layout.md).
//!
//! Two worlds, both on loopback in private temporary directories with
//! private XDG directories:
//!
//! - **Offline** ([`Offline`]): a project of stored flows and findings put
//!   in through the store's `record` and `set_repro` (no check produces a
//!   finding yet), with no engine. It runs the printing: the text and JSON
//!   snapshots, the notice on standard error, the file mode, hostile bytes.
//! - **Bed** ([`Bed`]): an engine under a pass, the testbed, and findings
//!   planted over flows the engine recorded (the engine is stopped while the
//!   store is written, then started again). It runs `--verify`: a planted
//!   finding `reproduces`, the testbed's fix switch makes it `fixed`, a
//!   challenge answers `blocked`, a state-changing request needs `--yes`, a
//!   refused send costs nothing, and one verify is one request and one unit.
//!
//! The testbed's fix switches and its counters are process-wide: the tests
//! that flip a switch hold [`SWITCHES`] and put it back. Every wait has a
//! hang guard of at least 30 s; each test stops its engine.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::registry::error_schema;
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, Finding, FindingSource, PointRef, Severity,
};
use teapot_core::flow::FlowId;
use teapot_store::annotate::Connection;
use teapot_store::findings::{Report, Repro, record, set_repro};
use teapot_store::project::ProjectDir;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{project, spec};
use crate::json_schema::check;
use crate::m5_surface::{Case, Surface};
use teapot_test_support::sock::bounded_within;

/// The surface of `findings repro` (`m5_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-29js",
    commands: &["findings.repro"],
    structural_only: &[(
        "findings.repro",
        "a scratch project holds no finding; findings_repro.rs runs it over findings put in through the store, and --verify against the testbed",
    )],
    example_exits: &[
        // An empty scratch project has no finding 4; --verify with no engine
        // is the engine-not-running error.
        ("teapot findings repro 4", 1),
        ("teapot findings repro 4 -o /tmp/finding-4.sh", 1),
        ("teapot findings repro 4 --verify", 2),
        ("teapot findings repro 4 --verify --yes", 2),
        ("teapot findings repro 4 --json", 1),
    ],
    shows_captured: &["findings.repro"],
    escape_tested_in: &[(
        "findings.repro",
        "findings_repro.rs: a_hostile_header_is_inert_on_stderr_and_intact_in_json_and_the_file; the document path at a terminal: format::tests",
    )],
    real_output,
    printed_templates: &[
        (
            "teapot findings show {}",
            "teapot/tests/cli/findings_repro.rs",
        ),
        (
            "teapot findings repro {} --verify",
            "teapot/tests/cli/findings_repro.rs",
        ),
        ("teapot flows show {}", "teapot/tests/cli/findings_repro.rs"),
        ("teapot proxy start", "teapot/tests/cli/findings_repro.rs"),
        (
            "teapot flows diff {} {}",
            "teapot/tests/cli/findings_repro.rs",
        ),
        (
            "teapot findings repro --help",
            "teapot/tests/cli/findings_repro.rs",
        ),
        (
            "teapot projects verify",
            "teapot/tests/cli/findings_repro.rs",
        ),
    ],
    not_printed: &[(
        "teapot requests send",
        "the program words of the reproduction line the command prints as its output (a command line the person runs, run in findings_repro.rs against the testbed), not a Next or Fix line",
    )],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    case(&["findings", "repro", "1"], &[1]);
    case(&["findings", "repro", "1", "--verify"], &[2]);
}

/// Hang guard of one exchange with the testbed.
const GUARD: Duration = Duration::from_secs(30);

/// Held while a test flips a testbed fix switch.
static SWITCHES: Mutex<()> = Mutex::new(());

fn switches() -> MutexGuard<'static, ()> {
    SWITCHES.lock().unwrap_or_else(PoisonError::into_inner)
}

const COOKIE_MARK: &str = "MARK-cookie-7c1e9a";
const KEY_MARK: &str = "MARK-apikey-4d2b8f";

fn at(minute: i64) -> OffsetDateTime {
    time::macros::datetime!(2026-11-22 10:00:00 UTC) + time::Duration::minutes(minute)
}

// ---- Findings -------------------------------------------------------------------

/// A finding to plant.
struct Plant {
    check: &'static str,
    /// The flow of its evidence.
    flow: u64,
    /// Evidence flows recorded before `flow`, in order.
    earlier: Vec<u64>,
    /// The flow of its stored reproduction, if it has one.
    repro: Option<u64>,
    host: &'static str,
    port: u16,
    method: &'static str,
    session: Option<&'static str>,
    detail: Value,
}

fn plant(conn: &mut Connection, p: &Plant, n: u64) -> i64 {
    let finding = Finding {
        check_id: p.check.to_owned(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        source: FindingSource::Active,
        endpoint: Endpoint {
            shape_key: format!("s1-{n:032x}"),
            scheme: "http".to_owned(),
            host: p.host.to_owned(),
            port: p.port,
            method: p.method.to_owned(),
            template: "/x".to_owned(),
        },
        point: Some(PointRef {
            id: "query:q".to_owned(),
            point: json!({"location": "query", "name": "q", "class": "reflected"}),
        }),
        title: format!("{} on /x", p.check),
        description: "The parameter is reflected without escaping.".to_owned(),
        remediation: "Escape output for its context.".to_owned(),
        detail: p.detail.clone(),
        group_key: None,
        session: p.session.map(str::to_owned),
        evidence: p
            .earlier
            .iter()
            .chain([&p.flow])
            .map(|&flow| Evidence {
                flow: Some(FlowId(flow)),
                role: EvidenceRole::Evidence,
                note: json!({}),
            })
            .collect(),
    };
    let id = record(
        conn,
        &Report {
            finding: &finding,
            job: None,
            at: at(0),
        },
        &[],
    )
    .expect("record")
    .id;
    if let Some(flow) = p.repro {
        set_repro(
            conn,
            id,
            &Repro {
                flow: Some(FlowId(flow)),
                state: "minimised",
                note: None,
            },
        )
        .expect("repro");
    }
    id
}

fn seed_conn<R>(root: &Path, f: impl FnOnce(&mut Connection) -> R) -> R {
    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("test").expect("acquire");
    let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
    f(&mut conn)
}

fn private_dirs(root: &Path) {
    for dir in ["bin", "run"] {
        fs::create_dir_all(root.join(dir)).expect("dir");
    }
    fs::set_permissions(root.join("run"), fs::Permissions::from_mode(0o700)).expect("chmod");
}

fn json_of(out: &Output) -> Value {
    let text = if code(out) == 0 {
        stdout(out)
    } else {
        stderr(out)
    };
    let last = text
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .unwrap_or("null");
    serde_json::from_str(last).unwrap_or_else(|e| {
        panic!(
            "not JSON ({e}): stdout {} stderr {}",
            stdout(out),
            stderr(out)
        )
    })
}

fn all_infos() -> Vec<teapot_api::registry::CommandInfo> {
    all().expect("registry")
}

/// Checks `value` against the published schema of `line`'s command (the
/// result's, or the error's).
fn conforms(line: &str, exit: i32, value: &Value) {
    let infos = all_infos();
    let info = command_of(&infos, line).expect("a command");
    let schema = if exit == 0 {
        info.schema().result.clone()
    } else {
        error_schema()
    };
    let errors = check(&schema, value);
    assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
}

/// The fix of an error, without the `--project` the CLI adds.
fn fix_of(value: &Value) -> String {
    let fix = value["error"]["fix"].as_str().expect("a fix");
    fix.split(" --project ").next().unwrap_or(fix).to_owned()
}

fn advice<'a>(value: &'a Value, kind: &str) -> Option<&'a Value> {
    value["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["type"] == kind)
}

// ---- Offline --------------------------------------------------------------------

/// A project of stored flows and findings, no engine.
struct Offline {
    tmp: tempfile::TempDir,
}

impl Offline {
    /// Flow 1: a `GET` with a cookie and an API key; flow 2: a `GET` with a
    /// hostile header value. Findings: 1 (flow 1 as its reproduction), 2
    /// (flow 2 as evidence only, found as session `alice`), 3 (no flow).
    fn new() -> Self {
        let mut first = spec("/search?q=%3Cb%3E&page=2");
        first.request_headers = vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (
                b"cookie".to_vec(),
                format!("sid={COOKIE_MARK}").into_bytes(),
            ),
            (b"x-api-key".to_vec(), KEY_MARK.as_bytes().to_vec()),
        ];
        let mut second = spec("/other?q=1");
        second.request_headers = vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (b"x-evil".to_vec(), b"a\x1b[2Jb<script>".to_vec()),
        ];
        let (tmp, root) = project(vec![first, second]);
        assert_eq!(root, tmp.path().join("p"));
        private_dirs(tmp.path());
        let w = Self { tmp };
        w.seed(|conn| {
            let base = Plant {
                check: "xss.reflected",
                flow: 1,
                earlier: Vec::new(),
                repro: Some(1),
                host: "api.example.com",
                port: 443,
                method: "GET",
                session: None,
                detail: json!({"context": "html"}),
            };
            assert_eq!(plant(conn, &base, 1), 1);
            let second = Plant {
                check: "xss.attribute",
                flow: 2,
                repro: None,
                session: Some("alice"),
                ..base
            };
            assert_eq!(plant(conn, &second, 2), 2);
            // A finding whose evidence has no flow and that has no
            // reproduction.
            record(
                conn,
                &Report {
                    finding: &finding_for_none(),
                    job: None,
                    at: at(1),
                },
                &[],
            )
            .expect("record");
        });
        w
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn seed<R>(&self, f: impl FnOnce(&mut Connection) -> R) -> R {
        seed_conn(&self.project(), f)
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
        (code(&out), json_of(&out))
    }
}

fn finding_for_none() -> Finding {
    Finding {
        check_id: "headers.csp".to_owned(),
        severity: Severity::Low,
        confidence: Confidence::Firm,
        source: FindingSource::Passive,
        endpoint: Endpoint {
            shape_key: format!("s1-{:032x}", 3),
            scheme: "https".to_owned(),
            host: "api.example.com".to_owned(),
            port: 443,
            method: "GET".to_owned(),
            template: "/".to_owned(),
        },
        point: None,
        title: "no content security policy".to_owned(),
        description: String::new(),
        remediation: String::new(),
        detail: json!({}),
        group_key: None,
        session: None,
        evidence: Vec::new(),
    }
}

/// The text a person sees, with the run's one varying part (none: the
/// project is fixed) left as is.
#[test]
fn the_reproduction_prints_as_text_and_as_json_complete_with_a_notice_on_stderr() {
    let w = Offline::new();
    let out = w.run(&["findings", "repro", "1"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let text = stdout(&out);
    // Complete: the credentials the request carried are in it.
    assert!(
        text.contains(COOKIE_MARK) && text.contains(KEY_MARK),
        "{text}"
    );
    assert!(
        text.contains("teapot requests send \\\n  GET \\\n"),
        "{text}"
    );
    assert!(text.contains("--session none"), "{text}");
    assert!(text.contains("curl "), "{text}");
    // The notice is on standard error, and not in the result.
    let notice = stderr(&out);
    assert!(notice.contains("complete, not redacted"), "{notice}");
    assert!(
        !text.contains("complete, not redacted: it contains"),
        "{text}"
    );
    insta::assert_snapshot!("text", text);

    let (exit, value) = w.json(&["findings", "repro", "1"]);
    assert_eq!(exit, 0, "{value:#}");
    conforms("teapot findings repro 1", exit, &value);
    let r = &value["repro"];
    assert_eq!(r["source"], "reproduction", "{r:#}");
    assert_eq!(r["repro_state"], "minimised", "{r:#}");
    assert_eq!(r["complete"], true, "{r:#}");
    assert_eq!(r["flow"], 1, "{r:#}");
    assert_eq!(r["session"], "none", "{r:#}");
    assert!(r["curl"].as_str().expect("curl").contains(COOKIE_MARK));
    assert!(advice(&value, "not-redacted").is_some(), "{value:#}");
    // The line that follows is the verification.
    assert_eq!(
        advice(&value, "next").expect("next")["command"]
            .as_str()
            .map(|c| c.split(" --project ").next().unwrap_or(c)),
        Some("teapot findings repro 1 --verify"),
        "{value:#}"
    );
    // The `--project` the CLI adds to a printed line is this run's directory.
    let shown = crate::test_support::normalize_temp_path(
        &serde_json::to_string_pretty(&value).expect("json"),
        &w.project(),
        "<project>",
    );
    insta::assert_snapshot!("json", shown);
}

#[test]
fn a_finding_that_was_not_minimised_reproduces_from_its_evidence_and_says_so() {
    let w = Offline::new();
    // Finding 2 was found as session alice and has no stored reproduction.
    let (exit, value) = w.json(&["findings", "repro", "2"]);
    assert_eq!(exit, 0, "{value:#}");
    let r = &value["repro"];
    assert_eq!(r["source"], "evidence", "{r:#}");
    assert_eq!(r["repro_state"], "none", "{r:#}");
    assert_eq!(r["flow"], 2, "{r:#}");
    // The line names the finding's own session, never the project default.
    assert_eq!(r["session"], "alice", "{r:#}");
    assert!(
        r["teapot"]
            .as_str()
            .expect("teapot")
            .contains("--session alice")
    );
    let notice = advice(&value, "not-minimised").expect("not-minimised");
    assert!(
        notice["message"]
            .as_str()
            .expect("message")
            .contains("teapot flows minimise 2"),
        "{notice:#}"
    );
    // --session replaces it.
    let (exit, other) = w.json(&["findings", "repro", "2", "--session", "anon"]);
    assert_eq!(exit, 0, "{other:#}");
    assert_eq!(other["repro"]["session"], "anon", "{other:#}");
}

#[test]
fn the_file_is_written_mode_0600_and_holds_both_lines_and_nothing_is_printed() {
    let w = Offline::new();
    let file = w.root().join("finding-1.sh");
    // An existing file with a wide mode is replaced by an owner-only one.
    fs::write(&file, "old\n").expect("old");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("chmod");
    let path = file.to_string_lossy().into_owned();
    let out = w.run(&["findings", "repro", "1", "-o", &path]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let mode = fs::metadata(&file).expect("file").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{mode:o}");
    let held = fs::read_to_string(&file).expect("read");
    assert!(
        held.contains("teapot requests send \\\n  GET \\\n"),
        "{held}"
    );
    assert!(held.contains("curl "), "{held}");
    assert!(
        held.contains(COOKIE_MARK) && held.contains(KEY_MARK),
        "{held}"
    );
    // The notice is on standard error and the credentials are in the file
    // only.
    assert!(
        stderr(&out).contains("complete, not redacted"),
        "{}",
        stderr(&out)
    );
    let printed = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        !printed.contains(COOKIE_MARK) && !printed.contains(KEY_MARK),
        "{printed}"
    );
    assert!(stdout(&out).contains("mode 0600"), "{}", stdout(&out));
    let (exit, value) = w.json(&["findings", "repro", "1", "-o", &path]);
    assert_eq!(exit, 0, "{value:#}");
    conforms("teapot findings repro 1 -o x", exit, &value);
    let r = &value["repro"];
    assert_eq!(r["path"], path.as_str(), "{r:#}");
    assert_eq!(r["mode"], "0600", "{r:#}");
    assert_eq!(r["teapot"], "", "{r:#}");
    assert_eq!(r["curl"], "", "{r:#}");
    assert!(!value.to_string().contains(COOKIE_MARK), "{value:#}");
}

/// The command prints a document, as `flows export --as curl` does: to a
/// pipe it is the bytes a file would hold (so the line runs as printed), and
/// a terminal gets it escaped by the document path of `format`
/// (`format::tests`). What is checked here is everything else: standard
/// error (notice, notes) is inert, JSON and the file keep the bytes.
#[test]
fn a_hostile_header_is_inert_on_stderr_and_intact_in_json_and_the_file() {
    let w = Offline::new();
    // Flow 2 carries `x-evil: a<ESC>[2Jb<script>`.
    let out = w.run(&["findings", "repro", "2"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(out.stdout.contains(&0x1b), "the document keeps the bytes");
    assert!(
        !out.stderr
            .iter()
            .any(|b| b.is_ascii_control() && *b != b'\n'),
        "a control byte reached standard error: {:?}",
        stderr(&out)
    );
    let (exit, value) = w.json(&["findings", "repro", "2"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(
        value["repro"]["curl"]
            .as_str()
            .expect("curl")
            .contains('\u{1b}'),
        "JSON keeps the bytes"
    );
    let file = w.root().join("evil.sh");
    let path = file.to_string_lossy().into_owned();
    let out = w.run(&["findings", "repro", "2", "-o", &path]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(
        fs::read(&file).expect("read").contains(&0x1b),
        "the file keeps the bytes"
    );
}

#[test]
fn an_unknown_finding_and_a_finding_with_no_request_are_errors_with_a_fix() {
    let w = Offline::new();
    let (exit, value) = w.json(&["findings", "repro", "99"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-such-finding", "{value:#}");
    let (exit, value) = w.json(&["findings", "repro", "f1-0123"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "bad-finding", "{value:#}");
    // Finding 3 has no evidence flow and no reproduction.
    let (exit, value) = w.json(&["findings", "repro", "3"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-reproduction", "{value:#}");
    assert_eq!(fix_of(&value), "teapot findings show 3", "{value:#}");
    conforms("teapot findings repro 3", exit, &value);
}

#[test]
fn verify_with_no_engine_says_so_and_names_the_command_that_starts_one() {
    let w = Offline::new();
    let (exit, value) = w.json(&["findings", "repro", "1", "--verify"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "engine-not-running", "{value:#}");
    assert_eq!(fix_of(&value), "teapot proxy start", "{value:#}");
    conforms("teapot findings repro 1 --verify", exit, &value);
    // Nothing was written: the finding was never verified.
    let (exit, shown) = w.json(&["findings", "show", "1"]);
    assert_eq!(exit, 0, "{shown:#}");
    assert!(
        shown["finding"]["reproduction"]["verify"].is_null(),
        "{shown:#}"
    );
}

// ---- Bed: the engine and the testbed --------------------------------------------

fn exchange(at: SocketAddr, request: &str) -> String {
    let mut stream = bounded_within(TcpStream::connect(at).expect("connect"), GUARD);
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

struct Bed {
    tmp: tempfile::TempDir,
    testbed: Testbed,
    /// Issues this test fixed: put back when it ends.
    fixed: Mutex<Vec<&'static str>>,
}

impl Bed {
    /// A project, a pass for the testbed (ceiling 1000 requests), an engine
    /// and the testbed's address in scope.
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        private_dirs(tmp.path());
        let testbed = Testbed::start().expect("testbed");
        let w = Self {
            tmp,
            testbed,
            fixed: Mutex::new(Vec::new()),
        };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        w.write_pass();
        w.start();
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

    fn port(&self) -> u16 {
        self.testbed.http_addr().port()
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.testbed.http_addr())
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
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
            "format = 1\nid = \"teapot-findings-repro-cli\"\nname = \"teapot findings repro cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-29js\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = 1000\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn start(&self) {
        let (exit, value) = self.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &self.pass_path().to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
    }

    fn stop(&self) -> Output {
        self.run(&["proxy", "stop", "--timeout", "10", "--json"])
    }

    /// Stops the engine, writes the store, starts the engine again.
    fn plant<R>(&self, f: impl FnOnce(&mut Connection) -> R) -> R {
        let out = self.stop();
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        let value = json_of(&out);
        assert_eq!(value["proxy"]["stopped"], true, "{value:#}");
        let r = seed_conn(&self.project(), f);
        self.start();
        r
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
        (code(&out), json_of(&out))
    }

    /// `requests send` with `extra` arguments: the new flow's id.
    fn record(&self, method: &str, path: &str, extra: &[&str]) -> u64 {
        let url = self.url(path);
        let mut args = vec![
            "requests",
            "send",
            method,
            url.as_str(),
            "--session",
            "none",
        ];
        args.extend_from_slice(extra);
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        value["sent"]["flow"].as_u64().expect("a flow")
    }

    /// `findings repro <id> --verify` with `extra`, as JSON.
    fn verify(&self, id: i64, extra: &[&str]) -> (i32, Value) {
        let id = id.to_string();
        let mut args = vec!["findings", "repro", id.as_str(), "--verify"];
        args.extend_from_slice(extra);
        let (exit, value) = self.json(&args);
        let line = format!("teapot findings repro {id} --verify");
        conforms(&line, exit, &value);
        (exit, value)
    }

    fn plant_on(&self, check: &'static str, flow: u64, repro: Option<u64>, detail: Value) -> Plant {
        Plant {
            check,
            flow,
            earlier: Vec::new(),
            repro,
            host: "127.0.0.1",
            port: self.port(),
            method: "GET",
            session: None,
            detail,
        }
    }

    /// Units of the pass's requests ceiling left, read through the dry run
    /// of `flows minimise` (it sends nothing and spends nothing).
    fn units_left(&self, flow: u64) -> u64 {
        let flow = flow.to_string();
        let (exit, value) =
            self.json(&["flows", "minimise", &flow, "--session", "none", "--dry-run"]);
        assert_eq!(exit, 0, "{value:#}");
        value["minimised"]["units_left"].as_u64().expect("metered")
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

    /// Sets how many requests of each client `/app/challenge` challenges
    /// (when the request does not say) and forgets every client's count.
    fn challenge_first(&self, n: u32) {
        let at = self.testbed.http_addr();
        let reply = exchange(
            at,
            &format!(
                "POST /app/_challenge?first={n} HTTP/1.1\r\nHost: {at}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }

    /// Fixes (or breaks again) a planted issue through its fix switch.
    fn fix(&self, issue: &'static str, on: bool) {
        let at = self.testbed.http_addr();
        let query = if on { "" } else { "?fixed=0" };
        let reply = exchange(
            at,
            &format!(
                "POST /app/_fix/{issue}{query} HTTP/1.1\r\nHost: {at}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        let mut fixed = self.fixed.lock().unwrap_or_else(PoisonError::into_inner);
        fixed.retain(|i| *i != issue);
        if on {
            fixed.push(issue);
        }
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let left: Vec<&'static str> = self
            .fixed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for issue in left {
            self.fix(issue, false);
        }
        let _ = self.stop();
    }
}

/// The reflected-XSS request: `q` is a script tag, percent-encoded.
const XSS: &str = "/app/vuln/xss/html?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E";

/// Acceptance: a planted finding `reproduces`; with the testbed's fix switch
/// on it is `fixed` (and the finding is marked fixed); switched off it
/// reproduces again (and is open). One verify is one request at the target
/// and one unit of the pass, whichever judge (the baseline of the recorded
/// answer, or the finding's recorded condition) decides.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for the planting, both judges, the fix switch and the state changes"
)]
fn a_planted_finding_reproduces_and_with_the_fix_switch_on_it_is_fixed() {
    let _guard = switches();
    let w = Bed::new();
    let flow = w.record("GET", XSS, &[]);
    let (baseline, condition) = w.plant(|conn| {
        let a = w.plant_on(
            "xss.reflected",
            flow,
            Some(flow),
            json!({"context": "html"}),
        );
        let b = w.plant_on(
            "xss.condition",
            flow,
            None,
            json!({"verify": "res.body:\"<script>alert(1)</script>\""}),
        );
        (plant(conn, &a, 1), plant(conn, &b, 2))
    });
    let seen0 = w.seen("GET /app/vuln/xss/html");
    assert_eq!(seen0, 1, "the recording");
    let left0 = w.units_left(flow);

    // It reproduces: one request, one unit, no --yes (a GET).
    let (exit, value) = w.verify(baseline, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let v = &value["repro"]["verify"];
    assert_eq!(v["verdict"], "reproduces", "{value:#}");
    assert_eq!(v["judged_by"], "baseline", "{value:#}");
    assert_eq!(v["state_before"], "open", "{value:#}");
    assert_eq!(v["state_after"], "open", "{value:#}");
    assert_eq!(v["status"], 200, "{value:#}");
    let new_flow = v["flow"].as_u64().expect("the verification's flow");
    assert!(new_flow > flow, "a new flow: {value:#}");
    assert_eq!(w.seen("GET /app/vuln/xss/html"), seen0 + 1, "one request");
    assert_eq!(w.units_left(flow), left0 - 1, "one unit");
    // The text page and the stored verdict.
    let out = w.run(&["findings", "repro", &baseline.to_string(), "--verify"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(
        stdout(&out).contains("# verify: reproduces"),
        "{}",
        stdout(&out)
    );
    let (_, shown) = w.json(&["findings", "show", &baseline.to_string()]);
    assert_eq!(
        shown["finding"]["reproduction"]["verify"], "reproduces",
        "{shown:#}"
    );
    assert!(
        shown["finding"]["reproduction"]["verified_at"].is_string(),
        "{shown:#}"
    );

    // The recorded condition decides when the finding has one.
    let (exit, value) = w.verify(condition, &[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["repro"]["verify"]["verdict"], "reproduces",
        "{value:#}"
    );
    assert_eq!(
        value["repro"]["verify"]["judged_by"], "condition",
        "{value:#}"
    );
    assert_eq!(value["repro"]["source"], "evidence", "{value:#}");

    // The fix switch. The baseline judge has no recorded condition and one
    // sample, so a different answer is `changed`: inconclusive, the finding
    // stays open, and the person is told how to look.
    w.fix("xss-html", true);
    let (exit, value) = w.verify(baseline, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let v = &value["repro"]["verify"];
    assert_eq!(v["verdict"], "changed", "{value:#}");
    assert_eq!(v["judged_by"], "baseline", "{value:#}");
    assert_eq!(v["state_after"], "open", "{value:#}");
    assert!(advice(&value, "finding-state").is_none(), "{value:#}");
    let summary = v["summary"].as_str().expect("summary");
    assert!(summary.contains("no recorded condition"), "{summary}");
    let diff = advice(&value, "inconclusive").expect("inconclusive advice");
    let new_flow = v["flow"].as_u64().expect("flow");
    assert_eq!(
        diff["command"]
            .as_str()
            .map(|c| c.split(" --project ").next().unwrap_or(c)),
        Some(format!("teapot flows diff {flow} {new_flow}").as_str()),
        "{value:#}"
    );
    // bn-1nu2: the `fix` line beside the diff line (its own test, in
    // findings_state.rs, runs it); here it is only checked to be printed.
    let fix = advice(&value, "fix").expect("fix advice");
    assert_eq!(
        fix["command"]
            .as_str()
            .map(|c| c.split(" --project ").next().unwrap_or(c)),
        Some(
            format!(
                "teapot findings fix {baseline} --reason 'judged fixed after reading the diff'"
            )
            .as_str()
        ),
        "{value:#}"
    );
    let (_, shown) = w.json(&["findings", "show", &baseline.to_string()]);
    assert_eq!(shown["finding"]["state"], "open", "{shown:#}");
    assert_eq!(
        shown["finding"]["reproduction"]["verify"], "changed",
        "{shown:#}"
    );
    // The recorded condition decides: `fixed`, and the finding is marked.
    let (exit, value) = w.verify(condition, &[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["repro"]["verify"]["verdict"], "fixed", "{value:#}");
    assert_eq!(
        value["repro"]["verify"]["judged_by"], "condition",
        "{value:#}"
    );
    let (_, listed) = w.json(&["findings", "list", "--state", "fixed", "--ungrouped"]);
    assert_eq!(listed["findings"]["total"], 1, "{listed:#}");
    let (_, open) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(open["findings"]["total"], 1, "{open:#}");

    // Broken again: both reproduce, and the fixed finding is open again.
    w.fix("xss-html", false);
    let (exit, value) = w.verify(condition, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let v = &value["repro"]["verify"];
    assert_eq!(v["verdict"], "reproduces", "{value:#}");
    assert_eq!(v["state_before"], "fixed", "{value:#}");
    assert_eq!(v["state_after"], "open", "{value:#}");
    let (exit, value) = w.verify(baseline, &[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["repro"]["verify"]["verdict"], "reproduces",
        "{value:#}"
    );
    let (_, open) = w.json(&["findings", "list", "--ungrouped"]);
    assert_eq!(open["findings"]["total"], 2, "{open:#}");
}

/// bn-2gvy: the reproduction starts from the first evidence flow whose
/// recorded answer meets the finding's condition, not from the first
/// evidence flow. A finding recorded as [a probe that did not show the
/// issue, the probe that did] prints, shows and verifies the second: it
/// `reproduces` while the target still answers so and is `fixed` once it
/// does not. A finding whose evidence never met its condition answers
/// `condition-not-in-evidence`, sends nothing and is never `fixed`.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for both findings, both switch positions and the state changes"
)]
fn the_reproduction_starts_from_the_evidence_flow_that_met_the_condition() {
    let _guard = switches();
    let w = Bed::new();
    // The harmless probe first (its answer reflects `tea`, no script), then
    // the one whose answer the condition matches.
    let harmless = w.record("GET", "/app/vuln/xss/html?q=tea", &[]);
    let flow = w.record("GET", XSS, &[]);
    let condition = json!({"verify": "res.body:\"<script>alert(1)</script>\""});
    let (met, unmet) = w.plant(|conn| {
        let mut a = w.plant_on("xss.second", flow, None, condition.clone());
        a.earlier = vec![harmless];
        let mut b = w.plant_on("xss.never", harmless, None, condition.clone());
        b.earlier = vec![harmless];
        (plant(conn, &a, 1), plant(conn, &b, 2))
    });
    let script = "GET /app/vuln/xss/html?q=%3Cscript";
    let plain = "GET /app/vuln/xss/html?q=tea";
    assert_eq!((w.seen(script), w.seen(plain)), (1, 1), "the recordings");

    // Printed and shown: the second evidence flow.
    let (exit, value) = w.json(&["findings", "repro", &met.to_string()]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["repro"]["source"], "evidence", "{value:#}");
    assert_eq!(value["repro"]["flow"], flow, "{value:#}");
    assert!(
        advice(&value, "condition-not-in-evidence").is_none(),
        "{value:#}"
    );
    let (_, shown) = w.json(&["findings", "show", &met.to_string()]);
    assert_eq!(
        advice(&shown, "next").expect("next")["command"]
            .as_str()
            .map(|c| c.split(" --project ").next().unwrap_or(c)),
        Some(format!("teapot flows show {flow}").as_str()),
        "{shown:#}"
    );

    // Verified: the second is sent, and it reproduces.
    let (exit, value) = w.verify(met, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let v = &value["repro"]["verify"];
    assert_eq!(v["verdict"], "reproduces", "{value:#}");
    assert_eq!(v["judged_by"], "condition", "{value:#}");
    assert_eq!((w.seen(script), w.seen(plain)), (2, 1), "the second, once");

    // Never met: a warning on the lines, and --verify sends nothing.
    let (exit, value) = w.json(&["findings", "repro", &unmet.to_string()]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["repro"]["flow"], harmless, "{value:#}");
    assert!(
        advice(&value, "condition-not-in-evidence").is_some(),
        "{value:#}"
    );
    let left0 = w.units_left(flow);
    let (exit, value) = w.verify(unmet, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let v = &value["repro"]["verify"];
    assert_eq!(v["verdict"], "condition-not-in-evidence", "{value:#}");
    assert_eq!(v["flow"], Value::Null, "{value:#}");
    assert_eq!(v["state_after"], "open", "{value:#}");
    assert_eq!((w.seen(script), w.seen(plain)), (2, 1), "nothing sent");
    assert_eq!(w.units_left(flow), left0, "no unit spent");

    // The fix switch: the met finding is `fixed`; the unmet one is still
    // not, whatever the target now answers.
    w.fix("xss-html", true);
    let (exit, value) = w.verify(met, &[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["repro"]["verify"]["verdict"], "fixed", "{value:#}");
    assert_eq!(
        value["repro"]["verify"]["state_after"], "fixed",
        "{value:#}"
    );
    let (exit, value) = w.verify(unmet, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let v = &value["repro"]["verify"];
    assert_eq!(v["verdict"], "condition-not-in-evidence", "{value:#}");
    assert_eq!(v["state_after"], "open", "{value:#}");
    let (_, shown) = w.json(&["findings", "show", &unmet.to_string()]);
    assert_eq!(shown["finding"]["state"], "open", "{shown:#}");
    assert_eq!(
        shown["finding"]["reproduction"]["verify"], "condition-not-in-evidence",
        "{shown:#}"
    );
}

/// A page whose body changes on every request, with no fix applied: the
/// baseline judge answers `changed`, never `fixed`, and the finding stays
/// open.
#[test]
fn a_page_that_changes_by_itself_is_changed_never_fixed() {
    let w = Bed::new();
    // No testbed page changes by itself in a way the baseline does not mask
    // (its token, request-id and time values are masked by name and class),
    // so the page changes between the recording and the retest: the jitter
    // endpoint's status page answers its next index, which moves by one
    // request to the jitter endpoint. No fix switch is involved.
    let flow = w.record("GET", "/app/_race/jitter", &[]);
    w.record("GET", "/app/race/jitter?q=1", &[]);
    let id = w.plant(|conn| {
        let p = w.plant_on("jitter.page", flow, Some(flow), json!({}));
        plant(conn, &p, 1)
    });
    let (exit, value) = w.verify(id, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let v = &value["repro"]["verify"];
    assert_eq!(v["verdict"], "changed", "{value:#}");
    assert_eq!(v["state_after"], "open", "{value:#}");
    let (_, shown) = w.json(&["findings", "show", &id.to_string()]);
    assert_eq!(shown["finding"]["state"], "open", "{shown:#}");
}

/// Acceptance: a challenge answers `blocked`, concludes nothing and leaves
/// the finding as it was.
#[test]
fn a_challenge_answers_blocked_and_the_finding_is_not_marked_fixed() {
    let w = Bed::new();
    // The recording is answered (`200`, so its answer meets the condition:
    // bn-2gvy, a reproduction starts only from a flow that showed it); then
    // every client's next hundred requests are challenged, so the
    // verification is.
    w.challenge_first(0);
    let flow = w.record("GET", "/app/challenge?client=verify-cz", &[]);
    w.challenge_first(100);
    let id = w.plant(|conn| {
        let p = w.plant_on("waf.probe", flow, None, json!({"verify": "status:200"}));
        plant(conn, &p, 1)
    });
    let (exit, value) = w.verify(id, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let v = &value["repro"]["verify"];
    assert_eq!(v["verdict"], "blocked", "{value:#}");
    assert_eq!(v["blocked_by"], "challenge", "{value:#}");
    assert_eq!(v["state_after"], "open", "{value:#}");
    assert_eq!(v["status"], Value::Null, "{value:#}");
    let (_, shown) = w.json(&["findings", "show", &id.to_string()]);
    assert_eq!(shown["finding"]["state"], "open", "{shown:#}");
    assert_eq!(
        shown["finding"]["reproduction"]["verify"], "blocked",
        "{shown:#}"
    );
    assert_eq!(
        w.seen("GET /app/challenge"),
        2,
        "the recording and one verify"
    );
}

/// Acceptance (bone, question 1): a request that is not `GET` or `HEAD`
/// needs `--yes`; without it nothing is sent.
#[test]
fn a_state_changing_request_needs_yes_and_a_get_does_not() {
    let w = Bed::new();
    let flow = w.record(
        "POST",
        "/app/vuln/sqli/error",
        &[
            "--header",
            "Content-Type: application/x-www-form-urlencoded",
            "--body",
            "id=1",
        ],
    );
    let id = w.plant(|conn| {
        let mut p = w.plant_on("sqli.error", flow, None, json!({}));
        p.method = "POST";
        plant(conn, &p, 1)
    });
    let seen0 = w.seen("POST /app/vuln/sqli/error");
    assert_eq!(seen0, 1, "the recording");
    // `flows minimise` reads the units left, and refuses a POST: a GET
    // flow stands in.
    let probe = w.record("GET", "/app/health", &[]);
    let left0 = w.units_left(probe);

    let (exit, value) = w.verify(id, &[]);
    assert_ne!(exit, 0, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "confirmation-required",
        "{value:#}"
    );
    assert!(fix_of(&value).ends_with("--yes"), "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("POST"),
        "the confirmation names the method: {message}"
    );
    assert_eq!(
        w.seen("POST /app/vuln/sqli/error"),
        seen0,
        "nothing was sent"
    );
    assert_eq!(w.units_left(probe), left0, "no unit was spent");

    let (exit, value) = w.verify(id, &["--yes"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["repro"]["verify"]["verdict"], "reproduces",
        "{value:#}"
    );
    assert_eq!(
        w.seen("POST /app/vuln/sqli/error"),
        seen0 + 1,
        "one request"
    );
    assert_eq!(w.units_left(probe), left0 - 1, "one unit");
}

/// A send that scope refuses costs no unit, reaches no peer and writes no
/// verdict.
#[test]
fn a_refused_send_costs_nothing_and_stores_no_verdict() {
    let w = Bed::new();
    let flow = w.record("GET", "/app/health", &[]);
    let id = w.plant(|conn| {
        let p = w.plant_on("info.health", flow, None, json!({}));
        plant(conn, &p, 1)
    });
    let (exit, value) = w.json(&["scope", "remove", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let seen0 = w.seen("GET /app/health");
    let left0 = w.units_left(flow);
    let (exit, value) = w.verify(id, &[]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "out-of-scope", "{value:#}");
    // bn-e3up: the engine proves nothing was written, so a client may
    // offer to add the host and send again.
    let proof = value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "requests-sent"))
        .unwrap_or_else(|| panic!("a requests-sent advice: {value:#}"));
    assert_eq!(proof["message"], "0", "{value:#}");
    assert_eq!(w.seen("GET /app/health"), seen0, "nothing reached the peer");
    assert_eq!(w.units_left(flow), left0, "a refused send costs nothing");
    let (_, shown) = w.json(&["findings", "show", &id.to_string()]);
    assert!(
        shown["finding"]["reproduction"]["verify"].is_null(),
        "{shown:#}"
    );
}

/// The finding's session is the session of the send: a finding found as a
/// session that does not exist is refused before anything is sent, with the
/// way out in the fix.
#[test]
fn the_finding_session_is_the_session_of_the_send() {
    let w = Bed::new();
    let flow = w.record("GET", "/app/health", &[]);
    let id = w.plant(|conn| {
        let mut p = w.plant_on("info.health", flow, None, json!({}));
        p.session = Some("ghost");
        plant(conn, &p, 1)
    });
    let seen0 = w.seen("GET /app/health");
    let (exit, value) = w.verify(id, &[]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-such-session", "{value:#}");
    assert_eq!(w.seen("GET /app/health"), seen0, "nothing was sent");
    // The line the command prints names the same session.
    let (exit, value) = w.json(&["findings", "repro", &id.to_string()]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["repro"]["session"], "ghost", "{value:#}");
    // --session none sends as no session, and the answer is judged.
    let (exit, value) = w.verify(id, &["--session", "none"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["repro"]["verify"]["verdict"], "reproduces",
        "{value:#}"
    );
    assert_eq!(w.seen("GET /app/health"), seen0 + 1, "one request");
}

/// What a person is told to do next runs as printed.
#[test]
fn the_printed_fixes_and_next_lines_are_the_commands_that_exist() {
    let w = Offline::new();
    let (_, value) = w.json(&["findings", "repro", "1"]);
    let next = advice(&value, "next").expect("next")["command"]
        .as_str()
        .expect("command")
        .split(" --project ")
        .next()
        .expect("line")
        .to_owned();
    assert_eq!(next, "teapot findings repro 1 --verify");
    // `teapot findings show 3` (the fix of a finding with no request) and
    // `teapot proxy start` (the fix of --verify with no engine) are the
    // commands in the errors above.
    let (exit, value) = w.json(&["findings", "repro", "3"]);
    assert_eq!(exit, 1);
    assert_eq!(fix_of(&value), "teapot findings show 3");
    let out = w.run(&["findings", "show", "3"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let (exit, value) = w.json(&["findings", "repro", "1", "--verify"]);
    assert_eq!(exit, 2);
    assert_eq!(fix_of(&value), "teapot proxy start");
    // The fix of a damaged store, `teapot projects verify`, exists.
    let out = w.run(&["projects", "verify"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    // `teapot flows show 1` and `flows minimise 2` are what the findings
    // point at.
    let out = w.run(&["flows", "show", "1"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    // The fix of a relative path for an engine: `teapot findings repro --help`.
    let out = w.run(&["findings", "repro", "--help"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
}

/// th-3muvqv, th-3hyfjh: evidence that lost its body is no
/// verdict where the condition reads what is missing: nothing is sent and
/// nothing is stored. Where the head decides the condition the flow is the
/// source. (An engine that starts marks an open flow as broken off, so an open
/// one is judged in `findings::source`.)
#[test]
fn verify_keeps_no_verdict_of_evidence_it_cannot_judge() {
    let _guard = switches();
    let w = Bed::new();
    let flow = w.record("GET", "/app/vuln/xss/html?q=tea", &[]);
    let (unknown, known) = w.plant(|conn| {
        // The flow as it is stored when its body never came.
        let id = i64::try_from(flow).expect("id");
        conn.execute("UPDATE flows SET state = 'interrupted' WHERE id = ?1", [id])
            .expect("state");
        conn.execute(
            "UPDATE messages SET body_hash = NULL, body_captured = NULL, body_observed = NULL, \
                 body_completeness = NULL, body_delivery = NULL, body_done_at = NULL \
                 WHERE flow_id = ?1 AND kind = 'response'",
            [id],
        )
        .expect("body");
        let body = json!({"verify": "res.body:tea"});
        let head = json!({"verify": "status:200 or res.body:nowhere"});
        let a = w.plant_on("xss.unknown", flow, None, body);
        let b = w.plant_on("xss.known", flow, None, head);
        (plant(conn, &a, 11), plant(conn, &b, 12))
    });
    let sent = "GET /app/vuln/xss/html?q=tea";
    let before = w.seen(sent);
    let (exit, value) = w.verify(unknown, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let v = &value["repro"]["verify"];
    assert_eq!(v["verdict"], "condition-not-in-evidence", "{value:#}");
    let summary = v["summary"].as_str().expect("a summary");
    assert!(summary.contains("lost their body"), "{summary}");
    assert_eq!(w.seen(sent), before, "nothing sent");
    let (_, shown) = w.json(&["findings", "show", &unknown.to_string()]);
    let kept = &shown["finding"]["reproduction"]["verify"];
    assert!(kept.is_null(), "{shown:#}");

    let (exit, value) = w.verify(known, &[]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["repro"]["verify"]["verdict"], "reproduces",
        "{value:#}"
    );
    assert_eq!(w.seen(sent), before + 1, "sent once");
}
