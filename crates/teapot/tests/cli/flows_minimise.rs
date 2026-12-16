//! CLI tests of `flows minimise`, and its `SURFACE`
//! (`crate::m5_surface`). Owner: bn-ouj1 (M5, notes/m5-layout.md).
//!
//! Against the testbed on loopback: `GET /app/_tenant` answers 200 only
//! with a live `sid` cookie and an `X-Tenant` header, and its body carries
//! a request id that differs every time (the baseline masks it). Requests
//! the peer read are counted from this test's own testbed recorder, so
//! other tests' traffic never counts. Each test starts its own engine
//! (about a second) in a private project with private XDG directories.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::registry::error_schema;
use teapot_core::flow::{FlowId, Request};
use teapot_store::project::ProjectDir;
use teapot_store::query::FlowReader;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use crate::m5_surface::{Case, Surface};
use teapot_test_support::sock::bounded_within;

/// What the shared CLI checks need from `flows minimise`.
pub const SURFACE: Surface = Surface {
    bone: "bn-ouj1",
    commands: &["flows.minimise"],
    structural_only: &[(
        "flows.minimise",
        "needs a running engine, a recorded flow and a target that answers; flows_minimise.rs checks every run's real output against this schema",
    )],
    example_exits: &[
        ("teapot flows minimise 412 --dry-run", 2),
        ("teapot flows minimise 412 --session none", 2),
        (
            "teapot flows minimise 412 --keep 'status:200 res.body:admin'",
            2,
        ),
    ],
    shows_captured: &["flows.minimise"],
    escape_tested_in: &[(
        "flows.minimise",
        "flows_minimise.rs: a_hostile_parameter_name_is_escaped_in_text",
    )],
    real_output: no_offline_output,
    printed_templates: &[
        ("teapot flows show {}", "teapot/tests/cli/flows_minimise.rs"),
        (
            "teapot flows minimise {} --methods all --yes",
            "teapot/tests/cli/flows_minimise.rs",
        ),
        (
            "teapot flows minimise {} --keep 'status:{}'",
            "teapot/tests/cli/flows_minimise.rs",
        ),
        (
            "teapot flows minimise {} --keep 'status:200'",
            "teapot/tests/cli/flows_minimise.rs",
        ),
        (
            "teapot flows minimise {} --max-requests 64",
            "teapot/tests/cli/flows_minimise.rs",
        ),
    ],
    ..Surface::EMPTY
};

/// Offline the command only says it needs an engine (exit 2), which the
/// error schema covers; its real output is checked here, against the
/// testbed.
const fn no_offline_output(_case: &mut Case<'_>) {}

/// Hang guard of one exchange with the testbed.
const GUARD: Duration = Duration::from_secs(30);

/// Headers the recorded request carries besides the needed ones.
const NOISE: &[&str] = &[
    "User-Agent: minimise-test",
    "Accept: application/json",
    "Accept-Language: en",
    "X-Debug: 1",
    "X-Trace-Id: t-1",
    "Referer: http://127.0.0.1/app/",
    "X-Requested-With: XMLHttpRequest",
    "Cache-Control: no-cache",
];

/// The tenant route with noise parameters.
const TENANT: &str = "/app/_tenant?page=2&debug=1&sort=name";

fn exchange(at: SocketAddr, request: &str) -> String {
    let mut stream = bounded_within(TcpStream::connect(at).expect("connect"), GUARD);
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

/// Logs alice in out of band; her `sid`.
fn log_in(at: SocketAddr) -> String {
    let form = exchange(
        at,
        &format!("GET /app/login HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
    );
    let marker = "name=\"csrf_token\" value=\"";
    let start = form.find(marker).expect("a token") + marker.len();
    let token = &form[start..start + form[start..].find('"').expect("quote")];
    let body = format!("username=alice&password=alice-pass-1&csrf_token={token}&next=%2Fapp%2F");
    let posted = exchange(
        at,
        &format!(
            "POST /app/login HTTP/1.1\r\nHost: {at}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(posted.starts_with("HTTP/1.1 302"), "{posted}");
    let line = posted
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: sid="))
        .expect("a session cookie");
    line["set-cookie: sid=".len()..]
        .split(';')
        .next()
        .expect("value")
        .trim()
        .to_owned()
}

struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
    /// alice's `sid`: never in any output.
    sid: String,
}

impl World {
    /// A project, alice logged in (session `alice`), an engine under a pass
    /// for the testbed with a requests ceiling of 1000, everything in scope.
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let testbed = Testbed::start().expect("testbed");
        let sid = log_in(testbed.http_addr());
        let w = Self { tmp, testbed, sid };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        let file = w.root().join("alice-sid.txt");
        fs::write(&file, format!("{}\n", w.sid)).expect("sid file");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("chmod");
        let cookie = format!("sid=@{}", file.display());
        let (exit, value) = w.json(&[
            "sessions",
            "create",
            "alice",
            "--domain",
            "127.0.0.1",
            "--cookie",
            &cookie,
        ]);
        assert_eq!(exit, 0, "{value:#}");
        w.write_pass();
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
            "format = 1\nid = \"teapot-flows-minimise-cli\"\nname = \"teapot flows minimise cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-ouj1\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = 1000\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.testbed.http_addr().port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn run(&self, args: &[&str]) -> Output {
        let out = teapot_command(self.root(), &self.project(), args)
            .output()
            .expect("teapot runs");
        // `requests send` echoes the request its caller typed; what the
        // minimiser prints never holds a value.
        if args.starts_with(&["flows", "minimise"]) {
            let printed = format!("{}{}", stdout(&out), stderr(&out));
            assert!(
                !printed.contains(&self.sid),
                "the session cookie was printed: {args:?}"
            );
        }
        out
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

    /// `flows minimise <args>` as JSON, checked against the published
    /// schema (the result's, or the error's).
    fn minimise(&self, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["flows", "minimise"];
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

    /// The request as written of a stored flow.
    fn sent(&self, id: u64) -> Request {
        let reader = FlowReader::open(&ProjectDir::new(self.project())).expect("reader");
        let flow = reader.get(FlowId(id)).expect("read").expect("the flow");
        flow.request_sent.unwrap_or(flow.request)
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
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

fn all_infos() -> Vec<teapot_api::registry::CommandInfo> {
    all().expect("registry")
}

/// `kind name` of each item of a list.
fn named(list: &Value) -> Vec<String> {
    list.as_array()
        .into_iter()
        .flatten()
        .map(|i| {
            format!(
                "{} {}",
                i["kind"].as_str().unwrap_or(""),
                i["name"].as_str().unwrap_or("")
            )
        })
        .collect()
}

/// The header names of a request, lower case, and its cookie names.
fn parts(request: &Request) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut cookies = Vec::new();
    for h in &request.headers {
        let name = String::from_utf8_lossy(h.name()).to_ascii_lowercase();
        if name == "cookie" {
            for pair in String::from_utf8_lossy(h.value()).split(';') {
                let cookie = pair.split('=').next().unwrap_or("").trim();
                if !cookie.is_empty() {
                    cookies.push(cookie.to_owned());
                }
            }
        }
        names.push(name);
    }
    (names, cookies)
}

fn target(request: &Request) -> String {
    request.line.as_ref().map_or_else(String::new, |l| {
        String::from_utf8_lossy(l.target.as_bytes()).into_owned()
    })
}

/// A printed command line without the `--project` the CLI adds.
fn bare(line: &Value) -> String {
    let line = line.as_str().expect("a command line");
    line.split(" --project ").next().unwrap_or(line).to_owned()
}

/// A printed command line as words, `teapot` left out.
fn words(line: &str) -> Vec<&str> {
    line.split(' ').skip(1).collect()
}

fn advice<'a>(value: &'a Value, kind: &str) -> Option<&'a Value> {
    value["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["type"] == kind)
}

fn noisy_headers(sid: &str) -> Vec<String> {
    let mut headers = vec![
        format!("Cookie: theme=dark; sid={sid}; lang=en; _ga=GA1.2"),
        "X-Tenant: acme".to_owned(),
    ];
    headers.extend(NOISE.iter().map(|h| (*h).to_owned()));
    headers
}

/// Acceptance (b): the minimised request keeps exactly the session cookie
/// and the tenant header, and the peer read no more than `--max-requests`.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for the dry runs, the run, its stored flow, its Next line and its text"
)]
fn the_minimised_request_keeps_exactly_the_session_cookie_and_the_tenant_header() {
    let w = World::new();
    let headers = noisy_headers(&w.sid);
    let mut extra = vec!["--session", "none"];
    for h in &headers {
        extra.extend(["--header", h.as_str()]);
    }
    let id = w.record("GET", TENANT, &extra);
    let before = w.seen("GET /app/_tenant");

    // The dry run: the upper bound, nothing sent.
    let (exit, dry) = w.minimise(&[&id.to_string(), "--session", "none", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    let d = &dry["minimised"];
    assert_eq!(d["dry_run"], true, "{d:#}");
    // 8 noise headers + x-tenant, 4 cookies, 3 query parameters.
    assert_eq!(d["items"], 16, "{d:#}");
    assert_eq!(d["units"], 64, "3 samples + 61 candidates: {d:#}");
    assert_eq!(d["candidate_ceiling"], 61, "{d:#}");
    // The recording spent one unit of the pass's 1000.
    let left = d["units_left"].as_u64().expect("metered");
    assert_eq!(left, 999, "{d:#}");
    assert_eq!(d["within_ceiling"], true, "{d:#}");
    assert!(
        d["summary"]
            .as_str()
            .unwrap_or("")
            .starts_with("would try removing 16 items: header user-agent, "),
        "{d:#}"
    );
    let words = advice(&dry, "dry-run").expect("the dry-run advice");
    assert!(
        words["message"]
            .as_str()
            .unwrap_or("")
            .contains("upper bound"),
        "{words:#}"
    );
    assert!(advice(&dry, "budget-over-pass").is_none(), "{dry:#}");
    assert_eq!(
        w.seen("GET /app/_tenant"),
        before,
        "a dry run sends nothing"
    );
    // A budget over what the pass has left says so.
    let (exit, over) = w.minimise(&[
        &id.to_string(),
        "--session",
        "none",
        "--max-requests",
        "5000",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{over:#}");
    let warned = advice(&over, "budget-over-pass").unwrap_or_else(|| panic!("{over:#}"));
    assert!(
        warned["message"].as_str().unwrap_or("").contains("999"),
        "{warned:#}"
    );

    // The run.
    let max = 40;
    let (exit, value) = w.minimise(&[
        &id.to_string(),
        "--session",
        "none",
        "--max-requests",
        &max.to_string(),
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let m = &value["minimised"];
    assert_eq!(m["state"], "completed", "{m:#}");
    assert_eq!(m["end"], "minimal", "{m:#}");
    assert_eq!(m["minimal"], true, "{m:#}");
    assert_eq!(m["judge"], "baseline", "{m:#}");
    assert_eq!(
        named(&m["needed"]),
        ["header x-tenant", "cookie sid"],
        "{m:#}"
    );
    assert_eq!(m["not_needed"].as_array().map(Vec::len), Some(14), "{m:#}");
    assert_eq!(
        m["summary"], "needed: header x-tenant, cookie sid; not needed: 14 others",
        "{m:#}"
    );
    // The baseline saw the request id vary and masked it.
    let varying = m["baseline"].to_string();
    assert!(varying.contains("request_id"), "{varying}");
    // The peer read the samples and the candidates: no more than the budget.
    let read = w.seen("GET /app/_tenant") - before;
    assert_eq!(read as u64, m["sent"].as_u64().expect("sent"), "{m:#}");
    assert!(read <= max, "{read} requests for a budget of {max}");
    assert_eq!(m["units"], m["sent"], "{m:#}");
    assert_eq!(m["units_left"], left - read as u64, "{m:#}");

    // The minimised request is a new flow: exactly the cookie and the header.
    let new = m["minimised"].as_u64().expect("a new flow");
    assert_ne!(new, id);
    let request = w.sent(new);
    let (names, cookies) = parts(&request);
    let mut kept: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|n| *n != "host")
        .collect();
    kept.sort_unstable();
    assert_eq!(kept, ["cookie", "x-tenant"], "{names:?}");
    assert_eq!(cookies, ["sid"]);
    assert_eq!(target(&request), "/app/_tenant");
    // Next: runs.
    let next = advice(&value, "next").expect("a Next line");
    assert_eq!(bare(&next["message"]), format!("teapot flows show {new}"));
    let (exit, shown) = w.json(&["flows", "show", &new.to_string()]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(shown["flow"]["origin"], "minimise", "{shown:#}");

    // Text: the summary by name, never a value.
    let out = w.run(&["flows", "minimise", &id.to_string(), "--session", "none"]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(
        text.contains("needed: header x-tenant, cookie sid; not needed: 14 others"),
        "{text}"
    );
    assert!(!text.contains("acme") && !text.contains("dark"), "{text}");
}

/// A named session's cookies go with every candidate and are never
/// removed: only the tenant header is needed.
#[test]
fn a_session_keeps_its_own_cookie_and_the_rest_is_minimised() {
    let w = World::new();
    let id = w.record(
        "GET",
        TENANT,
        &[
            "--session",
            "alice",
            "--header",
            "X-Tenant: acme",
            "--header",
            "X-Debug: 1",
            "--header",
            "Accept: */*",
        ],
    );
    let (exit, value) = w.minimise(&[&id.to_string(), "--session", "alice"]);
    assert_eq!(exit, 0, "{value:#}");
    let m = &value["minimised"];
    assert_eq!(m["session"]["name"], "alice", "{m:#}");
    assert_eq!(named(&m["needed"]), ["header x-tenant"], "{m:#}");
    assert!(
        !named(&m["not_needed"])
            .iter()
            .any(|n| n.starts_with("cookie")),
        "{m:#}"
    );
    let new = m["minimised"].as_u64().expect("a new flow");
    let (names, cookies) = parts(&w.sent(new));
    assert!(names.iter().any(|n| n == "x-tenant"), "{names:?}");
    assert_eq!(cookies, ["sid"], "the session's cookie went");
}

/// Acceptance (c): a POST is refused without `--methods all`, and with it
/// but without `--yes` (no terminal); the peer sees nothing either time.
#[test]
fn a_post_without_yes_is_refused_and_the_peer_sees_nothing() {
    let w = World::new();
    let cookie = format!("Cookie: sid={}", w.sid);
    let id = w.record(
        "POST",
        "/app/_tenant",
        &[
            "--session",
            "none",
            "--header",
            &cookie,
            "--header",
            "X-Tenant: acme",
            "--header",
            "X-Debug: 1",
            "--body",
            "a=1",
        ],
    );
    let before = w.seen("POST /app/_tenant");
    let flow = id.to_string();
    let (exit, refused) = w.minimise(&[&flow, "--session", "none"]);
    assert_eq!(exit, 1, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "state-changing", "{refused:#}");
    let fix = bare(&refused["error"]["fix"]);
    assert_eq!(
        fix,
        format!("teapot flows minimise {id} --methods all --yes")
    );
    let (exit, unconfirmed) = w.minimise(&[&flow, "--session", "none", "--methods", "all"]);
    assert_eq!(exit, 1, "{unconfirmed:#}");
    assert_eq!(
        unconfirmed["error"]["reason"], "confirmation-required",
        "{unconfirmed:#}"
    );
    assert_eq!(w.seen("POST /app/_tenant"), before, "nothing was sent");
    // The fix runs: with --yes the POST is minimised.
    let mut args = words(&fix);
    args.extend(["--session", "none"]);
    let (exit, value) = w.minimise(&args[2..]);
    assert_eq!(exit, 0, "{value:#}");
    let m = &value["minimised"];
    assert_eq!(m["method"], "POST", "{m:#}");
    let needed = named(&m["needed"]);
    assert!(needed.contains(&"header x-tenant".to_owned()), "{m:#}");
    assert!(needed.contains(&"cookie sid".to_owned()), "{m:#}");
    assert!(!needed.contains(&"header x-debug".to_owned()), "{m:#}");
}

fn har(port: u16, query: &str, headers: &str, body: &str) -> String {
    format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"GET","url":"http://127.0.0.1:{port}/app/_tenant{query}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"127.0.0.1:{port}"}}{headers}]{body}}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{{"size":2,"text":"ok"}}}}}}]}}}}"#
    )
}

/// Acceptance (c): a request body only partly captured is refused with the
/// reason, before anything is sent.
#[test]
fn a_truncated_body_is_refused_with_the_reason() {
    let w = World::new();
    let port = w.testbed.http_addr().port();
    let file = w.root().join("truncated.har");
    let body = r#","bodySize":5000,"postData":{"mimeType":"application/x-www-form-urlencoded","text":"a=1&b=2"}"#;
    fs::write(&file, har(port, "", "", body)).expect("har");
    let (exit, value) = w.json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{value:#}");
    let before = w.seen("GET /app/_tenant");
    let (exit, refused) = w.minimise(&["@last", "--session", "none"]);
    assert_eq!(exit, 4, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "body-incomplete", "{refused:#}");
    let fix = bare(&refused["error"]["fix"]);
    assert!(fix.starts_with("teapot flows show "), "{fix}");
    let (exit, shown) = w.json(&words(&fix));
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(w.seen("GET /app/_tenant"), before, "nothing was sent");
}

/// `--keep` takes a filter instead of the baseline, and a filter the
/// original does not match is refused (exit 3) before anything is removed
/// (the engine's unit tests refuse answers that disagree the same way). A
/// budget leaving no candidate, and a filter that is not one, are usage
/// errors.
#[test]
fn the_original_must_be_judgeable_and_keep_replaces_the_baseline() {
    let w = World::new();
    let cookie = format!("Cookie: sid={}", w.sid);
    let id = w.record(
        "GET",
        TENANT,
        &[
            "--session",
            "none",
            "--header",
            &cookie,
            "--header",
            "X-Tenant: acme",
        ],
    );
    let flow = id.to_string();
    let (exit, small) = w.minimise(&[&flow, "--session", "none", "--max-requests", "3"]);
    assert_eq!(exit, 1, "{small:#}");
    assert_eq!(small["error"]["reason"], "budget-too-small", "{small:#}");
    let fix = bare(&small["error"]["fix"]);
    assert_eq!(fix, format!("teapot flows minimise {id} --max-requests 64"));
    // The fix runs (as a dry run here: the run itself is the next case's).
    let mut args = words(&fix);
    args.extend(["--session", "none", "--dry-run"]);
    let (exit, value) = w.minimise(&args[2..]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, bad) = w.minimise(&[&flow, "--session", "none", "--keep", "req.header:x"]);
    assert_eq!(exit, 1, "{bad:#}");
    assert_eq!(bad["error"]["reason"], "bad-keep", "{bad:#}");
    assert_eq!(
        bare(&bad["error"]["fix"]),
        format!("teapot flows minimise {id} --keep 'status:200'")
    );
    // --keep 'status:200': one sample, then the same two items.
    let (exit, kept) = w.minimise(&[&flow, "--session", "none", "--keep", "status:200"]);
    assert_eq!(exit, 0, "{kept:#}");
    let k = &kept["minimised"];
    assert_eq!(k["judge"], "keep", "{k:#}");
    assert_eq!(k["samples"], 1, "{k:#}");
    assert!(k["baseline"].is_null(), "{k:#}");
    assert_eq!(
        named(&k["needed"]),
        ["header x-tenant", "cookie sid"],
        "{k:#}"
    );
    // A filter the original does not match.
    let before = w.seen("GET /app/_tenant");
    let (exit, unmatched) = w.minimise(&[&flow, "--session", "none", "--keep", "status:404"]);
    assert_eq!(exit, 3, "{unmatched:#}");
    assert_eq!(
        unmatched["error"]["reason"], "keep-not-matched",
        "{unmatched:#}"
    );
    assert_eq!(
        w.seen("GET /app/_tenant") - before,
        1,
        "one sample, no candidate"
    );
    assert_eq!(
        bare(&unmatched["error"]["fix"]),
        format!("teapot flows show {id}")
    );
}

/// Escaping (`ESCAPE_TESTED_IN`): a parameter name with a direction
/// override is named escaped in text and intact in JSON.
#[test]
fn a_hostile_parameter_name_is_escaped_in_text() {
    let w = World::new();
    let port = w.testbed.http_addr().port();
    let evil = concat!("\\", "u202e", "gnp");
    let headers = format!(
        r#",{{"name":"Cookie","value":"sid={}"}},{{"name":"X-Tenant","value":"acme"}}"#,
        w.sid
    );
    let file = w.root().join("hostile.har");
    fs::write(
        &file,
        har(port, &format!("?{evil}=1"), &headers, r#","bodySize":0"#),
    )
    .expect("har");
    let (exit, value) = w.json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{value:#}");
    // The dry run names every item: the override is shown escaped.
    let out = w.run(&[
        "flows",
        "minimise",
        "@last",
        "--session",
        "none",
        "--dry-run",
    ]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(text.contains("query "), "{text}");
    assert!(!text.contains('\u{202e}'), "{text:?}");
    // JSON carries the name intact, and it was not needed.
    let (exit, value) = w.minimise(&["@last", "--session", "none"]);
    assert_eq!(exit, 0, "{value:#}");
    let removed = named(&value["minimised"]["not_needed"]);
    assert!(
        removed.iter().any(|n| n.contains('\u{202e}')),
        "{removed:?}"
    );
}
