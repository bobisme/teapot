//! CLI snapshots, schemas and guide topics for the M4 commands. Owner:
//! bn-slr6 (M4, notes/m4-layout.md).
//!
//! The registry-driven tests of `snapshots.rs` cover every M4 command's
//! help, schema and real output. This file runs what they cannot run in a
//! scratch project, against a real engine and the testbed (`macros_run.rs`'s
//! world: alice and bob, an engine under a loopback pass, 127.0.0.1 in
//! scope):
//!
//! - every step of the guide topics `sessions`, `authz`, `macros`,
//!   `discovery` and `crawl`, in order, each with the exit it makes (a
//!   `*_WALK` table: a new step fails the test until it has a row);
//! - the help examples of the M4 commands that `snapshots.rs` lists in
//!   `NOT_RUN` (they need an engine, a session or an origin);
//! - the `Next:`/`Fix:` table of the M4 commands (bn-7121): every command
//!   line an M4 command can print is either run here as printed or named
//!   with the test that runs it ([`PRINTED`]).
//!
//! Host names of the docs become the testbed (`https://app.example.test`
//! is `http://127.0.0.1:<port>`) and the docs' flow IDs (`412`,
//! `401,405,412`) the IDs of flows this file captured.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::{command_of, split_command_line, topic};

use crate::exit_codes::{code, stderr, stdout};
use crate::macros_run::{GUARD, ORDERS, World};
use teapot_test_support::sock::bounded_within;

// ---- the world -----------------------------------------------------------------------

/// The engine's listener, which a client uses as its proxy.
fn proxy(w: &World) -> String {
    let (exit, status) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    status["proxy"]["engine"]["listener"]
        .as_str()
        .expect("listener")
        .to_owned()
}

/// One answer through the proxy.
struct Answer {
    status: u16,
    head: String,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    }

    /// The value of the hidden input `name` of an HTML answer.
    fn input(&self, name: &str) -> String {
        between(&self.body, &format!("name=\"{name}\" value=\""), "\"").to_owned()
    }

    /// The JSON object in the body (chunk sizes around it are skipped).
    fn json(&self) -> Value {
        let start = self.body.find('{').expect("a JSON body");
        let end = self.body.rfind('}').expect("a JSON body");
        serde_json::from_str(&self.body[start..=end]).expect("JSON")
    }
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let at = text
        .find(start)
        .unwrap_or_else(|| panic!("{start} in {text}"))
        + start.len();
    let rest = &text[at..];
    &rest[..rest.find(end).unwrap_or(rest.len())]
}

/// `method path` to the testbed through the engine, as a browser sends it.
fn send(w: &World, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Answer {
    let origin = w.tb_origin();
    let authority = origin.trim_start_matches("http://");
    let mut stream = bounded_within(TcpStream::connect(proxy(w)).expect("connect"), GUARD);
    let mut head =
        format!("{method} {origin}{path} HTTP/1.1\r\nhost: {authority}\r\nconnection: close\r\n");
    for (n, v) in headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    if !body.is_empty() || method == "POST" {
        let _ = write!(head, "content-length: {}\r\n", body.len());
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).expect("write");
    stream.write_all(body.as_bytes()).expect("write body");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let text = String::from_utf8_lossy(&reply).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status: {text}"));
    Answer {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

/// The newest flow's ID, if there is one.
fn newest(w: &World) -> Option<u64> {
    let (exit, listed) = w.json(&["flows", "list", "--limit", "1"]);
    assert_eq!(exit, 0, "{listed:#}");
    listed["flows"][0]["id"].as_u64()
}

/// Waits until the store has a flow newer than `before` and none is live
/// (the writer commits a moment after the client has its answer).
fn settled(w: &World, before: Option<u64>) -> u64 {
    let began = Instant::now();
    loop {
        let (_, listed) = w.json(&["flows", "list", "--limit", "5"]);
        let rows = listed["flows"].as_array().cloned().unwrap_or_default();
        let id = rows.first().and_then(|r| r["id"].as_u64());
        if let Some(id) = id.filter(|id| Some(*id) != before)
            && rows.iter().all(|r| r["state"] != "live")
        {
            return id;
        }
        assert!(began.elapsed() < GUARD, "the flow was never recorded");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// The testbed's login through the proxy as `user`: the page, then the
/// POST. The session cookie (`sid=...`) and the two flows' IDs.
fn log_in(w: &World, user: &str, password: &str) -> (String, u64, u64) {
    let before = newest(w);
    let page = send(w, "GET", "/app/login?next=/app/account", &[], "");
    assert_eq!(page.status, 200, "{}", page.body);
    let page_flow = settled(w, before);
    let form = format!(
        "csrf_token={}&next=%2Fapp%2Faccount&username={user}&password={password}",
        page.input("csrf_token")
    );
    let answer = send(
        w,
        "POST",
        "/app/login",
        &[("content-type", "application/x-www-form-urlencoded")],
        &form,
    );
    assert_eq!(answer.status, 302, "{}{}", answer.head, answer.body);
    let cookie = answer.header("set-cookie").expect("a session cookie");
    let sid = cookie.split(';').next().expect("sid").to_owned();
    (sid, page_flow, settled(w, Some(page_flow)))
}

/// The testbed checkout through the proxy, logged in as alice: the five
/// requests of `macros_run.rs`'s CHECKOUT, as a browser makes them. The
/// IDs of the five flows.
fn checkout(w: &World) -> Vec<u64> {
    let (sid, login_page, login) = log_in(w, "alice", "alice-pass-1");
    let cookie = [("cookie", sid.as_str())];
    let page = send(w, "GET", "/app/checkout", &cookie, "");
    assert_eq!(page.status, 200, "{}", page.body);
    let page_flow = settled(w, Some(login));
    let csrf = page.input("csrf_token");
    let body = format!(
        r#"{{"item":"teapot","qty":1,"checkout_token":"{}"}}"#,
        page.input("checkout_token")
    );
    let basket = send(
        w,
        "POST",
        "/app/api/basket",
        &[
            ("cookie", sid.as_str()),
            ("content-type", "application/json"),
            ("x-csrf-token", &csrf),
        ],
        &body,
    );
    assert_eq!(basket.status, 200, "{}", basket.body);
    let basket_flow = settled(w, Some(page_flow));
    let json = basket.json();
    let csrf2 = basket.header("x-csrf-token").unwrap_or(csrf);
    let token2 = json["checkout_token"].as_str().expect("token").to_owned();
    let confirm = send(
        w,
        "POST",
        "/app/checkout/confirm",
        &[
            ("cookie", sid.as_str()),
            ("content-type", "application/json"),
            ("x-csrf-token", &csrf2),
            ("x-checkout-token", &token2),
        ],
        &format!(
            r#"{{"basket_id":"{}"}}"#,
            json["basket_id"].as_str().expect("id")
        ),
    );
    assert_eq!(confirm.status, 200, "{}", confirm.body);
    let confirm_flow = settled(w, Some(basket_flow));
    vec![login_page, login, page_flow, basket_flow, confirm_flow]
}

/// A doc's command line as it runs in `w`: the docs' hosts become the
/// testbed, and each `(word, value)` of `ids` replaces that word (or the
/// part of a word it is in, for words longer than 4 characters).
fn args_of(w: &World, line: &str, ids: &[(&str, String)]) -> Vec<String> {
    let line = line
        .replace("https://app.example.test", &w.tb_origin())
        .replace("app.example.test", "127.0.0.1");
    split_command_line(&line)
        .into_iter()
        .skip(1)
        .map(|word| {
            ids.iter().fold(word, |word, (from, to)| {
                if word == *from {
                    to.clone()
                } else if from.len() > 4 {
                    word.replace(from, to)
                } else {
                    word
                }
            })
        })
        .collect()
}

fn run_args(w: &World, args: &[String]) -> Output {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut cmd = w.command(&refs);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.output().expect("teapot runs")
}

/// What a walk saw of one step.
struct Ran {
    line: &'static str,
    out: String,
}

/// Runs every step of topic `name` in `w`, in order, after `before` (which
/// may run the step itself and return its output, for a step that needs a
/// client at the same time). The topic's lines must be `walk`'s, and each
/// step must exit as its row says.
fn walk(
    w: &World,
    name: &str,
    walk: &[(&'static str, i32)],
    mut ids: impl FnMut(&World, &str) -> Vec<(&'static str, String)>,
    mut before: impl FnMut(&World, &str, &[String]) -> Option<Output>,
) -> Vec<Ran> {
    let t = topic(name).unwrap_or_else(|| panic!("no topic {name}"));
    let lines: Vec<&str> = t.steps.iter().map(|s| s.command).collect();
    let table: Vec<&str> = walk.iter().map(|(l, _)| *l).collect();
    assert_eq!(
        lines, table,
        "the {name} recipe and its walk table differ: give each step its exit"
    );
    let infos = all().expect("registry");
    let mut ran = Vec::new();
    for (line, want) in walk {
        assert!(command_of(&infos, line).is_some(), "{line}");
        if *want == SKIPPED {
            // Marked in the table; the caller says why.
            continue;
        }
        let args = args_of(w, line, &ids(w, line));
        let out = before(w, line, &args).unwrap_or_else(|| run_args(w, &args));
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert_eq!(
            code(&out),
            *want,
            "{name}: `{line}` ran as {args:?}\n{text}"
        );
        ran.push(Ran { line, out: text });
    }
    ran
}

fn output_of<'a>(ran: &'a [Ran], line: &str) -> &'a Ran {
    ran.iter()
        .find(|r| r.line == line)
        .unwrap_or_else(|| panic!("{line} did not run"))
}

/// The JSON envelope in a step's output.
fn envelope(ran: &Ran) -> Value {
    let last = ran
        .out
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .unwrap_or_else(|| panic!("no JSON from {}: {}", ran.line, ran.out));
    serde_json::from_str(last).expect("JSON")
}

// ---- the sessions topic ----------------------------------------------------------------

/// The exit each step of the `sessions` recipe makes in the walk below, off
/// a terminal, in order.
const SESSIONS_WALK: &[(&str, i32)] = &[
    ("teapot flows list 'method:post'", 0),
    ("teapot sessions capture alice --from @last --dry-run", 0),
    ("teapot sessions capture alice --from @last", 0),
    ("teapot sessions capture carol --wait --timeout 300", 0),
    ("teapot clearances drop app.example.test", 0),
    (
        "teapot sessions create bob --origin https://app.example.test --domain app.example.test --cookie sid=@sid.txt",
        0,
    ),
    ("teapot sessions list", 0),
    ("teapot sessions show alice", 0),
    (
        "teapot sessions set alice --add-origin https://api.example.test",
        0,
    ),
    (
        "teapot sessions check alice --url https://app.example.test/app/account --dry-run",
        0,
    ),
    ("teapot sessions use alice", 0),
    (
        "teapot requests send GET https://app.example.test/app/account --session alice",
        0,
    ),
    ("teapot flows replay 412 --session alice", 0),
    ("teapot flows replay 412 --session none --json", 0),
    // alice is not paused: a no-op that says so.
    ("teapot sessions resume alice --dry-run", 0),
    ("teapot sessions use --none", 0),
    ("teapot sessions remove bob --dry-run", 0),
];

/// The `sessions` recipe, step by step: a real login through the engine is
/// captured as alice, the next login as carol (while the command waits), a
/// cookie file is stored as bob; alice is checked, used, sent as and
/// replayed as; `--session none` reports `{name: null, source: "flag"}`
/// past the project default (lead item 2).
#[test]
fn the_sessions_guide_walks_from_a_login_to_requests_sent_as_the_session() {
    let w = World::new(&[]);
    // The world's own sessions go: the recipe makes its own.
    for name in ["alice", "bob"] {
        let (exit, value) = w.json(&["sessions", "remove", name, "--yes"]);
        assert_eq!(exit, 0, "{value:#}");
    }
    w.secret_file("sid.txt", "walk-cookie-value");
    let (_, page, login) = log_in(&w, "alice", "alice-pass-1");
    assert!(page < login);
    let ran = walk(
        &w,
        "sessions",
        SESSIONS_WALK,
        |_, _| vec![("412", page.to_string())],
        |w, line, args| {
            if !line.contains("--wait") {
                return None;
            }
            // The command takes the first login after it started: log in
            // until it has one (it cannot say when it is watching).
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let mut cmd = w.command(&refs);
            let mut child = cmd
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("teapot runs");
            let began = Instant::now();
            while child.try_wait().expect("child").is_none() {
                assert!(began.elapsed() < GUARD, "the wait did not end");
                log_in(w, "bob", "bob-pass-1");
                std::thread::sleep(Duration::from_millis(100));
            }
            Some(child.wait_with_output().expect("output"))
        },
    );
    // The sessions the recipe made.
    let (exit, listed) = w.json(&["sessions", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    let names: Vec<&str> = listed["sessions"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    for name in ["alice", "bob", "carol"] {
        assert!(names.contains(&name), "{name}: {listed:#}");
    }
    // lead item 2: `--session none` is reported as the flag naming no session.
    let none = envelope(output_of(
        &ran,
        "teapot flows replay 412 --session none --json",
    ));
    let session = crate::macros_run::find(&none, "session").expect("a session field");
    assert_eq!(
        session,
        &serde_json::json!({"name": null, "source": "flag"}),
        "{none:#}"
    );
    // The default the recipe set and removed is gone again.
    assert!(
        listed["default"].is_null() || listed.get("default").is_none(),
        "{listed:#}"
    );
    // No credential value in any output of the walk.
    for r in &ran {
        for marker in ["alice-pass-1", "bob-pass-1", "walk-cookie-value"] {
            assert!(!r.out.contains(marker), "{}: {marker}\n{}", r.line, r.out);
        }
    }
}

// ---- the authz topic -------------------------------------------------------------------

const AUTHZ_WALK: &[(&str, i32)] = &[
    ("teapot flows list 'host:app.example.test'", 0),
    (
        "teapot authz compare 'host:app.example.test' --sessions bob,anon --dry-run",
        0,
    ),
    (
        "teapot authz compare 'host:app.example.test' --sessions bob,anon --wait",
        0,
    ),
    (
        "teapot authz matrix 'host:app.example.test' --sessions alice,bob,anon",
        0,
    ),
    ("teapot flows diff 401 412", 0),
];

/// The `authz` recipe: alice browses her orders, the compare replays them
/// as bob and as nobody, the matrix reads the results and a cell's two
/// flows are diffed.
#[test]
fn the_authz_guide_walks_from_browsing_to_the_matrix_and_a_diff() {
    let _reads = crate::authz_compare::order_reads();
    let w = World::new(&[]);
    let (sid, _, login) = log_in(&w, "alice", "alice-pass-1");
    let mut last = login;
    let mut seen = Vec::new();
    for path in ["/app/api/orders/1001", "/app/api/me", "/app/account"] {
        let answer = send(&w, "GET", path, &[("cookie", sid.as_str())], "");
        assert!(answer.status < 500, "{path}: {}", answer.status);
        last = settled(&w, Some(last));
        seen.push(last);
    }
    let ran = walk(
        &w,
        "authz",
        AUTHZ_WALK,
        |_, _| vec![("401", seen[0].to_string()), ("412", seen[1].to_string())],
        |_, _, _| None,
    );
    let compared = &output_of(
        &ran,
        "teapot authz compare 'host:app.example.test' --sessions bob,anon --wait",
    )
    .out;
    assert!(
        compared.contains("bob") && compared.contains("anon"),
        "{compared}"
    );
}

// ---- the macros topic ------------------------------------------------------------------

const MACROS_WALK: &[(&str, i32)] = &[
    ("teapot flows list 'host:app.example.test'", 0),
    ("teapot macros record checkout --session alice", 0),
    ("teapot macros stop", 0),
    (
        "teapot macros create checkout --from 401,405,412 --session alice --dry-run",
        0,
    ),
    ("teapot macros check checkout --flows 401,405,412", 0),
    ("teapot macros list", 0),
    ("teapot macros show checkout", 0),
    ("teapot macros run checkout --session alice --dry-run", 0),
    ("teapot macros verify checkout --session alice --yes", 0),
    (
        "teapot flows replay --macro checkout --step 3 --session alice --set json:qty=-1 --dry-run",
        0,
    ),
    ("teapot macros remove checkout --dry-run", 0),
];

/// The `macros` recipe: the testbed checkout is done through the engine
/// while `macros record` runs, `macros stop` writes it, and the macro is
/// checked against those flows, shown, run, verified and replayed with a
/// tampered step.
#[test]
fn the_macros_guide_walks_from_recording_a_checkout_to_verifying_it() {
    let _orders = ORDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let w = World::new(&[]);
    let recorded = std::cell::RefCell::new(Vec::new());
    let ran = walk(
        &w,
        "macros",
        MACROS_WALK,
        |_, line| {
            let recorded = recorded.borrow();
            if recorded.is_empty() || !line.contains("401,405,412") {
                return Vec::new();
            }
            let all: Vec<String> = recorded.iter().map(u64::to_string).collect();
            vec![("401,405,412", all.join(","))]
        },
        |w, line, _| {
            if line == "teapot macros stop" {
                // The action, in the browser, while the recording runs.
                *recorded.borrow_mut() = checkout(w);
            }
            None
        },
    );
    let shown = &output_of(&ran, "teapot macros show checkout").out;
    assert!(shown.contains("checkout"), "{shown}");
    let verified = &output_of(&ran, "teapot macros verify checkout --session alice --yes").out;
    assert!(!verified.contains("alice-pass-1"), "{verified}");
}

// ---- the discovery topic ---------------------------------------------------------------

const DISCOVERY_WALK: &[(&str, i32)] = &[
    ("teapot flows list 'host:app.example.test'", 0),
    ("teapot sitemap show app.example.test", 0),
    // bn-3hnr: the walk puts a small description in the working directory.
    ("teapot api import ./openapi.yaml", 0),
    // bn-2u1k: the walk's flows are on one host.
    ("teapot api infer app.example.test --output api.json", 0),
    (
        "teapot flows list shape:s1-0123456789abcdef0123456789abcdef",
        0,
    ),
    ("teapot params list --host app.example.test", 0),
    // bn-2bvs: on the login page (a GET of the walk); judged, so exit 0.
    (
        "teapot params discover 412 --class query,header --dry-run",
        0,
    ),
    ("teapot params discover 412 --class query --seed 7", 0),
];

/// The `discovery` recipe: a browse through the engine, then the map, the
/// flows of one of its endpoints (by the shape key its JSON gives) and the
/// parameters.
#[test]
fn the_discovery_guide_walks_from_flows_to_the_map_and_the_parameters() {
    let w = World::new(&[]);
    log_in(&w, "alice", "alice-pass-1");
    let map = |w: &World| {
        let (exit, map) = w.json(&["sitemap", "show", "127.0.0.1"]);
        assert_eq!(exit, 0, "{map:#}");
        map
    };
    // The map is folded behind capture: wait until it has the login.
    let began = Instant::now();
    let key = loop {
        let m = map(&w);
        let key = m["sitemap"]["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["kind"] == "node" && r["method"] == "POST")
            .and_then(|r| r["shape_key"].as_str().map(str::to_owned));
        if let Some(key) = key {
            break key;
        }
        assert!(
            began.elapsed() < GUARD,
            "the map never had the login: {m:#}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/cli/api_fixtures/openapi.yaml"),
        w.root().join("openapi.yaml"),
    )
    .expect("the description");
    // A GET of the walk for `params discover`: the login page.
    let (exit, listed) = w.json(&[
        "flows",
        "list",
        "method:get path:/app/login",
        "--limit",
        "1",
    ]);
    assert_eq!(exit, 0, "{listed:#}");
    let page = listed["flows"][0]["id"]
        .as_u64()
        .unwrap_or_else(|| panic!("a GET flow: {listed:#}"))
        .to_string();
    let ran = walk(
        &w,
        "sitemap",
        DISCOVERY_WALK,
        |_, _| {
            vec![
                ("s1-0123456789abcdef0123456789abcdef", key.clone()),
                ("412", page.clone()),
            ]
        },
        |_, _, _| None,
    );
    let params = &output_of(&ran, "teapot params list --host app.example.test").out;
    assert!(params.contains("username"), "{params}");
    // The login's password is masked: never in the output.
    assert!(!params.contains("alice-pass-1"), "{params}");
}

// ---- the crawl topic -------------------------------------------------------------------

/// A walk row's exit for a step the walk does not run ([`BROWSER_STEPS`]).
const SKIPPED: i32 = i32::MIN;

const CRAWL_WALK: &[(&str, i32)] = &[
    ("teapot scope add app.example.test", 0),
    (
        "teapot crawl start https://app.example.test/ --mode http --session alice --dry-run",
        0,
    ),
    (
        "teapot crawl start https://app.example.test/ --mode http --session alice --max-requests 500 --ref guide-crawl",
        0,
    ),
    ("teapot crawl status --json", 0),
    // The crawl may have ended by itself: stop says so and exits 0 either way.
    ("teapot crawl stop", 0),
    ("teapot jobs lookup guide-crawl", 0),
    ("teapot sitemap show app.example.test", 0),
    // bn-35go: no API description is imported here (`no-api-document`);
    // m6_5_api_crawl.rs runs it where one is.
    (
        "teapot crawl start --from-api all --session alice --dry-run",
        1,
    ),
    (
        "teapot crawl start https://app.example.test/ --session alice --wait",
        0,
    ),
    (
        "teapot crawl start https://app.example.test/ --mode browser --dry-run --json",
        SKIPPED,
    ),
    (
        "teapot crawl start https://app.example.test/ --mode browser --session alice --max-actions 200 --wait",
        SKIPPED,
    ),
    (
        "teapot browser visit https://app.example.test/board/7 --session alice --action click=#show --action wait=500 --binding s1 --call probe-token --json",
        SKIPPED,
    ),
    ("teapot jobs list", 0),
    ("teapot jobs stop --all", 0),
];

/// The crawl recipe's steps that need a real browser, and why the walk
/// does not run them.
const BROWSER_STEPS: &[(&str, &str)] = &[
    (
        "teapot crawl start https://app.example.test/ --mode browser --dry-run --json",
        "its answer depends on whether this machine has a Chromium (it reports the flags of the one found); crawl_browser.rs runs it where one is",
    ),
    (
        "teapot crawl start https://app.example.test/ --mode browser --session alice --max-actions 200 --wait",
        "launches a headless Chromium; crawl_browser.rs runs browser crawls where one is found",
    ),
    (
        "teapot browser visit https://app.example.test/board/7 --session alice --action click=#show --action wait=500 --binding s1 --call probe-token --json",
        "launches a headless Chromium; browser_visit.rs runs visits where one is found",
    ),
];

/// The `crawl` recipe against the testbed: the scope, a dry run, an HTTP
/// crawl as alice in the background with its status (and the `Next:`
/// line its start printed, run as printed) and stop, the map, a crawl
/// whose mode is guessed (the testbed root is no JavaScript shell: http),
/// the jobs. The browser steps are marked and skipped ([`BROWSER_STEPS`]).
/// The budgets are kept small with `[jobs] max-requests` so the guessed
/// crawl ends soon.
#[test]
fn the_crawl_guide_walks_from_the_scope_to_the_map_and_the_jobs() {
    let w = World::new(&[]);
    let (exit, value) = w.json(&["config", "set", "jobs.max-requests", "30"]);
    assert_eq!(exit, 0, "{value:#}");
    for (line, want) in CRAWL_WALK {
        assert_eq!(
            *want == SKIPPED,
            BROWSER_STEPS.iter().any(|(l, _)| l == line),
            "{line}: a skipped step needs its reason"
        );
    }
    let ran = walk(&w, "crawl", CRAWL_WALK, |_, _| Vec::new(), |_, _, _| None);
    // The background start's Next line (`teapot crawl status N`), run as
    // printed.
    let started = output_of(
        &ran,
        "teapot crawl start https://app.example.test/ --mode http --session alice --max-requests 500 --ref guide-crawl",
    );
    let next = started
        .out
        .lines()
        .find_map(|l| l.strip_prefix("Next: "))
        .unwrap_or_else(|| panic!("no Next line: {}", started.out));
    assert!(next.starts_with("teapot crawl status "), "{next}");
    let out = run_printed(&w, next.trim());
    assert_eq!(code(&out), 0, "{next}: {}{}", stdout(&out), stderr(&out));
    let guessed = &output_of(
        &ran,
        "teapot crawl start https://app.example.test/ --session alice --wait",
    )
    .out;
    assert!(guessed.contains("http"), "{guessed}");
    // The out-of-scope refusal carries the engagement caution (bn-7121).
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        "http://elsewhere.example.test/",
        "--mode",
        "http",
    ]);
    assert_eq!(exit, 4, "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains(
            "adding it to the scope (the fix) is right only if elsewhere.example.test belongs to the engagement"
        ),
        "{message}"
    );
    // `crawl stop` with no crawl running: the latest crawl's no-op, exit 0
    // (bn-3mwa: it was `no-crawl`, exit 1, whose fix ran here).
    let (exit, value) = w.json(&["crawl", "stop"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(
        value["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| a["type"] == "already-ended"),
        "{value:#}"
    );
    // With no crawl in the project at all it is still `no-crawl`, exit 1,
    // and its fix runs as printed.
    let empty = World::new(&[]);
    let (exit, value) = empty.json(&["crawl", "stop"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-crawl", "{value:#}");
    let fix = value["error"]["fix"].as_str().expect("fix");
    assert_eq!(code(&run_printed(&empty, fix)), 0, "{fix}");
    crawl_examples_run(&w);
    overrides_keep_the_call(&w);
}

/// The guess's override commands (bn-2u5h): the call's own words and
/// arguments with --mode set, so the budgets stay; the http one, run as
/// printed, is the same crawl in 40. Run after the crawl examples, whose
/// `crawl stop 7` wants no job 7.
///
/// bn-13yf round 10: a stored line never holds text of no class. bn-1fva:
/// a session the project has (`--session alice`) is kept by name, so its
/// overrides are stored and the reply, read from the job row, names them.
fn overrides_keep_the_call(w: &World) {
    let guessed = |line: &str| -> Value {
        let mut words = args_of(w, line, &[]);
        words.push("--json".to_owned());
        let out = run_args(w, &words);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        serde_json::from_str(
            stdout(&out)
                .lines()
                .rev()
                .find(|l| l.starts_with('{'))
                .unwrap_or("null"),
        )
        .unwrap_or(Value::Null)
    };
    let value = guessed(
        "teapot crawl start https://app.example.test/ --session alice --max-requests 40 --wait",
    );
    // bn-1fva: alice is a session of the project, so the record keeps her
    // name and both overrides are stored.
    let stored: Vec<&str> = value["crawl"]["mode_guess"]["overrides"]
        .as_array()
        .expect("overrides")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(stored.len(), 2, "{value:#}");
    assert!(
        stored.iter().all(|l| l.contains("--session alice")),
        "{value:#}"
    );

    let value = guessed("teapot crawl start https://app.example.test/ --max-requests 40 --wait");
    let overrides: Vec<String> = value["crawl"]["mode_guess"]["overrides"]
        .as_array()
        .unwrap_or_else(|| panic!("no overrides: {value:#}"))
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    // The line is the call itself with --mode set, in the registry's word
    // order (`--max-requests 40 --mode M --wait`).
    for mode in ["http", "browser"] {
        let want = format!("/ --max-requests 40 --mode {mode} --wait");
        assert!(
            // bn-2u26: then the project the call named.
            overrides
                .iter()
                .any(|o| o.contains(&format!("{want} --project "))),
            "{want}: {overrides:?}"
        );
    }
    let advice = value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == "mode-guess"))
        .and_then(|a| a["message"].as_str())
        .unwrap_or_else(|| panic!("no mode-guess advice: {value:#}"));
    let browser = overrides
        .iter()
        .find(|o| o.contains("--mode browser"))
        .expect("the browser override");
    assert!(advice.ends_with(&format!("`{browser}`")), "{advice}");
    let http = overrides
        .iter()
        .find(|o| o.contains("--mode http"))
        .expect("the http override");
    let out = run_printed(w, http);
    assert_eq!(code(&out), 0, "{http}: {}{}", stdout(&out), stderr(&out));
    // The same line with --json: the crawl it made is in 40.
    // (`run_args` adds the project itself: take the printed one off.)
    let mut words = split_command_line(http);
    if let Some(at) = words.iter().position(|x| x == "--project") {
        words.drain(at..=at + 1);
    }
    words.push("--json".to_owned());
    let out = run_args(w, &words[1..]);
    assert_eq!(code(&out), 0, "{http}: {}{}", stdout(&out), stderr(&out));
    let ran: Value = serde_json::from_str(
        stdout(&out)
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null"),
    )
    .unwrap_or(Value::Null);
    assert_eq!(ran["crawl"]["settings"]["max_requests"], 40, "{ran:#}");
    assert_eq!(ran["crawl"]["settings"]["mode"], "http", "{ran:#}");
}

/// The help examples of `crawl start` and `crawl stop` (snapshots.rs'
/// `NOT_RUN`), in order, with the exit each makes after the walk above;
/// the browser crawl is skipped ([`BROWSER_STEPS`] says why).
const CRAWL_EXAMPLES: &[(&str, &str, i32)] = &[
    (
        "crawl.start",
        "teapot crawl start https://app.example.test/ --mode http --dry-run",
        0,
    ),
    (
        "crawl.start",
        "teapot crawl start https://app.example.test/ --mode http --session alice --max-requests 200 --wait",
        0,
    ),
    (
        "crawl.start",
        "teapot crawl start --from 'host:app.example.test' --mode http",
        0,
    ),
    (
        "crawl.start",
        "teapot crawl start https://app.example.test/ --mode browser --session alice --max-actions 200 --wait",
        SKIPPED,
    ),
    // bn-35go: this project has imported no API description
    // (`no-api-document`); m6_5_api_crawl.rs runs it where one is.
    (
        "crawl.start",
        "teapot crawl start --from-api all --session alice --dry-run",
        1,
    ),
    // The background crawl just above, if it still runs, or none (exit 0
    // either way: a stop that finds nothing running says so).
    ("crawl.stop", "teapot crawl stop", 0),
    // There is no crawl 7 here.
    ("crawl.stop", "teapot crawl stop 7 --json", 1),
];

fn crawl_examples_run(w: &World) {
    let infos = all().expect("registry");
    for name in ["crawl.start", "crawl.stop"] {
        let info = infos.iter().find(|i| i.name() == name).expect("a command");
        let mut examples: Vec<&str> = info.spec().examples.iter().map(|e| e.command).collect();
        examples.sort_unstable();
        let mut listed: Vec<&str> = CRAWL_EXAMPLES
            .iter()
            .filter(|(n, _, _)| *n == name)
            .map(|(_, l, _)| *l)
            .collect();
        listed.sort_unstable();
        assert_eq!(examples, listed, "{name}: give every example its row");
    }
    for (_, line, want) in CRAWL_EXAMPLES {
        if *want == SKIPPED {
            assert!(BROWSER_STEPS.iter().any(|(l, _)| l == line), "{line}");
            continue;
        }
        let mut args = args_of(w, line, &[]);
        if !args.iter().any(|a| a == "--json") {
            args.push("--json".to_owned());
        }
        let out = run_args(w, &args);
        assert_eq!(
            code(&out),
            *want,
            "{line} ran as {args:?}\n{}{}",
            stdout(&out),
            stderr(&out)
        );
        let src = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let value: Value = serde_json::from_str(
            src.lines()
                .rev()
                .find(|l| l.starts_with('{'))
                .unwrap_or("null"),
        )
        .unwrap_or(Value::Null);
        let info = command_of(&infos, line).expect("a command");
        let schema = if code(&out) == 0 {
            info.schema().result.clone()
        } else {
            teapot_api::registry::error_schema()
        };
        let errors = crate::json_schema::check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
    }
}

/// lead items 6, 7, 9: `crawl start --forms all` is level 2, its
/// confirmation says what it does and how much, and its dry run words
/// `state_changing` as an upper bound.
#[test]
fn crawl_forms_all_confirms_with_what_it_sends_and_its_dry_run_is_an_upper_bound() {
    let w = World::new(&[]);
    let seed = format!("{}/", w.tb_origin());
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &seed,
        "--mode",
        "http",
        "--forms",
        "all",
        "--max-requests",
        "40",
    ]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "confirmation-required",
        "{value:#}"
    );
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains(
            "POST forms found on crawled pages are submitted with dummy values, up to the request budget of 40"
        ),
        "{message}"
    );
    let (exit, value) = w.checked(&[
        "crawl",
        "start",
        &seed,
        "--mode",
        "http",
        "--forms",
        "all",
        "--max-requests",
        "40",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["crawl"]["state_changing"], 40, "{value:#}");
    let dry = value["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "dry-run")
        .expect("the dry-run note");
    assert!(
        dry["message"]
            .as_str()
            .is_some_and(|m| m.contains("at most 40 state-changing request(s) (an upper bound")),
        "{dry:#}"
    );
}

// ---- lead items 1 and 3 ----------------------------------------------------------------

/// lead item 1: `macros run` and `macros verify` report the session as every
/// sender does (`{name, source}`), and a name that is no session is
/// `no-such-session` with the fix `teapot sessions list`.
#[test]
fn macro_runs_report_the_session_as_every_sender_does() {
    let w = World::new(&[]);
    w.macro_file("checkout", crate::macros_run::CHECKOUT);
    for verb in ["run", "verify"] {
        let (exit, value) = w.checked(&[
            "macros",
            verb,
            "checkout",
            "--session",
            "alice",
            "--dry-run",
        ]);
        assert_eq!(exit, 0, "{value:#}");
        let session = crate::macros_run::find(&value, "session").expect("session");
        assert_eq!(
            session,
            &serde_json::json!({"name": "alice", "source": "flag"}),
            "{value:#}"
        );
        let (exit, value) =
            w.checked(&["macros", verb, "checkout", "--session", "anon", "--dry-run"]);
        // CHECKOUT names alice's secret: anon cannot run it, and the fix
        // and the Next line are commands that run as printed.
        assert_eq!(exit, 4, "{value:#}");
        assert_eq!(
            value["error"]["reason"], "macro-foreign-secret",
            "{value:#}"
        );
        let fix = value["error"]["fix"].as_str().expect("fix");
        let expected = if verb == "verify" {
            "teapot macros verify checkout --session alice --dry-run"
        } else {
            "teapot macros run checkout --session alice"
        };
        assert!(fix.starts_with(expected), "{value:#}");
        if verb == "verify" {
            let words = split_command_line(fix.split(" --project ").next().unwrap_or(fix));
            let refs: Vec<&str> = words.iter().skip(1).map(String::as_str).collect();
            assert_eq!(code(&w.run(&refs)), 0, "{fix}");
        }
        let next = value["advice"][0]["command"].as_str().expect("next");
        assert!(next.starts_with("teapot macros show checkout"), "{value:#}");
        let words = split_command_line(next.split(" --project ").next().unwrap_or(next));
        let refs: Vec<&str> = words.iter().skip(1).map(String::as_str).collect();
        assert_eq!(code(&w.run(&refs)), 0, "{next}");
        let (exit, value) = w.checked(&[
            "macros",
            verb,
            "checkout",
            "--session",
            "mallory",
            "--dry-run",
        ]);
        assert_eq!(exit, 1, "{value:#}");
        assert_eq!(value["error"]["reason"], "no-such-session", "{value:#}");
        let fix = value["error"]["fix"].as_str().expect("fix");
        assert_eq!(
            fix.split(" --project ").next(),
            Some("teapot sessions list"),
            "{value:#}"
        );
    }
    // The project default: source `default`.
    let (exit, value) = w.json(&["sessions", "use", "alice"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.checked(&["macros", "run", "checkout", "--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
    let session = crate::macros_run::find(&value, "session").expect("session");
    assert_eq!(session["name"], "alice", "{value:#}");
    assert_eq!(session["source"], "default", "{value:#}");
}

/// lead item 3: a stored `[sessions] default = "anon"` loads (it is no
/// default), `sessions list` says so with the command that removes it,
/// and that command, run as printed, takes the line and the warning away.
#[test]
fn a_stored_anon_default_is_named_by_sessions_list_with_its_fix() {
    let w = World::new(&[]);
    let (exit, value) = w.json(&["sessions", "use", "alice"]);
    assert_eq!(exit, 0, "{value:#}");
    let config = w.project().join(".teapot/config.toml");
    let text = std::fs::read_to_string(&config).expect("config");
    assert!(text.contains("default = \"alice\""), "{text}");
    std::fs::write(
        &config,
        text.replace("default = \"alice\"", "default = \"anon\""),
    )
    .expect("config");
    let (exit, listed) = w.checked(&["sessions", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    let advice = listed["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "default-anon")
        .unwrap_or_else(|| panic!("no default-anon advice: {listed:#}"))
        .clone();
    assert_eq!(advice["level"], "warn", "{advice:#}");
    let command = advice["command"].as_str().expect("a command");
    let bare = command.split(" --project ").next().unwrap_or(command);
    assert_eq!(bare, "teapot sessions use --none");
    let words = split_command_line(bare);
    let refs: Vec<&str> = words.iter().skip(1).map(String::as_str).collect();
    let out = w.run(&refs);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let (exit, listed) = w.json(&["sessions", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    assert!(
        !listed["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "default-anon"),
        "{listed:#}"
    );
    let text = std::fs::read_to_string(&config).expect("config");
    assert!(!text.contains("default = \"anon\""), "{text}");
}

// ---- every Next: and Fix: line of the M4 commands (bn-7121) ----------------------------

/// The engine sources of the M4 commands and what they call: every
/// `"teapot ..."` literal in them (outside tests and comments) is a line a
/// command can print as `Next:` or `Fix:`.
const M4_SOURCES: &[&str] = &[
    "commands/authz_compare.rs",
    "commands/authz_matrix.rs",
    "commands/crawl.rs",
    "commands/flows_replay_macro.rs",
    "commands/jobs.rs",
    "commands/macros_check.rs",
    "commands/macros_record.rs",
    "commands/macros.rs",
    "commands/macros_run.rs",
    "commands/macros_verify.rs",
    "commands/params.rs",
    "commands/session_flag.rs",
    "commands/sessions_capture.rs",
    "commands/sessions_check.rs",
    "commands/sessions.rs",
    "commands/sitemap.rs",
    "authz",
    "crawl",
    "jobs",
    "macros",
    "sessions",
];

/// The printed lines with no variable part, and the exit each makes run as
/// printed in a project with an engine, a session alice and a recording
/// (in this order; `proxy stop` last).
const PRINTED_AS_IS: &[(&str, i32)] = &[
    ("teapot authz compare --help", 0),
    ("teapot authz compare --sessions anon --dry-run", 0),
    ("teapot authz matrix --help", 0),
    ("teapot commands list", 0),
    ("teapot config get browser.args", 0),
    ("teapot config list", 0),
    ("teapot config path", 0),
    ("teapot config set authz.same-similarity 0.95", 0),
    ("teapot crawl start --help", 0),
    // bn-35go: the fixes of `crawl start --from-api`; this world imported
    // no API description, so the dry runs refuse with no-api-document.
    ("teapot api import --help", 0),
    ("teapot crawl start --from-api all --dry-run", 1),
    ("teapot crawl start --from-api all --dry-run --json", 1),
    ("teapot doctor", 0),
    ("teapot flows list", 0),
    // bn-y9m6: `sessions capture` of a flow that is not a login, with no
    // login among the newest flows.
    ("teapot flows list method:POST --limit 20", 0),
    ("teapot flows list noise:none", 0),
    ("teapot flows replay --help", 0),
    ("teapot jobs list", 0),
    ("teapot jobs list --kind crawl", 0),
    ("teapot jobs stop --all", 0),
    ("teapot macros create --help", 0),
    ("teapot macros list", 0),
    ("teapot macros record --help", 0),
    ("teapot jobs list --help", 0),
    ("teapot macros stop --discard", 0),
    ("teapot params list --help", 0),
    ("teapot params list --limit 50", 0),
    ("teapot projects verify", 0),
    ("teapot proxy start --detach", 0),
    ("teapot proxy status", 0),
    ("teapot scope list", 0),
    ("teapot sessions create --help", 0),
    ("teapot sessions list", 0),
    ("teapot sessions set --help", 0),
    ("teapot sessions use --help", 0),
    ("teapot sessions use --none", 0),
    ("teapot sitemap show", 0),
    ("teapot sitemap show --help", 0),
    ("teapot proxy stop", 0),
];

/// The printed lines with a variable part (`{}`: a name, an ID, a host),
/// and the test file (under `crates/`) that runs them with real values.
const PRINTED_TEMPLATES: &[(&str, &str)] = &[
    // Lines with no variable part that are printed only in a state this
    // file makes for them (a running crawl, a recording, no project) or
    // one the named test makes (capture failed).
    ("teapot crawl stop", "teapot/tests/cli/m4_surface.rs"),
    ("teapot macros stop", "teapot/tests/cli/m4_surface.rs"),
    ("teapot projects init", "teapot/tests/cli/m4_surface.rs"),
    ("teapot proxy capture resume", "teapot/tests/cli/proxy.rs"),
    ("teapot crawl status {}", "teapot/tests/cli/m4_surface.rs"),
    // bn-2u5h: the mode-guess overrides are the call's own line (the
    // registry's `call_command`) with --mode set; this is its fallback.
    ("teapot crawl start", "teapot/tests/cli/m4_surface.rs"),
    (
        "teapot flows diff {} {}",
        "teapot/tests/cli/authz_compare.rs",
    ),
    ("teapot flows list {}", "teapot/tests/cli/sitemap.rs"),
    ("teapot flows list shape:{}", "teapot/tests/cli/sitemap.rs"),
    // bn-32pm: the `unexplained-values` advice of a create or check.
    (
        "teapot flows list res.body:{}",
        "teapot/tests/cli/macros_record.rs",
    ),
    (
        "teapot macros record {} --session {}",
        "teapot/tests/cli/macros_record.rs",
    ),
    (
        "teapot flows replay {} --session {}",
        "teapot/tests/cli/session_flag.rs",
    ),
    ("teapot flows show {}", "teapot/tests/cli/flows.rs"),
    // bn-1m2s: `params list` names the lead of a discovered row.
    (
        "teapot leads show {}",
        "teapot/tests/cli/m6_5_params_discovered.rs",
    ),
    (
        "teapot jobs list --limit {}",
        "teapot/tests/cli/m4_surface.rs",
    ),
    ("teapot jobs stop {}", "teapot/tests/cli/m4_surface.rs"),
    ("teapot jobs lookup {}", "teapot/tests/cli/m4_surface.rs"),
    (
        "teapot macros check {}",
        "teapot/tests/cli/macros_record.rs",
    ),
    (
        "teapot macros check {} --flows {}",
        "teapot/tests/cli/macros_record.rs",
    ),
    (
        "teapot macros create {} --from {}",
        "teapot/tests/cli/m4_surface.rs",
    ),
    // bn-36pg: the fix and Next of a `stale-literal` finding.
    (
        "teapot macros create {} --from {} --dry-run",
        "teapot/tests/cli/macros_check.rs",
    ),
    ("teapot macros record {}", "teapot/tests/cli/m4_surface.rs"),
    ("teapot macros run {}", "teapot/tests/cli/macros_run.rs"),
    (
        "teapot macros run {} --session {}",
        "teapot/tests/cli/m4_surface.rs",
    ),
    (
        "teapot macros verify {} --session {} --dry-run",
        "teapot/tests/cli/m4_surface.rs",
    ),
    ("teapot macros show {}", "teapot/tests/cli/m4_surface.rs"),
    ("teapot scope add {}", "teapot/tests/cli/m2_surface.rs"),
    (
        "teapot sessions capture flow-{} --from {} --dry-run",
        "teapot/tests/cli/sessions_capture.rs",
    ),
    (
        "teapot sessions capture {} --from {}",
        "teapot/tests/cli/sessions_capture.rs",
    ),
    (
        "teapot sessions capture {} --from @last --dry-run",
        "teapot/tests/cli/m4_surface.rs",
    ),
    (
        "teapot sessions capture {} --from {} --replace",
        "teapot/tests/cli/sessions_capture.rs",
    ),
    (
        "teapot sessions capture {} --wait --replace",
        "teapot/tests/cli/sessions_capture.rs",
    ),
    (
        "teapot sessions capture {} --wait --timeout {}",
        "teapot/tests/cli/m4_surface.rs",
    ),
    (
        "teapot sessions capture {} --wait --timeout 60",
        "teapot/tests/cli/sessions_capture.rs",
    ),
    (
        "teapot sessions check {}",
        "teapot/tests/cli/sessions_check.rs",
    ),
    (
        "teapot sessions check {} --save",
        "teapot/tests/cli/crawl.rs",
    ),
    (
        "teapot sessions create {}",
        "teapot/tests/cli/macros_record.rs",
    ),
    (
        "teapot sessions remove {} --yes",
        "teapot/tests/cli/m4_surface.rs",
    ),
    (
        "teapot sessions resume {}",
        "teapot/tests/cli/session_flag.rs",
    ),
    (
        "teapot sessions set {} --add-origin {}",
        "teapot/tests/cli/sessions.rs",
    ),
    (
        "teapot sessions set {} --login none",
        "teapot/tests/cli/session_flag.rs",
    ),
    (
        "teapot sessions set {} --secret {}=-",
        "teapot/tests/cli/sessions.rs",
    ),
    ("teapot sessions show {}", "teapot/tests/cli/m4_surface.rs"),
    ("teapot sitemap show {}", "teapot/tests/cli/sitemap.rs"),
    (
        "teapot macros stop --session {}",
        "teapot/tests/cli/m4_surface.rs",
    ),
];

/// `"teapot ..."` literals of the sources that are never printed as a
/// command line, and what they are.
const NOT_PRINTED: &[(&str, &str)] = &[(
    "teapot jobs stop",
    "who stopped the job: the stop's actor in its audit row and end reason",
)];

/// Every `"teapot <command>..."` literal of `text` outside comments and
/// `#[cfg(test)]`, with each `{...}` written `{}`.
pub fn printed_in(text: &str, infos: &[teapot_api::registry::CommandInfo]) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[cfg(test)]") {
            break;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        let mut rest = line;
        while let Some(at) = rest.find("\"teapot ") {
            let after = &rest[at + 1..];
            let end = after.find('"').unwrap_or(after.len());
            let literal = &after[..end];
            rest = &after[end.min(after.len())..];
            rest = rest.get(1..).unwrap_or("");
            let mut normal = String::new();
            let mut depth = 0;
            for c in literal.chars() {
                match c {
                    '{' => {
                        if depth == 0 {
                            normal.push_str("{}");
                        }
                        depth += 1;
                    }
                    '}' => depth -= 1,
                    _ if depth == 0 => normal.push(c),
                    _ => {}
                }
            }
            if command_of(infos, &normal.replace("{}", "x")).is_some() {
                out.push(normal);
            }
        }
    }
    out
}

pub fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    if dir.is_file() {
        out.push(dir.to_owned());
        return;
    }
    for entry in std::fs::read_dir(dir).expect("dir").flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") && !name.contains("tests") {
            out.push(path);
        }
    }
}

/// A printed command line (with the `--project` the CLI adds) run as
/// printed.
fn run_printed(w: &World, line: &str) -> Output {
    let bare = line.split(" --project ").next().unwrap_or(line);
    let words = split_command_line(bare);
    assert_eq!(words.first().map(String::as_str), Some("teapot"), "{line}");
    run_args(w, &words[1..])
}

/// The `Next:` commands of an envelope.
fn nexts(value: &Value) -> Vec<String> {
    value["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["type"] == "next")
        .filter_map(|a| a["command"].as_str().map(str::to_owned))
        .collect()
}

/// The templates [`PRINTED_TEMPLATES`] gives to this file, printed by the
/// real command with real values and run as printed.
#[allow(
    clippy::too_many_lines,
    reason = "one state and one printed line after another, in order"
)]
fn templates_run_as_printed(w: &World) {
    // `jobs list --limit {}`: the fix of a bad limit.
    let (exit, value) = w.json(&["jobs", "list", "--limit", "0"]);
    assert_eq!(exit, 1, "{value:#}");
    let fix = value["error"]["fix"].as_str().expect("fix");
    assert!(fix.starts_with("teapot jobs list --limit 50"), "{fix}");
    assert_eq!(code(&run_printed(w, fix)), 0, "{fix}");

    // `macros record {}`: the Next line of a discarded recording.
    let (exit, value) = w.json(&["macros", "record", "walk"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.json(&["macros", "stop", "--discard"]);
    assert_eq!(exit, 0, "{value:#}");
    let next = nexts(&value);
    assert!(
        next[0].starts_with("teapot macros record walk"),
        "{value:#}"
    );
    assert_eq!(code(&run_printed(w, &next[0])), 0, "{next:?}");
    let (exit, value) = w.json(&["macros", "stop", "--discard"]);
    assert_eq!(exit, 0, "{value:#}");

    // `macros create {} --from {}` (with `--replace`): the fix of a name
    // that exists. Level 2: off a terminal it asks for --yes (exit 1,
    // `confirmation-required`), and that error's own fix is the same call
    // with --yes, which replaces it.
    let before = newest(w);
    send(w, "GET", "/app/about", &[], "");
    let flow = settled(w, before).to_string();
    let (exit, value) = w.json(&["macros", "create", "made", "--from", &flow]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.json(&["macros", "create", "made", "--from", &flow]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "macro-exists", "{value:#}");
    let fix = value["error"]["fix"].as_str().expect("fix");
    assert!(
        fix.starts_with(&format!(
            "teapot macros create made --from {flow} --replace"
        )),
        "{fix}"
    );
    let mut args: Vec<String> = split_command_line(fix.split(" --project ").next().unwrap_or(fix))
        .into_iter()
        .skip(1)
        .collect();
    args.push("--json".to_owned());
    let out = run_args(w, &args);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    let err: Value = serde_json::from_str(stderr(&out).trim()).expect("JSON");
    assert_eq!(err["error"]["reason"], "confirmation-required", "{err:#}");
    let yes = err["error"]["fix"].as_str().expect("fix");
    assert!(
        yes.starts_with(&format!(
            "teapot macros create made --from {flow} --replace --yes"
        )),
        "{yes}"
    );
    let out = run_printed(w, yes);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));

    // `macros stop`: the Next line of a recording, once the action is done.
    let (exit, value) = w.json(&["macros", "record", "walk"]);
    assert_eq!(exit, 0, "{value:#}");
    let next = nexts(&value);
    assert!(
        next.iter().any(|n| n.starts_with("teapot macros stop")),
        "{value:#}"
    );
    let before = newest(w);
    send(w, "GET", "/app/about", &[], "");
    settled(w, before);
    let stop = next
        .iter()
        .find(|n| n.starts_with("teapot macros stop"))
        .expect("stop");
    let out = run_printed(w, stop);
    assert_eq!(code(&out), 0, "{stop}: {}{}", stdout(&out), stderr(&out));

    // `projects init`: the fix of `macros check` where a macro file names
    // a secret and there is no project database yet, run there.
    let other = w.root().join("no-project-yet");
    std::fs::create_dir_all(other.join(".teapot/macros")).expect("dir");
    std::fs::write(
        other.join(".teapot/macros/checkout.toml"),
        w.expand(crate::macros_run::CHECKOUT),
    )
    .expect("macro");
    let mut init = std::process::Command::new(env!("CARGO_BIN_EXE_teapot"));
    init.args([
        "macros",
        "check",
        "checkout",
        "--no-responses",
        "--json",
        "--project",
    ])
    .arg(&other)
    .env("HOME", w.root())
    .env("XDG_RUNTIME_DIR", w.root().join("run"))
    .env("XDG_DATA_HOME", w.root().join("data"))
    .env("XDG_STATE_HOME", w.root().join("state"))
    .env("XDG_CONFIG_HOME", w.root().join("config"))
    .env_remove("TEAPOT_PASS")
    .env_remove("TEAPOT_FORMAT")
    .current_dir(&other)
    .stdin(Stdio::null());
    let out = init.output().expect("teapot runs");
    let fix: Value = serde_json::from_str(
        stderr(&out)
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null"),
    )
    .expect("JSON");
    let fix = fix["error"]["fix"].as_str().unwrap_or_default().to_owned();
    assert!(
        fix.starts_with("teapot projects init"),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let bare = fix.split(" --project ").next().unwrap_or(&fix);
    let mut init = std::process::Command::new(env!("CARGO_BIN_EXE_teapot"));
    init.args(split_command_line(bare).iter().skip(1))
        .arg("--project")
        .arg(&other)
        .env("HOME", w.root())
        .env("XDG_RUNTIME_DIR", w.root().join("run"))
        .env("XDG_DATA_HOME", w.root().join("data"))
        .env("XDG_STATE_HOME", w.root().join("state"))
        .env("XDG_CONFIG_HOME", w.root().join("config"))
        .env_remove("TEAPOT_PASS")
        .env_remove("TEAPOT_FORMAT")
        .current_dir(&other)
        .stdin(Stdio::null());
    let out = init.output().expect("teapot runs");
    assert_eq!(code(&out), 0, "{fix}: {}{}", stdout(&out), stderr(&out));

    // `jobs stop {}`: the Next line of `jobs list` while a job runs (a
    // macro run whose one step waits on a slow page).
    w.macro_file(
        "slow",
        "format = 1\n\n[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://TB/slow?chunk=8&delay_ms=20000\"\n",
    );
    let mut run = w.command(&["macros", "run", "slow", "--session", "alice", "--yes"]);
    let child = run
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("teapot runs");
    let began = Instant::now();
    let stop = loop {
        let (exit, value) = w.json(&["jobs", "list", "--state", "running"]);
        assert_eq!(exit, 0, "{value:#}");
        if let Some(next) = nexts(&value)
            .into_iter()
            .find(|n| n.starts_with("teapot jobs stop "))
        {
            break next;
        }
        assert!(began.elapsed() < GUARD, "no running job: {value:#}");
        std::thread::sleep(Duration::from_millis(50));
    };
    let out = run_printed(w, &stop);
    assert_eq!(code(&out), 0, "{stop}: {}{}", stdout(&out), stderr(&out));
    let ended = child.wait_with_output().expect("the run");
    assert_ne!(code(&ended), 0, "a stopped run is not a success");
}

/// bn-7121, for M4: every command line an M4 command can print as `Next:`
/// or `Fix:` is in one of the two tables. One with no variable part runs
/// here, as printed, and exits as its row says; one with a variable part
/// names the test file that runs it with real values (which must hold the
/// line's fixed start).
#[test]
fn every_next_and_fix_line_of_the_m4_commands_runs_as_printed() {
    let infos = all().expect("registry");
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for s in M4_SOURCES {
        sources(&crates.join("teapot-engine/src").join(s), &mut files);
    }
    let mut printed = std::collections::BTreeSet::new();
    for f in &files {
        let text = std::fs::read_to_string(f).expect("source");
        printed.extend(printed_in(&text, &infos));
    }
    let mut tabled: std::collections::BTreeSet<String> =
        PRINTED_AS_IS.iter().map(|(l, _)| (*l).to_owned()).collect();
    tabled.extend(PRINTED_TEMPLATES.iter().map(|(l, _)| (*l).to_owned()));
    tabled.extend(NOT_PRINTED.iter().map(|(l, _)| (*l).to_owned()));
    let missing: Vec<&String> = printed.difference(&tabled).collect();
    let stale: Vec<&String> = tabled.difference(&printed).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "printed but in no table: {missing:#?}\nin a table but printed nowhere: {stale:#?}"
    );
    for (line, file) in PRINTED_TEMPLATES {
        assert!(!line.contains('<'), "{line}: a placeholder does not run");
        let fixed = line.split("{}").next().unwrap_or(line).trim_end();
        let text = std::fs::read_to_string(crates.join(file)).expect("test file");
        assert!(text.contains(fixed), "{file} does not run `{fixed}`");
    }
    let w = World::new(&[]);
    templates_run_as_printed(&w);
    let (exit, value) = w.json(&["macros", "record", "walk"]);
    assert_eq!(exit, 0, "{value:#}");
    let mut wrong = Vec::new();
    for (line, want) in PRINTED_AS_IS {
        let words = split_command_line(line);
        let out = run_args(&w, &words[1..]);
        if code(&out) != *want {
            wrong.push(format!(
                "`{line}` exits {} (row: {want})\n{}{}",
                code(&out),
                stdout(&out),
                stderr(&out)
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- the help examples snapshots.rs cannot run ------------------------------------------

/// Every help example of the M4 commands in `snapshots.rs`' `NOT_RUN`
/// (crawl's are in the crawl walk), and the exit it makes here, in order:
/// each runs after the ones above it.
const EXAMPLES: &[(&str, &str, i32)] = &[
    ("macros.record", "teapot macros record checkout", 0),
    ("macros.stop", "teapot macros stop --dry-run", 0),
    ("macros.stop", "teapot macros stop", 0),
    (
        "macros.record",
        "teapot macros record checkout --session alice --json",
        0,
    ),
    (
        "macros.stop",
        "teapot macros stop --session alice --json",
        0,
    ),
    (
        "sessions.check",
        "teapot sessions check alice --url https://app.example.test/app/account",
        0,
    ),
    (
        "sessions.check",
        "teapot sessions check alice --url https://app.example.test/app/account --dry-run",
        0,
    ),
    (
        "sessions.check",
        "teapot sessions check alice --url https://app.example.test/app/api/me --infer --save",
        0,
    ),
    (
        "macros.run",
        "teapot macros run checkout --session alice --dry-run",
        0,
    ),
    (
        "macros.run",
        "teapot macros run checkout --session alice --yes",
        0,
    ),
    (
        "macros.run",
        "teapot macros run checkout --session alice --until 2 --yes",
        0,
    ),
    (
        "macros.verify",
        "teapot macros verify checkout --session alice --dry-run",
        0,
    ),
    (
        "macros.verify",
        "teapot macros verify checkout --session alice --yes",
        0,
    ),
    // bn-2u5h: the `--macro` examples of `flows replay` (its others run in
    // m2_surface.rs, whose lab has no macro).
    (
        "flows.replay",
        "teapot flows replay --macro checkout --step 3 --session alice --set json:qty=-1 --dry-run",
        0,
    ),
    (
        "flows.replay",
        "teapot flows replay --macro checkout --step 3 --session alice --set json:qty=-1 --yes",
        0,
    ),
    (
        "authz.compare",
        "teapot authz compare 'host:app.example.test' --sessions bob,anon --dry-run",
        0,
    ),
    (
        "authz.compare",
        "teapot authz compare 'host:app.example.test' --sessions bob,anon --wait",
        0,
    ),
    (
        "authz.compare",
        "teapot authz compare 'path:/api/' --reference alice --sessions bob --wait",
        0,
    ),
];

/// The M4 commands whose examples [`EXAMPLES`] runs.
const EXAMPLES_OF: &[&str] = &[
    "sessions.check",
    "macros.run",
    "macros.verify",
    "authz.compare",
    "macros.record",
    "macros.stop",
];

/// The help examples of the M4 engine commands `snapshots.rs` cannot run,
/// run against the testbed: every one in `EXAMPLES`, with the exit it
/// makes, and its JSON checked against the published schema.
#[test]
fn help_examples_of_the_m4_engine_commands_run_against_the_testbed() {
    let _orders = ORDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _reads = crate::authz_compare::order_reads();
    let infos = all().expect("registry");
    for name in EXAMPLES_OF {
        let info = infos.iter().find(|i| i.name() == *name).expect("a command");
        let listed: Vec<&str> = EXAMPLES
            .iter()
            .filter(|(n, _, _)| n == name)
            .map(|(_, l, _)| *l)
            .collect();
        let mut examples: Vec<&str> = info.spec().examples.iter().map(|e| e.command).collect();
        examples.sort_unstable();
        let mut sorted = listed.clone();
        sorted.sort_unstable();
        assert_eq!(examples, sorted, "{name}: give every example its row");
    }
    // bn-2u5h: and every `flows replay --macro` example.
    let replay = infos
        .iter()
        .find(|i| i.name() == "flows.replay")
        .expect("flows.replay");
    for e in replay.spec().examples {
        if e.command.contains("--macro") {
            assert!(
                EXAMPLES.iter().any(|(_, l, _)| *l == e.command),
                "{}: give it its row",
                e.command
            );
        }
    }
    let w = World::new(&[]);
    // alice logs in through the engine: the flows the compare replays, and
    // the cookie the session check sends.
    let (sid, _, login) = log_in(&w, "alice", "alice-pass-1");
    let mut last = login;
    for path in ["/app/api/orders/1001", "/app/api/me"] {
        send(&w, "GET", path, &[("cookie", sid.as_str())], "");
        last = settled(&w, Some(last));
    }
    for (name, line, want) in EXAMPLES {
        let _ = name;
        // bn-2u5h: the JSON step of the testbed checkout is its 4th (a
        // login comes first), where the example's shop has it 3rd.
        let ids: Vec<(&str, String)> = if line.starts_with("teapot flows replay --macro") {
            vec![("3", "4".to_owned())]
        } else {
            Vec::new()
        };
        let mut args = args_of(&w, line, &ids);
        if !args.iter().any(|a| a == "--json") {
            args.push("--json".to_owned());
        }
        let out = run_args(&w, &args);
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert_eq!(code(&out), *want, "{line} ran as {args:?}\n{text}");
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (_, value) = (code(&out), {
            let src = if matches!(code(&out), 0 | 3) {
                stdout(&out)
            } else {
                stderr(&out)
            };
            let last = src
                .lines()
                .rev()
                .find(|l| l.starts_with('{'))
                .unwrap_or("null");
            serde_json::from_str::<Value>(last).unwrap_or(Value::Null)
        });
        let info = command_of(&infos, line).expect("a command");
        let schema = if matches!(code(&out), 0 | 3) {
            info.schema().result.clone()
        } else {
            teapot_api::registry::error_schema()
        };
        let errors = crate::json_schema::check(&schema, &value);
        assert!(errors.is_empty(), "{refs:?}: {errors:#?}\n{value:#}");
        for marker in ["alice-pass-1", crate::macros_run::SECRET_MARK] {
            assert!(!text.contains(marker), "{line}: {marker}\n{text}");
        }
        if line.starts_with("teapot macros record") {
            // What the person does while it records (a public page: a
            // recording with no session refuses to write a credential).
            let before = newest(&w);
            send(&w, "GET", "/app/about", &[], "");
            settled(&w, before);
        }
        let file = w.project().join(".teapot/macros/checkout.toml");
        if line.starts_with("teapot macros stop") && !line.contains("--dry-run") {
            // The recorded macro was written; the next example records one
            // of the same name, so this one goes.
            assert!(file.exists(), "{line} wrote no macro");
            std::fs::remove_file(&file).expect("remove");
        }
        if *line == "teapot macros stop --session alice --json" {
            // The runs and verifies below run the testbed checkout.
            w.macro_file("checkout", crate::macros_run::CHECKOUT);
        }
    }
}

/// bn-3o32: lines the registry builds from a call (`call_command`) have no
/// `"teapot ..."` literal for the tables above to find. These run each one
/// as printed against a real engine and expect it to succeed: the authz
/// matrix and params list (their next-page lines), the jobs page, the
/// sitemap fold, and `flows race --once --yes` from a dry run.
#[test]
fn the_lines_built_from_a_call_run_as_printed() {
    use crate::macros_run::World;
    use teapot_api::commands::authz_matrix::{AuthzMatrixArgs, AuthzMatrixCommand};
    use teapot_api::commands::jobs::{JobsList, JobsListArgs};
    use teapot_api::commands::params::{ParamsList, ParamsListArgs};
    use teapot_api::commands::sitemap::{SitemapShow, SitemapShowArgs};
    use teapot_api::registry::call_command;

    let world = World::new(&[]);
    let tb = world.tb_origin();
    let (exit, sent) = world.json(&[
        "requests",
        "send",
        "GET",
        &format!("{tb}/app/vuln/xss/html?page=1"),
        "--session",
        "none",
    ]);
    assert!(matches!(exit, 0 | 2), "{sent:#}");
    let flow = world.json(&["flows", "list", "--limit", "1"]).1["flows"][0]["id"]
        .as_u64()
        .expect("a flow");
    let built = [
        call_command::<AuthzMatrixCommand>(&AuthzMatrixArgs::default()),
        call_command::<ParamsList>(&ParamsListArgs {
            limit: 50,
            ..ParamsListArgs::default()
        }),
        call_command::<JobsList>(&JobsListArgs {
            before: Some(1_000_000),
            ..JobsListArgs::default()
        }),
        call_command::<SitemapShow>(&SitemapShowArgs {
            host: Some(
                tb.trim_start_matches("http://")
                    .split(':')
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
            ),
            path: Some("/".to_owned()),
            all: true,
            ..SitemapShowArgs::default()
        }),
    ];
    for line in built {
        let line = line.expect("a line");
        let words = split_command_line(line.as_str());
        let args: Vec<&str> = words[1..].iter().map(String::as_str).collect();
        let (exit, value) = world.json(&args);
        assert_eq!(exit, 0, "{line}: {value:#}");
    }
    // The race: the `Next` line of a race that several requests won runs as
    // printed.
    let (exit, dry) = world.json(&["flows", "race", &flow.to_string(), "--times", "3", "--yes"]);
    assert!(matches!(exit, 0 | 2), "{dry:#}");
    let next = nexts(&dry)
        .into_iter()
        .find(|n| n.contains("--once"))
        .unwrap_or_else(|| panic!("a race line: {dry:#}"));
    let bare = next.split(" --project ").next().unwrap_or(&next).to_owned();
    let words = split_command_line(&bare);
    let args: Vec<&str> = words[1..].iter().map(String::as_str).collect();
    let (exit, raced) = world.json(&args);
    assert!(matches!(exit, 0 | 2), "{next}: {raced:#}");
}
