//! CLI tests of bn-1wd5 (M3, notes/m3-layout.md).
//!
//! Scope suggest: text, JSON and help.
//!
//! The project is what browsing a lab site leaves behind: an ad frame that
//! answers HTML first (telemetry, so it must not become "the first site"), the
//! site's page, its script and API, a CDN that serves images only, a CDN that
//! serves a script, and a beacon. The noise class is the one stored at
//! capture; `scope suggest` reads it and classifies nothing again.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, project, spec};

const PASS: &str = r#"format = 1
id = "suggest-1"
name = "suggest tests"

[approval]
owner = "Owner Ltd"
reference = "SOW-9"
operator = "tester"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [443]
names = ["app.example.test", "vpn.example.test"]
"#;

fn page(host: &'static str, path: &str, content_type: &'static [u8]) -> Spec {
    Spec {
        host,
        content_type,
        request_headers: vec![(b"host".to_vec(), host.as_bytes().to_vec())],
        ..spec(path)
    }
}

/// A lab site with a CDN and a telemetry host, in id order.
fn browsed() -> (tempfile::TempDir, PathBuf) {
    project(vec![
        // An ad frame answers HTML before the site does: telemetry, so not
        // the first site.
        page("ads.doubleclick.net", "/frame", b"text/html"),
        page("app.example.test", "/", b"text/html"),
        page("cdn.example.test", "/logo.png", b"image/png"),
        page("cdn.example.test", "/hero.jpg", b"image/jpeg"),
        page("app.example.test", "/app.js", b"application/javascript"),
        page("api.example.test", "/v1/me", b"application/json"),
        page("api.example.test", "/v1/items", b"application/json"),
        page("api.example.test", "/v1/orders", b"application/json"),
        Spec {
            method: b"POST",
            ..page("api.segment.io", "/v1/t", b"application/json")
        },
        page("libs.example.test", "/vendor.js", b"application/javascript"),
    ])
}

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_PASS")
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

fn json(root: &Path, args: &[&str], want: i32) -> Value {
    let mut all = args.to_vec();
    all.push("--json");
    let out = run(root, &all);
    assert_eq!(
        code(&out),
        want,
        "{args:?}: {}{}",
        stdout(&out),
        stderr(&out)
    );
    let text = if want == 0 {
        stdout(&out)
    } else {
        stderr(&out)
    };
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn text(root: &Path, args: &[&str], want: i32) -> String {
    let out = run(root, args);
    assert_eq!(
        code(&out),
        want,
        "{args:?}: {}{}",
        stdout(&out),
        stderr(&out)
    );
    if want == 0 {
        stdout(&out)
    } else {
        stderr(&out)
    }
}

fn rows(value: &Value) -> &Vec<Value> {
    value["suggestions"].as_array().expect("suggestions")
}

fn entries(value: &Value) -> Vec<&str> {
    rows(value)
        .iter()
        .map(|r| r["entry"].as_str().expect("entry"))
        .collect()
}

fn advice<'a>(value: &'a Value, kind: &str) -> Option<&'a Value> {
    value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == kind))
}

fn attach(tmp: &Path, root: &Path) {
    let path = tmp.join("engagement.pass.toml");
    std::fs::write(&path, PASS).expect("pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let out = run(root, &["pass", "attach", &path.to_string_lossy()]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
}

#[test]
fn the_sites_origin_is_first_and_the_noise_hosts_are_absent() {
    let (_tmp, root) = browsed();
    let v = json(&root, &["scope", "suggest"], 0);
    assert_eq!(
        entries(&v),
        [
            "https://app.example.test",
            "https://api.example.test",
            "https://libs.example.test"
        ],
        "{v:#}"
    );
    let first = &rows(&v)[0];
    assert_eq!(first["rank"], 1);
    assert_eq!(
        first["sources"],
        serde_json::json!(["first-site", "traffic"])
    );
    assert_eq!(first["flows"], 2);
    // The exact commands, in JSON: the origin, and its subdomains apart.
    assert_eq!(first["add"], "teapot scope add https://app.example.test");
    assert_eq!(
        first["add_subdomains"],
        "teapot scope add app.example.test --subdomains"
    );
    assert!(first["refused"].is_null());
    assert_eq!(rows(&v)[1]["sources"], serde_json::json!(["traffic"]));
    assert_eq!(rows(&v)[1]["flows"], 3);
    // Neither the CDN that serves only images, nor the beacon host, nor the
    // ad frame is offered, in any field.
    let all = v.to_string();
    for noisy in ["cdn.example.test", "segment", "doubleclick"] {
        assert!(!all.contains(noisy), "{noisy}: {all}");
    }
    let next = advice(&v, "next").expect("next");
    assert_eq!(next["command"], "teapot scope add https://app.example.test");
}

#[test]
fn text_and_json_output_are_stable() {
    let (_tmp, root) = browsed();
    let plain = text(&root, &["scope", "suggest"], 0);
    // bn-20av: the header names the columns as `--fields` takes them.
    let mut lines = plain.lines();
    let header = lines.next().expect("a header");
    assert!(
        header.starts_with("rank  host") && header.contains("add_subdomains"),
        "{header}"
    );
    // Rows start with rank, host, sources and flows, then the add command.
    let first = lines.next().expect("a row");
    let cells: Vec<&str> = first.split("  ").filter(|c| !c.trim().is_empty()).collect();
    assert_eq!(cells[0].trim(), "1", "{first}");
    assert!(cells[1].trim().ends_with("example.test"), "{first}");
    // A list cell is plain text, not JSON.
    assert!(!cells[2].contains('['), "{first}");
    assert!(cells[4].trim().starts_with("teapot scope add"), "{first}");
    insta::assert_snapshot!("suggest-text", plain);
    insta::assert_snapshot!(
        "suggest-json",
        text(&root, &["scope", "suggest", "--json"], 0)
    );
    insta::assert_snapshot!(
        "suggest-limit-text",
        text(&root, &["scope", "suggest", "--limit", "1"], 0)
    );
}

#[test]
fn the_command_each_row_names_adds_it_and_it_is_not_offered_again() {
    let (_tmp, root) = browsed();
    let v = json(&root, &["scope", "suggest"], 0);
    let command = rows(&v)[0]["add"].as_str().expect("add").to_owned();
    let words: Vec<&str> = command.split(' ').collect();
    assert_eq!(&words[..3], ["teapot", "scope", "add"]);
    let added = json(&root, &words[1..], 0);
    assert_eq!(added["added"][0]["status"], "added", "{added}");
    // The site is scope now, and a suggestion that came true is not offered.
    let v = json(&root, &["scope", "suggest"], 0);
    assert_eq!(
        entries(&v),
        ["https://api.example.test", "https://libs.example.test"]
    );
    assert!(advice(&v, "in-scope-hidden").is_some(), "{v:#}");
    // The subdomains choice is its own command and widens the scope on its
    // own: nothing is added by the offer.
    let sub = rows(&v)[0]["add_subdomains"].as_str().expect("sub");
    assert_eq!(sub, "teapot scope add api.example.test --subdomains");
    let list = json(&root, &["scope", "list"], 0);
    assert_eq!(list["scope"].as_array().expect("scope").len(), 1);
}

#[test]
fn suggesting_changes_nothing_on_disk() {
    let (_tmp, root) = browsed();
    let config = root.join(".teapot/config.toml");
    let before = std::fs::read_to_string(&config).unwrap_or_default();
    json(&root, &["scope", "suggest"], 0);
    json(&root, &["scope", "suggest", "--limit", "2"], 0);
    assert_eq!(std::fs::read_to_string(&config).unwrap_or_default(), before);
    let list = json(&root, &["scope", "list"], 0);
    assert_eq!(list["scope"].as_array().expect("scope").len(), 0);
}

#[test]
fn limit_cuts_the_list_and_says_so_and_bad_limits_are_usage_errors() {
    let (_tmp, root) = browsed();
    let v = json(&root, &["scope", "suggest", "--limit", "2"], 0);
    assert_eq!(rows(&v).len(), 2);
    assert!(advice(&v, "more-offers").is_some(), "{v:#}");
    for bad in ["0", "51"] {
        let err = json(&root, &["scope", "suggest", "--limit", bad], 1);
        assert_eq!(err["error"]["reason"], "invalid-limit", "{err}");
        assert!(err["error"]["fix"].is_string(), "{err}");
    }
}

#[test]
fn an_empty_project_has_nothing_to_suggest_and_says_what_to_do() {
    let (_tmp, root) = project(Vec::new());
    let v = json(&root, &["scope", "suggest"], 0);
    assert!(rows(&v).is_empty(), "{v:#}");
    let note = advice(&v, "nothing-to-suggest").expect("advice");
    assert!(
        note["message"]
            .as_str()
            .is_some_and(|m| m.contains("browse")),
        "{note}"
    );
}

#[test]
fn the_pass_names_appear_marked_and_a_host_it_cannot_cover_has_no_add_command() {
    let (tmp, root) = browsed();
    attach(tmp.path(), &root);
    let v = json(&root, &["scope", "suggest"], 0);
    let by_host = |host: &str| -> &Value {
        rows(&v)
            .iter()
            .find(|r| r["host"] == host)
            .unwrap_or_else(|| panic!("{host}: {v:#}"))
    };
    // Seen in traffic and named by the pass: both sources, the first site
    // first.
    let app = by_host("app.example.test");
    assert_eq!(
        app["sources"],
        serde_json::json!(["first-site", "traffic", "pass"])
    );
    assert_eq!(app["add"], "teapot scope add https://app.example.test");
    assert!(app["refused"].is_null());
    // Named only by the pass: marked as from the pass, no flows, the exact
    // host as the entry.
    let vpn = by_host("vpn.example.test");
    assert_eq!(vpn["sources"], serde_json::json!(["pass"]));
    assert_eq!(vpn["flows"], 0);
    assert_eq!(vpn["add"], "teapot scope add vpn.example.test");
    // The pass lists names, so it cannot cover subdomains of them.
    assert!(vpn["add_subdomains"].is_null(), "{vpn}");
    // Seen in traffic, not in the pass: listed with the reason, no command.
    let api = by_host("api.example.test");
    assert!(api["add"].is_null(), "{api}");
    assert!(api["add_subdomains"].is_null(), "{api}");
    assert!(
        api["refused"]
            .as_str()
            .is_some_and(|r| r.starts_with("name-not-listed")),
        "{api}"
    );
    assert!(advice(&v, "pass-cannot-cover").is_some(), "{v:#}");
    assert!(advice(&v, "from-pass").is_some(), "{v:#}");
    insta::assert_snapshot!("suggest-pass-text", text(&root, &["scope", "suggest"], 0));
}

#[test]
fn a_hostile_host_name_is_not_offered_or_printed_raw() {
    let (_tmp, root) = project(vec![
        page("app.example.test", "/", b"text/html"),
        Spec {
            host: "evil\u{1b}[2Jhost.test",
            ..page("app.example.test", "/x", b"text/html")
        },
    ]);
    let out = run(&root, &["scope", "suggest"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(!stdout(&out).contains('\u{1b}'), "{:?}", stdout(&out));
    assert!(stdout(&out).contains("app.example.test"));
}

// ---- A running engine ---------------------------------------------------------

/// A suggestion is not scope: with an engine running, the gate refuses a
/// suggested host as before, and only `scope add` lets it through.
#[test]
fn a_running_engine_refuses_a_suggested_host_until_it_is_added() {
    let (tmp, root) = browsed();
    let run_dir = tmp.path().join("run");
    std::fs::create_dir_all(&run_dir).expect("run dir");
    std::fs::write(root.join(".teapot/config.toml"), "[proxy]\nport = 0\n").expect("config");
    let vars = [
        ("XDG_RUNTIME_DIR", run_dir),
        ("XDG_DATA_HOME", tmp.path().join("data")),
        ("XDG_STATE_HOME", tmp.path().join("state")),
    ];
    let mut env = teapot_core::dirs::Env::new();
    for (k, v) in &vars {
        env = env.with(k, v.clone());
    }
    let mut options = teapot_engine::engine::EngineOptions::new(
        teapot_store::project::ProjectDir::new(&root),
        env,
    );
    options.handle_signals = false;
    options.log = None;
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        teapot_engine::engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    // A hang guard, not a performance bound.
    let started = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("the engine started");
    let cli = |args: &[&str]| -> Value {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--json")
            .arg("--project")
            .arg(&root)
            .env("HOME", &root)
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null());
        for (k, v) in &vars {
            command.env(k, v);
        }
        let out = command.output().expect("teapot runs");
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
        serde_json::from_str(stdout(&out).trim()).unwrap_or(Value::Null)
    };
    let judge = |host: &str| {
        use teapot_core::flow::{
            ConnectionFacts, Destination, Headers, HttpVersion, Request, RequestLine, Scheme,
            Timing, WireBytes,
        };
        let mut headers = Headers::default();
        headers.push("Host", host);
        let request = Request {
            line: Some(RequestLine {
                method: WireBytes::from("GET"),
                target: WireBytes::from("/"),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::from(""),
            anomalies: Vec::new(),
            timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
        };
        let destination = Destination {
            scheme: Scheme::Https,
            host: host.to_owned(),
            port: 443,
        };
        teapot_engine::gate::scope::check_originated(
            &started.engine.scope.current(),
            &request,
            &ConnectionFacts::default(),
            &destination,
        )
    };
    let site =
        teapot_core::names::canonical::canonicalize_server_name(b"app.example.test").expect("host");

    let before = judge("app.example.test").expect_err("empty scope");
    let v = cli(&["scope", "suggest"]);
    assert_eq!(entries(&v)[0], "https://app.example.test", "{v:#}");
    // The engine kept the suggestion for its views ...
    assert!(started.engine.scope_suggest.covers(&site));
    // ... and the gate still refuses, with the same refusal.
    let after = judge("app.example.test").expect_err("suggested is not scope");
    assert_eq!(after.code, before.code);
    assert_eq!(after.message, before.message);
    assert_eq!(after.fix, before.fix);
    assert!(started.engine.scope.current().is_empty());

    cli(&["scope", "add", "https://app.example.test"]);
    judge("app.example.test").expect("confirmed");
    judge("api.example.test").expect_err("suggested only");

    started.shutdown.request();
    thread
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
}
