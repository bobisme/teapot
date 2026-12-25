//! CLI tests of bn-272e (M3, notes/m3-layout.md).
//!
//! Noise classes at capture, seen through `flows list`: nothing is hidden by
//! default, the `noise-shown` advice gives the count and the command that
//! leaves noise out, and the `noise:` terms filter, offline and over a real
//! engine (the `[noise]` config, a rule filter, a project from before noise
//! classes).

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, project, spec};
use teapot_test_support::sock::bounded_within;

/// A hang guard, far above what any wait takes.
const GUARD: Duration = Duration::from_secs(45);

fn run_in(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

fn json_of(root: &Path, args: &[&str]) -> Value {
    let mut all = args.to_vec();
    all.push("--json");
    let out = run_in(root, &all);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    serde_json::from_str(stdout(&out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stdout(&out)))
}

fn ids(value: &Value) -> Vec<u64> {
    value["flows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["id"].as_u64().expect("id"))
        .collect()
}

fn advice<'a>(value: &'a Value, kind: &str) -> Option<&'a Value> {
    value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == kind))
}

/// A beacon, a static asset, a browser call and an ordinary page, in id order
/// 1 to 4.
fn mixed() -> Vec<Spec> {
    vec![
        Spec {
            method: b"POST",
            host: "api.segment.io",
            content_type: b"application/json",
            ..spec("/v1/t")
        },
        Spec {
            host: "cdn.example.com",
            content_type: b"image/png",
            ..spec("/logo.png")
        },
        Spec {
            host: "clients2.google.com",
            ..spec("/time/1/current")
        },
        Spec {
            content_type: b"text/html",
            ..spec("/")
        },
    ]
}

#[test]
fn list_hides_nothing_and_advises_how_to_leave_noise_out() {
    let (_tmp, root) = project(mixed());
    let v = json_of(&root, &["flows", "list"]);
    assert_eq!(ids(&v), [4, 3, 2, 1], "nothing is hidden by default");
    let classes: Vec<&str> = v["flows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["noise"].as_str().expect("noise"))
        .collect();
    assert_eq!(classes, ["none", "browser", "static", "telemetry"]);
    let note = advice(&v, "noise-shown").expect("the advice line");
    assert_eq!(note["level"], "info");
    assert!(
        note["message"]
            .as_str()
            .expect("text")
            .starts_with("3 of the 4 flows shown are noise"),
        "{note}"
    );
    assert_eq!(note["command"], "teapot flows list noise:none");

    // Text output carries the same line, and still lists every flow.
    let out = run_in(&root, &["flows", "list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert_eq!(
        text.lines()
            .filter(|l| l.starts_with(|c: char| c.is_ascii_digit()))
            .count(),
        4,
        "{text}"
    );
    assert!(text.contains("3 of the 4 flows shown are noise"), "{text}");
    assert!(text.contains("teapot flows list noise:none"), "{text}");
}

#[test]
fn the_advice_counts_the_rows_shown_and_keeps_the_filter_whole() {
    let (_tmp, root) = project(mixed());
    let v = json_of(
        &root,
        &[
            "flows",
            "list",
            "host:api.segment.io or host:cdn.example.com",
        ],
    );
    let note = advice(&v, "noise-shown").expect("advice");
    assert!(
        note["message"]
            .as_str()
            .expect("text")
            .starts_with("2 of the 2 flows shown"),
        "{note}"
    );
    // The `or` stays inside parentheses, so the new term binds to all of it.
    assert_eq!(
        note["command"],
        "teapot flows list '(host:api.segment.io or host:cdn.example.com)' noise:none"
    );
    // The suggested command does what it says.
    let v = json_of(
        &root,
        &[
            "flows",
            "list",
            "(host:api.segment.io or host:cdn.example.com)",
            "noise:none",
        ],
    );
    assert_eq!(ids(&v), Vec::<u64>::new());
    assert!(advice(&v, "noise-shown").is_none());

    // No advice when nothing shown is noise, or when the filter already
    // speaks of noise.
    let v = json_of(&root, &["flows", "list", "host:api.example.com"]);
    assert_eq!(ids(&v), [4]);
    assert!(advice(&v, "noise-shown").is_none());
    let v = json_of(&root, &["flows", "list", "is:noise"]);
    assert!(advice(&v, "noise-shown").is_none());
}

#[test]
fn the_noise_terms_filter_offline() {
    let (_tmp, root) = project(mixed());
    for (filter, want) in [
        ("noise:telemetry", vec![1]),
        ("noise:static", vec![2]),
        ("noise:browser", vec![3]),
        ("noise:none", vec![4]),
        ("noise:any", vec![3, 2, 1]),
        ("is:noise", vec![3, 2, 1]),
        ("not is:noise", vec![4]),
        ("noise:static or noise:browser", vec![3, 2]),
        ("noise:any status:200 -noise:browser", vec![2, 1]),
    ] {
        assert_eq!(
            ids(&json_of(&root, &["flows", "list", filter])),
            want,
            "{filter}"
        );
    }
    let v = json_of(&root, &["flows", "list", "noise:any", "--count"]);
    assert_eq!(v["flows"]["matched"], 3, "{v}");
    let out = run_in(&root, &["flows", "list", "noise:loud"]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("noise"), "{}", stderr(&out));
    // The class is a column of `--fields`.
    let out = run_in(
        &root,
        &["flows", "list", "--fields", "id,noise", "noise:any"],
    );
    assert!(
        stdout(&out).starts_with("id  noise\n3   browser\n2   static\n1   telemetry\n"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn help_says_what_noise_is_and_what_it_does_to_old_projects() {
    let (_tmp, root) = project(vec![spec("/")]);
    let out = run_in(&root, &["flows", "list", "--help"]);
    // bn-2ru6: help prose is wrapped; read it as one run of words.
    let text = stdout(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for needle in [
        "noise:none",
        "noise:any",
        "never hides noise",
        "noise-shown",
        "[noise] extra",
        "before noise classes existed",
        "reads as `none`",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
}

// ---- A real engine -----------------------------------------------------------

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        Self { tmp }
    }

    fn project(&self) -> PathBuf {
        self.tmp.path().join("p")
    }

    fn command(&self, args: &[&str]) -> Command {
        let root = self.tmp.path();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(self.project())
            .env("HOME", root)
            .env("PATH", root.join("bin"))
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("NO_COLOR")
            .current_dir(root)
            .stdin(Stdio::null());
        cmd
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.command(&all).output().expect("teapot runs");
        assert_eq!(code(&out), 0, "{} {}", stdout(&out), stderr(&out));
        let text = stdout(&out);
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .expect("json");
        serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    fn config(&self, text: &str) {
        let store = self.project().join(".teapot");
        fs::create_dir_all(&store).expect("store dir");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::write(store.join("config.toml"), text).expect("config");
    }

    fn start(&self) -> Value {
        let v = self.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(v["proxy"]["state"], "running", "{v:#}");
        v["proxy"]["engine"].clone()
    }

    /// One request through the proxy; the status line and body of the answer.
    fn get(engine: &Value, origin: std::net::SocketAddr, path: &str) -> String {
        let listener = engine["listener"].as_str().expect("listener");
        let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        String::from_utf8_lossy(&reply).into_owned()
    }

    fn stop(&self, engine: &Value) {
        self.json(&["proxy", "stop"]);
        let pid = engine["pid"].as_u64().expect("pid");
        wait_for("the engine to exit", || {
            !Path::new(&format!("/proc/{pid}")).exists()
        });
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // After a failed assertion: do not leave an engine behind.
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < GUARD, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn an_engine_classifies_as_it_captures_with_the_noise_config_and_a_rule_filter_can_read_it() {
    let world = World::new();
    world.config(
        "[noise]\n\
         extra = [{ host = \"127.0.0.1\", path = \"/echo\", class = \"telemetry\" }, \
                  { host = \"127.0.0.1\", path = \"/status\", class = \"browser\" }]\n\
         [[rules]]\n\
         name = \"no-beacons\"\n\
         kind = \"block\"\n\
         filter = \"noise:telemetry\"\n",
    );
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = world.start();

    let hello = World::get(&engine, origin, "/hello");
    assert!(hello.starts_with("HTTP/1.1 200"), "{hello}");
    let status = World::get(&engine, origin, "/status?code=204");
    assert!(status.starts_with("HTTP/1.1 204"), "{status}");
    // The rule's filter reads the class of the flow in hand: a request the
    // `[noise]` config calls telemetry is blocked, nothing else is.
    let echo = World::get(&engine, origin, "/echo");
    assert!(echo.starts_with("HTTP/1.1 403"), "{echo}");

    let root = world.project();
    wait_for("three flows in the store", || {
        let v = world.json(&["flows", "list"]);
        ids(&v).len() == 3
            && v["flows"]
                .as_array()
                .expect("rows")
                .iter()
                .all(|r| r["state"] != "live")
    });
    let v = world.json(&["flows", "list", "--order", "oldest"]);
    let classes: Vec<(&str, &str)> = v["flows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| {
            (
                r["path"].as_str().expect("path"),
                r["noise"].as_str().expect("noise"),
            )
        })
        .collect();
    assert_eq!(
        classes,
        [
            ("/hello", "none"),
            ("/status", "browser"),
            ("/echo", "telemetry")
        ]
    );
    // The filter terms work with the engine running, and say how to hide.
    assert_eq!(ids(&world.json(&["flows", "list", "noise:browser"])), [2]);
    assert_eq!(ids(&world.json(&["flows", "list", "noise:none"])), [1]);
    let v = world.json(&["flows", "list"]);
    let note = advice(&v, "noise-shown").expect("advice");
    assert!(
        note["message"]
            .as_str()
            .expect("text")
            .starts_with("2 of the 3"),
        "{note}"
    );

    world.stop(&engine);
    testbed.shutdown();
    // And the same answers with no engine at all.
    assert_eq!(
        ids(&json_of(&root, &["flows", "list", "noise:any"])),
        [3, 2]
    );
}

#[test]
fn the_engine_classifies_a_project_from_before_noise_classes_once_at_start() {
    let (tmp, root) = project(mixed());
    // Keep the captured flows and remove the objects added after v3 (v15's,
    // v14's and v13's tables first). Drop the v9 columns carrying cross-column checks before
    // their inputs.
    {
        let dir = ProjectDir::new(&root);
        let lock = dir.acquire("test").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &lock.lock).expect("open");
        conn.execute_batch(
            "DROP TABLE oob_verdicts; DROP TABLE oob_sends; \
             DROP TABLE oob_interactions; DROP TABLE oob_labels; \
             DROP TABLE run_baseline_items; DROP TABLE run_baselines; \
             DROP TABLE api_parameters; DROP TABLE api_operations; DROP TABLE api_documents; \
             DROP TABLE header_links; DROP TABLE header_lines; DROP TABLE header_text; \
             DROP INDEX body_index_state; \
             DROP TABLE clearances; DROP INDEX ws_messages_received_hash; \
             ALTER TABLE ws_messages DROP COLUMN wire_len; \
             ALTER TABLE ws_messages DROP COLUMN compression; \
             ALTER TABLE ws_messages DROP COLUMN received_stream_from; \
             ALTER TABLE ws_messages DROP COLUMN received_delivery; \
             ALTER TABLE ws_messages DROP COLUMN received_completeness; \
             ALTER TABLE ws_messages DROP COLUMN received_observed; \
             ALTER TABLE ws_messages DROP COLUMN received_captured; \
             ALTER TABLE ws_messages DROP COLUMN received_hash; \
             ALTER TABLE ws_messages DROP COLUMN provenance; \
             ALTER TABLE flows DROP COLUMN h2_stream; \
             ALTER TABLE flows DROP COLUMN http_version; \
             DROP TABLE send_refs; DROP TABLE fuzz_results; DROP TABLE endpoint_tests; \
             DROP TABLE lead_dismissals; DROP TABLE lead_flows; DROP TABLE leads; DROP TABLE finding_evidence; \
             DROP TABLE findings; DROP TABLE passive_waiting; DROP TABLE passive_state; DROP INDEX flows_shape_key; \
             ALTER TABLE flows DROP COLUMN shape_key; \
             DROP TABLE authz_results; DROP TABLE params; DROP TABLE sitemap_nodes; \
             DROP TABLE sitemap_state; DROP TABLE session_secrets; DROP TABLE sessions; \
             DROP INDEX flows_job; ALTER TABLE flows DROP COLUMN job; DROP TABLE jobs; \
             DROP TABLE script_store; DROP INDEX flows_noise; ALTER TABLE flows DROP COLUMN noise; \
             PRAGMA user_version = 3;",
        )
        .expect("downgrade");
        // v3 still uses the v2 text index layout. Recreate it from the
        // original migration SQL while keeping the captured flows and bodies.
        for sql in teapot_store::schema::MIGRATIONS[1].sql {
            conn.execute_batch(sql).expect("restore v3 text index");
        }
    }
    // Offline, it says what to do.
    let out = run_in(&root, &["flows", "list"]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("needs migrating"), "{}", stderr(&out));

    // The engine migrates it and classifies every flow once.
    let world = World { tmp };
    // `World` expects its project under `p`; this one is `<tmp>/p` as well.
    let engine = world.start();
    world.stop(&engine);
    let v = json_of(&root, &["flows", "list", "--order", "oldest"]);
    let classes: Vec<&str> = v["flows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["noise"].as_str().expect("noise"))
        .collect();
    assert_eq!(classes, ["telemetry", "static", "browser", "none"]);
    assert_eq!(
        ids(&json_of(&root, &["flows", "list", "noise:any"])),
        [3, 2, 1]
    );
}
