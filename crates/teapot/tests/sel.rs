//! `@sel` from the CLI with two TUIs attached (bn-1nb; plan 14, Engine
//! identity): `teapot flows show @sel` is refused with the client list, and
//! with `--client` it resolves and the reply states the flow ID.
//!
//! The engine runs in this test process; the two TUIs are the TUI's own
//! attach code (`teapot_tui::app::attach`); the CLI is the real binary in
//! another process, as a person in another terminal runs it.
//!
//! Every wait has a hang guard; nothing asserts a duration.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_api::socket::dir::ProjectKey;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineOptions};
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;
use teapot_tui::app::attach::{Attachment, Endpoint};
use teapot_tui::bridge::Bridge;

/// Hang guard: never a performance bound.
const HANG: Duration = Duration::from_secs(60);

fn cli(root: &Path, vars: &[(&str, PathBuf)], args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
    command
        .args(args)
        .arg("--json")
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("TEAPOT_FORMAT")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null());
    for (k, v) in vars {
        command.env(k, v);
    }
    command.output().expect("teapot runs")
}

fn parse(text: &[u8]) -> Value {
    serde_json::from_slice(text).unwrap_or(Value::Null)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario, end to end, reads best in one place"
)]
fn two_tuis_at_sel_needs_client_and_then_resolves() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    std::fs::create_dir_all(root.join(".teapot")).expect("project");
    std::fs::write(
        root.join(".teapot/config.toml"),
        "[proxy]\nport = 0\nworkers = 2\n",
    )
    .expect("config");
    let run_dir = tmp.path().join("run");
    std::fs::create_dir_all(&run_dir).expect("run dir");
    let vars = [
        ("XDG_RUNTIME_DIR", run_dir),
        ("XDG_DATA_HOME", tmp.path().join("data")),
        ("XDG_STATE_HOME", tmp.path().join("state")),
    ];
    let mut env = Env::new();
    for (k, v) in &vars {
        env = env.with(k, v.clone());
    }
    let mut options = EngineOptions::new(ProjectDir::new(&root), env);
    options.handle_signals = false;
    options.log = None;
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    let started = rx.recv_timeout(HANG).expect("the engine started");

    // Two flows.
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    for path in ["/one", "/two"] {
        let mut stream = bounded_within(TcpStream::connect(started.listener).expect("proxy"), HANG);
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        stream.read_to_end(&mut Vec::new()).expect("read");
    }
    let began = Instant::now();
    let ids: Vec<u64> = loop {
        let out = cli(&root, &vars, &["flows", "list", "--order", "oldest"]);
        let ids: Vec<u64> = parse(&out.stdout)["flows"]
            .as_array()
            .map_or_else(Vec::new, |r| {
                r.iter().filter_map(|f| f["id"].as_u64()).collect()
            });
        if ids.len() == 2 {
            break ids;
        }
        assert!(began.elapsed() < HANG, "{out:?}");
        std::thread::sleep(Duration::from_millis(20));
    };

    // Two TUIs, each with its own selection.
    let endpoint = Endpoint {
        socket: started.control_socket.clone(),
        project: ProjectKey::parse(&started.project_id.to_string()).expect("key"),
        instance: started.instance.clone(),
        via: None,
    };
    let (_ba, fa) = Bridge::new(10);
    let a = Attachment::start(endpoint.clone(), fa).expect("tui a");
    let (_bb, fb) = Bridge::new(10);
    let b = Attachment::start(endpoint, fb).expect("tui b");
    a.selection().set(Some(ids[0]));
    b.selection().set(Some(ids[1]));
    assert!(a.selection().wait_published(HANG) && b.selection().wait_published(HANG));

    let listed = cli(&root, &vars, &["clients", "list"]);
    assert_eq!(listed.status.code(), Some(0), "{listed:?}");
    assert_eq!(
        parse(&listed.stdout)["clients"].as_array().map(Vec::len),
        Some(2),
        "{listed:?}"
    );

    // Refused, with the list.
    let refused = cli(&root, &vars, &["flows", "show", "@sel"]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let error = parse(&refused.stderr);
    assert_eq!(error["error"]["reason"], "sel-ambiguous", "{error}");
    let message = error["error"]["message"].as_str().unwrap_or_default();
    for (client, flow) in [(a.client(), ids[0]), (b.client(), ids[1])] {
        assert!(
            message.contains(&format!("{client}: flow {flow}")),
            "{message}"
        );
    }

    // With --client: resolved, and the reply states the ID.
    let shown = cli(
        &root,
        &vars,
        &["flows", "show", "@sel", "--client", b.client()],
    );
    assert_eq!(shown.status.code(), Some(0), "{shown:?}");
    let envelope = parse(&shown.stdout);
    let flow = envelope
        .as_object()
        .and_then(|m| m.values().find_map(|v| v["id"].as_u64()))
        .unwrap_or_default();
    assert_eq!(flow, ids[1], "{envelope}");
    let said = envelope["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "selector-resolved"))
        .cloned()
        .unwrap_or(Value::Null);
    assert!(
        said["message"]
            .as_str()
            .is_some_and(|m| m.contains(&format!("flow {}", ids[1])) && m.contains(b.client())),
        "{envelope}"
    );

    // bn-3cbh: every selector puts what was given in `flow.selector` and the
    // flow it named in `flow.id`; a plain ID (the control) has no selector.
    // The advice kinds stay as they were: `resolved` for `@last`,
    // `selector-resolved` for `@sel`.
    let id = ids[1].to_string();
    let sel_a = format!("@sel:{}", a.client());
    let cases: [(&str, Vec<&str>); 4] = [
        (
            "@sel --client B",
            vec!["flows", "show", "@sel", "--client", b.client()],
        ),
        ("@sel:A", vec!["flows", "show", &sel_a]),
        ("@last", vec!["flows", "show", "@last"]),
        ("ID", vec!["flows", "show", &id]),
    ];
    let mut provenance = Vec::new();
    for (label, args) in cases {
        let out = cli(&root, &vars, &args);
        assert_eq!(out.status.code(), Some(0), "{label}: {out:?}");
        let envelope = parse(&out.stdout);
        let flow = &envelope["flow"];
        let advice: Vec<Value> = envelope["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|x| matches!(x["type"].as_str(), Some("resolved" | "selector-resolved")))
            .map(|x| serde_json::json!({"type": x["type"], "message": x["message"]}))
            .collect();
        provenance.push(serde_json::json!({
            "input": label,
            "id": flow["id"],
            "selector": flow.get("selector").cloned().unwrap_or_else(|| "<absent>".into()),
            "advice": advice,
        }));
    }
    let mut shown = serde_json::to_string_pretty(&provenance).expect("json");
    let mut clients = [(a.client(), "<client-a>"), (b.client(), "<client-b>")];
    // The longer ID first, so neither is a part of the other's replacement.
    clients.sort_by_key(|(c, _)| std::cmp::Reverse(c.len()));
    for (client, name) in clients {
        shown = shown.replace(client, name);
    }
    insta::assert_snapshot!("flow-selector-provenance", shown);

    // A client that is not a client ID is a usage error from the CLI itself.
    let bad = cli(&root, &vars, &["flows", "show", "@sel", "--client", "a b"]);
    assert_eq!(bad.status.code(), Some(1), "{bad:?}");
    assert_eq!(parse(&bad.stderr)["error"]["reason"], "invalid-client");

    drop((a, b));
    started.shutdown.request();
    thread
        .join()
        .expect("engine thread")
        .expect("engine stopped");
    testbed.shutdown();
}
