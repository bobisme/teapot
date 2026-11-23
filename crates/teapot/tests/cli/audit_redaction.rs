//! bn-37b2: the audit log (and the job rows) never hold a credential a
//! person typed as a command argument: an inline header value, a body, a
//! `--set` value, user information or a secret query parameter of a URL.
//! The rows still say what was sent where: the method, the host, the path,
//! the header name, the point and the parameter names.
//!
//! Over a real engine (`macros_run::World`: a project in a temporary
//! directory, private HOME, loopback only, the testbed in scope).

use std::fmt::Write as _;

use serde_json::Value;

use crate::macros_run::World;

/// A header value typed on the command line.
const K: &str = "K1hdr-5c1e9a7b3d";
/// A query parameter value with a sensitive name.
const K2: &str = "K2url-8f2b6d4a0e";
/// A password in a typed body.
const K3: &str = "K3body-2a7c9e1b5f";
/// A `--set` value.
const K4: &str = "K4set-6d3f1b8c2a";
/// The password of a URL's user information.
const K5: &str = "K5user-9b4e2c7a1d";

/// Every marker this test plants.
const MARKERS: [&str; 5] = [K, K2, K3, K4, K5];

fn holds_marker(text: &str) -> Vec<&'static str> {
    MARKERS.into_iter().filter(|m| text.contains(m)).collect()
}

/// The audit rows of `command`, once there is one (newest first).
fn rows(world: &World, command: &str) -> Vec<Value> {
    world
        .audited(command, 1)
        .into_iter()
        .filter(|e| e.command == command)
        .map(|e| serde_json::from_str(&e.args).expect("args are JSON"))
        .collect()
}

/// Every row of the `jobs` table, every column, as text.
fn job_table(world: &World) -> String {
    let conn = world.store();
    let mut st = conn.prepare("SELECT * FROM jobs").expect("jobs");
    let columns = st.column_count();
    let mut out = String::new();
    let mut q = st.query([]).expect("query");
    while let Some(row) = q.next().expect("row") {
        for c in 0..columns {
            let _ = write!(out, "{:?}|", row.get_ref(c).expect("cell"));
        }
        out.push('\n');
    }
    out
}

#[test]
fn typed_credentials_never_reach_the_audit_log_and_the_row_still_says_where() {
    let world = World::new(&[]);
    let tb = world.tb_origin();
    let host = tb.trim_start_matches("http://").to_owned();

    // 1. `requests send` with a header, a URL parameter and a body.
    let header = format!("X-Api-Key: {K}");
    let url = format!("{tb}/app/p?q=hello&api_key={K2}");
    let body = format!("password={K3}");
    let set = format!("query:page={K4}");
    let (exit, answer) = world.json(&[
        "requests",
        "send",
        "POST",
        &url,
        "--session",
        "none",
        "-H",
        &header,
        "--body",
        &body,
        "--set",
        &set,
    ]);
    assert!(matches!(exit, 0 | 2), "{answer:#}");
    let flow = answer["sent"]["flow"].as_u64().expect("a flow").to_string();

    let send = rows(&world, "requests.send");
    assert_eq!(send.len(), 1, "{send:#?}");
    let row = &send[0];
    let text = row.to_string();
    assert!(
        holds_marker(&text).is_empty(),
        "the audit row holds {:?}: {text}",
        holds_marker(&text)
    );
    // What was sent where: method, host, path, header and parameter names.
    assert_eq!(row["method"], "POST", "{row:#}");
    let recorded = row["url"].as_str().expect("the URL");
    assert!(
        recorded.contains(&host) && recorded.contains("/app/p"),
        "{recorded}"
    );
    assert!(
        recorded.contains("q=hello") && recorded.contains("api_key="),
        "{recorded}"
    );
    assert_eq!(row["header"][0]["name"], "X-Api-Key", "{row:#}");
    assert_eq!(row["header"][0]["value"]["length"], K.len(), "{row:#}");
    assert_eq!(row["body"]["length"], body.len(), "{row:#}");
    assert_eq!(row["set"][0]["point"], "query:page", "{row:#}");

    // 2. `flows replay` of that flow, with user information in nothing but
    // the same kinds of inline parts.
    let (exit, replayed) = world.json(&[
        "flows",
        "replay",
        &flow,
        "--session",
        "none",
        "--header",
        &header,
        "--body",
        &body,
        "--set",
        &set,
    ]);
    assert!(matches!(exit, 0 | 2), "{replayed:#}");
    let replay = rows(&world, "flows.replay");
    let text = Value::Array(replay.clone()).to_string();
    assert!(holds_marker(&text).is_empty(), "{text}");
    assert_eq!(replay[0]["header"][0]["name"], "X-Api-Key", "{text}");
    assert_eq!(replay[0]["set"][0]["point"], "query:page", "{text}");

    // 3. `scan start` with a URL target: user information and a secret
    // parameter in it. Whatever the scan answers, the row and the job row
    // hold neither.
    let target = format!("http://bob:{K5}@{host}/app/p?api_key={K2}");
    let (_exit, scanned) = world.json(&["scan", "start", &target, "--passive", "--wait", "--yes"]);
    let scan = rows(&world, "scan.start");
    let text = Value::Array(scan.clone()).to_string();
    assert!(holds_marker(&text).is_empty(), "{text}");
    let recorded = scan[0]["target"].as_str().unwrap_or_default();
    assert!(
        recorded.starts_with(&format!("http://{host}/app/p?api_key=")),
        "{recorded} ({scanned:#})"
    );

    // Nothing else in the audit log or the job rows holds a marker either
    // (the engine's own `proxy start` row included).
    let all = format!(
        "{:?}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows")
    );
    assert!(holds_marker(&all).is_empty(), "{all}");
    let jobs = job_table(&world);
    assert!(holds_marker(&jobs).is_empty(), "{jobs}");

    // Not vacuous: the request that went out held the markers.
    let shown = world.flow(flow.parse().expect("id")).to_string();
    assert!(
        shown.contains(K) && shown.contains(K3),
        "the flow should hold what was sent"
    );
}
