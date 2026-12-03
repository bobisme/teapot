//! CLI tests of `authz matrix`. Owner: bn-10kq (M4, notes/m4-layout.md).
//!
//! - The real thing: the testbed world of `authz_compare.rs` (logged-in
//!   sessions, a running engine), a real comparison, then the matrix with
//!   the engine and without it (the same answer).
//! - Offline projects whose `authz_results` and site-map rows are written
//!   through the store: the 80-column grid with eight long session names
//!   (snapshot), paging and order at 10,000 shapes, a hostile path, and the
//!   empty state.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_store::annotate::Connection;
use teapot_store::authz::NewResult;
use teapot_store::project::ProjectDir;
use time::macros::datetime;

use crate::authz_compare::{World, order_reads, teapot_command};
use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;

/// Hang guard (not a performance bound).
const GUARD: Duration = Duration::from_secs(60);

// ---- An offline project ----------------------------------------------------------

struct Lab {
    tmp: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let lab = Self { tmp };
        let out = lab.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        lab
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn run(&self, args: &[&str]) -> Output {
        teapot_command(self.root(), &self.project(), args)
            .output()
            .expect("teapot runs")
    }

    /// `args --json`, checked against the published schema.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all_args = args.to_vec();
        all_args.push("--json");
        let out = self.run(&all_args);
        let exit = code(&out);
        let text = if exit == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let value: Value = serde_json::from_str(text.trim())
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}{}", stdout(&out), stderr(&out)));
        let infos = all().expect("registry");
        let line = format!("teapot {}", args.join(" "));
        let info = command_of(&infos, &line).expect("a command");
        let schema = if exit == 0 {
            info.schema().result.clone()
        } else {
            teapot_api::registry::error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
        (exit, value)
    }

    /// The store, for writing rows as `authz compare` and the follower do.
    fn write(&self, fill: impl FnOnce(&mut Connection)) {
        let dir = ProjectDir::new(self.project());
        let acquired = dir.acquire("test").expect("project");
        let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        fill(&mut conn);
    }
}

fn job(conn: &Connection, id: u64, reference: Option<&str>) {
    teapot_store::jobs::insert(
        conn,
        &teapot_store::jobs::NewJob {
            id,
            kind: "authz-compare".to_owned(),
            instance: "engine-1".to_owned(),
            started_at: datetime!(2026-11-21 10:00:00 UTC),
            session: None,
            scope: json!([]),
            settings: json!({ "reference": reference }),
            pass: None,
            max_requests: None,
            max_time: None,
            reference: None,
            run: None,
            accounting: None,
            pass_path: None,
        },
    )
    .expect("job");
}

fn node(conn: &Connection, key: &str, host: &str, method: &str, template: &str, seen: &[&str]) {
    conn.execute(
        "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, sessions) \
         VALUES (?1, 'https', ?2, 443, ?3, ?4, ?5)",
        (key, host, method, template, json!(seen).to_string()),
    )
    .expect("node");
}

fn result(job: u64, shape: &str, session: &str, class: &str, reason: Option<&str>) -> NewResult {
    let denied = class == "denied";
    NewResult {
        job,
        shape_key: shape.to_owned(),
        flow: None,
        session: session.to_owned(),
        class: class.to_owned(),
        status: (class != "skipped").then_some(if denied { 403 } else { 200 }),
        length: (class != "skipped").then_some(if denied { 21 } else { 131 }),
        similarity: (class == "same").then_some(1.0),
        reason: reason.map(str::to_owned),
        identity_partial: false,
        candidate_flow: None,
        reference_flows: if class == "skipped" {
            vec![]
        } else {
            vec![57, 58]
        },
        at: datetime!(2026-11-21 10:05:00 UTC),
    }
}

fn insert(conn: &mut Connection, rows: &[NewResult]) {
    for chunk in rows.chunks(teapot_store::authz::MAX_INSERT) {
        teapot_store::authz::insert(conn, chunk).expect("insert");
    }
}

/// Every line of the grid: printable ASCII, at most 80 columns.
fn assert_fits(text: &str) {
    for line in text.lines() {
        assert!(line.len() <= 80, "{} columns: {line:?}", line.len());
        assert!(
            line.bytes().all(|b| (0x20..0x7f).contains(&b)),
            "not printable ASCII: {line:?}"
        );
    }
}

fn row<'a>(value: &'a Value, path: &str) -> &'a Value {
    value["matrix"]["rows"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["path"] == path))
        .unwrap_or_else(|| panic!("no row {path}: {value:#}"))
}

fn cell<'a>(row: &'a Value, session: &str) -> &'a Value {
    row["cells"]
        .as_array()
        .and_then(|cells| cells.iter().find(|c| c["session"] == session))
        .unwrap_or_else(|| panic!("no cell {session}: {row:#}"))
}

// ---- The testbed ------------------------------------------------------------------

/// The bone's criterion with the real comparison: alice's order read as
/// bob is the IDOR (`seen-only-as`, seen only in alice's traffic), alice's
/// invoice is the control (denied to bob, not surprising), the catalogue
/// carol browsed is `public` (anonymous gets it too). Offline and with an
/// engine the answer is the same.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine and one comparison: the rows, the text, then the same read offline"
)]
fn after_the_testbed_compare_the_idor_is_surprising_for_bob_and_the_control_is_not() {
    let _reads = order_reads();
    let w = World::new();
    let order = w.record("alice", "/app/api/orders/1001");
    w.record("alice", "/app/api/invoices/1001");
    w.record("carol", "/app/api/catalog");
    // bn-32pm: the site map has the three endpoints before the compare, so
    // the compare names each cell as the matrix does (`seen-only-as`).
    let began = Instant::now();
    while teapot_store::sitemap::counts(&w.store())
        .expect("counts")
        .nodes
        < 3
    {
        assert!(began.elapsed() < GUARD, "the site map never caught up");
        std::thread::sleep(Duration::from_millis(50));
    }
    let (exit, compared) = w.compare(&["path:/app/api/", "--sessions", "bob,anon", "--wait"]);
    assert_eq!(exit, 0, "{compared:#}");

    // The site map folds every flow, the comparison's own too.
    let began = Instant::now();
    loop {
        let counts = teapot_store::sitemap::counts(&w.store()).expect("counts");
        if counts.backlog_flows == 0 && counts.nodes >= 3 {
            break;
        }
        assert!(began.elapsed() < GUARD, "the site map never caught up");
        std::thread::sleep(Duration::from_millis(50));
    }

    // Without --sessions the columns are the shown rows' reference sessions
    // first (bn-2ij6: alice and carol were only references, they have no
    // result), then the sessions with results, anon last.
    let (exit, default) = w.checked(&["authz", "matrix"]);
    assert_eq!(exit, 0, "{default:#}");
    assert_eq!(
        default["matrix"]["sessions"],
        json!(["alice", "carol", "bob", "anon"]),
        "{default:#}"
    );
    assert_eq!(default["matrix"]["sessions_not_shown"], 0);
    // Only the orders row: its reference alice, then bob and anon.
    let (exit, orders) = w.checked(&["authz", "matrix", "path:/app/api/orders/"]);
    assert_eq!(exit, 0, "{orders:#}");
    assert_eq!(
        orders["matrix"]["sessions"],
        json!(["alice", "bob", "anon"]),
        "{orders:#}"
    );
    let idor = row(&orders, "/app/api/orders/{id}");
    assert_eq!(cell(idor, "alice")["mark"], "R", "{idor:#}");
    assert_eq!(cell(idor, "bob")["mark"], "So", "{idor:#}");
    // On a row whose reference is another session, alice is untested.
    let catalog = row(&default, "/app/api/catalog");
    assert_eq!(cell(catalog, "carol")["mark"], "R", "{catalog:#}");
    assert_eq!(cell(catalog, "alice")["mark"], ".", "{catalog:#}");
    // The surprising rule and the row order are those of the named columns.
    let (exit, named) = w.checked(&["authz", "matrix", "--sessions", "alice,carol,bob,anon"]);
    assert_eq!(exit, 0, "{named:#}");
    assert_eq!(default["matrix"]["rows"], named["matrix"]["rows"]);

    let (exit, live) = w.checked(&["authz", "matrix", "--sessions", "anon,alice,bob"]);
    assert_eq!(exit, 0, "{live:#}");
    let m = &live["matrix"];
    assert_eq!(m["sessions"], json!(["alice", "bob", "anon"]), "{m:#}");

    let idor = row(&live, "/app/api/orders/{id}");
    assert_eq!(idor["surprising"], true, "{idor:#}");
    assert_eq!(idor["reasons"], json!(["seen-only-as"]), "{idor:#}");
    // bob's own sends in the comparison are not his traffic.
    assert_eq!(idor["seen_in"], json!(["alice"]), "{idor:#}");
    assert_eq!(idor["reference"], "alice", "{idor:#}");
    let bob = cell(idor, "bob");
    assert_eq!(bob["state"], "same", "{bob:#}");
    assert_eq!(bob["surprise"], "seen-only-as", "{bob:#}");
    assert_eq!(bob["mark"], "So");
    assert_eq!(bob["flow"], order);
    let evidence = bob["evidence"].as_array().expect("evidence");
    assert_eq!(
        evidence.len(),
        3,
        "two references and the candidate: {bob:#}"
    );
    assert_eq!(
        bob["diff"],
        format!("teapot flows diff {} {}", evidence[0], evidence[2])
    );
    assert_eq!(cell(idor, "alice")["state"], "reference");
    assert_eq!(cell(idor, "anon")["state"], "denied");
    assert_eq!(cell(idor, "anon")["surprising"], false);

    let control = row(&live, "/app/api/invoices/{id}");
    assert_eq!(control["surprising"], false, "{control:#}");
    assert_eq!(cell(control, "bob")["state"], "denied", "{control:#}");
    assert!(control["reasons"].as_array().is_some_and(Vec::is_empty));

    let public = row(&live, "/app/api/catalog");
    assert_eq!(public["reasons"], json!(["public"]), "{public:#}");
    assert_eq!(cell(public, "anon")["surprise"], "public");
    assert_eq!(cell(public, "bob")["surprise"], "public");

    // Surprising first: no unsurprising row before a surprising one.
    let flags: Vec<bool> = m["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["surprising"] == true)
        .collect();
    assert!(flags.windows(2).all(|p| p[0] || !p[1]), "{flags:?}");

    // The compare marked exactly the cells the matrix calls surprising.
    for r in compared["comparison"]["rows"].as_array().expect("rows") {
        let shown = m["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .find(|row| row["shape_key"] == r["shape_key"])
            .expect("the shape");
        let c = cell(shown, r["session"].as_str().expect("session"));
        assert_eq!(c["surprising"], r["note"].is_string(), "{c:#} {r:#}");
        // bn-32pm: and by the same word (bob's order is `seen-only-as`).
        assert_eq!(c["surprise"], r["surprise"], "{c:#} {r:#}");
        if let Some(word) = r["surprise"].as_str() {
            let note = r["note"].as_str().expect("note");
            assert!(note.starts_with(&format!("{word}:")), "{note}");
        }
    }
    assert!(
        compared["comparison"]["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|r| r["surprise"] == "seen-only-as"),
        "{compared:#}"
    );

    // --surprising drops the control.
    let (exit, only) = w.checked(&["authz", "matrix", "--surprising"]);
    assert_eq!(exit, 0);
    assert!(
        only["matrix"]["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .all(|r| r["surprising"] == true)
    );
    assert_eq!(only["matrix"]["shown"], 2, "{only:#}");

    // The text: the grid, the legend, the reason.
    let out = w.run(&["authz", "matrix", "--sessions", "anon,alice,bob"]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert_fits(&text);
    assert!(text.contains("seen-only-as; seen in: alice"), "{text}");
    assert!(text.contains("Legend:"), "{text}");
    // The Next diffs the planted IDOR (seen-only-as), not the public
    // catalogue that sorts before it.
    let idor_diff = bob["diff"].as_str().expect("a diff");
    assert!(
        stderr(&out).contains(&format!("Next: {idor_diff}")),
        "{}",
        stderr(&out)
    );

    // Nowhere a value.
    w.assert_no_value("text", &text);
    w.assert_no_value("json", &live.to_string());

    // Offline: the same answer.
    let stopped = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
    let (exit, offline) = w.checked(&["authz", "matrix", "--sessions", "anon,alice,bob"]);
    assert_eq!(exit, 0);
    assert_eq!(offline["matrix"], live["matrix"]);
    let (exit, offline_default) = w.checked(&["authz", "matrix"]);
    assert_eq!(exit, 0);
    assert_eq!(offline_default["matrix"], default["matrix"]);
}

/// bn-2p5n: a row compared against two references. Compare 1 sends alice's
/// order 1001 as admin, bob and anon (reference alice); compare 2 sends
/// bob's order 1003 as alice and anon (reference bob). The row's reference
/// is bob's, bob's column is `R` (his compare-1 result is older than his
/// being the reference), alice is judged against bob, and admin's cell,
/// from compare 1, names alice as its own reference.
#[test]
fn a_row_compared_against_two_references_names_each_cell_s_own() {
    let _reads = order_reads();
    let w = World::new();
    w.record("alice", "/app/api/orders/1001");
    let (exit, first) = w.compare(&["path:/app/api/", "--sessions", "admin,bob,anon", "--wait"]);
    assert_eq!(exit, 0, "{first:#}");
    w.record("bob", "/app/api/orders/1003");
    let (exit, second) = w.compare(&[
        "path:/app/api/orders/",
        "--sessions",
        "alice,anon",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{second:#}");

    let args = ["authz", "matrix", "--sessions", "admin,alice,bob,anon"];
    let (exit, live) = w.checked(&args);
    assert_eq!(exit, 0, "{live:#}");
    let orders = row(&live, "/app/api/orders/{id}");
    assert_eq!(orders["reference"], "bob", "{orders:#}");
    let bob = cell(orders, "bob");
    assert_eq!(bob["mark"], "R", "{bob:#}");
    assert_eq!(bob["reference"], Value::Null, "{bob:#}");
    let alice = cell(orders, "alice");
    assert_eq!(alice["state"], "same", "{alice:#}");
    assert_eq!(alice["reference"], "bob", "{alice:#}");
    assert_eq!(alice["surprising"], true, "{alice:#}");
    let admin = cell(orders, "admin");
    assert_eq!(admin["reference"], "alice", "{admin:#}");
    assert_ne!(admin["job"], alice["job"], "{orders:#}");
    assert_eq!(cell(orders, "anon")["reference"], "bob", "{orders:#}");

    let out = w.run(&args);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert_fits(&text);
    assert!(text.contains("admin compared with alice"), "{text}");
    assert!(!text.contains("alice compared with"), "{text}");
    assert!(
        text.contains("another cell's own is on the note line"),
        "{text}"
    );

    let stopped = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
    let (exit, offline) = w.checked(&args);
    assert_eq!(exit, 0);
    assert_eq!(offline["matrix"], live["matrix"]);
    let again = w.run(&args);
    assert_eq!(stdout(&again), text);
}

/// bn-2p5n: a refused flow was never sent: `authz compare` does not select
/// it and it is no row of the matrix (a stored result from before the fix
/// is not shown either).
#[test]
fn a_refused_flow_is_no_endpoint_to_compare_or_show() {
    let w = World::new();
    // Not an order: the orders' `fetched_at` counter is one per process,
    // and the other tests' comparisons of orders read it.
    w.record("alice", "/app/api/invoices/1001");
    // An off-scope request a job's listener refused (written with the
    // engine stopped, as the engine writes it).
    let stopped = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
    crate::flows::add_flows(
        &w.project(),
        vec![crate::flows::Spec {
            error: Some(
                "refused (out-of-scope): api.example.com is not in scope; nothing was sent",
            ),
            ..crate::flows::spec("/app/api/refused/1")
        }],
    );
    w.start();
    let (exit, listed) = w.checked(&["flows", "list", "is:refused"]);
    assert_eq!(exit, 0, "{listed:#}");
    let flows = listed["flows"].as_array().expect("flows");
    assert_eq!(flows.len(), 1, "{listed:#}");
    let refused_id = flows[0]["id"].as_u64().expect("id");

    let (exit, plan) = w.compare(&["--sessions", "bob", "--dry-run"]);
    assert_eq!(exit, 0, "{plan:#}");
    let text = plan.to_string();
    assert!(!text.contains("/app/api/refused/"), "{plan:#}");

    let (exit, compared) = w.compare(&["--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{compared:#}");
    assert!(
        !compared.to_string().contains("/app/api/refused/"),
        "{compared:#}"
    );

    // A result stored against the refused flow (as before the fix), with
    // the engine stopped.
    let stopped = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
    let shape = "s1-refused-before-the-fix";
    {
        let dir = ProjectDir::new(w.project());
        let acquired = dir.acquire("test").expect("project");
        let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        job(&conn, 900, Some("alice"));
        let mut r = result(900, shape, "bob", "same", None);
        r.flow = Some(refused_id);
        insert(&mut conn, &[r]);
    }
    let (exit, matrix) = w.checked(&["authz", "matrix"]);
    assert_eq!(exit, 0, "{matrix:#}");
    let rows = matrix["matrix"]["rows"].as_array().expect("rows");
    assert!(rows.iter().all(|r| r["shape_key"] != shape), "{matrix:#}");
    assert!(
        !matrix.to_string().contains("/app/api/refused/"),
        "{matrix:#}"
    );
    assert_eq!(rows.len(), 1, "{matrix:#}");
}

// ---- Offline projects -------------------------------------------------------------

const EIGHT: [&str; 8] = [
    "administrator-of-billing",
    "administrator-of-support",
    "alice-the-auditor",
    "bob",
    "carol-from-accounting",
    "dave",
    "eve-external-contractor",
    "anon",
];

/// Review cr-uxh733 of bn-28z2: with `authz.same-similarity` at 0.90, an
/// older run stored an `own-data` row at similarity 0.92 with no reason,
/// and a newer run a `same` row at 0.92. Every `own-data` row is surprising
/// (masking explains a cell, it never clears one) and reads as written, and
/// both stay under `--surprising` at 0.90 and after the threshold changes
/// to 0.95: no stored class is rebuilt from a similarity.
#[test]
fn a_legacy_own_data_row_and_a_same_row_stay_surprising_whatever_the_threshold() {
    let lab = Lab::new();
    let set = |value: &str| {
        let out = lab.run(&["config", "set", "authz.same-similarity", value]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    };
    set("0.90");
    lab.write(|conn| {
        job(conn, 1, Some("alice"));
        node(
            conn,
            "s1-legacy",
            "shop.example.test",
            "GET",
            "/api/me/orders",
            &["alice"],
        );
        node(
            conn,
            "s1-newer",
            "shop.example.test",
            "GET",
            "/api/me/invoices",
            &["alice"],
        );
        let mut legacy = result(1, "s1-legacy", "bob", "own-data", None);
        legacy.similarity = Some(0.92);
        let mut newer = result(1, "s1-newer", "bob", "same", None);
        newer.similarity = Some(0.92);
        insert(conn, &[legacy, newer]);
    });
    for threshold in ["0.90", "0.95"] {
        set(threshold);
        let (exit, matrix) = lab.json(&["authz", "matrix", "--surprising"]);
        assert_eq!(exit, 0, "{matrix:#}");
        let legacy = row(&matrix, "/api/me/orders");
        assert_eq!(legacy["surprising"], true, "{threshold}: {legacy:#}");
        let bob = cell(legacy, "bob");
        assert_eq!(bob["state"], "own-data", "{threshold}: {bob:#}");
        assert_eq!(bob["surprise"], "own-data", "{threshold}: {bob:#}");
        let newer = row(&matrix, "/api/me/invoices");
        assert_eq!(newer["surprising"], true, "{threshold}: {newer:#}");
        assert_eq!(
            cell(newer, "bob")["state"],
            "same",
            "{threshold}: {newer:#}"
        );
        let text = stdout(&lab.run(&["authz", "matrix", "--surprising"]));
        assert!(text.contains("/api/me/orders"), "{threshold}: {text}");
        assert!(text.contains("/api/me/invoices"), "{threshold}: {text}");
    }
}

/// The 80-column grid with eight sessions, long names and a long path: a
/// snapshot, and every line fits.
#[test]
fn the_grid_fits_80_columns_with_eight_long_session_names() {
    let lab = Lab::new();
    lab.write(|conn| {
        job(conn, 1, Some("alice-the-auditor"));
        node(
            conn,
            "s1-0001",
            "billing.example.test",
            "GET",
            "/api/v2/organisations/{id}/billing/invoices/{id}/line-items/{id}/adjustments/history",
            &["alice-the-auditor"],
        );
        node(
            conn,
            "s1-0002",
            "shop.example.test",
            "GET",
            "/api/catalog",
            &["carol-from-accounting"],
        );
        node(
            conn,
            "s1-0003",
            "shop.example.test",
            "DELETE",
            "/api/orders/{id}",
            &["bob"],
        );
        let mut rows = Vec::new();
        for s in EIGHT {
            if s == "alice-the-auditor" {
                continue;
            }
            let idor = match s {
                "bob" | "dave" => "same",
                "eve-external-contractor" => "skipped",
                _ => "denied",
            };
            let reason = match idor {
                "skipped" => Some("session-paused"),
                "denied" => Some("forbidden"),
                _ => None,
            };
            rows.push(result(1, "s1-0001", s, idor, reason));
            rows.push(result(1, "s1-0002", s, "same", None));
            rows.push(result(1, "s1-0003", s, "denied", Some("forbidden")));
            // A shape the site map has no node for.
            rows.push(result(
                1,
                "s1-0004",
                s,
                if s == "dave" { "same" } else { "different" },
                None,
            ));
        }
        insert(conn, &rows);
    });
    let sessions = EIGHT.join(",");
    let out = lab.run(&["authz", "matrix", "--sessions", &sessions]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert_fits(&text);
    insta::assert_snapshot!("matrix_eight_sessions_text", text);
    insta::assert_snapshot!("matrix_eight_sessions_advice", stderr(&out));

    let (exit, value) = lab.json(&["authz", "matrix", "--sessions", &sessions]);
    assert_eq!(exit, 0);
    let m = &value["matrix"];
    assert_eq!(m["sessions"].as_array().map(Vec::len), Some(8));
    assert_eq!(m["sessions"][7], "anon");
    let idor = &m["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["shape_key"] == "s1-0001")
        .expect("row");
    assert_eq!(cell(idor, "alice-the-auditor")["state"], "reference");
    assert_eq!(cell(idor, "bob")["surprise"], "seen-only-as");
    assert_eq!(
        cell(idor, "eve-external-contractor")["reason"],
        "session-paused"
    );
    assert_eq!(cell(idor, "eve-external-contractor")["mark"], "K");
    assert_eq!(cell(idor, "bob")["evidence"], json!([57, 58]));
    let unknown = m["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["shape_key"] == "s1-0004")
        .expect("no node");
    assert!(unknown["seen_in"].is_null());
    assert_eq!(unknown["reasons"], json!(["check"]));
    assert!(text.contains("check; seen in: unknown"), "{text}");
    // The full names are in JSON and in the Sessions line; the header has
    // the abbreviations.
    for name in EIGHT {
        assert!(value.to_string().contains(name));
    }
}

/// 10,000 shapes: every page is surprising-first in the documented order,
/// the pages join without a gap or a repeat, and the last has no cursor.
#[test]
fn ten_thousand_shapes_page_in_one_order() {
    const SHAPES: usize = 10_000;
    let lab = Lab::new();
    lab.write(|conn| {
        job(conn, 1, Some("alice"));
        let tx = conn.unchecked_transaction().expect("tx");
        for i in (0..SHAPES).step_by(2) {
            node(
                &tx,
                &format!("s1-{i:05}"),
                &format!("h{}.test", i % 3),
                "GET",
                &format!("/r/{}", (i * 7919) % SHAPES),
                &["alice"],
            );
        }
        tx.commit().expect("commit");
        let mut rows = Vec::with_capacity(2 * SHAPES);
        for i in 0..SHAPES {
            let key = format!("s1-{i:05}");
            let bob = if i % 7 == 0 { "same" } else { "denied" };
            rows.push(result(1, &key, "bob", bob, None));
            rows.push(result(1, &key, "anon", "denied", Some("unauthorized")));
        }
        insert(conn, &rows);
    });
    let began = Instant::now();
    let mut keys: Vec<(bool, bool, String, String, String, String)> = Vec::new();
    let mut after: Option<String> = None;
    let mut pages = 0;
    loop {
        let mut args = vec!["authz", "matrix", "--limit", "1000"];
        if let Some(cursor) = &after {
            args.push("--after");
            args.push(cursor);
        }
        let (exit, value) = lab.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        pages += 1;
        assert!(pages <= 11, "more pages than shapes allow");
        let m = &value["matrix"];
        for r in m["rows"].as_array().expect("rows") {
            let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
            keys.push((
                r["surprising"] != true,
                r["host"].is_null(),
                text(&r["host"]),
                text(&r["path"]),
                text(&r["method"]),
                text(&r["shape_key"]),
            ));
        }
        match m["next_cursor"].as_str() {
            Some(cursor) => {
                assert_eq!(m["more"], true);
                after = Some(cursor.to_owned());
            }
            None => break,
        }
    }
    eprintln!(
        "authz matrix: {} shapes in {pages} pages of 1000 read in {:?} (not asserted)",
        keys.len(),
        began.elapsed()
    );
    assert_eq!(keys.len(), SHAPES);
    let unique: HashSet<&String> = keys.iter().map(|k| &k.5).collect();
    assert_eq!(unique.len(), SHAPES, "a shape was repeated across pages");
    // The documented order: surprising first, nodes first, host, template,
    // method, key (the host label has one scheme and port, so its order is
    // the host's).
    assert!(
        keys.windows(2).all(|p| p[0] <= p[1]),
        "the pages are not in the documented order"
    );
    let surprising = keys.iter().filter(|k| !k.0).count();
    assert_eq!(surprising, SHAPES.div_ceil(7));
}

/// A right-to-left override (and a zero-width space) in a path is escaped
/// in the text and the columns stay where the header puts them; JSON has
/// the path intact.
#[test]
fn a_right_to_left_override_in_a_path_does_not_move_the_columns() {
    let lab = Lab::new();
    let evil = "/app/\u{202e}gnp.exe\u{200b}/{id}";
    lab.write(|conn| {
        job(conn, 1, Some("alice"));
        node(conn, "s1-evil", "app.example.test", "GET", evil, &["alice"]);
        node(
            conn,
            "s1-plain",
            "app.example.test",
            "GET",
            "/app/plain",
            &["alice"],
        );
        insert(
            conn,
            &[
                result(1, "s1-evil", "bob", "same", None),
                result(1, "s1-evil", "anon", "denied", Some("unauthorized")),
                result(1, "s1-plain", "bob", "denied", Some("forbidden")),
                result(1, "s1-plain", "anon", "denied", Some("unauthorized")),
            ],
        );
    });
    let out = lab.run(&["authz", "matrix"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert_fits(&text);
    assert!(
        !text.contains('\u{202e}') && !text.contains('\u{200b}'),
        "{text:?}"
    );
    assert!(text.contains("\\u{202e}gnp.exe\\u{200b}"), "{text}");
    let header = text
        .lines()
        .find(|l| l.starts_with("  METHOD"))
        .expect("a header");
    let columns: Vec<usize> = ["bob", "anon"]
        .iter()
        .map(|a| header.find(&format!(" {a}")).expect("a column") + 1)
        .collect();
    let rows: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("* GET") || l.starts_with("  GET"))
        .collect();
    assert_eq!(rows.len(), 2, "{text}");
    for line in rows {
        let marks: Vec<&str> = columns
            .iter()
            .map(|&at| {
                let rest = line.get(at..).unwrap_or("");
                rest.get(..2).unwrap_or(rest).trim_end()
            })
            .collect();
        assert!(
            marks == ["So", "N"] || marks == ["N", "N"],
            "a column moved: {line:?} {marks:?}\n{text}"
        );
    }
    let (exit, value) = lab.json(&["authz", "matrix"]);
    assert_eq!(exit, 0);
    assert_eq!(row(&value, evil)["surprising"], true);
}

/// No result yet: exit 0, the text says so, and `Next:` is the compare.
#[test]
fn with_no_result_the_matrix_says_so_and_names_the_compare() {
    let lab = Lab::new();
    let out = lab.run(&["authz", "matrix"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "No authorization results yet: `teapot authz compare` stores them.\n"
    );
    assert!(
        stderr(&out).contains("Next: teapot authz compare --sessions anon --dry-run"),
        "{}",
        stderr(&out)
    );
    let (exit, value) = lab.json(&["authz", "matrix"]);
    assert_eq!(exit, 0);
    assert_eq!(value["matrix"]["empty"], true);
    assert_eq!(value["matrix"]["rows"], json!([]));
    // A term the stored rows cannot answer is refused, not scanned.
    let (exit, refused) = lab.json(&["authz", "matrix", "status:200"]);
    assert_eq!(exit, 1, "{refused:#}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("would need the flows read")),
        "{refused:#}"
    );
}

/// bn-32pm: `path:/app/api/*` is the prefix `path:/app/api`; another
/// wildcard is refused with the same call, the term cut at the wildcard,
/// as its fix (run as printed), or with no fix when nothing usable is
/// left; a note several rows share is printed once with its rows.
#[test]
fn a_trailing_star_is_a_prefix_and_a_shared_note_is_printed_once() {
    let lab = Lab::new();
    lab.write(|conn| {
        job(conn, 1, Some("alice"));
        for (key, template) in [
            ("s1-0001", "/app/api/orders/{id}"),
            ("s1-0002", "/app/api/invoices/{id}"),
            ("s1-0003", "/app/api/carts/{id}"),
            ("s1-0004", "/other/{id}"),
        ] {
            node(conn, key, "shop.example.test", "GET", template, &["alice"]);
        }
        let mut rows = Vec::new();
        for key in ["s1-0001", "s1-0002", "s1-0003", "s1-0004"] {
            rows.push(result(1, key, "bob", "same", None));
            rows.push(result(1, key, "anon", "denied", Some("forbidden")));
        }
        insert(conn, &rows);
    });
    let (exit, star) = lab.json(&["authz", "matrix", "path:/app/api/*"]);
    assert_eq!(exit, 0, "{star:#}");
    let (exit, prefix) = lab.json(&["authz", "matrix", "path:/app/api"]);
    assert_eq!(exit, 0, "{prefix:#}");
    assert_eq!(star["matrix"]["rows"], prefix["matrix"]["rows"]);
    assert_eq!(star["matrix"]["shown"], 3, "{star:#}");

    // Another wildcard: refused, and the fix is the call with the term cut.
    let (exit, refused) = lab.json(&[
        "authz",
        "matrix",
        "path:/app/*/orders",
        "--sessions",
        "bob,anon",
    ]);
    assert_eq!(exit, 1, "{refused:#}");
    let fix = refused["error"]["fix"].as_str().expect("a fix");
    // The CLI adds the project it ran in; run it with the lab's own.
    let fix = fix.split(" --project ").next().unwrap_or(fix);
    assert_eq!(fix, "teapot authz matrix path:/app --sessions bob,anon");
    let words = teapot_api::commands::guide::split_command_line(fix);
    let out = lab.run(&words[1..].iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(code(&out), 0, "{fix}: {}", stderr(&out));
    // Nothing usable left: no fix, and the message names the terms.
    for bad in ["host:*.example.test", "path:/ord*"] {
        let (exit, refused) = lab.json(&["authz", "matrix", bad]);
        assert_eq!(exit, 1, "{refused:#}");
        assert!(refused["error"]["fix"].is_null(), "{bad}: {refused:#}");
        let message = refused["error"]["message"].as_str().expect("message");
        assert!(message.contains("the matrix takes host:"), "{message}");
    }

    // Four rows seen only in alice's traffic: their note once, after the
    // grid, with the rows it applies to.
    let out = lab.run(&["authz", "matrix", "--sessions", "bob,anon"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert_fits(&text);
    assert_eq!(text.matches("seen in: alice").count(), 1, "{text}");
    assert!(
        text.contains(
            "Note on 4 rows: seen-only-as; seen in: alice\n    GET /app/api/carts/{id}\n    GET /app/api/invoices/{id}\n    GET /app/api/orders/{id}\n    and 1 more\n"
        ),
        "{text}"
    );
}

/// The next page of a matrix offers the call as the audit log
/// records it. The matrix answers `host:` and `path:` terms from the site
/// map, so the credentials sit in a path term's value (a template can hold
/// any text); each of the four kinds is in a word of its own or spans two.
#[test]
fn a_matrix_next_page_never_prints_a_filters_credentials() {
    use crate::markers::{AKIA, BEARER, TOKEN, USERINFO, forms, observe};
    let lab = Lab::new();
    let prefix =
        format!("/r?token={TOKEN}&ref={AKIA}&u=http://bob:{USERINFO}@h.test/&h=bearer {BEARER}");
    lab.write(|conn| {
        job(conn, 1, Some("alice"));
        for i in 0..3 {
            node(
                conn,
                &format!("s1-{i:04}"),
                "h0.test",
                "GET",
                &format!("{prefix}/{i}"),
                &["alice"],
            );
        }
        insert(
            conn,
            &(0..3)
                .map(|i| result(1, &format!("s1-{i:04}"), "bob", "denied", None))
                .collect::<Vec<_>>(),
        );
    });
    let dir = ProjectDir::new(lab.project());
    let run = |a: &[&str]| lab.run(a);
    let tables = || crate::markers::tables(&teapot_store::open::open_read(&dir).expect("open"));
    // One word holding the credentials, and the credentials split over
    // several words (`bearer` and its token apart).
    let one = vec!["host:h0.test".to_owned(), format!("path:{prefix}")];
    let apart = vec![
        "host:h0.test".to_owned(),
        format!("path:/r?token={TOKEN}"),
        format!("ref={AKIA}"),
        format!("http://bob:{USERINFO}@h.test/"),
        "bearer".to_owned(),
        BEARER.to_owned(),
    ];
    for words in [one, apart] {
        for (form, argv) in forms(&["authz", "matrix"], &words, &["--limit", "1"]) {
            let seen = observe(&run, &tables, &argv);
            // Either the page offers the next one (marked, not runnable) or
            // the filter is refused; no marker is in either.
            if seen.exit == 0 && seen.advice("next-page").is_some() {
                seen.assert_not_runnable("next-page");
            }
            seen.assert_no_command_with("--after");
            let _ = form;
        }
    }
}
