//! CLI tests of `params discover` (bn-2bvs, M6.5, notes/m6-5-layout.md,
//! plan 9.13), and its `SURFACE` (`crate::m6_surface`): the checks before a
//! send, the dry run and its estimate, a run on each of the testbed's
//! planted hidden inputs (bn-cr34) with the bundled word list, the framing
//! headers never sent, the probes kept out of the inventory, the same seed
//! giving the same run, and (review cr-3go94d) the classes refused before a
//! send because their probes could not reach the target as built: a coded
//! body that does not decode whole, cookies the session supplies.
//!
//! The engine and the testbed run in this test's process (nextest runs each
//! test in its own), so the testbed's counters are this test's alone.

use std::io::Write as _;

use serde_json::Value;
use teapot_testbed::endpoints::app::state;

use crate::exit_codes::{code, stderr, stdout};
use crate::m5_surface::{Case, Surface};
use crate::macros_run::World;

/// What the shared CLI checks need from `params discover`.
pub const SURFACE: Surface = Surface {
    bone: "bn-2bvs",
    commands: &["params.discover"],
    structural_only: &[(
        "params.discover",
        "needs a running engine, a recorded flow and a target that answers; m6_5_params_discover.rs checks every run's real output against this schema",
    )],
    example_exits: &[
        (
            "teapot params discover 412 --class query,header --dry-run",
            2,
        ),
        ("teapot params discover 412 --class query --seed 7", 2),
        (
            "teapot params discover 415 --class body --methods all --yes",
            2,
        ),
    ],
    shows_captured: &["params.discover"],
    escape_tested_in: &[(
        "params.discover",
        "m6_5_params_discover.rs: a_hostile_path_is_escaped_in_text",
    )],
    real_output: no_offline_output,
    printed_templates: &[
        (
            "teapot flows show {}",
            "teapot/tests/cli/m6_5_params_discover.rs",
        ),
        (
            "teapot params discover {} --class query --dry-run",
            "teapot/tests/cli/m6_5_params_discover.rs",
        ),
        (
            "teapot params discover {} --class body --methods all --yes",
            "teapot/tests/cli/m6_5_params_discover.rs",
        ),
    ],
    ..Surface::EMPTY
};

/// Offline the command only says it needs an engine (exit 2), which the
/// error schema covers; its real output is checked here, against the
/// testbed.
const fn no_offline_output(_case: &mut Case<'_>) {}

fn reason(value: &Value) -> &str {
    value["error"]["reason"].as_str().unwrap_or_default()
}

/// `requests send METHOD path` with `extra`, no session: the flow's id.
pub fn record(w: &World, method: &str, path: &str, extra: &[&str]) -> u64 {
    let url = format!("{}{path}", w.tb_origin());
    let mut args = vec![
        "requests",
        "send",
        method,
        url.as_str(),
        "--session",
        "none",
    ];
    args.extend_from_slice(extra);
    let (exit, value) = w.json(&args);
    assert_eq!(exit, 0, "{value:#}");
    value["sent"]["flow"].as_u64().expect("a flow")
}

/// `params discover FLOW --class CLASS --session none <extra> --yes`,
/// checked against the published schema.
pub fn discover(w: &World, flow: u64, class: &str, extra: &[&str]) -> (i32, Value) {
    let flow = flow.to_string();
    let mut args = vec![
        "params",
        "discover",
        &flow,
        "--class",
        class,
        "--session",
        "none",
    ];
    args.extend_from_slice(extra);
    args.push("--yes");
    w.checked(&args)
}

/// The class rows' `class outcome` and found names.
fn outcomes(d: &Value) -> Vec<(String, String, Vec<String>)> {
    d["classes"]
        .as_array()
        .expect("classes")
        .iter()
        .map(|c| {
            (
                c["class"].as_str().unwrap_or_default().to_owned(),
                c["outcome"].as_str().unwrap_or_default().to_owned(),
                c["found"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|f| f["name"].as_str().unwrap_or_default().to_owned())
                    .collect(),
            )
        })
        .collect()
}

/// The testbed's request lines that start with `prefix`.
fn seen(w: &World, prefix: &str) -> usize {
    w.testbed_targets()
        .iter()
        .filter(|t| t.starts_with(prefix))
        .count()
}

/// The parameter inventory's observed `location name` rows (a flow carried
/// them: a discovered name no flow carried is a marked row with no nodes,
/// bn-1m2s), once the site map has folded `marker` (a later flow, so every
/// probe before it was passed).
fn inventory_after(w: &World, marker: &str) -> Vec<String> {
    let began = std::time::Instant::now();
    loop {
        let (exit, value) = w.json(&["params", "list", "--limit", "500"]);
        assert_eq!(exit, 0, "{value:#}");
        let rows: Vec<String> = value["params"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["nodes"].as_u64().is_some_and(|n| n > 0))
            .map(|r| {
                format!(
                    "{} {}",
                    r["location"].as_str().unwrap_or_default(),
                    r["name"].as_str().unwrap_or_default()
                )
            })
            .collect();
        if rows.iter().any(|r| r == &format!("query {marker}"))
            || began.elapsed() > std::time::Duration::from_secs(30)
        {
            return rows;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[test]
fn the_checks_before_a_send_refuse_with_reasons_and_send_nothing() {
    let w = World::new(&[]);
    let report = record(&w, "GET", "/app/hidden/report?period=weekly", &[]);
    let before = seen(&w, "GET /app/hidden/report");
    for (class, extra, exit, why) in [
        ("query,path", &[][..], 1, "bad-class"),
        ("nothing", &[][..], 1, "bad-class"),
        ("query", &["--batch-size", "0"][..], 1, "bad-batch-size"),
        ("query", &["--max-depth", "17"][..], 1, "bad-max-depth"),
        (
            "query",
            &["--max-candidates", "0"][..],
            1,
            "bad-max-candidates",
        ),
        ("body", &[][..], 1, "no-body"),
    ] {
        let (got, value) = discover(&w, report, class, extra);
        assert_eq!(
            (got, reason(&value)),
            (exit, why),
            "{class} {extra:?}: {value:#}"
        );
    }
    // A state-changing method needs --methods all.
    let text = record(
        &w,
        "POST",
        "/app/hidden/search",
        &["--header", "Content-Type: text/plain", "--body", "q=sen"],
    );
    let (got, value) = discover(&w, text, "query", &[]);
    assert_eq!((got, reason(&value)), (1, "state-changing"), "{value:#}");
    let fix = value["error"]["fix"].as_str().expect("a fix");
    assert!(
        fix.starts_with(&format!(
            "teapot params discover {text} --class body --methods all --yes"
        )),
        "{fix}"
    );
    // A body of another type is never given a field.
    let (got, value) = discover(&w, text, "body", &["--methods", "all"]);
    assert_eq!((got, reason(&value)), (1, "unsupported-body"), "{value:#}");
    let fix = value["error"]["fix"].as_str().expect("a fix");
    assert!(
        fix.starts_with(&format!(
            "teapot params discover {text} --class query --dry-run"
        )),
        "{fix}"
    );
    // A named or anonymous session sends its own Cookie field in place of
    // the request's: no candidate cookie would reach the target.
    let prefs = record(
        &w,
        "GET",
        "/app/hidden/prefs",
        &["--header", "Cookie: theme=dark"],
    );
    let id = prefs.to_string();
    for session in ["alice", "anon"] {
        let (got, value) = w.checked(&[
            "params",
            "discover",
            &id,
            "--class",
            "cookie",
            "--session",
            session,
            "--dry-run",
        ]);
        assert_eq!(
            (got, reason(&value)),
            (1, "session-owns-cookies"),
            "{session}: {value:#}"
        );
    }
    assert_eq!(
        seen(&w, "GET /app/hidden/report"),
        before,
        "nothing was sent"
    );
    assert_eq!(seen(&w, "POST /app/hidden/search"), 1, "only the recording");
    assert_eq!(seen(&w, "GET /app/hidden/prefs"), 1, "only the recording");
}

/// A form body whose `Content-Encoding` the edit language cannot open whole
/// is refused before a send (`uneditable-body`, review th-1qkte0): one that
/// is not gzip at all, and one that is, whose decoded size is over the
/// decode limits (it decodes only in part). Neither sends a control; the
/// query class of the same flow, which does not edit the body, still plans.
#[test]
fn a_coded_body_that_cannot_be_edited_whole_is_refused_before_a_send() {
    let w = World::new(&[]);
    let form = "Content-Type: application/x-www-form-urlencoded";
    let fake = record(
        &w,
        "POST",
        "/app/hidden/search",
        &[
            "--header",
            form,
            "--header",
            "Content-Encoding: gzip",
            "--body",
            "q=sen",
        ],
    );
    // 24 MiB of one byte: over the output cap (20 MiB) and the ratio cap
    // (1000 times the input), about 24 KiB coded.
    let big = w.root().join("cut-form.gz");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(b"q=").expect("gzip");
    let chunk = vec![b'a'; 1024 * 1024];
    for _ in 0..24 {
        gz.write_all(&chunk).expect("gzip");
    }
    std::fs::write(&big, gz.finish().expect("gzip")).expect("write");
    let file = format!("@{}", big.display());
    let cut = record(
        &w,
        "POST",
        "/app/hidden/search",
        &[
            "--header",
            form,
            "--header",
            "Content-Encoding: gzip",
            "--body",
            &file,
        ],
    );
    let before = seen(&w, "POST /app/hidden/search");
    for (flow, what) in [(fake, "not gzip"), (cut, "cut by a limit")] {
        let (exit, value) = discover(&w, flow, "body", &["--methods", "all"]);
        assert_eq!(
            (exit, reason(&value)),
            (1, "uneditable-body"),
            "{what}: {value:#}"
        );
        let (exit, value) = discover(&w, flow, "query", &["--methods", "all", "--dry-run"]);
        assert_eq!(exit, 0, "{what}: {value:#}");
    }
    assert_eq!(
        seen(&w, "POST /app/hidden/search"),
        before,
        "nothing was sent"
    );
}

#[test]
fn the_dry_run_gives_the_estimate_and_sends_nothing() {
    let w = World::new(&[]);
    let report = record(&w, "GET", "/app/hidden/report?period=weekly&page=2", &[]);
    let before = seen(&w, "GET /app/hidden/report");
    let (exit, value) = discover(&w, report, "query,header", &["--dry-run", "--seed", "7"]);
    assert_eq!(exit, 0, "{value:#}");
    let d = &value["discovered"];
    assert_eq!(d["dry_run"], true);
    assert_eq!(d["job"], Value::Null);
    assert_eq!(d["seed"], 7);
    assert_eq!(d["seed_source"], "flag");
    let classes = d["classes"].as_array().expect("classes");
    assert_eq!(classes.len(), 2);
    // The estimate is the controls and each class's worst case.
    let sum: u64 = classes
        .iter()
        .map(|c| c["estimate"].as_u64().expect("n"))
        .sum();
    assert_eq!(d["estimate"].as_u64(), Some(3 + sum), "{d:#}");
    // `page`, a bundled name, is there already: never a candidate.
    let query = &classes[0];
    assert_eq!(query["class"], "query");
    let skipped = query["skipped"].as_array().expect("skipped");
    assert!(
        skipped
            .iter()
            .any(|s| s["reason"] == "existing" && s["names"][0] == "page"),
        "{query:#}"
    );
    assert_eq!(classes[1]["class"], "header");
    assert_eq!(d["candidates"]["word_list"], "teapot-param-names v1");
    assert_eq!(
        seen(&w, "GET /app/hidden/report"),
        before,
        "nothing was sent"
    );
}

/// Each planted input is found with the bundled list; the probes never
/// reach the inventory; the run's Next line runs.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for the four classes, the inventory and the Next line"
)]
fn each_planted_input_is_found_and_the_probes_stay_out_of_the_inventory() {
    let w = World::new(&[]);
    let report = record(&w, "GET", "/app/hidden/report?period=weekly", &[]);
    let search = record(
        &w,
        "POST",
        "/app/hidden/search",
        &[
            "--header",
            "Content-Type: application/x-www-form-urlencoded",
            "--body",
            "q=sen",
        ],
    );
    let profile = record(&w, "GET", "/app/hidden/profile", &[]);
    let prefs = record(
        &w,
        "GET",
        "/app/hidden/prefs",
        &["--header", "Cookie: theme=dark"],
    );
    for (flow, class, name, extra) in [
        (report, "query", "debug", &[][..]),
        (search, "body", "admin", &["--methods", "all"][..]),
        (profile, "header", "X-Debug", &[][..]),
        (prefs, "cookie", "debug", &[][..]),
    ] {
        let (exit, value) = discover(&w, flow, class, extra);
        assert_eq!(exit, 0, "{class}: {value:#}");
        let d = &value["discovered"];
        assert_eq!(d["state"], "completed", "{d:#}");
        assert_eq!(
            outcomes(d),
            [(class.to_owned(), "found".to_owned(), vec![name.to_owned()])],
            "{d:#}"
        );
        let sent = d["sent"].as_u64().expect("sent");
        assert!(sent <= d["estimate"].as_u64().expect("estimate"), "{d:#}");
        assert_eq!(d["units"].as_u64(), Some(sent));
        let found = &d["classes"][0]["found"][0];
        assert!(
            found["sources"]
                .as_array()
                .expect("sources")
                .contains(&"bundled".into()),
            "{found:#}"
        );
        let evidence = &d["evidence"][0];
        assert_eq!(evidence["name"], name);
        assert!(
            evidence["changes"]
                .as_array()
                .is_some_and(|c| !c.is_empty()),
            "{d:#}"
        );
        // The trace starts with the controls and ends with the confirmation.
        let trace = d["trace"].as_array().expect("trace");
        assert_eq!(trace.len() as u64, sent);
        assert!(trace[..3].iter().all(|s| s["kind"] == "control"));
        // The Next line shows the confirmation, a probe flow of the run.
        let next = value["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| a["type"] == "next")
            .and_then(|a| a["message"].as_str())
            .unwrap_or_else(|| panic!("a Next line: {value:#}"));
        let last = found["flows"]
            .as_array()
            .and_then(|f| f.last())
            .and_then(Value::as_u64)
            .expect("a flow");
        assert!(
            next.starts_with(&format!("teapot flows show {last}")),
            "{next}"
        );
        let shown = w.flow(last);
        assert_eq!(shown["flow"]["origin"], "params-discover", "{shown:#}");
        assert_eq!(shown["flow"]["parent"], flow, "{shown:#}");
    }
    assert!(state::counter("hidden_triggered") >= 8);
    // The probes' names are not in the inventory: a later flow's name is.
    let late = record(&w, "GET", "/app/hidden/clean?zz_late_marker=1", &[]);
    assert!(late > report);
    let rows = inventory_after(&w, "zz_late_marker");
    assert!(rows.iter().any(|r| r == "query zz_late_marker"), "{rows:?}");
    assert!(rows.iter().any(|r| r == "query period"), "{rows:?}");
    for guessed in [
        "query debug",
        "form admin",
        "header x-debug",
        "cookie debug",
    ] {
        assert!(!rows.iter().any(|r| r == guessed), "{guessed}: {rows:?}");
    }
    // Every request the testbed read went to the planted routes, the
    // recordings and the late one: nothing an answer named.
    let others: Vec<String> = w
        .testbed_targets()
        .into_iter()
        .filter(|t| !t.contains("/app/hidden/"))
        .collect();
    assert!(others.is_empty(), "{others:?}");
}

/// No framing or hop-by-hop header is ever sent as a candidate (the
/// screening is `probe::screen`'s unit test), and the same seed gives the
/// same run.
#[test]
fn framing_headers_are_never_sent_and_the_same_seed_gives_the_same_run() {
    let w = World::new(&[]);
    let profile = record(&w, "GET", "/app/hidden/profile", &[]);
    let run = |seed: &str| {
        let (exit, value) = discover(&w, profile, "header", &["--seed", seed]);
        assert_eq!(exit, 0, "{value:#}");
        value["discovered"].clone()
    };
    let first = run("11");
    let second = run("11");
    for key in ["trace", "evidence", "sent", "estimate", "marker", "summary"] {
        assert_eq!(first[key], second[key], "{key}");
    }
    let other = run("12");
    assert_ne!(first["marker"], other["marker"]);
    assert_eq!(
        first["trace"], other["trace"],
        "the marker does not change the search"
    );
    // What was sent: no probe carried a framing header beyond the request's.
    let store = w.store();
    let mut stmt = store
        .prepare("SELECT id FROM flows WHERE origin = 'params-discover' ORDER BY id")
        .expect("prepare");
    let ids: Vec<i64> = stmt
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_ne!(ids, Vec::<i64>::new());
    for id in ids {
        let shown = w.flow(u64::try_from(id).expect("id"));
        let headers = shown["flow"]["request"]["headers"]
            .to_string()
            .to_ascii_lowercase();
        for name in [
            "\"upgrade\"",
            "\"expect\"",
            "\"connection\"",
            "\"transfer-encoding\"",
            "\"te\"",
        ] {
            assert!(!headers.contains(name), "flow {id} sent {name}: {headers}");
        }
    }
}

/// Noise the differ compares is inconclusive, never a find.
#[test]
fn noise_is_inconclusive_and_exits_zero() {
    let w = World::new(&[]);
    let flaky = record(&w, "GET", "/app/hidden/flaky", &[]);
    let (exit, value) = discover(&w, flaky, "query", &[]);
    assert_eq!(exit, 0, "{value:#}");
    let d = &value["discovered"];
    assert_eq!(outcomes(d)[0].1, "inconclusive", "{d:#}");
    assert_eq!(
        d["classes"][0]["inconclusive"][0]["reason"],
        "unstable-baseline"
    );
    assert_eq!(d["sent"], 3, "the controls only");
    assert!(
        value["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "unstable-baseline"),
        "{value:#}"
    );
}

#[test]
fn a_hostile_path_is_escaped_in_text() {
    let w = World::new(&[]);
    let evil = '\u{202e}';
    let flow = record(&w, "GET", &format!("/app/hidden/clean?{evil}gnp=1"), &[]);
    let id = flow.to_string();
    let out = w.run(&[
        "params",
        "discover",
        &id,
        "--class",
        "query",
        "--session",
        "none",
        "--dry-run",
    ]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(!text.contains(evil), "{text:?}");
    let (exit, value) = discover(&w, flow, "query", &["--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(
        value["discovered"]["path"]
            .as_str()
            .is_some_and(|p| p.contains("gnp")),
        "{value:#}"
    );
}
