//! Simulator tests of the Findings view. Owner: bn-3u30 (M5,
//! notes/m5-layout.md).
//!
//! A stand-in engine answers by command name, as `sessions_view.rs` does,
//! and records every call: `findings list` (severity, state, `--ungrouped`,
//! `--after` and `--limit` honoured), `findings show`, `findings dismiss`
//! (the row becomes dismissed) and `findings repro --verify` (a finding can
//! be marked as one that needs the person's yes, the registry's
//! confirmation error with its `will-do` words). Any command can be told to
//! refuse, with a reason and a fix.
//!
//! Covered: the list grouped by severity with the engine's counts at both
//! sizes (snapshots); 1,000 findings virtualized (one page held, only the
//! rows on screen built, the next page asked as the selection nears the end
//! of what is held); `d` dismissing after the reason prompt (an empty reason
//! refused, Esc cancelling); Enter on an evidence flow opening it in Flows;
//! masked values shown masked, no call ever asking for values, and fields
//! the view does not know never drawn; hostile text (escape sequences,
//! bidirectional controls, a megabyte of description); `v` verifying with and
//! without the level-2 confirm; `x` and the palette reaching `findings
//! export`; refusals shown with their fix; the state and grouping keys; the
//! periodic re-read keeping the selection; the keys that reach the view.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use teapot_api::registry::CommandLine;

use serde_json::{Value, json};
use teapot_api::commands::findings_repro::{FindingReproduced, ReproVerified};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Confirmation, Envelope, ItemSink, REQUESTS_SENT, WILL_DO,
    reason,
};
use teapot_test_support::pipe::{Chunk, ChunkReader};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::overlays::{command_line, palette};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Screen, Simulator};
use teapot_tui::views::View;
use teapot_tui::views::findings::{Focus, PAGE, StateFilter};

use super::support::{LARGE, SMALL, assert_snapshot, done, noise_count_reply};

/// The marker a fixture carries in fields the view must never draw.
const MARKER: &str = "marker-credential-7c2d";

// ---- a stand-in engine -----------------------------------------------------------

#[derive(Debug, Default)]
struct Engine {
    calls: Vec<Call>,
    rows: Vec<Value>,
    details: BTreeMap<i64, Value>,
    refuse: BTreeMap<String, CommandError>,
    needs_yes: BTreeSet<i64>,
}

#[derive(Debug, Clone, Default)]
struct Fake(Arc<Mutex<Engine>>);

impl Fake {
    fn with(&self, f: impl FnOnce(&mut Engine)) {
        f(&mut self.0.lock().expect("lock"));
    }

    fn calls(&self, command: &str) -> Vec<Call> {
        self.0
            .lock()
            .expect("lock")
            .calls
            .iter()
            .filter(|c| c.command == command)
            .cloned()
            .collect()
    }

    fn all_calls(&self) -> Vec<Call> {
        self.0.lock().expect("lock").calls.clone()
    }

    fn refuse(&self, command: &str, error: CommandError) {
        self.with(|e| {
            e.refuse.insert(command.to_owned(), error);
        });
    }

    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }
}

fn envelope(value: Value) -> Envelope {
    Envelope { value, ..done() }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map_or_default(|a| {
        a.iter()
            .filter_map(|s| s.as_str().map(str::to_owned))
            .collect()
    })
}

impl Engine {
    fn list(&self, args: &Value) -> Envelope {
        let mut states = strings(&args["state"]);
        if states.is_empty() {
            states.push("open".to_owned());
        }
        let any_state = states.iter().any(|s| s == "all");
        let severities = strings(&args["severity"]);
        let after = args["after"].as_i64().unwrap_or(0);
        let limit = usize::try_from(args["limit"].as_u64().unwrap_or(50)).expect("limit");
        let matching: Vec<&Value> = self
            .rows
            .iter()
            .filter(|r| {
                let state = r["state"].as_str().unwrap_or("");
                (any_state || states.iter().any(|s| s == state))
                    && (severities.is_empty()
                        || severities.iter().any(|s| r["severity"] == json!(s)))
            })
            .collect();
        let rest: Vec<&Value> = matching
            .iter()
            .copied()
            .filter(|r| r["id"].as_i64().unwrap_or(0) > after)
            .collect();
        let page: Vec<Value> = rest.iter().take(limit).map(|r| (*r).clone()).collect();
        let count = |sev: &str| {
            matching
                .iter()
                .filter(|r| r["severity"] == json!(sev))
                .count()
        };
        let grouped = args["ungrouped"] != json!(true);
        envelope(json!({
            "grouped": grouped,
            "total": matching.len(),
            "groups": if grouped { json!(matching.len()) } else { Value::Null },
            "counts": {"critical": count("critical"), "high": count("high"),
                "medium": count("medium"), "low": count("low"), "info": count("info")},
            "failing": null,
            "more": rest.len() > limit,
            "rows": page,
        }))
    }

    fn row(&self, id: i64) -> Option<&Value> {
        self.rows.iter().find(|r| r["id"] == json!(id))
    }

    fn show(&self, id: i64) -> Result<Envelope, CommandError> {
        if let Some(d) = self.details.get(&id) {
            return Ok(envelope(d.clone()));
        }
        let Some(row) = self.row(id) else {
            return Err(CommandError::usage("not-found", "no such finding")
                .with_fix("teapot findings list"));
        };
        Ok(envelope(detail(row, 42, &[41, 40])))
    }

    fn dismiss(&mut self, args: &Value) -> Result<Envelope, CommandError> {
        let id: i64 = args["target"]
            .as_str()
            .and_then(|t| t.parse().ok())
            .expect("an id");
        let row = self
            .rows
            .iter_mut()
            .find(|r| r["id"] == json!(id))
            .expect("a finding");
        row["state"] = json!("dismissed");
        let check = row["check"].clone();
        Ok(envelope(json!({
            "id": id, "fingerprint": "f1-0", "check": check, "state": "dismissed",
            "reason": args["reason"], "changed": true, "result": format!("dismissed #{id}"),
        })))
    }

    /// `findings fix` (`to` is `fixed`) and `findings reopen` (`open`), as
    /// the engine answers them: a dismissed finding is not fixed.
    fn set_state(&mut self, args: &Value, to: &str) -> Result<Envelope, CommandError> {
        let id: i64 = args["target"]
            .as_str()
            .and_then(|t| t.parse().ok())
            .expect("an id");
        let row = self
            .rows
            .iter_mut()
            .find(|r| r["id"] == json!(id))
            .expect("a finding");
        let previous = row["state"].as_str().unwrap_or("").to_owned();
        if to == "fixed" && previous == "dismissed" {
            return Err(CommandError::usage(
                "finding-dismissed",
                format!("finding #{id} is dismissed, not open"),
            )
            .with_fix(CommandLine::with_ids(
                "teapot findings reopen {} --reason TEXT",
                &[&id],
            )));
        }
        let changed = previous != to;
        row["state"] = json!(to);
        let result = if changed {
            format!("{to} #{id}")
        } else {
            format!("#{id} is already {to}")
        };
        Ok(envelope(json!({
            "id": id, "fingerprint": "f1-0", "check": row["check"], "previous": previous,
            "state": to, "reason": args["reason"], "changed": changed, "result": result,
        })))
    }

    fn repro(&self, call: &Call) -> Result<Envelope, CommandError> {
        let id: i64 = call.args["target"]
            .as_str()
            .and_then(|t| t.parse().ok())
            .expect("an id");
        if self.needs_yes.contains(&id) && call.confirmation == Confirmation::None {
            let words = "sends POST /login once as alice (a state-changing request)";
            return Err(CommandError::usage(
                reason::CONFIRMATION_REQUIRED,
                format!("findings repro --verify asks for a confirmation: {words}"),
            )
            .with_advice(Advice::new(AdviceLevel::Info, WILL_DO, words))
            .with_fix(CommandLine::with_ids(
                "teapot findings repro {} --verify --yes",
                &[&id],
            )));
        }
        // The real result type (bn-29js): the view reads `verify.verdict`,
        // and a change of the type's shape fails here, not on a screen.
        let real = FindingReproduced {
            id,
            fingerprint: "f1-0".to_owned(),
            check: "xss.reflected".to_owned(),
            state: "open".to_owned(),
            source: "reproduction".to_owned(),
            repro_state: "minimised".to_owned(),
            flow: 7,
            method: "GET".to_owned(),
            session: "none".to_owned(),
            complete: true,
            teapot: String::new(),
            curl: String::new(),
            race: None,
            notes: Vec::new(),
            path: None,
            mode: None,
            verify: Some(ReproVerified {
                verdict: "reproduces".to_owned(),
                judged_by: "baseline".to_owned(),
                summary: "the answer is the same as the reproduction's recorded answer".to_owned(),
                flow: Some(8),
                status: Some(200),
                reference_status: Some(200),
                state_before: "open".to_owned(),
                state_after: "open".to_owned(),
                blocked_by: None,
            }),
            text: String::new(),
        };
        Ok(envelope(serde_json::to_value(real).expect("serializes")))
    }

    fn answer(&mut self, call: &Call) -> Result<Envelope, CommandError> {
        if let Some(error) = self.refuse.get(&call.command) {
            return Err(error.clone());
        }
        match call.command.as_str() {
            "proxy.status" => Ok(envelope(json!({
                "running": true, "project": "/work/shop",
                "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
                "health": {"pending": {"active_jobs": 0, "index_backlog": null,
                    "playpen_last_drops": null}}
            }))),
            "findings.list" => Ok(self.list(&call.args)),
            "findings.show" => {
                let id = call.args["target"]
                    .as_str()
                    .and_then(|t| t.parse().ok())
                    .expect("an id");
                self.show(id)
            }
            "findings.dismiss" => self.dismiss(&call.args),
            "findings.fix" => self.set_state(&call.args, "fixed"),
            "findings.reopen" => self.set_state(&call.args, "open"),
            "findings.repro" => self.repro(call),
            "flows.list" => Ok(envelope(if call.args["count"] == json!(true) {
                json!({"matched": 0, "at_most": 0, "complete": true})
            } else {
                json!([])
            })),
            _ => Ok(envelope(json!({}))),
        }
    }
}

impl CommandClient for Fake {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let mut e = self.0.lock().expect("lock");
        e.calls.push(call.clone());
        if let Some(count) = noise_count_reply(call) {
            return Ok(count);
        }
        e.answer(call)
    }
}

// ---- fixtures --------------------------------------------------------------------

#[allow(
    clippy::too_many_arguments,
    reason = "a test fixture: one argument per field"
)]
fn row(
    id: i64,
    severity: &str,
    check: &str,
    method: &str,
    path: &str,
    point: Option<&str>,
    findings: u64,
) -> Value {
    json!({"id": id, "fingerprint": format!("f1-{id:032x}"), "check": check,
        "severity": severity, "confidence": "firm", "state": "open",
        "title": format!("{check} finding {id}"), "host": "shop.test", "method": method,
        "path": path, "point": point, "seen": 2, "group": point.map(|p| format!("{check}:{p}")),
        "findings": findings, "endpoints": findings, "ids": [id], "last_seen":
        "2026-11-22T10:00:00Z",
        // Never drawn: a stand-in for anything a later engine adds.
        "cookie_value": MARKER})
}

/// A detail whose reproduction is flow `repro` and whose evidence flows are
/// `evidence` (the first with the role `evidence`, the others `baseline`).
fn detail(row: &Value, repro: u64, evidence: &[u64]) -> Value {
    let id = row["id"].clone();
    let mut flows: Vec<Value> = Vec::new();
    for (i, f) in evidence.iter().enumerate() {
        flows.push(
            json!({"flow": f, "role": if i == 0 { "evidence" } else { "baseline" },
            "job": 3, "note": format!("note of flow {f}"), "at": "2026-11-22T10:00:00Z"}),
        );
    }
    json!({"id": id, "fingerprint": row["fingerprint"], "check": row["check"],
        "severity": row["severity"], "confidence": "firm", "state": row["state"],
        "source": "active", "title": row["title"],
        "description": "The search parameter is reflected into the page without encoding.",
        "remediation": "Encode the value for its HTML context before it is written.",
        "endpoint": {"scheme": "https", "host": "shop.test", "port": 443,
            "method": row["method"], "path": row["path"], "shape": "s1-a"},
        "point": row["point"].as_str().map(|p| json!({"id": "p1-1", "name": p,
            "location": "query", "class": "scalar"})),
        "group": row["group"], "session": "alice", "seen": 2,
        "first_seen": "2026-11-21T10:00:00Z", "last_seen": "2026-11-22T10:00:00Z",
        "jobs": [3], "dismissed_reason": null, "dismissed_at": null, "note": null,
        "detail": {"payload": "<script>1</script>"},
        "reproduction": {"state": "minimised", "flow": repro, "note": null,
            "verify": null, "verified_at": null},
        "evidence": flows, "evidence_more": false, "values_shown": false,
        "text": MARKER,
        // Never drawn.
        "values": {"cookies": [{"name": "sid", "value": MARKER}]}})
}

/// The shop: a critical, two highs (the first a group of two) and a
/// dismissed one, a medium, a low and an info finding.
fn shop(fake: &Fake) {
    fake.with(|e| {
        e.rows = vec![
            row(
                1,
                "critical",
                "sqli.error",
                "POST",
                "/login",
                Some("password"),
                1,
            ),
            row(2, "high", "xss.reflected", "GET", "/search", Some("q"), 2),
            row(3, "high", "cors.reflect", "GET", "/api/me", None, 1),
            row(4, "medium", "cookie.no-httponly", "GET", "/", None, 1),
            row(5, "low", "headers.no-csp", "GET", "/", None, 1),
            row(6, "info", "tech.disclosure", "GET", "/", None, 1),
            {
                let mut r = row(
                    7,
                    "high",
                    "idor.read",
                    "GET",
                    "/api/orders/{id}",
                    Some("id"),
                    1,
                );
                r["state"] = json!("dismissed");
                r
            },
        ];
        e.needs_yes.insert(1);
    });
}

/// The narrow findings rows and their metadata from the M5 exit report.
fn exit_findings(fake: &Fake) {
    fake.with(|e| {
        e.rows = vec![
            row(29, "high", "disclosure.secret-github-token", "GET",
                "/app/passive/disclosure/secret", None, 1),
            row(42, "high", "cmdi.time", "GET", "/app/vuln/cmd/ping", Some("host"), 2),
            row(43, "high", "cmdi.time", "POST", "/app/vuln/cmd/ping", Some("$.host"), 1),
        ];
        for row in &mut e.rows {
            row["host"] = json!("127.0.0.1");
        }
        e.rows[1]["state"] = json!("fixed");
        e.rows[2]["state"] = json!("dismissed");
        let mut d = detail(&e.rows[1], 42, &[12310, 12311]);
        d["point"]["class"] = json!("query");
        d["remediation"] = json!("Do not concatenate input into a shell command. Invoke the program directly with an argument vector and validate the argument against an allowlist.");
        d["reproduction"] = json!({"state": "not-minimised", "flow": null,
            "note": {"reason": "no-condition"}, "verify": "reproduces",
            "verified_at": "2026-11-23T04:52:20.135338824Z"});
        d["evidence"][0]["role"] = json!("control");
        d["evidence"][0]["note"] = json!({});
        d["evidence"][1]["note"] = json!({"session": "alice", "status": 200});
        e.details.insert(42, d);
    });
}

fn flow_row(id: u64) -> teapot_api::commands::flows::FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "shop.test",
        "port": 443, "path": "/search", "status": 200, "size": "2b",
        "length": 2, "type": "json", "time": "8ms", "time_ms": 8,
    }))
    .expect("a flow row")
}

/// The app on `fake` with flows 40 to 42 in the flow list.
fn app(fake: &Fake) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(fake.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![flow_row(40), flow_row(41), flow_row(42)]);
    sim.event(&Event::Dirty);
    (sim, feed)
}

/// The app with the Findings view shown and read.
fn opened(fake: &Fake) -> (Simulator<App>, Feed) {
    let (mut sim, feed) = app(fake);
    sim.key(Key::char('5'));
    sim.event(&Event::Tick);
    (sim, feed)
}

fn key(sim: &mut Simulator<App>, code: KeyCode) {
    sim.key(Key::new(code));
}

fn status(sim: &Simulator<App>) -> String {
    sim.model().shell().status().unwrap_or("").to_owned()
}

fn flat(screen: &Screen) -> String {
    screen
        .text()
        .replace(['│', '┃', '║'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

// ---- the list --------------------------------------------------------------------

#[test]
fn the_list_is_grouped_by_severity_with_the_engines_counts_at_both_sizes() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    assert_eq!(sim.model().shell().view(), View::Findings);
    let small = sim.screen(SMALL.0, SMALL.1);
    let large = sim.screen(LARGE.0, LARGE.1);
    let text = large.text();
    // The counts line, from the engine's counts (the dismissed one is not
    // open, so it is not counted).
    assert!(
        text.contains("critical 1 · high 2 · medium 1 · low 1 · info 1"),
        "{text}"
    );
    assert!(small.contains("critical 1 · high 2 · medium 1 · low 1 · info 1"));
    let order: Vec<usize> = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        .iter()
        .map(|h| text.find(h).unwrap_or_else(|| panic!("{h} in {text}")))
        .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "worst first: {text}");
    assert!(text.contains("#2"), "{text}");
    assert!(text.contains("×2"), "a group shows its size: {text}");
    // The dismissed finding is not listed by default.
    assert!(!text.contains("idor.read"), "{text}");
    // The first finding is selected and its detail read.
    assert_eq!(sim.model().findings().selected_id(), Some(1));
    assert!(text.contains("#1 sqli.error finding 1"), "{text}");
    assert_snapshot("findings_list_80x24", &small);
    assert_snapshot("findings_list_160x48", &large);
    // One list read per severity, one show (the header's count reads `findings
    // list` too, bn-294t: it names no severity).
    let by_severity = fake
        .calls("findings.list")
        .into_iter()
        .filter(|c| c.args["severity"].is_array())
        .count();
    assert_eq!(by_severity, 5);
    assert_eq!(fake.calls("findings.show").len(), 1);
}

#[test]
fn the_detail_pane_has_the_finding_in_words() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Down);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("#2 xss.reflected finding 2"), "{words}");
    assert!(
        words.contains("xss.reflected · high · firm · open"),
        "{words}"
    );
    assert!(
        words.contains("GET https://shop.test:443/search"),
        "{words}"
    );
    assert!(words.contains("point: q (query, scalar)"), "{words}");
    assert!(
        words.contains("reflected into the page without encoding"),
        "{words}"
    );
    assert!(
        words.contains("Encode the value for its HTML context"),
        "{words}"
    );
    assert!(words.contains("state: minimised"), "{words}");
    assert!(
        words.contains("flow 42 (Enter shows it in Flows)"),
        "{words}"
    );
    assert!(words.contains("verified: never"), "{words}");
    assert!(
        words.contains("evidence flow 41 (job 3): note of flow 41"),
        "{words}"
    );
    assert!(words.contains("baseline flow 40"), "{words}");
    assert!(words.contains("payload: <script>1</script>"), "{words}");
    assert_snapshot("findings_detail_80x24", &sim.screen(SMALL.0, SMALL.1));
}

#[test]
fn all_rows_show_state_and_keep_the_point_at_eighty_columns() {
    let fake = Fake::default();
    exit_findings(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('s'));
    sim.key(Key::char('s'));
    let screen = sim.screen(SMALL.0, SMALL.1);
    for (id, state, point) in [
        (29, "open", ""),
        (42, "fixed", "host"),
        (43, "dismissed", "$.host"),
    ] {
        let prefix = format!("#{id} ");
        let (_, y) = screen.find(&prefix).expect("finding row");
        let row = screen.row(y);
        assert!(
            row.contains(state),
            "state missing from {row}\n{}",
            screen.text()
        );
        assert!(row.trim_end().ends_with(point), "point missing from {row}");
    }
    assert_snapshot("findings_all_80x24", &screen);
    let screen = sim.screen(100, 40);
    let (_, y) = screen.find("#29 ").expect("finding row");
    assert!(
        screen.row(y).contains("disclosure.secret-github-token"),
        "{}",
        screen.row(y)
    );
}

#[test]
fn detail_formats_metadata_deduplicates_the_point_and_wraps_remediation() {
    let fake = Fake::default();
    exit_findings(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('s'));
    sim.key(Key::char('s'));
    key(&mut sim, KeyCode::Down);
    assert_eq!(sim.model().findings().selected_id(), Some(42));
    let summary = sim.screen(100, 40);
    key(&mut sim, KeyCode::Tab);
    let _ = sim.screen(100, 40);
    key(&mut sim, KeyCode::PageDown);
    let detail = sim.screen(100, 40);
    let words = flat(&detail);
    for expected in [
        "with an argument vector and validate the argument against an allowlist.",
        "reason: no-condition",
        "control flow 12310 (job 3)",
        "baseline flow 12311 (job 3): session: alice · status: 200",
    ] {
        assert!(
            words.contains(expected),
            "missing {expected:?} in {}",
            detail.text()
        );
    }
    assert!(
        summary.contains("point: host (query)"),
        "{}",
        summary.text()
    );
    assert!(
        !words.contains("{}") && !words.contains("{\""),
        "{}",
        detail.text()
    );
    assert_eq!(sim.model().findings().links(), vec![12310, 12311]);
    assert_snapshot("findings_notes_100x40", &detail);
}

#[test]
fn o_on_an_open_finding_reports_its_state_without_a_prompt_or_call() {
    let fake = Fake::default();
    exit_findings(&fake);
    let (mut sim, _feed) = opened(&fake);
    let calls = fake.all_calls().len();
    sim.key(Key::char('o'));
    assert_eq!(sim.model().overlays().top(), None);
    assert!(
        status(&sim).contains("finding #29 is already open"),
        "{}",
        status(&sim)
    );
    assert_eq!(fake.all_calls().len(), calls);
    assert_eq!(sim.model().findings().selected_id(), Some(29));
}

const FINDINGS_PTY_CHILD: &str = "TEAPOT_TUI_FINDINGS_PTY_CHILD";

#[test]
fn pty_findings_child() {
    if std::env::var_os(FINDINGS_PTY_CHILD).is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    teapot_test_support::exit_with_parent();
    let fake = Fake::default();
    exit_findings(&fake);
    let app = App::new(LogBuffer::default()).with_client(fake.handle());
    teapot_tui::render_backend::run(app).expect("findings TUI runs on the pty");
    assert_eq!(fake.calls("findings.reopen").len(), 0);
}

// The driver must match only bytes observed since the preceding key was sent.
#[derive(Default)]
struct PtyStepOutput {
    bytes: Vec<u8>,
}

impl PtyStepOutput {
    fn push(&mut self, chunk: &[u8], marker: &str) -> bool {
        self.bytes.extend_from_slice(chunk);
        self.bytes
            .windows(marker.len())
            .any(|w| w == marker.as_bytes())
    }

    fn key_sent(&mut self) {
        self.bytes.clear();
    }
}

#[test]
fn pty_step_markers_are_fragment_safe_and_cannot_reuse_an_old_paint() {
    let marker = "open      disclosure";
    for split in 1..marker.len() {
        let mut output = PtyStepOutput::default();
        assert!(output.push(marker.as_bytes(), marker));
        output.key_sent();
        assert!(!output.push(b"unrelated output", marker), "split {split}");
        assert!(
            !output.push(&marker.as_bytes()[..split], marker),
            "split {split}"
        );
        assert!(
            output.push(&marker.as_bytes()[split..], marker),
            "split {split}"
        );
    }
}

#[test]
fn findings_state_and_points_paint_on_a_native_eighty_column_pty() {
    run_findings_pty();
}

// Run explicitly when investigating scheduling or terminal-paint flakes.
#[test]
#[ignore = "native PTY stress repeat"]
fn findings_native_pty_stress_repeat() {
    for _ in 0..25 {
        run_findings_pty();
    }
}

/// The longest the findings pty test waits for its child's output to end.
const PTY_BOUND: Duration = Duration::from_secs(60);

fn run_findings_pty() {
    let exe = std::env::current_exe().expect("test exe path");
    let inner = "stty cols 80 rows 24 && exec timeout 12s \"$TEAPOT_FINDINGS_TEST_EXE\" \
                 --exact findings_view::pty_findings_child --nocapture --test-threads=1";
    let mut child = teapot_test_support::command("script", "findings_view::pty_findings_child")
        .args(["-qec", inner, "/dev/null"])
        .env(FINDINGS_PTY_CHILD, "1")
        .env("TEAPOT_FINDINGS_TEST_EXE", exe)
        .env("TERM", "xterm-256color")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("script(1) is needed for the pty test");
    let mut input = child.stdin.take().expect("piped input");
    let output = ChunkReader::spawn(child.stdout.take().expect("piped output"));
    // Wait for each state to paint before sending the next key.
    let steps = [
        ("Flows", b"5"),
        ("HIGH · 1 finding", b"s"),
        ("showing dismissed", b"s"),
        // The selected open row can be painted as fragments with cursor moves.
        // The newly visible fixed row is a distinct paint of the all-state view.
        ("fixed     cmdi", b"o"),
        ("already open", b"q"),
    ];
    let mut next = 0;
    let mut bytes = Vec::new();
    let mut step_output = PtyStepOutput::default();
    // The child runs under `timeout 12s`; the bound is for a child that
    // stops writing without exiting, which must fail the test with the
    // output so far instead of hanging it (bn-csp5).
    let deadline = Instant::now() + PTY_BOUND;
    loop {
        match output.recv_until(deadline) {
            Chunk::Data(chunk) => {
                bytes.extend_from_slice(&chunk);
                if let Some((marker, key)) = steps.get(next)
                    && step_output.push(&chunk, marker)
                {
                    input.write_all(*key).expect("write pty input");
                    step_output.key_sent();
                    next += 1;
                }
            }
            Chunk::Eof => break,
            Chunk::TimedOut => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "pty child still running after {PTY_BOUND:?} at step {next}: {:?}",
                    String::from_utf8_lossy(&bytes)
                );
            }
            Chunk::Overflow => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "pty child wrote past the reader's budget at step {next}; last output: {:?}",
                    String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(2000)..])
                );
            }
        }
    }
    let status = child.wait().expect("wait for the findings pty child");
    let seen = String::from_utf8_lossy(&bytes);
    assert!(
        status.success(),
        "pty child exited {status} at step {next}: {seen:?}"
    );
    assert_eq!(next, steps.len(), "pty ended before all steps: {seen:?}");
    assert!(
        seen.contains("GET 127.0.0.1/app/vuln/cmd/ping host"),
        "{seen:?}"
    );
    assert!(
        seen.contains("POST 127.0.0.1/app/vuln/cmd/ping $.host"),
        "{seen:?}"
    );
    // The selected row may be emitted with a cursor skip over the six
    // unchanged blank cells between its state and title.
    assert!(
        seen.contains("open      disclosure") || seen.contains("open\x1b[6Cdisclosure"),
        "missing open finding row: {seen:?}"
    );
    for state in ["fixed     cmdi", "dismissed cmdi"] {
        assert!(seen.contains(state), "missing {state:?}: {seen:?}");
    }
    assert!(!seen.contains("Open finding again"), "{seen:?}");
}

#[test]
fn a_thousand_findings_are_virtualized() {
    let fake = Fake::default();
    fake.with(|e| {
        e.rows = (1..=1000)
            .map(|i| {
                row(
                    i,
                    "medium",
                    "xss.reflected",
                    "GET",
                    &format!("/p/{i}"),
                    Some("q"),
                    1,
                )
            })
            .collect();
    });
    let (mut sim, _feed) = opened(&fake);
    let v = sim.model().findings();
    // One page is held, the engine's count is known, and no more was asked.
    assert_eq!(v.rows_held(), PAGE as usize);
    assert_eq!(v.total(2), Some(1000));
    let page = fake
        .calls("findings.list")
        .into_iter()
        .find(|c| c.args["severity"] == json!(["medium"]))
        .expect("the medium read");
    assert_eq!(page.args["limit"], json!(PAGE));
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(small.contains("MEDIUM · 1000 findings"), "{}", small.text());
    // Only the rows on screen were built, at both sizes.
    assert!(
        sim.model().findings().rows_built() <= usize::from(SMALL.1),
        "small"
    );
    assert!(sim.screen(LARGE.0, LARGE.1).contains("#1 "));
    assert!(sim.model().findings().rows_built() <= usize::from(LARGE.1));
    // Moving to the end asks the next pages, one at a time, as the
    // selection nears the end of what is held.
    for _ in 0..40 {
        sim.key(Key::char('G'));
        let _ = sim.screen(SMALL.0, SMALL.1);
        assert!(sim.model().findings().rows_built() <= usize::from(SMALL.1));
        if sim.model().findings().rows_held() == 1000 {
            break;
        }
    }
    // The loop ended on the last page's arrival: the selection moves on.
    sim.key(Key::char('G'));
    assert_eq!(sim.model().findings().rows_held(), 1000);
    let afters: Vec<i64> = fake
        .calls("findings.list")
        .iter()
        .filter(|c| c.args["severity"] == json!(["medium"]))
        .filter_map(|c| c.args["after"].as_i64())
        .collect();
    assert_eq!(afters, (1..10).map(|i| i * 100).collect::<Vec<_>>());
    // The last finding is selected and shown.
    assert_eq!(sim.model().findings().selected_id(), Some(1000));
    let end = sim.screen(SMALL.0, SMALL.1);
    assert!(end.contains("#1000"), "{}", end.text());
    // Home goes back.
    sim.key(Key::char('g'));
    sim.key(Key::char('g'));
    assert_eq!(sim.model().findings().selected_id(), Some(1));
}

#[test]
fn an_empty_project_and_a_refused_read_say_so() {
    let fake = Fake::default();
    let (mut sim, _feed) = opened(&fake);
    let text = sim.screen(SMALL.0, SMALL.1).text();
    assert!(text.contains("No open findings"), "{text}");
    let fake = Fake::default();
    shop(&fake);
    fake.refuse(
        "findings.list",
        CommandError::system("engine-busy", "the engine is busy").with_fix("teapot proxy status"),
    );
    let (mut sim, _feed) = opened(&fake);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        text.contains("could not be read: findings list: the engine is busy (engine-busy)"),
        "{text}"
    );
    assert!(text.contains("fix: teapot proxy status"), "{text}");
}

// ---- dismiss ---------------------------------------------------------------------

#[test]
fn d_dismisses_after_the_reason_prompt() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Down);
    sim.key(Key::char('d'));
    assert_eq!(sim.model().overlays().top(), Some("findings.dismiss"));
    let screen = sim.screen(SMALL.0, SMALL.1);
    super::support::assert_narrow_modal_gutters(&screen, "Dismiss finding");
    assert_snapshot("findings_dismiss_dialog_80x24", &screen);
    let prompt = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        prompt.contains("#2 xss.reflected GET shop.test/search"),
        "{prompt}"
    );
    assert!(
        prompt.contains("The other 1 findings of its group stay open"),
        "{prompt}"
    );
    // Nothing is sent before the reason; an empty one is refused.
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), Some("findings.dismiss"));
    assert!(flat(&sim.screen(SMALL.0, SMALL.1)).contains("a reason is required"));
    assert_eq!(fake.calls("findings.dismiss").len(), 0);
    sim.type_text("test account");
    let lists = fake.calls("findings.list").len();
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), None);
    let calls = fake.calls("findings.dismiss");
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].args,
        json!({"target": "2", "reason": "test account"})
    );
    assert_eq!(calls[0].confirmation, Confirmation::None, "level 1: no yes");
    assert!(status(&sim).contains("dismissed #2"), "{}", status(&sim));
    // The list is read again; the finding left the open list.
    assert_eq!(fake.calls("findings.list").len(), lists + 5);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(!text.contains("xss.reflected  "), "{text}");
    assert_eq!(sim.model().findings().total(1), Some(1));
}

#[test]
fn escape_cancels_the_dismissal_and_a_dismissed_finding_is_not_dismissed_twice() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('d'));
    sim.type_text("not sure yet");
    key(&mut sim, KeyCode::Esc);
    assert_eq!(sim.model().overlays().top(), None);
    assert_eq!(fake.calls("findings.dismiss").len(), 0);
    // Show the dismissed findings: `d` on one says so and asks nothing.
    sim.key(Key::char('s'));
    assert_eq!(
        sim.model().findings().state_filter(),
        StateFilter::Dismissed
    );
    assert_eq!(sim.model().findings().selected_id(), Some(7));
    sim.key(Key::char('d'));
    assert_eq!(sim.model().overlays().top(), None);
    assert!(
        status(&sim).contains("already dismissed"),
        "{}",
        status(&sim)
    );
}

#[test]
fn a_refused_dismissal_shows_its_reason_and_fix() {
    let fake = Fake::default();
    shop(&fake);
    fake.refuse(
        "findings.dismiss",
        CommandError::usage("busy-writer", "the store is busy").with_fix("teapot proxy status"),
    );
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('d'));
    sim.type_text("accepted");
    key(&mut sim, KeyCode::Enter);
    let line = status(&sim);
    assert!(
        line.contains(
            "findings dismiss: the store is busy (busy-writer) - fix: teapot proxy status"
        ),
        "{line}"
    );
}

// ---- fixed and open again (bn-1n20) -----------------------------------------------

/// The header's count of open findings, as drawn.
fn header_count(sim: &mut Simulator<App>) -> String {
    let text = sim.screen(LARGE.0, LARGE.1).text();
    text.lines().next().unwrap_or("").to_owned()
}

#[test]
fn f_marks_fixed_after_the_reason_and_o_opens_it_again() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.event(&Event::Tick);
    assert!(
        header_count(&mut sim).contains("6 findings"),
        "{}",
        header_count(&mut sim)
    );
    key(&mut sim, KeyCode::Down);
    sim.key(Key::char('f'));
    assert_eq!(sim.model().overlays().top(), Some("findings.fix"));
    sim.type_text("encoded the value in the template");
    let lists = fake.calls("findings.list").len();
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), None);
    let calls = fake.calls("findings.fix");
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].args,
        json!({"target": "2", "reason": "encoded the value in the template"})
    );
    assert_eq!(calls[0].confirmation, Confirmation::None);
    assert!(status(&sim).contains("fixed #2"), "{}", status(&sim));
    // The list is read again, and the header's count at once (no tick).
    assert!(fake.calls("findings.list").len() > lists);
    assert_eq!(sim.model().findings().total(1), Some(1));
    assert!(
        header_count(&mut sim).contains("5 findings"),
        "{}",
        header_count(&mut sim)
    );
    // Show every state: the row is fixed; `o` opens it again.
    sim.key(Key::char('s'));
    sim.key(Key::char('s'));
    assert_eq!(sim.model().findings().state_filter(), StateFilter::All);
    assert!(
        flat(&sim.screen(LARGE.0, LARGE.1)).contains("xss.reflected"),
        "the fixed finding is still listed under all"
    );
    key(&mut sim, KeyCode::Down);
    assert_eq!(sim.model().findings().selected_id(), Some(2));
    sim.key(Key::char('o'));
    assert_eq!(sim.model().overlays().top(), Some("findings.reopen"));
    sim.type_text("it came back");
    key(&mut sim, KeyCode::Enter);
    let calls = fake.calls("findings.reopen");
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].args,
        json!({"target": "2", "reason": "it came back"})
    );
    assert!(status(&sim).contains("open #2"), "{}", status(&sim));
    assert!(
        header_count(&mut sim).contains("6 findings"),
        "{}",
        header_count(&mut sim)
    );
}

#[test]
fn an_empty_or_too_long_reason_sends_nothing_and_says_why() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let before = fake.all_calls().len();
    sim.key(Key::char('f'));
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), Some("findings.fix"));
    assert!(flat(&sim.screen(SMALL.0, SMALL.1)).contains("a reason is required"));
    // Only blanks is as empty.
    sim.type_text("   ");
    key(&mut sim, KeyCode::Enter);
    assert!(flat(&sim.screen(SMALL.0, SMALL.1)).contains("a reason is required"));
    assert_eq!(fake.all_calls().len(), before, "the engine heard nothing");
    key(&mut sim, KeyCode::Esc);
    sim.key(Key::char('s'));
    assert_eq!(sim.model().findings().selected_id(), Some(7));
    let before = fake.all_calls().len();
    sim.key(Key::char('o'));
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().overlays().top(), Some("findings.reopen"));
    assert!(flat(&sim.screen(SMALL.0, SMALL.1)).contains("a reason is required"));
    assert_eq!(fake.all_calls().len(), before);
    assert_eq!(fake.calls("findings.fix").len(), 0);
    assert_eq!(fake.calls("findings.reopen").len(), 0);
    key(&mut sim, KeyCode::Esc);
}

#[test]
fn a_refused_fix_shows_its_reason_and_fix() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    // The dismissed finding (7) is shown under `s`.
    sim.key(Key::char('s'));
    assert_eq!(sim.model().findings().selected_id(), Some(7));
    sim.key(Key::char('f'));
    sim.type_text("looks fine now");
    key(&mut sim, KeyCode::Enter);
    let line = status(&sim);
    assert!(
        line.contains("findings fix: finding #7 is dismissed, not open (finding-dismissed)"),
        "{line}"
    );
    assert!(
        line.contains("fix: teapot findings reopen 7 --reason TEXT"),
        "{line}"
    );
    // A dismissed finding opens again.
    sim.key(Key::char('o'));
    sim.type_text("it was a real one");
    key(&mut sim, KeyCode::Enter);
    assert!(status(&sim).contains("open #7"), "{}", status(&sim));
}

#[test]
fn the_footer_and_the_help_list_the_two_keys() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let footer = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(footer.contains("f fix"), "{footer}");
    assert!(footer.contains("o reopen"), "{footer}");
    sim.key(Key::char('?'));
    let help = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(help.contains("Mark the selected finding fixed"), "{help}");
    assert!(
        help.contains("Open the selected fixed or dismissed finding again"),
        "{help}"
    );
}

// ---- evidence --------------------------------------------------------------------

#[test]
fn enter_on_an_evidence_flow_opens_it_in_flows() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Down);
    // Enter in the list goes to the detail pane; its flows, in order.
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().findings().focus(), Focus::Detail);
    assert_eq!(sim.model().findings().links(), vec![42, 41, 40]);
    key(&mut sim, KeyCode::Down);
    assert_eq!(sim.model().findings().link_selected(), 1);
    assert!(sim.screen(LARGE.0, LARGE.1).contains("evidence flow 41"));
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().shell().view(), View::Flows);
    assert_eq!(sim.model().selected_flow(), Some(41));
}

#[test]
fn an_evidence_flow_the_list_does_not_hold_says_where_to_read_it() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let rows = e.rows.clone();
        e.details.insert(1, detail(&rows[0], 999, &[]));
    });
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Enter);
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().shell().view(), View::Flows);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(text.contains("flow 999 is not in the flow list"), "{text}");
    assert!(text.contains("teapot flows show 999"), "{text}");
}

// ---- masked values and hostile text ----------------------------------------------

#[test]
fn masked_values_are_shown_masked_and_no_call_asks_for_values() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let rows = e.rows.clone();
        let mut d = detail(&rows[1], 42, &[41]);
        d["evidence"][0]["note"] = json!("Authorization: Bearer [REDACTED]");
        d["detail"] = json!({"cookie": "sid=[REDACTED]"});
        d["values_shown"] = json!(false);
        e.details.insert(2, d);
    });
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Down);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        words.contains("Authorization: Bearer [REDACTED]"),
        "{words}"
    );
    assert!(words.contains("cookie: sid=[REDACTED]"), "{words}");
    // Fields the view does not know are never drawn, at either size or
    // in any panel state.
    for screen in [sim.screen(SMALL.0, SMALL.1), sim.screen(LARGE.0, LARGE.1)] {
        assert!(!screen.text().contains(MARKER), "{}", screen.text());
    }
    key(&mut sim, KeyCode::Tab);
    assert!(!sim.screen(LARGE.0, LARGE.1).text().contains(MARKER));
    // No call ever carries `values`.
    for call in fake.all_calls() {
        assert!(call.args.get("values").is_none(), "{call:?}");
    }
    assert!(
        fake.calls("findings.show")
            .iter()
            .all(|c| c.args == json!({"target": c.args["target"]}))
    );
}

#[test]
fn hostile_text_is_escaped_and_bounded() {
    let fake = Fake::default();
    shop(&fake);
    let hostile = "\u{1b}[31mred\u{1b}]0;title\u{7}\u{202e}gnp.exe\u{200b}";
    fake.with(|e| {
        e.rows[0]["title"] = json!(hostile);
        e.rows[0]["path"] = json!(format!("/{hostile}"));
        e.rows[0]["check"] = json!(hostile);
        e.rows[0]["host"] = json!("h".repeat(100_000));
        let rows = e.rows.clone();
        let mut d = detail(&rows[0], 42, &[41]);
        d["title"] = json!(hostile);
        d["description"] = json!(format!("{hostile}\n{}", "A".repeat(1_000_000)));
        d["remediation"] = json!(hostile);
        d["evidence"][0]["note"] = json!(hostile);
        d["detail"] = json!({hostile: hostile});
        d["dismissed_reason"] = json!(hostile);
        e.details.insert(1, d);
    });
    let (mut sim, _feed) = opened(&fake);
    for (w, h) in [SMALL, LARGE] {
        let screen = sim.screen(w, h);
        let text = screen.text();
        for bad in ['\u{1b}', '\u{7}', '\u{202e}', '\u{200b}'] {
            assert!(!text.contains(bad), "{bad:?} in {text}");
        }
        assert!(text.contains("\\x1b"), "escaped: {text}");
        // Every row fits its line.
        for y in 0..h {
            assert!(screen.row(y).chars().count() <= usize::from(w) * 2);
        }
    }
    // The dismiss prompt escapes the finding's name too.
    sim.key(Key::char('d'));
    let prompt = sim.screen(SMALL.0, SMALL.1).text();
    assert!(
        !prompt.contains('\u{1b}') && !prompt.contains('\u{202e}'),
        "{prompt}"
    );
    key(&mut sim, KeyCode::Esc);
    // The detail pane never shows more than its bounded lines of the
    // megabyte description.
    key(&mut sim, KeyCode::Tab);
    for _ in 0..50 {
        key(&mut sim, KeyCode::PageDown);
        let _ = sim.screen(SMALL.0, SMALL.1);
    }
    // At the end of the pane the check's own details are reached: the
    // description took its bounded lines, not a megabyte of them.
    assert!(sim.screen(SMALL.0, SMALL.1).contains("Details"));
}

// ---- verify ----------------------------------------------------------------------

#[test]
fn v_verifies_a_get_finding_with_one_call_and_no_confirm() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Down);
    sim.key(Key::char('v'));
    assert_eq!(sim.model().overlays().top(), None);
    let calls = fake.calls("findings.repro");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].args, json!({"target": "2", "verify": true}));
    assert_eq!(calls[0].confirmation, Confirmation::None);
    assert!(
        status(&sim).contains("findings repro 2 --verify: reproduces"),
        "{}",
        status(&sim)
    );
}

#[test]
fn v_on_a_state_changing_finding_asks_first_and_cancel_sends_nothing() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    // Finding 1 is a POST: the registry asks (level 2).
    sim.key(Key::char('v'));
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    let dialog = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        dialog.contains("sends POST /login once as alice"),
        "{dialog}"
    );
    assert_eq!(fake.calls("findings.repro").len(), 1, "only the question");
    // No: nothing more is sent.
    key(&mut sim, KeyCode::Esc);
    assert_eq!(fake.calls("findings.repro").len(), 1);
    // Yes: the same call with the person's yes.
    sim.key(Key::char('v'));
    sim.key(Key::char('y'));
    let calls = fake.calls("findings.repro");
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2].confirmation, Confirmation::Yes);
    assert_eq!(calls[2].args, json!({"target": "1", "verify": true}));
    assert!(status(&sim).contains("reproduces"), "{}", status(&sim));
}

#[test]
fn a_refused_verify_shows_its_reason_and_fix() {
    let fake = Fake::default();
    shop(&fake);
    fake.refuse(
        "findings.repro",
        CommandError::usage("out-of-scope", "shop.test is out of scope")
            .with_fix("teapot scope add shop.test"),
    );
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Down);
    sim.key(Key::char('v'));
    assert!(
        status(&sim).contains("shop.test is out of scope (out-of-scope) - fix: teapot scope add"),
        "{}",
        status(&sim)
    );
}

// ---- export, state, grouping, refresh --------------------------------------------

#[test]
fn x_opens_the_command_line_with_findings_export_and_the_palette_lists_it() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('x'));
    assert_eq!(sim.model().overlays().top(), Some("command"));
    assert!(sim.screen(SMALL.0, SMALL.1).contains("findings export"));
    key(&mut sim, KeyCode::Esc);
    let items = palette::items(command_line::catalog(), sim.model());
    assert!(
        items.iter().any(|i| i.id == "cmd:findings.export"),
        "the palette lists findings export"
    );
}

#[test]
fn s_and_u_read_again_with_the_state_and_grouping_asked() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('u'));
    assert!(sim.model().findings().ungrouped());
    let last = fake.calls("findings.list").pop().expect("a read");
    assert_eq!(last.args["ungrouped"], json!(true));
    assert_eq!(last.args["state"], json!(["open"]));
    sim.key(Key::char('s'));
    let last = fake.calls("findings.list").pop().expect("a read");
    assert_eq!(last.args["state"], json!(["dismissed"]));
    assert!(sim.screen(SMALL.0, SMALL.1).contains("idor.read"));
    sim.key(Key::char('s'));
    assert_eq!(sim.model().findings().state_filter(), StateFilter::All);
    assert_eq!(
        fake.calls("findings.list").pop().expect("a read").args["state"],
        json!(["all"])
    );
    assert_eq!(sim.model().findings().total(1), Some(3));
}

#[test]
fn the_periodic_read_keeps_the_selection_on_the_same_finding() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.model_mut().findings_mut().set_refresh(Duration::ZERO);
    key(&mut sim, KeyCode::Down);
    key(&mut sim, KeyCode::Down);
    assert_eq!(sim.model().findings().selected_id(), Some(3));
    let lists = fake.calls("findings.list").len();
    // A new critical finding arrives above the selection.
    fake.with(|e| {
        e.rows.push(row(
            8,
            "critical",
            "sqli.error",
            "GET",
            "/items",
            Some("id"),
            1,
        ));
    });
    sim.event(&Event::Tick);
    assert_eq!(fake.calls("findings.list").len(), lists + 5);
    assert_eq!(sim.model().findings().total(0), Some(2));
    assert_eq!(sim.model().findings().selected_id(), Some(3));
}

// ---- keys and the mouse ----------------------------------------------------------

#[test]
fn the_view_keys_reach_it_and_leave_it() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    // 5 shows it from Flows (and from the other views); nothing is read
    // before it is shown.
    assert_eq!(fake.calls("findings.list").len(), 0);
    sim.key(Key::char('5'));
    assert_eq!(sim.model().shell().view(), View::Findings);
    sim.key(Key::char('4'));
    assert_eq!(sim.model().shell().view(), View::Sessions);
    sim.key(Key::char('5'));
    sim.key(Key::char('3'));
    assert_eq!(sim.model().shell().view(), View::Sitemap);
    sim.key(Key::char('5'));
    sim.key(Key::char('2'));
    assert_eq!(sim.model().shell().view(), View::Scripts);
    sim.key(Key::char('5'));
    sim.key(Key::char('1'));
    assert_eq!(sim.model().shell().view(), View::Flows);
    // Read once, not once per visit.
    assert_eq!(fake.calls("findings.list").len(), 5);
    // The tab bar names it.
    assert!(sim.screen(SMALL.0, SMALL.1).contains("Findings"));
}

#[test]
fn a_click_selects_a_finding_and_tab_moves_the_keys_to_the_detail() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("cors.reflect").expect("the row");
    sim.click(x, y);
    assert_eq!(sim.model().findings().selected_id(), Some(3));
    assert_eq!(
        fake.calls("findings.show").pop().expect("a read").args["target"],
        "3"
    );
    key(&mut sim, KeyCode::Tab);
    assert_eq!(sim.model().findings().focus(), Focus::Detail);
    key(&mut sim, KeyCode::BackTab);
    assert_eq!(sim.model().findings().focus(), Focus::List);
}

/// bn-e3up: a verify the person confirmed and the engine then refused for
/// scope asks again after the add, instead of sending the confirmed call.
#[test]
fn a_confirmed_verify_refused_for_scope_asks_again_after_the_host_is_added() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('v'));
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    fake.refuse(
        "findings.repro",
        CommandError::usage("out-of-scope", "shop.test is out of scope")
            .with_fix("teapot scope add shop.test")
            .with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0")),
    );
    sim.key(Key::char('y'));
    assert_eq!(sim.model().overlays().top(), Some("scope"));
    fake.with(|e| {
        e.refuse.remove("findings.repro");
    });
    key(&mut sim, KeyCode::Enter);
    let adds = fake.calls("scope.add");
    assert_eq!(adds.len(), 1);
    assert_eq!(adds[0].args["target"], "shop.test");
    let calls = fake.calls("findings.repro");
    assert_eq!(calls.len(), 3, "the question, the refusal, the question");
    assert_eq!(calls[2].confirmation, Confirmation::None);
    assert_eq!(
        sim.model().overlays().top(),
        Some("confirm"),
        "the confirmation is asked again"
    );
}

/// bn-e3up: a refusal that does not say nothing was sent is never run again.
#[test]
fn a_verify_refused_for_scope_without_a_zero_count_only_adds_the_host() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('v'));
    fake.refuse(
        "findings.repro",
        CommandError::usage("out-of-scope", "shop.test is out of scope")
            .with_fix("teapot scope add shop.test"),
    );
    sim.key(Key::char('y'));
    assert_eq!(sim.model().overlays().top(), Some("scope"));
    fake.with(|e| {
        e.refuse.remove("findings.repro");
    });
    key(&mut sim, KeyCode::Enter);
    assert_eq!(fake.calls("scope.add").len(), 1);
    assert_eq!(fake.calls("findings.repro").len(), 2, "nothing sent again");
    assert_eq!(sim.model().overlays().top(), None);
}
