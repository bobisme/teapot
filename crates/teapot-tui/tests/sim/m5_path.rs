//! The M5 path snapshot test across the Findings, Leads and Jobs views, the
//! header's findings count and the scan dialog. Owner: bn-294t (M5,
//! notes/m5-layout.md).
//!
//! One scripted path against a stand-in engine with fixture data: the header
//! reads the open findings count, the three views are opened by their keys
//! (5, 6, 7) and each is a snapshot at 80x24 and 160x48, then `a` on a flow
//! opens the scan dialog, whose estimate is a dry run and whose Enter starts
//! nothing until the person says yes to the engine's own question. The
//! stand-in answers by command name and records every call.
//!
//! Beside the path: a finding that arrives raises the header count (on the
//! engine's change event and by the periodic read), a failed read keeps the
//! count, the dialog's choices read a new estimate (`--methods all` says
//! that requests which change state are repeated), a refused estimate
//! cannot be started, Esc starts nothing, and the tab bar at 40 columns
//! keeps the active tab on screen (the tab names go to their numbers).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::commands::jobs::JobListed;
use teapot_api::commands::leads::{LeadDetail, LeadEndpoint, LeadListRow, LeadPoint, LeadsListed};
use teapot_api::commands::scan::{
    MethodSkips, ScanFindings, ScanPlanned, ScanProbe, ScanProgress, ScanReport, ScanRepros,
    ScanSelection, ScanSettings,
};
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, CommandLine, Confirmation, Envelope, ItemSink, WILL_DO,
    reason,
};
use teapot_core::scan::Bound;
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Screen, Simulator};
use teapot_tui::views::View;

use super::support::{LARGE, SMALL, assert_snapshot, done, noise_count_reply};

// ---- a stand-in engine -----------------------------------------------------------

#[derive(Debug, Default)]
struct Engine {
    calls: Vec<Call>,
    findings: Vec<Value>,
    leads: Vec<LeadListRow>,
    jobs: Vec<JobListed>,
    /// `findings list` fails while set.
    findings_down: bool,
    /// `scan start --dry-run` is refused with this while set.
    dry_run_refused: Option<CommandError>,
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

    /// The `scan start` calls that are not a dry run: what would send.
    fn starts(&self) -> Vec<Call> {
        self.calls("scan.start")
            .into_iter()
            .filter(|c| c.args["dry_run"] != json!(true))
            .collect()
    }

    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }
}

fn envelope(value: Value) -> Envelope {
    Envelope { value, ..done() }
}

macro_rules! to_value {
    ($t:expr) => {
        serde_json::to_value($t).expect("serializes")
    };
}

fn finding(id: i64, severity: &str, check: &str, path: &str) -> Value {
    json!({"id": id, "fingerprint": format!("f1-{id:032x}"), "check": check,
        "severity": severity, "confidence": "firm", "state": "open",
        "title": format!("{check} finding {id}"), "host": "shop.test", "method": "GET",
        "path": path, "point": null, "seen": 2, "group": null,
        "findings": 1, "endpoints": 1, "ids": [id], "last_seen": "2026-11-22T10:00:00Z"})
}

fn finding_detail(row: &Value) -> Value {
    json!({"id": row["id"], "fingerprint": row["fingerprint"], "check": row["check"],
        "severity": row["severity"], "confidence": "firm", "state": row["state"],
        "source": "active", "title": row["title"],
        "description": "The search parameter is reflected into the page without encoding.",
        "remediation": "Encode the value for its HTML context before it is written.",
        "endpoint": {"scheme": "https", "host": "shop.test", "port": 443,
            "method": "GET", "path": row["path"], "shape": "s1-a"},
        "point": null, "group": null, "session": "alice", "seen": 2,
        "first_seen": "2026-11-21T10:00:00Z", "last_seen": "2026-11-22T10:00:00Z",
        "jobs": [8], "dismissed_reason": null, "dismissed_at": null, "note": null,
        "detail": {"payload": "<script>1</script>"},
        "reproduction": {"state": "minimised", "flow": 42, "note": null,
            "verify": null, "verified_at": null}, "evidence": [], "evidence_more": false,
        "values_shown": false, "text": ""})
}

fn lead(id: i64, rule: &str, rank: f64, path: &str) -> LeadListRow {
    LeadListRow {
        id,
        rank,
        weight: 8,
        rule: rule.to_owned(),
        source: "lua".to_owned(),
        state: "open".to_owned(),
        title: format!("{rule} on {path}"),
        host: "shop.test".to_owned(),
        method: "GET".to_owned(),
        path: path.to_owned(),
        point: Some("id".to_owned()),
        seen: 2,
        tested: false,
        follow_up: Some(teapot_api::registry::CommandLine::fixed(
            "teapot scan start 41",
        )),
        finding: None,
        last_seen: "2026-11-22T10:00:00Z".to_owned(),
    }
}

fn lead_detail(row: &LeadListRow) -> LeadDetail {
    LeadDetail {
        id: row.id,
        rule: row.rule.clone(),
        key: format!("k-{}", row.id),
        source: row.source.clone(),
        state: row.state.clone(),
        rank: row.rank,
        weight: row.weight,
        tested: row.tested,
        title: row.title.clone(),
        endpoint: LeadEndpoint {
            host: row.host.clone(),
            port: 443,
            method: row.method.clone(),
            path: row.path.clone(),
            shape: "s1-a".to_owned(),
        },
        point: row.point.as_ref().map(|p| LeadPoint {
            id: "p1-1".to_owned(),
            name: Some(p.clone()),
            class: Some("scalar".to_owned()),
        }),
        detail: json!({"evidence": "the value comes back unescaped"}),
        follow_up: row.follow_up.clone(),
        seen: row.seen,
        first_seen: "2026-11-21T10:00:00Z".to_owned(),
        last_seen: row.last_seen.clone(),
        flows: vec![41],
        finding: row.finding,
        dismissals: Vec::new(),
        values_shown: false,
        text: String::new(),
    }
}

fn job(id: u64, kind: &str, state: &str, sent: u64, max: u64) -> JobListed {
    JobListed {
        id,
        kind: kind.to_owned(),
        state: state.to_owned(),
        started: "2026-11-22T10:00:00Z".to_owned(),
        ended: (state != "running").then(|| "2026-11-22T10:05:00Z".to_owned()),
        elapsed_secs: Some(65),
        sent,
        max_requests: Some(max),
        max_time_secs: Some(600),
        refused: 0,
        blocked: 0,
        errors: 0,
        units: sent,
        waiting: u64::from(state == "running"),
        session: Some("alice".to_owned()),
        reason: None,
        live: state == "running",
    }
}

/// A scan's report: a dry run (`planned`, no job) or a started scan.
fn scan_report(job: Option<u64>, methods_all: bool) -> ScanReport {
    let (exact, at_most, state_changing) = if methods_all {
        (219, 2771, 640)
    } else {
        (120, 1500, 0)
    };
    ScanReport {
        job,
        state: if job.is_some() { "running" } else { "planned" }.to_owned(),
        reason: None,
        stage: if job.is_some() { "probing" } else { "planned" }.to_owned(),
        complete: false,
        incomplete: job.map(|_| "running".to_owned()),
        session: SessionUsed {
            name: Some("alice".to_owned()),
            source: SessionSource::Default,
        },
        selection: ScanSelection::default(),
        settings: ScanSettings::default(),
        // bn-zjj3 added the reproduction summary to ScanReport.
        reproductions: ScanRepros::default(),
        plan: ScanPlanned {
            endpoints: if methods_all { 12 } else { 9 },
            flows: 1,
            points: if methods_all { 61 } else { 44 },
            work: if methods_all { 61 } else { 44 },
            requests: Bound {
                exact_if_silent: exact,
                at_most,
            },
            units: at_most,
            units_left: Some(5000),
            state_changing: Bound {
                exact_if_silent: 0,
                at_most: state_changing,
            },
            methods_all_adds: if methods_all {
                Bound::default()
            } else {
                Bound {
                    exact_if_silent: 99,
                    at_most: 1271,
                }
            },
            ..ScanPlanned::default()
        },
        endpoints: Vec::new(),
        endpoints_omitted: 0,
        progress: ScanProgress::default(),
        check_error_details: Vec::new(),
        check_errors_omitted: 0,
        probe: ScanProbe::default(),
        sent: 0,
        errors: 0,
        blocked: 0,
        refused_by_reason: Vec::new(),
        refused_total: 0,
        backend_refused: Vec::new(),
        refused_hosts: Vec::new(),
        not_tested: Vec::new(),
        refused_hosts_omitted: 0,
        blocked_hosts: Vec::new(),
        challenged_not_cleared: Vec::new(),
        identity_refused: Vec::new(),
        challenged_not_cleared_omitted: 0,
        unreachable: Vec::new(),
        unreachable_omitted: 0,
        unreachable_targets: Vec::new(),
        unreachable_overflow: false,
        waiting: None,
        units: at_most,
        units_left: Some(5000),
        methods: MethodSkips {
            points: if methods_all { 0 } else { 17 },
            command: (!methods_all)
                .then(|| CommandLine::fixed("teapot scan start 41 --methods all --yes")),
            ..MethodSkips::default()
        },
        findings: ScanFindings::default(),
        passive: None,
        started: job.map(|_| "2026-11-22T10:00:00Z".to_owned()),
        ended: None,
        readback: None,
        oob: None,
        macro_run: None,
        baseline: None,
    }
}

impl Engine {
    fn open_findings(&self) -> Vec<&Value> {
        self.findings
            .iter()
            .filter(|f| f["state"] == json!("open"))
            .collect()
    }

    fn findings_list(&self, args: &Value) -> Envelope {
        let severities: Vec<&str> = args["severity"]
            .as_array()
            .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
        let matching: Vec<&Value> = self
            .open_findings()
            .into_iter()
            .filter(|f| {
                severities.is_empty() || severities.iter().any(|s| f["severity"] == json!(s))
            })
            .collect();
        let limit = usize::try_from(args["limit"].as_u64().unwrap_or(50)).expect("limit");
        let count = |sev: &str| {
            matching
                .iter()
                .filter(|r| r["severity"] == json!(sev))
                .count()
        };
        envelope(json!({
            "grouped": args["ungrouped"] != json!(true),
            "total": matching.len(),
            "groups": null,
            "counts": {"critical": count("critical"), "high": count("high"),
                "medium": count("medium"), "low": count("low"), "info": count("info")},
            "failing": null,
            "more": matching.len() > limit,
            "rows": matching.iter().take(limit).collect::<Vec<_>>(),
        }))
    }

    fn scan_start(&self, call: &Call) -> Result<Envelope, CommandError> {
        let all = call.args["methods"] == json!("all");
        if call.args["dry_run"] == json!(true) {
            if let Some(error) = &self.dry_run_refused {
                return Err(error.clone());
            }
            return Ok(envelope(to_value!(&scan_report(None, all))));
        }
        if call.confirmation == Confirmation::None {
            let words = "sends active payloads to shop.test (GET and HEAD endpoints) as alice";
            return Err(CommandError::usage(
                reason::CONFIRMATION_REQUIRED,
                format!("scan start asks for a confirmation: {words}"),
            )
            .with_advice(Advice::new(AdviceLevel::Info, WILL_DO, words))
            .with_fix("teapot scan start 41 --yes"));
        }
        Ok(envelope(to_value!(&scan_report(Some(12), all))))
    }

    fn answer(&self, call: &Call) -> Result<Envelope, CommandError> {
        match call.command.as_str() {
            "proxy.status" => Ok(envelope(json!({
                "running": true, "project": "/work/shop",
                "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
                "health": {"pending": {"active_jobs": 1, "index_backlog": null,
                    "playpen_last_drops": null}}
            }))),
            "findings.list" if self.findings_down => Err(CommandError::system(
                "engine-unreachable",
                "the engine is not answering",
            )),
            "findings.list" => Ok(self.findings_list(&call.args)),
            "findings.show" => {
                let id = call.args["target"].as_str().unwrap_or("");
                self.findings
                    .iter()
                    .find(|f| f["id"] == json!(id.parse::<i64>().unwrap_or(0)))
                    .map(|f| envelope(finding_detail(f)))
                    .ok_or_else(|| CommandError::usage("not-found", "no such finding"))
            }
            "leads.list" => Ok(envelope(to_value!(&LeadsListed {
                count: self.leads.len() as u64,
                more: false,
                rows: self.leads.clone(),
            }))),
            "leads.show" => {
                let id = call.args["target"]
                    .as_str()
                    .and_then(|t| t.parse::<i64>().ok());
                self.leads
                    .iter()
                    .find(|l| Some(l.id) == id)
                    .map(|l| envelope(to_value!(&lead_detail(l))))
                    .ok_or_else(|| CommandError::usage("not-found", "no such lead"))
            }
            "jobs.list" => {
                let mut rows: Vec<&JobListed> = self.jobs.iter().collect();
                rows.sort_by_key(|j| std::cmp::Reverse(j.id));
                Ok(envelope(to_value!(&rows)))
            }
            "scan.status" => Ok(envelope(to_value!(&scan_report(Some(8), false)))),
            "scan.start" => self.scan_start(call),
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

// ---- the shop --------------------------------------------------------------------

/// Three open findings, two leads and a running scan with a finished crawl.
fn shop(fake: &Fake) {
    fake.with(|e| {
        e.findings = vec![
            finding(1, "high", "xss.reflected", "/search"),
            finding(2, "medium", "cookie.no-httponly", "/"),
            finding(3, "low", "headers.no-csp", "/"),
        ];
        e.leads = vec![
            lead(1, "lead.idor", 9.0, "/api/orders/{id}"),
            lead(2, "lead.reflection", 8.0, "/search"),
        ];
        e.jobs = vec![
            job(7, "crawl", "completed", 89, 500),
            job(8, "scan", "running", 143, 1000),
        ];
    });
}

fn flow_row(id: u64) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "shop.test",
        "port": 443, "path": "/search", "status": 200, "size": "2b",
        "length": 2, "type": "json", "time": "8ms", "time_ms": 8,
    }))
    .expect("a flow row")
}

/// The app on `fake` with flows 40 to 42 in the flow list, the header's
/// findings read at once and again with each tick.
fn app(fake: &Fake) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(fake.handle());
    app.findings_read().set_poll_every(Duration::ZERO);
    let mut sim = Simulator::new(app);
    feed.commit((40..=42).map(flow_row).collect());
    sim.event(&Event::Dirty);
    sim.event(&Event::Tick);
    (sim, feed)
}

fn flat(screen: &Screen) -> String {
    screen
        .text()
        .replace(['│', '┃', '║'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn header_row(sim: &mut Simulator<App>) -> String {
    sim.screen(LARGE.0, LARGE.1)
        .text()
        .lines()
        .next()
        .unwrap_or("")
        .to_owned()
}

/// Waits (in ticks) for the dialog's worker: the stand-in answers at once,
/// so one more event takes in what the worker left.
fn settle(sim: &mut Simulator<App>) {
    sim.event(&Event::Tick);
}

// ---- the path --------------------------------------------------------------------

#[test]
fn the_m5_path_findings_leads_jobs_and_the_scan_dialog() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);

    // The header holds the open findings count from the first tick.
    assert!(
        header_row(&mut sim).contains("3 findings"),
        "{}",
        header_row(&mut sim)
    );

    // Findings (5), Leads (6), Jobs (7): a snapshot of each at both sizes.
    for (key, view, name, needle) in [
        ('5', View::Findings, "findings", "xss.reflected"),
        ('6', View::Leads, "leads", "lead.idor"),
        ('7', View::Jobs, "jobs", "scan"),
    ] {
        sim.key(Key::char(key));
        sim.event(&Event::Tick);
        assert_eq!(sim.model().shell().view(), view);
        let small = sim.screen(SMALL.0, SMALL.1);
        let large = sim.screen(LARGE.0, LARGE.1);
        assert!(flat(&large).contains(needle), "{name}: {}", flat(&large));
        assert_snapshot(&format!("m5_path_{name}_80x24"), &small);
        assert_snapshot(&format!("m5_path_{name}_160x48"), &large);
    }

    // Back to Flows: `a` on the selected flow opens the scan dialog, which
    // reads a dry run and sends nothing else.
    sim.key(Key::char('1'));
    sim.key(Key::char('a'));
    settle(&mut sim);
    assert_eq!(sim.model().overlays().top(), Some("scan.dialog"));
    let dry = fake.calls("scan.start");
    assert_eq!(dry.len(), 1);
    assert_eq!(dry[0].args["dry_run"], json!(true));
    assert_eq!(dry[0].args["target"], json!("42"), "the selected flow");
    let small = sim.screen(SMALL.0, SMALL.1);
    let large = sim.screen(LARGE.0, LARGE.1);
    let words = flat(&large);
    for needle in [
        "Flow 42: GET shop.test/search",
        "Estimate (dry run, nothing sent): 9 endpoints, 44 points, 44 work items",
        "Requests: 120 if no probe reacts, at most 1500",
        "left in the pass: 5000",
        "17 points skipped for their method",
    ] {
        assert!(words.contains(needle), "{needle}: {words}");
    }
    super::support::assert_narrow_modal_gutters(&small, "Scan");
    assert_snapshot("m5_path_scan_dialog_80x24", &small);
    assert_snapshot("m5_path_scan_dialog_160x48", &large);
    assert_eq!(fake.starts().len(), 0, "nothing is sent before a yes");

    // Enter asks the engine without the person's yes; its question follows.
    sim.key(Key::new(KeyCode::Enter));
    settle(&mut sim);
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    let question = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        question.contains("sends active payloads to shop.test"),
        "{question}"
    );
    assert_snapshot("m5_path_scan_confirm_80x24", &sim.screen(SMALL.0, SMALL.1));
    let starts = fake.starts();
    assert_eq!(starts.len(), 1, "only the question so far");
    assert_eq!(starts[0].confirmation, Confirmation::None);

    // Yes: the same scan with the person's yes.
    sim.key(Key::char('y'));
    settle(&mut sim);
    let starts = fake.starts();
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[1].confirmation, Confirmation::Yes);
    assert_eq!(starts[1].args["target"], json!("42"));
    let status = sim.model().shell().status().unwrap_or("").to_owned();
    assert!(status.contains("started as job 12"), "{status}");
}

// ---- the header's count ----------------------------------------------------------

#[test]
fn a_finding_that_arrives_raises_the_header_count() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, feed) = app(&fake);
    assert!(header_row(&mut sim).contains("3 findings"));
    let reads = fake.calls("findings.list").len();
    // The engine finds something and says the project changed.
    fake.with(|e| {
        e.findings
            .push(finding(4, "high", "idor.read", "/api/orders/{id}"));
    });
    feed.commit((40..=43).map(flow_row).collect());
    sim.event(&Event::Dirty);
    sim.event(&Event::Tick);
    assert!(
        header_row(&mut sim).contains("4 findings"),
        "{}",
        header_row(&mut sim)
    );
    assert!(fake.calls("findings.list").len() > reads);
    // The read is the open findings, one row (only the total is used).
    let last = fake.calls("findings.list").pop().expect("a read");
    assert_eq!(last.args["state"], json!(["open"]));
    assert_eq!(last.args["limit"], json!(1));
}

#[test]
fn the_count_follows_a_dismissed_finding_down_and_a_failed_read_keeps_it() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    fake.with(|e| e.findings[0]["state"] = json!("dismissed"));
    sim.event(&Event::Tick);
    assert!(
        header_row(&mut sim).contains("2 findings"),
        "{}",
        header_row(&mut sim)
    );
    fake.with(|e| e.findings_down = true);
    sim.event(&Event::Tick);
    assert!(
        header_row(&mut sim).contains("2 findings"),
        "a failed read changes nothing: {}",
        header_row(&mut sim)
    );
}

#[test]
fn no_count_is_shown_until_the_engine_has_answered() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| e.findings_down = true);
    let (mut sim, _feed) = app(&fake);
    assert!(
        !header_row(&mut sim).contains("findings"),
        "{}",
        header_row(&mut sim)
    );
}

#[test]
fn no_findings_is_a_zero() {
    let fake = Fake::default();
    let (mut sim, _feed) = app(&fake);
    assert!(
        header_row(&mut sim).contains("0 findings"),
        "{}",
        header_row(&mut sim)
    );
}

// ---- the scan dialog -------------------------------------------------------------

#[test]
fn methods_all_reads_a_new_estimate_and_the_question_says_state_changes_repeat() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    sim.key(Key::char('a'));
    settle(&mut sim);
    sim.key(Key::char('p'));
    settle(&mut sim);
    sim.key(Key::char('m'));
    settle(&mut sim);
    let dry = fake.calls("scan.start");
    assert_eq!(
        dry.len(),
        3,
        "one estimate per choice: open, profile, methods"
    );
    assert_eq!(dry[2].args["methods"], json!("all"));
    assert_eq!(dry[2].args["profile"], json!("quick"));
    assert!(dry.iter().all(|c| c.args["dry_run"] == json!(true)));
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("12 endpoints, 61 points"), "{words}");
    assert!(
        words.contains("Of them 640 may go to state-changing endpoints"),
        "{words}"
    );
    assert!(words.contains("m methods: all"), "{words}");
    assert_snapshot(
        "m5_path_scan_dialog_all_80x24",
        &sim.screen(SMALL.0, SMALL.1),
    );
    // Enter asks; the question names the repeated state-changing requests.
    sim.key(Key::new(KeyCode::Enter));
    settle(&mut sim);
    let question = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        question.contains("Requests that change state (POST, PUT, DELETE, ...) are repeated"),
        "{question}"
    );
    let starts = fake.starts();
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0].args["methods"], json!("all"));
    assert_eq!(starts[0].confirmation, Confirmation::None);
    // No: nothing is started.
    sim.key(Key::new(KeyCode::Esc));
    settle(&mut sim);
    assert_eq!(fake.starts().len(), 1);
    assert_eq!(sim.model().overlays().top(), None);
}

/// bn-y6tby: a refusal's words wrap inside the scan dialog by columns: wide,
/// emoji and combining text keep the box closed, and control bytes in the
/// words are shown, never sent to the terminal.
#[test]
fn a_refusal_of_hard_text_wraps_inside_the_scan_dialog() {
    for text in super::support::HARD_TEXT {
        let fake = Fake::default();
        shop(&fake);
        fake.with(|e| {
            e.dry_run_refused = Some(CommandError::refused(
                "out-of-scope",
                // The escapes of control bytes are long: one copy of it.
                if text.contains('\u{1b}') {
                    format!("{text} is not in scope")
                } else {
                    format!("{text} {text} is not in scope")
                },
            ));
        });
        let (mut sim, _feed) = app(&fake);
        sim.key(Key::char('a'));
        settle(&mut sim);
        assert_eq!(sim.model().overlays().top(), Some("scan.dialog"));
        for (w, h) in [SMALL, LARGE] {
            let screen = sim.screen(w, h);
            super::support::assert_no_control(&screen, "the scan dialog");
            assert!(screen.contains("Estimate refused"), "{}", screen.text());
            super::support::assert_box_closed(&screen, "Scan", "the scan dialog");
            // The whole refusal shows: wrapped by columns, not cut short.
            let rows: String = (0..screen.height())
                .map(|y| screen.row(y))
                .filter(|r| r.contains("Estimate refused") || r.contains("out-of-scope"))
                .collect();
            assert!(
                rows.contains("(out-of-scope)"),
                "{text:?}\n{}",
                screen.text()
            );
            assert!(
                !rows.contains('…'),
                "{text:?} cut short:\n{}",
                screen.text()
            );
        }
    }
}

#[test]
fn esc_starts_nothing() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    sim.key(Key::char('a'));
    assert_eq!(sim.model().overlays().top(), Some("scan.dialog"));
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(sim.model().overlays().top(), None);
    assert_eq!(fake.starts().len(), 0, "Esc started nothing");
    assert_eq!(fake.calls("scan.start").len(), 1, "only the dry run");
}

#[test]
fn a_refused_estimate_says_why_and_cannot_be_started() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.dry_run_refused = Some(
            CommandError::usage("ceiling-reached", "the scan cannot finish inside the pass")
                .with_fix("teapot pass status"),
        );
    });
    let (mut sim, _feed) = app(&fake);
    sim.key(Key::char('a'));
    settle(&mut sim);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("Estimate refused"), "{words}");
    assert!(words.contains("ceiling-reached"), "{words}");
    assert!(words.contains("teapot pass status"), "{words}");
    sim.key(Key::new(KeyCode::Enter));
    assert_eq!(sim.model().overlays().top(), Some("scan.dialog"));
    assert_eq!(fake.starts().len(), 0);
}

#[test]
fn a_with_no_flow_selected_says_so() {
    let fake = Fake::default();
    let app = App::new(LogBuffer::default()).with_client(fake.handle());
    let mut sim = Simulator::new(app);
    sim.key(Key::char('a'));
    assert_eq!(sim.model().overlays().top(), None);
    assert_eq!(fake.calls("scan.start").len(), 0);
    assert_eq!(
        sim.model().shell().status(),
        Some("scan: select a flow first")
    );
}

// ---- the tab bar -----------------------------------------------------------------

#[test]
fn at_forty_columns_the_active_tab_is_always_on_screen() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    for (key, title) in [
        ('1', "Flows"),
        ('5', "Findings"),
        ('6', "Leads"),
        ('7', "Jobs"),
    ] {
        sim.key(Key::char(key));
        let screen = sim.screen(40, 24);
        let tabs = screen.text().lines().nth(1).unwrap_or_default().to_owned();
        assert!(tabs.contains(title), "{title} in {tabs:?}");
        assert!(tabs.chars().count() <= 40);
    }
}
