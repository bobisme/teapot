//! Simulator tests of the Jobs view. Owner: bn-20dy (M5, notes/m5-layout.md).
//!
//! A stand-in engine answers by command name and records every call. Its
//! replies are the real types of `teapot_api::commands` (`jobs`, `scan`,
//! `fuzz`, `crawl`, `flows_race`) serialised through serde, so a change of a
//! shape fails to compile here, not on a screen. `jobs list` is newest first
//! and honours `--state`, `--before` and `--limit`; `fuzz results` sorts,
//! filters and pages as the store does (and can generate 200,000 rows without
//! holding them); `jobs stop` ends a running job.
//!
//! Covered: the list with kind, state, budget, refused and blocked at both
//! sizes (snapshots); a running fuzz job's grid appending rows while shown;
//! sorting by length (the command sorts, the view asks) and the matched-only
//! filter; stop asking first and then showing `stopped`; the header count
//! opening the view; 10,000 and 200,000 rows virtualised and paged; the detail
//! of a scan, a crawl and a race; the calls per tick; a session that never
//! opens the view costing nothing; hostile text (escape sequences, bidi and
//! zero-width characters, megabyte strings); refusals with their fix; the
//! keys that reach the view.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use teapot_api::registry::ArgClass;
use teapot_test_support::pipe::{Chunk, ChunkReader, DRAIN_BOUND};

use serde_json::{Value, json};
use teapot_api::commands::crawl::{CrawlAuth, CrawlCut, CrawlReport, CrawlSettings, ReasonCount};
use teapot_api::commands::findings::RaceEvidenceGroup;
use teapot_api::commands::findings::SeverityCounts;
use teapot_api::commands::flows::FlowRow;
use teapot_api::commands::flows_race::{FlowRaced, RaceFinding, RaceGroup};
use teapot_api::commands::fuzz::{
    FuzzPosition, FuzzReport, FuzzResults, FuzzRow, FuzzSort, StatusCount,
};
use teapot_api::commands::jobs::{JobListed, JobShown, JobStopped, JobsStopped, StoredRace};
use teapot_api::commands::scan::{
    MethodSkips, ScanCheckError, ScanEndpoint, ScanFindings, ScanPlanned, ScanProbe, ScanProgress,
    ScanReport, ScanRepros, ScanSelection, ScanSettings,
};
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_api::registry::{CommandError, CommandLine, Confirmation, Envelope, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::actions::ACTIONS;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::grid::GridPos;
use teapot_tui::render_backend::{
    Event, Key, KeyCode, LogBuffer, Mouse, MouseKind, Screen, Simulator,
};
use teapot_tui::views::View;
use teapot_tui::views::jobs::{MAX_CELL_CHARS, PAGE, Pane, WINDOW};

use super::support::{Held, LARGE, SMALL, assert_snapshot, done, noise_count_reply};

/// The marker a fixture carries in fields the view must never draw.
const MARKER: &str = "marker-credential-5e1a";

// ---- a stand-in engine -----------------------------------------------------------

/// How a fuzz job's rows are made.
#[derive(Debug)]
enum Rows {
    /// Rows held, sorted and filtered as the store does.
    Held(Vec<FuzzRow>),
    /// `n` rows made on demand (order `seq` only): a big run held nowhere.
    Generated(u64),
}

#[derive(Debug, Default)]
struct Engine {
    calls: Vec<Call>,
    /// Every job; `jobs list` gives them newest (highest id) first.
    jobs: Vec<JobListed>,
    rows: BTreeMap<u64, Rows>,
    fuzz: BTreeMap<u64, FuzzReport>,
    scans: BTreeMap<u64, ScanReport>,
    crawls: BTreeMap<u64, CrawlReport>,
    races: BTreeMap<u64, FlowRaced>,
    /// What `jobs show` answers for a race job.
    stored_races: BTreeMap<u64, StoredRace>,
    active_jobs: u64,
    refuse: BTreeMap<String, CommandError>,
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

    /// Calls of the commands this view makes.
    fn jobs_calls(&self) -> usize {
        self.all_calls()
            .iter()
            .filter(|c| {
                matches!(
                    c.command.as_str(),
                    "jobs.list"
                        | "jobs.stop"
                        | "crawl.status"
                        | "scan.status"
                        | "fuzz.status"
                        | "fuzz.results"
                        | "jobs.show"
                )
            })
            .count()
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

/// A real command type as the registry would serialise it.
macro_rules! to_value {
    ($t:expr) => {
        serde_json::to_value($t).expect("serializes")
    };
}

/// A small count as a float (the fixtures stay far below `u32::MAX`).
fn num(n: u64) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

fn sort_key(row: &FuzzRow, by: &str) -> f64 {
    match by {
        "status" => row.status.map_or(f64::MAX, f64::from),
        "length" => row.length.map_or(f64::MAX, num),
        "time" => row.time_ms.unwrap_or(f64::MAX),
        "similarity" => row.similarity.unwrap_or(f64::MAX),
        _ => num(row.seq),
    }
}

impl Engine {
    fn job(&self, id: u64) -> Option<&JobListed> {
        self.jobs.iter().find(|j| j.id == id)
    }

    fn list(&self, args: &Value) -> Envelope {
        let running = args["state"] == json!("running");
        let limit = usize::try_from(args["limit"].as_u64().unwrap_or(50)).expect("limit");
        let before = args["before"].as_u64();
        let mut rows: Vec<&JobListed> = self
            .jobs
            .iter()
            .filter(|j| !running || j.state == "running")
            .filter(|j| before.is_none_or(|b| j.id < b))
            .collect();
        rows.sort_by_key(|a| std::cmp::Reverse(a.id));
        let page: Vec<&JobListed> = rows.into_iter().take(limit).collect();
        envelope(to_value!(&page))
    }

    fn results(&self, args: &Value) -> Result<Envelope, CommandError> {
        let job = args["job"].as_u64().expect("a job");
        let by = args["sort"].as_str().unwrap_or("seq").to_owned();
        let desc = args["desc"] == json!(true);
        let matched = args["matched"] == json!(true);
        let limit = usize::try_from(args["limit"].as_u64().unwrap_or(50)).expect("limit");
        let offset = usize::try_from(args["offset"].as_u64().unwrap_or(0)).expect("offset");
        let Some(rows) = self.rows.get(&job) else {
            return Err(CommandError::usage("no-such-job", "no such job"));
        };
        let (total, page) = match rows {
            Rows::Held(all) => {
                let mut rows: Vec<&FuzzRow> =
                    all.iter().filter(|r| !matched || r.matched).collect();
                rows.sort_by(|a, b| {
                    sort_key(a, &by)
                        .total_cmp(&sort_key(b, &by))
                        .then(a.seq.cmp(&b.seq))
                });
                if desc {
                    rows.reverse();
                }
                let total = rows.len();
                (
                    total,
                    rows.into_iter()
                        .skip(offset)
                        .take(limit)
                        .cloned()
                        .collect::<Vec<_>>(),
                )
            }
            Rows::Generated(n) => {
                let n = usize::try_from(*n).expect("n");
                let seqs: Vec<usize> = if desc {
                    (0..n).rev().skip(offset).take(limit).collect()
                } else {
                    (0..n).skip(offset).take(limit).collect()
                };
                (n, seqs.into_iter().map(|s| generated(s as u64)).collect())
            }
        };
        let state = self.job(job).map_or("running", |j| j.state.as_str());
        Ok(envelope(to_value!(&FuzzResults {
            job,
            state: state.to_owned(),
            sort: by,
            desc,
            matched_only: matched,
            total: total as u64,
            offset: offset as u64,
            more: offset + page.len() < total,
            rows: page,
            positions: positions(),
        })))
    }

    fn stop(&mut self, args: &Value) -> Result<Envelope, CommandError> {
        let id = args["id"].as_u64().expect("an id");
        let Some(job) = self.jobs.iter_mut().find(|j| j.id == id) else {
            return Err(CommandError::usage("no-such-job", "no such job"));
        };
        let stopped_now = job.state == "running";
        if stopped_now {
            "stopped".clone_into(&mut job.state);
            job.reason = Some("operator".to_owned());
        }
        let listed = JobStopped {
            id,
            kind: job.kind.clone(),
            state: job.state.clone(),
            reason: job.reason.clone(),
            stopped_now,
            ended: true,
            sent: job.sent,
        };
        Ok(envelope(to_value!(&JobsStopped {
            engine_running: true,
            wait_secs: 10,
            jobs: vec![listed],
        })))
    }

    fn answer(&mut self, call: &Call) -> Result<Envelope, CommandError> {
        if let Some(error) = self.refuse.get(&call.command) {
            return Err(error.clone());
        }
        let job = call.args["job"].as_u64().unwrap_or(0);
        let missing = || CommandError::usage("no-such-job", "no such job");
        match call.command.as_str() {
            "proxy.status" => Ok(envelope(json!({
                "running": true, "project": "/work/shop",
                "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
                "health": {"pending": {"active_jobs": self.active_jobs, "index_backlog": null,
                    "playpen_last_drops": null}}
            }))),
            "jobs.list" => Ok(self.list(&call.args)),
            "jobs.stop" => self.stop(&call.args),
            "jobs.show" => {
                let id = call.args["id"].as_u64().unwrap_or(0);
                let row = self.jobs.iter().find(|j| j.id == id).ok_or_else(missing)?;
                Ok(envelope(to_value!(&JobShown {
                    id,
                    kind: row.kind.clone(),
                    state: row.state.clone(),
                    race: self.stored_races.get(&id).cloned(),
                    discovery: None,
                })))
            }
            "fuzz.status" => self
                .fuzz
                .get(&job)
                .map(|r| envelope(to_value!(r)))
                .ok_or_else(missing),
            "fuzz.results" => self.results(&call.args),
            "scan.status" => self
                .scans
                .get(&job)
                .map(|r| envelope(to_value!(r)))
                .ok_or_else(missing),
            "crawl.status" => self
                .crawls
                .get(&job)
                .map(|r| envelope(to_value!(r)))
                .ok_or_else(missing),
            "flows.race" => self
                .races
                .values()
                .last()
                .map(|r| envelope(to_value!(r)))
                .ok_or_else(missing),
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

fn session() -> SessionUsed {
    SessionUsed {
        name: Some("alice".to_owned()),
        source: SessionSource::Default,
    }
}

fn positions() -> Vec<FuzzPosition> {
    vec![FuzzPosition {
        index: 0,
        at: "p1:query:id".to_owned(),
        location: Some("query".to_owned()),
    }]
}

#[allow(
    clippy::too_many_arguments,
    reason = "a test fixture: one argument per field that matters"
)]
fn job(
    id: u64,
    kind: &str,
    state: &str,
    sent: u64,
    max: Option<u64>,
    refused: u64,
    blocked: u64,
    reason: Option<&str>,
) -> JobListed {
    JobListed {
        id,
        kind: kind.to_owned(),
        state: state.to_owned(),
        started: "2026-11-22T10:00:00Z".to_owned(),
        ended: (state != "running").then(|| "2026-11-22T10:05:00Z".to_owned()),
        elapsed_secs: Some(65),
        sent,
        max_requests: max,
        max_time_secs: Some(600),
        refused,
        blocked,
        errors: 1,
        units: sent,
        waiting: u64::from(state == "running"),
        session: Some("alice".to_owned()),
        reason: reason.map(str::to_owned),
        live: state == "running",
    }
}

/// A generated row: every 7th answers 404, every 1,000th is matched.
fn generated(seq: u64) -> FuzzRow {
    FuzzRow {
        seq,
        payloads: vec![format!("p{seq}")],
        status: Some(if seq.is_multiple_of(7) { 404 } else { 200 }),
        length: Some(100 + seq * 37 % 900),
        time_ms: Some(3.0 + num(seq % 11)),
        similarity: Some(1.0 - num(seq % 10) / 10.0),
        diff: Some("same".to_owned()),
        matched: seq.is_multiple_of(1000),
        extracted: BTreeMap::new(),
        outcome: "sent".to_owned(),
        reason: None,
        flow: Some(40 + seq % 3),
    }
}

fn fuzz_rows(n: u64) -> Vec<FuzzRow> {
    (0..n).map(generated).collect()
}

fn fuzz_report(job: u64, state: &str, rows: u64, matched: u64) -> FuzzReport {
    FuzzReport {
        job: Some(job),
        state: state.to_owned(),
        reason: None,
        session: session(),
        flow: Some(40),
        method: "GET".to_owned(),
        path: "/api/items?id=1".to_owned(),
        mode: "sniper".to_owned(),
        source: "points".to_owned(),
        macro_name: None,
        step: None,
        macro_each: None,
        earlier_steps: 0,
        raw_payloads: false,
        positions: positions(),
        payloads: vec!["range:0-500".to_owned()],
        planned: 500,
        baseline_samples: 3,
        max_requests: 500,
        units: rows,
        units_left: None,
        within_ceiling: None,
        state_changing: 0,
        sent: rows,
        rows,
        matched,
        different: 2,
        refused: 0,
        backend_refused: Vec::new(),
        unknown: 0,
        skipped: 0,
        statuses: vec![
            StatusCount {
                status: 200,
                count: rows.saturating_sub(1),
            },
            StatusCount {
                status: 404,
                count: 1,
            },
        ],
        matching: Some("status:200".to_owned()),
        extract: Vec::new(),
        started: Some("2026-11-22T10:00:00Z".to_owned()),
        ended: None,
        results: CommandLine::with_ids("teapot fuzz results {}", &[&job]),
        notes: Vec::new(),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one ScanReport literal, every field spelled out"
)]
fn scan_report(job: u64) -> ScanReport {
    let check_error = |check: &str, reason: &str, runs| ScanCheckError {
        check: check.to_owned(),
        reason: reason.to_owned(),
        runs,
    };
    ScanReport {
        job: Some(job),
        state: "running".to_owned(),
        reason: None,
        stage: "checking".to_owned(),
        complete: false,
        incomplete: Some("running".to_owned()),
        session: session(),
        selection: ScanSelection::default(),
        settings: ScanSettings::default(),
        // bn-zjj3 added the reproduction summary to ScanReport.
        reproductions: ScanRepros::default(),
        plan: ScanPlanned {
            endpoints: 6,
            work: 40,
            ..ScanPlanned::default()
        },
        endpoints: vec![
            ScanEndpoint {
                method: "GET".to_owned(),
                origin: "https://shop.test:443".to_owned(),
                template: "/api/orders/{id}".to_owned(),
                flow: 41,
                points: 2,
                work: 8,
                ran: 8,
                state: "done".to_owned(),
            },
            ScanEndpoint {
                method: "GET".to_owned(),
                origin: "https://shop.test:443".to_owned(),
                template: "/search".to_owned(),
                flow: 42,
                points: 1,
                work: 4,
                ran: 1,
                state: "running".to_owned(),
            },
        ],
        endpoints_omitted: 0,
        progress: ScanProgress {
            endpoints_done: 2,
            endpoints_blocked: 1,
            endpoints_unreachable: 0,
            endpoints_refused: 0,
            endpoints_partly_refused: 0,
            endpoints_partly_blocked: 0,
            endpoints_unanswered: 0,
            work_ran: 17,
            work_skipped: vec![ReasonCount {
                reason: "silent".to_owned(),
                count: 5,
            }],
            check_errors: 6,
        },
        check_error_details: vec![
            check_error("lab.broken", "error", 2),
            check_error("lab.direct", "not-in-check", 1),
        ],
        check_errors_omitted: 3,
        probe: ScanProbe {
            points: 12,
            reacted: 3,
            silent: 8,
            blocked: 1,
            incomplete: 0,
            skipped_silent: 8,
            requests: 30,
            command: None,
            command_redacted: false,
            command_held: false,
        },
        sent: 143,
        errors: 0,
        blocked: 2,
        refused_by_reason: vec![ReasonCount {
            reason: "out-of-scope".to_owned(),
            count: 3,
        }],
        refused_total: 3,
        backend_refused: Vec::new(),
        refused_hosts: Vec::new(),
        not_tested: Vec::new(),
        refused_hosts_omitted: 0,
        blocked_hosts: vec!["cdn.shop.test".to_owned()],
        challenged_not_cleared: Vec::new(),
        identity_refused: Vec::new(),
        challenged_not_cleared_omitted: 0,
        unreachable: Vec::new(),
        unreachable_omitted: 0,
        unreachable_targets: Vec::new(),
        unreachable_overflow: false,
        waiting: None,
        units: 143,
        units_left: None,
        methods: MethodSkips {
            points: 4,
            command: Some(CommandLine::fixed("teapot scan start --methods all --yes")),
            ..MethodSkips::default()
        },
        findings: ScanFindings {
            reported: 3,
            new: 2,
            by_severity: SeverityCounts {
                critical: 0,
                high: 1,
                medium: 1,
                low: 1,
                info: 0,
            },
            ids: vec![7, 8, 9],
            doubtful: Vec::new(),
        },
        passive: None,
        started: Some("2026-11-22T10:00:00Z".to_owned()),
        ended: None,
        readback: None,
        oob: None,
        macro_run: None,
        baseline: None,
    }
}

fn crawl_report(job: u64) -> CrawlReport {
    CrawlReport {
        job: Some(job),
        state: "completed".to_owned(),
        reason: None,
        session: session(),
        seeds: vec!["https://shop.test/".to_owned()],
        settings: CrawlSettings {
            mode: "http".to_owned(),
            max_requests: 500,
            max_time_secs: 600,
            depth: 3,
            max_pages: 200,
            rate: None,
            forms: "get".to_owned(),
            robots: "list".to_owned(),
            include_destructive: false,
        },
        pages: 87,
        failed: 2,
        blocked: 0,
        frontier: 0,
        queued: 91,
        shapes: 23,
        state_changing: 0,
        refused_by_reason: vec![ReasonCount {
            reason: "out-of-scope".to_owned(),
            count: 14,
        }],
        refused_total: 14,
        backend_refused: Vec::new(),
        avoided: Vec::new(),
        avoided_count: 0,
        skipped: Vec::new(),
        cut: CrawlCut::default(),
        redirects: 5,
        login_redirects: Vec::new(),
        blocked_hosts: Vec::new(),
        units: 89,
        units_left: None,
        logged_out: None,
        logged_out_detection: None,
        withheld: None,
        auth: Some(CrawlAuth {
            using: "cookies-and-header".to_owned(),
            cookies: 2,
            headers: vec!["X-Api-Key".to_owned()],
            origins: vec!["https://shop.test".to_owned()],
            header_seeds: 1,
            how: "the header goes to https://shop.test only".to_owned(),
        }),
        started: Some("2026-11-22T09:00:00Z".to_owned()),
        ended: Some("2026-11-22T09:04:00Z".to_owned()),
        sitemap: Some(CommandLine::fixed("teapot sitemap show")),
        retries: None,
        browser: None,
        mode_guess: None,
        evidence_version: 2,
        legacy_evidence_withheld: 0,
        api: None,
    }
}

fn race_reply(job: u64) -> FlowRaced {
    FlowRaced {
        job: Some(job),
        state: "released".to_owned(),
        dry_run: false,
        protocol: "http1-last-byte".to_owned(),
        flow: Some(40),
        with: Vec::new(),
        macro_name: None,
        step: None,
        method: "POST".to_owned(),
        path: "/coupon/redeem".to_owned(),
        host: "https://shop.test:443".to_owned(),
        session: session(),
        requested: 20,
        state_changing: 20,
        earlier_steps: 0,
        units: 20,
        units_left: None,
        within_ceiling: None,
        released: 20,
        final_frames_in_one_write: 0,
        release_ambiguous: 0,
        release_bytes_written: None,
        release_bytes_attempted: 0,
        release_spread_ns: Some(1200),
        relayed_during: 0,
        once: true,
        success_class: "2xx".to_owned(),
        successes: 3,
        groups: vec![
            RaceGroup {
                state: "answered".to_owned(),
                status: Some(200),
                length: Some(31),
                success: true,
                count: 3,
                flows: vec![101, 102, 103],
            },
            RaceGroup {
                state: "answered".to_owned(),
                status: Some(409),
                length: Some(18),
                success: false,
                count: 17,
                flows: vec![104, 105],
            },
        ],
        finding: None,
        backend_refused: Vec::new(),
        summary: "20 requests, 17 x 409, 3 x 200: 3 successes".to_owned(),
    }
}

/// The shop's jobs, newest first: a running fuzz run (9, three rows, one
/// matched), a running scan (8), a crawl that completed (7), a race (6), an
/// authorization compare that was stopped (5) and a macro run that failed (4).
fn shop(fake: &Fake) {
    fake.with(|e| {
        e.jobs = vec![
            job(
                4,
                "macro-run",
                "failed",
                12,
                Some(50),
                0,
                0,
                Some("step-failed"),
            ),
            job(
                5,
                "authz-compare",
                "stopped",
                30,
                Some(100),
                1,
                0,
                Some("operator"),
            ),
            job(6, "race", "completed", 20, None, 0, 0, None),
            job(7, "crawl", "completed", 89, Some(500), 14, 0, None),
            job(8, "scan", "running", 143, Some(1000), 3, 2, None),
            job(9, "fuzz", "running", 40, Some(500), 0, 0, None),
        ];
        let mut rows = fuzz_rows(3);
        rows[0].matched = false;
        rows[1].matched = true;
        rows[1].payloads = vec!["admin".to_owned()];
        rows[2].status = Some(500);
        e.rows.insert(9, Rows::Held(rows));
        e.fuzz.insert(9, fuzz_report(9, "running", 3, 2));
        e.scans.insert(8, scan_report(8));
        e.crawls.insert(7, crawl_report(7));
    });
}

fn flow_row(id: u64) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "shop.test",
        "port": 443, "path": "/api/items", "status": 200, "size": "2b",
        "length": 2, "type": "json", "time": "8ms", "time_ms": 8,
    }))
    .expect("a flow row")
}

/// The app on `fake` with flows 39 to 42 in the flow list.
fn app(fake: &Fake) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(fake.handle());
    let mut sim = Simulator::new(app);
    feed.commit((39..=42).map(flow_row).collect());
    sim.event(&Event::Dirty);
    (sim, feed)
}

/// The app with the Jobs view shown and read, its period of reading zero so
/// every tick reads (the tests count what a tick asks).
fn opened(fake: &Fake) -> (Simulator<App>, Feed) {
    let (mut sim, feed) = app(fake);
    sim.key(Key::char('7'));
    sim.event(&Event::Tick);
    (sim, feed)
}

fn tick(sim: &mut Simulator<App>) {
    sim.model_mut().jobs_mut().set_refresh(Duration::ZERO);
    sim.event(&Event::Tick);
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

/// Selects job `id` in the list.
fn select(sim: &mut Simulator<App>, id: u64) {
    if sim.model().jobs().pane() == Pane::Detail {
        key(sim, KeyCode::Tab);
    }
    key(sim, KeyCode::Home);
    for _ in 0..40 {
        if sim.model().jobs().selected_id() == Some(id) {
            return;
        }
        key(sim, KeyCode::Down);
    }
    panic!(
        "job {id} is not in the list: {:?}",
        sim.model().jobs().ids()
    );
}

// ---- the list --------------------------------------------------------------------

#[test]
fn the_list_has_every_job_with_its_budget_refused_and_blocked_at_both_sizes() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    assert_eq!(sim.model().shell().view(), View::Jobs);
    // Newest first, as `jobs list` gave them.
    assert_eq!(sim.model().jobs().ids(), vec![9, 8, 7, 6, 5, 4]);
    let first = &fake.calls("jobs.list")[0];
    assert_eq!(first.args["limit"], json!(PAGE));
    assert!(first.args["state"].is_null(), "every state");
    let small = sim.screen(SMALL.0, SMALL.1);
    let large = sim.screen(LARGE.0, LARGE.1);
    let words = flat(&large);
    for needle in [
        "#9 fuzz running",
        "40/500",
        "#8 scan running",
        "143/1000",
        "ref 3 blk 2",
        "#7 crawl completed",
        "#5 authz-compare stopped",
        "operator",
        "#4 macro-run failed",
        "step-failed",
        "6 jobs",
        "2 running",
    ] {
        assert!(words.contains(needle), "{needle}: {words}");
    }
    // A budget bar for a job with a budget; none for the race (no budget).
    assert!(words.contains("[#"), "{words}");
    assert_snapshot("jobs_list_80x24", &small);
    assert_snapshot("jobs_list_160x48", &large);
}

#[test]
fn an_empty_project_a_refused_read_and_no_engine_say_so() {
    let fake = Fake::default();
    let (mut sim, _feed) = opened(&fake);
    let text = sim.screen(SMALL.0, SMALL.1).text();
    assert!(text.contains("No jobs"), "{text}");
    let fake = Fake::default();
    shop(&fake);
    fake.refuse(
        "jobs.list",
        CommandError::system("engine-busy", "the engine is busy").with_fix("teapot proxy status"),
    );
    let (mut sim, _feed) = opened(&fake);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(
        text.contains("could not be read: jobs list: the engine is busy (engine-busy)"),
        "{text}"
    );
    assert!(text.contains("fix: teapot proxy status"), "{text}");
    // With no engine.
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    sim.key(Key::char('7'));
    sim.event(&Event::Tick);
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(text.contains("no engine is connected"), "{text}");
}

#[test]
fn the_list_pages_with_before_and_holds_what_it_read() {
    let fake = Fake::default();
    fake.with(|e| {
        e.jobs = (1..=250)
            .map(|i| job(i, "crawl", "completed", i, Some(500), 0, 0, None))
            .collect();
    });
    let (mut sim, _feed) = opened(&fake);
    assert_eq!(sim.model().jobs().rows_held(), PAGE as usize);
    assert_eq!(sim.model().jobs().ids()[0], 250);
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(small.contains("100+ jobs"), "{}", small.text());
    assert!(sim.model().jobs().rows_built() <= usize::from(SMALL.1));
    for _ in 0..10 {
        sim.key(Key::char('G'));
        let _ = sim.screen(SMALL.0, SMALL.1);
        assert!(sim.model().jobs().rows_built() <= usize::from(SMALL.1));
        if sim.model().jobs().rows_held() == 250 {
            break;
        }
    }
    assert_eq!(sim.model().jobs().rows_held(), 250);
    let befores: Vec<u64> = fake
        .calls("jobs.list")
        .iter()
        .filter_map(|c| c.args["before"].as_u64())
        .collect();
    assert_eq!(befores, vec![151, 51]);
    sim.key(Key::char('g'));
    sim.key(Key::char('g'));
    assert_eq!(sim.model().jobs().selected_id(), Some(250));
}

#[test]
fn f_shows_only_the_running_jobs() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('f'));
    assert!(sim.model().jobs().running_only());
    assert_eq!(sim.model().jobs().ids(), vec![9, 8]);
    assert_eq!(
        fake.calls("jobs.list").last().expect("a call").args["state"],
        "running"
    );
    sim.key(Key::char('f'));
    assert_eq!(sim.model().jobs().ids().len(), 6);
}

// ---- the fuzz grid ---------------------------------------------------------------

#[test]
fn a_running_fuzz_jobs_grid_appends_rows_while_shown_and_follows_the_tail() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    assert_eq!(sim.model().jobs().selected_id(), Some(9));
    let small = sim.screen(SMALL.0, SMALL.1);
    assert_eq!(sim.model().jobs().fuzz_total(), 3);
    let words = flat(&small);
    assert!(words.contains("3 rows"), "{words}");
    assert!(words.contains("admin"), "{words}");
    assert_snapshot("jobs_fuzz_80x24", &small);
    // The person puts the selection on the last row.
    key(&mut sim, KeyCode::Tab);
    assert_eq!(sim.model().jobs().pane(), Pane::Detail);
    sim.key(Key::char('G'));
    assert_eq!(
        sim.model().jobs().fuzz_selected(),
        GridPos { row: 2, col: 0 }
    );
    // Five more rows land while the view is shown.
    fake.with(|e| {
        e.rows.insert(9, Rows::Held(fuzz_rows(8)));
        e.fuzz.insert(9, fuzz_report(9, "running", 8, 0));
    });
    tick(&mut sim);
    let large = sim.screen(LARGE.0, LARGE.1);
    assert_eq!(sim.model().jobs().fuzz_total(), 8);
    let words = flat(&large);
    assert!(words.contains("8 rows"), "{words}");
    assert!(words.contains("p7"), "the newest row is drawn: {words}");
    assert_eq!(
        sim.model().jobs().fuzz_selected().row,
        7,
        "the selection followed the tail"
    );
    assert_snapshot("jobs_fuzz_160x48", &large);
}

#[test]
fn matched_rows_are_highlighted_and_marked() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen
        .find("!admin")
        .expect("the matched row's payload is marked");
    let style = screen.style_at(x, y).expect("a style");
    let plain = screen.find("p0").expect("an unmatched payload");
    let plain_style = screen.style_at(plain.0, plain.1).expect("a style");
    assert_ne!(
        format!("{style:?}"),
        format!("{plain_style:?}"),
        "the matched row is drawn in another role"
    );
    // `m` asks for only the matched rows.
    sim.key(Key::char('m'));
    let call = fake.calls("fuzz.results").last().cloned().expect("a call");
    assert_eq!(call.args["matched"], json!(true));
    assert_eq!(sim.model().jobs().fuzz_total(), 1);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("1 rows the match rule held on"), "{words}");
    assert!(!words.contains("p0"), "{words}");
}

#[test]
fn the_grid_sorts_by_length_because_the_command_sorts_it() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let mut rows = fuzz_rows(6);
        // Lengths out of order: seq 0..5 -> 500, 100, 900, 300, 700, 200.
        for (r, len) in rows.iter_mut().zip([500, 100, 900, 300, 700, 200]) {
            r.length = Some(len);
        }
        e.rows.insert(9, Rows::Held(rows));
        e.fuzz.insert(9, fuzz_report(9, "running", 6, 0));
    });
    let (mut sim, _feed) = opened(&fake);
    let seq_order = fake.calls("fuzz.results")[0].args.clone();
    assert_eq!(seq_order["sort"], "seq");
    key(&mut sim, KeyCode::Tab);
    // The length column: payload, status, length.
    sim.key(Key::char('l'));
    sim.key(Key::char('l'));
    assert_eq!(sim.model().jobs().fuzz_selected().col, 2);
    sim.key(Key::char('s'));
    let call = fake.calls("fuzz.results").last().cloned().expect("a call");
    assert_eq!(call.args["sort"], "length");
    assert_eq!(call.args["desc"], json!(false));
    assert_eq!(sim.model().jobs().fuzz_order(), (FuzzSort::Length, false));
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    // Ascending: 100 before 200 before 300 ... before 900, in the order the
    // engine gave the page (the view held no copy to sort).
    // (the payloads p1 p5 p3 p0 p4 p2 have lengths 100 200 300 500 700 900).
    let header = text.find("length↑").expect("the sorted column's header");
    let grid = &text[header..];
    let at: Vec<usize> = ["p1", "p5", "p3", "p0", "p4", "p2"]
        .iter()
        .map(|n| grid.find(n).unwrap_or_else(|| panic!("{n} in {text}")))
        .collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "{text}");
    assert!(flat(&screen).contains("by length ascending"), "{text}");
    // Again on the same column: largest first.
    sim.key(Key::char('s'));
    let call = fake.calls("fuzz.results").last().cloned().expect("a call");
    assert_eq!(call.args["desc"], json!(true));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    let grid = &text[text.find("length↓").expect("the descending header")..];
    assert!(
        grid.find("p2").expect("p2") < grid.find("p1").expect("p1"),
        "{text}"
    );
    // A column that cannot be sorted by says so and asks nothing.
    let before = fake.calls("fuzz.results").len();
    sim.key(Key::char('l'));
    sim.key(Key::char('l'));
    sim.key(Key::char('l'));
    assert_eq!(sim.model().jobs().fuzz_selected().col, 5);
    sim.key(Key::char('s'));
    assert_eq!(fake.calls("fuzz.results").len(), before);
    assert!(
        status(&sim).contains("Sort by the payload column"),
        "{}",
        status(&sim)
    );
}

/// bn-qf6gq: as the lists (`one_read`): one read of the rows at a time, and
/// one more with the last order.
#[test]
fn the_order_of_the_fuzz_rows_is_asked_for_once_more_however_often_it_changes() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Tab);
    sim.key(Key::char('l'));
    let before = fake.calls("fuzz.results").len();
    let mut held = Held::new(&mut sim);
    for _ in 0..41 {
        held.key(Key::char('s'));
        assert_eq!(held.in_flight(), 1);
    }
    held.answer();
    assert_eq!(held.in_flight(), 1);
    held.answer();
    assert_eq!(held.in_flight(), 0);
    let calls = fake.calls("fuzz.results");
    assert_eq!(calls.len(), before + 2);
    let (sort, desc) = sim.model().jobs().fuzz_order();
    let last = &calls[calls.len() - 1].args;
    assert_eq!(last["sort"], serde_json::to_value(sort).expect("sort"));
    assert_eq!(last["desc"].as_bool().unwrap_or(false), desc);
    assert_eq!(sim.model().jobs().fuzz_total(), 3, "the rows are shown");
}

#[test]
fn the_selected_rows_flow_opens_in_flows() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    key(&mut sim, KeyCode::Tab);
    // Row 0 sent flow 40, which the flow list holds.
    sim.key(Key::char('o'));
    assert_eq!(sim.model().shell().view(), View::Flows);
    // A row with no flow says so.
    fake.with(|e| {
        let mut rows = fuzz_rows(3);
        rows[0].flow = None;
        rows[0].outcome = "refused".to_owned();
        e.rows.insert(9, Rows::Held(rows));
    });
    sim.key(Key::char('7'));
    tick(&mut sim);
    key(&mut sim, KeyCode::Tab);
    sim.key(Key::char('o'));
    assert!(status(&sim).contains("sent no request"), "{}", status(&sim));
    assert_eq!(sim.model().shell().view(), View::Jobs);
}

// ---- stop ------------------------------------------------------------------------

#[test]
fn stop_asks_first_and_then_shows_stopped() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    assert_eq!(sim.model().jobs().selected_id(), Some(9));
    sim.key(Key::char('x'));
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    let text = flat(&sim.screen(SMALL.0, SMALL.1));
    assert!(text.contains("Stop job #9 (fuzz, running"), "{text}");
    assert!(text.contains("40 of 500 requests sent"), "{text}");
    assert!(text.contains("nothing more is sent"), "{text}");
    assert!(text.contains("ends `stopped`"), "{text}");
    assert!(text.contains("Only this job stops"), "{text}");
    assert_eq!(fake.calls("jobs.stop").len(), 0, "asked, nothing sent yet");
    // No: nothing is sent.
    sim.key(Key::char('n'));
    assert_eq!(fake.calls("jobs.stop").len(), 0);
    assert_eq!(sim.model().jobs().state_of(9), Some("running"));
    // Escape is a no too.
    sim.key(Key::char('x'));
    key(&mut sim, KeyCode::Esc);
    assert_eq!(fake.calls("jobs.stop").len(), 0);
    // Yes: one `jobs stop` for that job, with the person's yes.
    sim.key(Key::char('x'));
    sim.key(Key::char('y'));
    let stops = fake.calls("jobs.stop");
    assert_eq!(stops.len(), 1);
    assert_eq!(stops[0].args["id"], json!(9));
    assert_eq!(stops[0].args["all"], json!(false));
    assert_eq!(stops[0].confirmation, Confirmation::Yes);
    // The list was read again: the job is `stopped`, with its reason.
    assert_eq!(sim.model().jobs().state_of(9), Some("stopped"));
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("#9 fuzz stopped"), "{words}");
    assert!(words.contains("operator"), "{words}");
    assert!(status(&sim).contains("job #9: stopped"), "{}", status(&sim));
    // An ended job has nothing to stop: no dialog.
    sim.key(Key::char('x'));
    assert_eq!(sim.model().overlays().top(), None);
    assert!(status(&sim).contains("nothing to stop"), "{}", status(&sim));
    assert_eq!(fake.calls("jobs.stop").len(), 1);
}

#[test]
fn a_refused_stop_says_why_with_the_fix() {
    let fake = Fake::default();
    shop(&fake);
    fake.refuse(
        "jobs.stop",
        CommandError::system("engine-busy", "the engine is busy").with_fix("teapot jobs list"),
    );
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('x'));
    sim.key(Key::char('y'));
    assert_eq!(sim.model().jobs().state_of(9), Some("running"));
    let text = status(&sim);
    assert!(
        text.contains("jobs stop: the engine is busy (engine-busy)"),
        "{text}"
    );
    assert!(text.contains("fix: teapot jobs list"), "{text}");
}

#[test]
fn nothing_but_the_stop_ever_sends_and_no_call_asks_for_values() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    for key_ in ['j', 'k', 'f', 'f', 's', 'm', 'm', 'o', 'G', 'g'] {
        sim.key(Key::char(key_));
    }
    key(&mut sim, KeyCode::Tab);
    key(&mut sim, KeyCode::Enter);
    tick(&mut sim);
    // Whatever else the app polls, nothing here started, stopped or sent.
    let forbidden = [
        "jobs.stop",
        "scan.start",
        "scan.stop",
        "fuzz.start",
        "fuzz.stop",
        "crawl.start",
        "crawl.stop",
        "flows.race",
        "flows.replay",
        "flows.minimise",
        "requests.send",
    ];
    for call in fake.all_calls() {
        assert!(
            !forbidden.contains(&call.command.as_str()),
            "{}",
            call.command
        );
        assert_eq!(call.confirmation, Confirmation::None, "{}", call.command);
        let text = call.args.to_string();
        assert!(
            !text.contains("values") && !text.contains("unmask"),
            "{}: {text}",
            call.command
        );
    }
}

// ---- the header ------------------------------------------------------------------

#[test]
fn the_header_count_opens_the_view_and_b_and_7_do_too() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| e.active_jobs = 2);
    let (mut sim, _feed) = app(&fake);
    sim.event(&Event::Tick);
    let screen = sim.screen(SMALL.0, SMALL.1);
    let (x, y) = screen.find("jobs: 2").expect("the header's count");
    assert_eq!(sim.model().shell().view(), View::Flows);
    sim.click(x, y);
    assert_eq!(sim.model().shell().view(), View::Jobs);
    assert_eq!(sim.model().overlays().top(), None, "not the result overlay");
    assert_eq!(sim.model().jobs().rows_held(), 6);
    // The header keeps its own count while the view is open.
    assert!(sim.screen(SMALL.0, SMALL.1).row(0).contains("jobs: 2"));
    sim.key(Key::char('1'));
    sim.key(Key::char('B'));
    assert_eq!(sim.model().shell().view(), View::Jobs);
    sim.key(Key::char('1'));
    sim.key(Key::char('7'));
    assert_eq!(sim.model().shell().view(), View::Jobs);
}

#[test]
fn the_view_keys_reach_every_view_and_back() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    for (digit, view) in [
        ('1', View::Flows),
        ('2', View::Scripts),
        ('3', View::Sitemap),
        ('4', View::Sessions),
        ('5', View::Findings),
        ('6', View::Leads),
    ] {
        sim.key(Key::char('7'));
        assert_eq!(sim.model().shell().view(), View::Jobs);
        sim.key(Key::char(digit));
        assert_eq!(sim.model().shell().view(), view, "{digit}");
    }
    // From each of them, 7 shows the Jobs view.
    for digit in ['1', '2', '3', '4', '5', '6'] {
        sim.key(Key::char(digit));
        sim.key(Key::char('7'));
        assert_eq!(sim.model().shell().view(), View::Jobs, "from {digit}");
    }
    // Key 7 has one owner, apart from the views' own "go to" actions.
    let owners: Vec<&str> = ACTIONS
        .iter()
        .filter(|a| a.keys.iter().any(|(_, chord)| *chord == "7"))
        .map(|a| a.id)
        .filter(|id| !id.ends_with(".to-jobs"))
        .collect();
    assert_eq!(owners, ["jobs-view.show"]);
    let global = ACTIONS
        .iter()
        .flat_map(|a| a.keys.iter())
        .any(|(c, chord)| c.is_empty() && *chord == "7");
    assert!(!global, "7 is not a global key");
    // Every view-switch action of the view is named `jobs-view.to-...`.
    let switches: Vec<&str> = ACTIONS
        .iter()
        .filter(|a| a.id.starts_with("jobs-view.to-"))
        .map(|a| a.id)
        .collect();
    assert_eq!(switches.len(), 6, "{switches:?}");
    // The tab bar lists the seventh tab.
    let bar = sim.screen(LARGE.0, LARGE.1).row(1);
    assert!(bar.contains("Jobs"), "{bar}");
}

// ---- the other kinds --------------------------------------------------------------

#[test]
fn a_scan_shows_its_endpoints_and_findings_so_far() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('j'));
    assert_eq!(sim.model().jobs().selected_id(), Some(8));
    let small = sim.screen(SMALL.0, SMALL.1);
    let call = fake.calls("scan.status").last().cloned().expect("a call");
    assert_eq!(call.args["job"], json!(8));
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    for needle in [
        "stage checking",
        "endpoints 2/6 done",
        "1 blocked",
        "work run 17/40",
        "check errors 6",
        "lab.broken · error · 2 runs",
        "lab.direct · not-in-check · 1 run",
        "3 failed runs omitted",
        "teapot scripts check <file>",
        "work not run: silent 5",
        "findings so far: 3 reported (2 new)",
        "critical 0 · high 1 · medium 1 · low 1",
        "4 points skipped for their method",
        "to include them: teapot scan start --methods all --yes",
        "stopped on blocked hosts: cdn.shop.test",
        "done GET https://shop.test:443/api/orders/{id}",
        "running GET https://shop.test:443/search 1/4 work",
        "refused 3: out-of-scope 3",
        "sent 143/1000 · refused 3 · blocked 2 · errors 1",
    ] {
        assert!(words.contains(needle), "{needle}: {words}");
    }
    assert_snapshot("jobs_scan_80x24", &small);
    assert_snapshot("jobs_scan_160x48", &sim.screen(LARGE.0, LARGE.1));
}

/// bn-3o32: a rerun command that recording changed (a target with user
/// information and a secret query value) is never a command field: the job
/// view shows the note, not a line to run.
#[test]
fn a_scan_rerun_that_recording_changed_is_no_command_on_the_screen() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let scan = e.scans.get_mut(&8).expect("scan 8");
        let rerun = || {
            CommandLine::with_classed(
                "teapot scan start {} --methods all --yes",
                &[(
                    ArgClass::Url,
                    &"http://bob:K9userpw@shop.test/a?token=zq8Lw2vT0pOpaqueMarker",
                )],
            )
        };
        assert!(rerun().is_redacted());
        scan.methods.command = Some(rerun());
        scan.methods.command_redacted = true;
        scan.probe.command = Some(rerun());
        scan.probe.command_redacted = true;
    });
    let (mut sim, _feed) = opened(&fake);
    select(&mut sim, 8);
    for (w, h) in [SMALL, LARGE] {
        let words = flat(&sim.screen(w, h));
        assert!(!words.contains("teapot scan start"), "{words}");
        assert!(!words.contains("K9userpw") && !words.contains("zq8Lw2vT0pOpaqueMarker"));
    }
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("skipped for their method"), "{words}");
    assert!(words.contains("no command is shown"), "{words}");
}

/// bn-1fva: a rerun command stored as null only because it repeats text the
/// record keeps as a size says it is not stored, never that it holds a
/// credential.
#[test]
fn a_scan_rerun_held_for_typed_text_says_it_is_not_stored() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let scan = e.scans.get_mut(&8).expect("scan 8");
        scan.methods.command = None;
        scan.methods.command_redacted = false;
        scan.methods.command_held = true;
    });
    let (mut sim, _feed) = opened(&fake);
    select(&mut sim, 8);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("skipped for their method"), "{words}");
    assert!(
        words.contains("its line repeats what was typed, which is not stored"),
        "{words}"
    );
    assert!(!words.contains("redacted"), "{words}");
}

#[test]
fn a_crawl_shows_its_pages_and_refusals() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    select(&mut sim, 7);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    for needle in [
        "pages 87 · failed 2",
        "frontier 0 · queued 91 · shapes 23",
        "refused 14: out-of-scope 14",
        "what it found: teapot sitemap show",
        "authenticates by cookies-and-header · 2 cookies · header names X-Api-Key",
        "seeds https://shop.test/",
    ] {
        assert!(words.contains(needle), "{needle}: {words}");
    }
    assert_eq!(
        fake.calls("crawl.status").last().expect("a call").args["job"],
        json!(7)
    );
}

#[test]
fn a_race_shows_the_grouped_table_of_the_reply_this_session_ran() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.races.insert(6, race_reply(6));
    });
    let (mut sim, feed) = app(&fake);
    feed.commit(vec![flow_row(104)]);
    sim.event(&Event::Dirty);
    // Another race (job 6), run from the `:` line of this session.
    sim.key(Key::char(':'));
    sim.type_text("flows race 40 --once --yes");
    key(&mut sim, KeyCode::Enter);
    key(&mut sim, KeyCode::Esc);
    sim.event(&Event::Tick);
    assert_eq!(sim.model().jobs().races_held(), 1);
    sim.key(Key::char('7'));
    sim.event(&Event::Tick);
    select(&mut sim, 6);
    let small = sim.screen(SMALL.0, SMALL.1);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    for needle in [
        "POST /coupon/redeem on https://shop.test:443 · 20 requests",
        "3 counted as success (2xx) · --once: more than one is a finding",
        "HTTP/1 last bytes released 20",
        "5 result rows",
        "3 answered 200 31 yes 101",
        "17 answered 409 18 no 104",
    ] {
        assert!(words.contains(needle), "{needle}: {words}");
    }
    assert_snapshot("jobs_race_160x48", &sim.screen(LARGE.0, LARGE.1));
    key(&mut sim, KeyCode::Tab);
    sim.key(Key::char('l'));
    sim.key(Key::char('j'));
    assert_eq!(
        sim.model().jobs().race_selected(),
        GridPos { row: 1, col: 1 }
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("104").expect("second group flow");
    sim.click(x, y);
    assert_eq!(
        sim.model().jobs().race_selected(),
        GridPos { row: 3, col: 5 }
    );
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().shell().view(), View::Flows);
    sim.key(Key::char('7'));
    // A race this session did not run, with no stored result, says so.
    fake.with(|e| {
        e.jobs
            .push(job(10, "race", "completed", 20, None, 0, 0, None));
    });
    tick(&mut sim);
    select(&mut sim, 10);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        words.contains("No result is stored for this job"),
        "{words}"
    );
    assert_snapshot("jobs_race_80x24", &small);
}

fn stored_group(status: u16, length: Option<u64>, success: bool, count: u64) -> RaceEvidenceGroup {
    RaceEvidenceGroup {
        state: "answered".to_owned(),
        status: Some(status),
        length,
        success,
        count,
    }
}

#[test]
fn a_stored_race_job_without_a_finding_shows_its_groups_and_timing() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.jobs
            .push(job(10, "race", "completed", 20, None, 0, 0, None));
        e.stored_races.insert(
            10,
            StoredRace {
                requested: Some(20),
                released: Some(20),
                successes: Some(11),
                release_spread_ns: Some(1500),
                groups: Some(vec![
                    stored_group(200, Some(31), true, 11),
                    stored_group(200, Some(40), false, 9),
                ]),
                finding: None,
            },
        );
    });
    let (mut sim, _feed) = opened(&fake);
    select(&mut sim, 10);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    for needle in [
        "requested 20 · released 20 · successes 11",
        "release span 1500 ns",
        "outcome: 11 x answered, HTTP 200, 31 bytes, counted as success",
        "outcome: 9 x answered, HTTP 200, 40 bytes",
    ] {
        assert!(words.contains(needle), "{needle}: {words}");
    }
    assert!(!words.contains("finding #"), "{words}");
    // One read for the selected job; nothing was sent.
    assert_eq!(
        fake.calls("jobs.show").last().expect("a call").args["id"],
        json!(10)
    );
}

#[test]
fn an_older_stored_race_record_shows_missing_data_as_not_recorded() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.jobs
            .push(job(10, "race", "completed", 20, None, 0, 0, None));
        e.stored_races.insert(
            10,
            StoredRace {
                requested: None,
                released: Some(20),
                successes: None,
                release_spread_ns: None,
                groups: None,
                finding: None,
            },
        );
    });
    let (mut sim, _feed) = opened(&fake);
    select(&mut sim, 10);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    for needle in [
        "requested not recorded · released 20 · successes not recorded",
        "release span not recorded",
        "outcome groups: not recorded by this older record",
    ] {
        assert!(words.contains(needle), "{needle}: {words}");
    }
    assert!(!words.contains("successes 0"), "{words}");
}

#[test]
fn race_http2_and_empty_results_are_reported() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let mut race = race_reply(6);
        race.protocol = "http2-single-packet".to_owned();
        race.final_frames_in_one_write = 18;
        race.release_ambiguous = 2;
        race.release_bytes_written = None;
        race.release_bytes_attempted = 180;
        race.groups.clear();
        e.races.insert(6, race);
    });
    let (mut sim, _feed) = app(&fake);
    sim.key(Key::char(':'));
    sim.type_text("flows race 40 --http2 --yes");
    key(&mut sim, KeyCode::Enter);
    key(&mut sim, KeyCode::Esc);
    sim.event(&Event::Tick);
    sim.key(Key::char('7'));
    sim.event(&Event::Tick);
    select(&mut sim, 6);
    let screen = sim.screen(LARGE.0, LARGE.1);
    let words = flat(&screen);
    assert!(
        words.contains("HTTP/2 terminal frames in one write 18"),
        "{words}"
    );
    assert!(words.contains("ambiguous 2"), "{words}");
    assert!(words.contains("No grouped answers"), "{words}");
    assert!(!words.contains("last bytes"), "{words}");
    assert_snapshot("jobs_race_http2_empty_160x48", &screen);
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(flat(&small).contains("HTTP/2 terminal frames in one write 18"));
    assert_snapshot("jobs_race_http2_empty_80x24", &small);
}

#[test]
fn narrow_race_summary_scrolls_to_release_success_and_finding_without_losing_grid() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let mut race = race_reply(6);
        race.protocol = "http2-single-packet".to_owned();
        race.path = format!("/{}", "long-path-segment/".repeat(5));
        race.host = format!("https://{}.test:443", "long-host".repeat(5));
        race.final_frames_in_one_write = 18;
        race.release_ambiguous = 2;
        race.release_bytes_attempted = 180;
        race.finding = Some(RaceFinding {
            id: 73,
            new: true,
            check: "race.condition".to_owned(),
        });
        e.races.insert(6, race);
    });
    let (mut sim, _feed) = app(&fake);
    sim.key(Key::char(':'));
    sim.type_text("flows race 40 --http2 --once --yes");
    key(&mut sim, KeyCode::Enter);
    key(&mut sim, KeyCode::Esc);
    sim.event(&Event::Tick);
    sim.key(Key::char('7'));
    sim.event(&Event::Tick);
    select(&mut sim, 6);
    key(&mut sim, KeyCode::Tab);
    sim.key(Key::char('j'));
    let mut seen = String::new();
    for _ in 0..20 {
        let screen = sim.screen(SMALL.0, SMALL.1);
        let text = flat(&screen);
        assert!(
            text.contains("5 result rows"),
            "grid remains visible: {text}"
        );
        seen.push_str(&text);
        sim.key(Key::char(']'));
    }
    for fact in [
        "HTTP/2 terminal frames in one write 18",
        "ambiguous 2",
        "3 counted as success",
        "--once: more than one is a finding",
        "finding #73",
        "teapot findings show 73",
    ] {
        assert!(seen.contains(fact), "missing {fact}: {seen}");
    }
    assert_eq!(sim.model().jobs().race_selected().row, 1);
    let screen = sim.screen(SMALL.0, SMALL.1);
    let (x, y) = screen.find("Summary").expect("summary control");
    sim.event(&Event::Mouse(Mouse::new(MouseKind::ScrollUp, x, y)));
    let previous = flat(&sim.screen(SMALL.0, SMALL.1));
    sim.key(Key::char('['));
    assert_ne!(flat(&sim.screen(SMALL.0, SMALL.1)), previous);
}

#[test]
fn refreshed_job_list_resets_race_selection_before_opening_the_new_flow() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.races.insert(6, race_reply(6));
    });
    let (mut sim, feed) = app(&fake);
    feed.commit(vec![flow_row(40)]);
    sim.event(&Event::Dirty);
    sim.key(Key::char(':'));
    sim.type_text("flows race 40 --yes");
    key(&mut sim, KeyCode::Enter);
    key(&mut sim, KeyCode::Esc);
    sim.event(&Event::Tick);
    fake.with(|e| {
        e.races.clear();
        let mut shorter = race_reply(5);
        shorter.groups.truncate(1);
        shorter.groups[0].flows = vec![40];
        e.races.insert(5, shorter);
        e.jobs
            .iter_mut()
            .find(|job| job.id == 5)
            .expect("job 5")
            .kind = "race".to_owned();
    });
    sim.key(Key::char(':'));
    sim.type_text("flows race 40 --yes");
    key(&mut sim, KeyCode::Enter);
    key(&mut sim, KeyCode::Esc);
    sim.event(&Event::Tick);
    assert_eq!(sim.model().jobs().races_held(), 2);
    sim.key(Key::char('7'));
    sim.event(&Event::Tick);
    select(&mut sim, 6);
    key(&mut sim, KeyCode::Tab);
    sim.key(Key::char('G'));
    sim.key(Key::char('l'));
    assert_eq!(
        sim.model().jobs().race_selected(),
        GridPos { row: 4, col: 1 }
    );
    fake.with(|e| e.jobs.retain(|job| job.id != 6));
    tick(&mut sim);
    assert_eq!(sim.model().jobs().selected_id(), Some(5));
    assert_eq!(sim.model().jobs().race_selected(), GridPos::default());
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(flat(&screen).contains("40"));
    key(&mut sim, KeyCode::Enter);
    assert_eq!(sim.model().shell().view(), View::Flows);
    assert_eq!(sim.model().selected_flow(), Some(40));
}

#[test]
fn race_result_grid_bounds_large_results_and_handles_a_missing_flow() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let mut race = race_reply(6);
        race.groups = vec![
            RaceGroup {
                state: "failed".to_owned(),
                status: None,
                length: None,
                success: false,
                count: 1,
                flows: vec![],
            },
            RaceGroup {
                state: "answered".to_owned(),
                status: Some(200),
                length: Some(5),
                success: true,
                count: 150,
                flows: (1000..1150).collect(),
            },
        ];
        e.races.insert(6, race);
    });
    let (mut sim, _feed) = app(&fake);
    sim.key(Key::char(':'));
    sim.type_text("flows race 40 --yes");
    key(&mut sim, KeyCode::Enter);
    key(&mut sim, KeyCode::Esc);
    sim.event(&Event::Tick);
    sim.key(Key::char('7'));
    sim.event(&Event::Tick);
    select(&mut sim, 6);
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(flat(&screen).contains("first 100 result rows"));
    key(&mut sim, KeyCode::Tab);
    key(&mut sim, KeyCode::Enter);
    assert!(status(&sim).contains("no flow"));
    sim.key(Key::char('G'));
    assert_eq!(sim.model().jobs().race_selected().row, 99);
    assert_snapshot("jobs_race_large_80x24", &sim.screen(SMALL.0, SMALL.1));
}

// Exercise the actual Jobs view through the native terminal input and hit map.
struct RacePty(App);

impl teapot_tui::render_backend::Model for RacePty {
    type Msg = teapot_tui::app::Msg;

    fn init(&mut self) -> teapot_tui::render_backend::Cmd<Self::Msg> {
        teapot_tui::render_backend::Model::init(&mut self.0)
    }

    fn update(&mut self, msg: Self::Msg) -> teapot_tui::render_backend::Cmd<Self::Msg> {
        teapot_tui::render_backend::Model::update(&mut self.0, msg)
    }

    fn view(&self, surface: &mut teapot_tui::render_backend::Surface<'_, '_>) {
        teapot_tui::render_backend::Model::view(&self.0, surface);
        let pos = self.0.jobs().race_selected();
        surface.print(
            0,
            u16::try_from(pos.row).unwrap_or(0),
            &format!("race-pty-{}-{}", pos.row, pos.col),
            teapot_tui::render_backend::Style::default(),
        );
    }
}

#[test]
fn race_pty_child() {
    if std::env::var_os("TEAPOT_RACE_PTY").is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    teapot_test_support::exit_with_parent();
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        e.races.insert(6, race_reply(6));
    });
    let (mut sim, _feed) = app(&fake);
    sim.key(Key::char(':'));
    sim.type_text("flows race 40 --yes");
    key(&mut sim, KeyCode::Enter);
    key(&mut sim, KeyCode::Esc);
    sim.event(&Event::Tick);
    sim.key(Key::char('7'));
    sim.event(&Event::Tick);
    select(&mut sim, 6);
    let app = std::mem::replace(sim.model_mut(), App::new(LogBuffer::default()));
    teapot_tui::render_backend::run(RacePty(app)).expect("run race view on pty");
}

#[test]
fn race_grid_accepts_keyboard_and_mouse_on_a_pty() {
    use std::io::Write;
    use std::process::Stdio;
    use std::time::Instant;
    for (width, height, click) in [(80, 24, "64;18"), (160, 48, "151;17")] {
        let exe = std::env::current_exe().expect("test executable");
        let inner = format!(
            "stty cols {width} rows {height}; {} --exact jobs_view::race_pty_child --nocapture --test-threads=1",
            exe.display()
        );
        let mut child = teapot_test_support::command("script", "jobs_view::race_pty_child")
            .args(["-qec", &inner, "/dev/null"])
            .env("TEAPOT_RACE_PTY", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("script");
        let mut input = child.stdin.take().expect("stdin");
        let output = ChunkReader::spawn(child.stdout.take().expect("stdout"));
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut seen = String::new();
        let mut stage = 0;
        // `Eof` (the child is gone), `TimedOut` and `Overflow` all end the loop.
        while let Chunk::Data(bytes) = output.recv_until(deadline) {
            seen.push_str(&String::from_utf8_lossy(&bytes));
            if stage == 0 && seen.contains("race-pty-0-0") {
                input.write_all(b"\tjl").expect("keyboard");
                input.flush().expect("flush");
                stage = 1;
            } else if stage == 1 && seen.contains("race-pty-1-1") {
                write!(input, "\x1b[<0;{click}M\x1b[<0;{click}m").expect("mouse");
                input.flush().expect("flush");
                stage = 2;
            } else if stage == 2 && seen.contains("race-pty-3-5") {
                stage = 3;
                break;
            }
        }
        drop(input);
        let _ = child.kill();
        let _ = child.wait();
        let _ = output.drain(DRAIN_BOUND);
        assert_eq!(stage, 3, "{width} columns: {seen:?}");
    }
}

#[test]
fn a_kind_with_no_status_command_shows_its_numbers_and_asks_nothing() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    select(&mut sim, 5);
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(
        words.contains("#5 authz-compare · stopped · operator"),
        "{words}"
    );
    assert!(
        words.contains("sent 30/100 · refused 1 · blocked 0"),
        "{words}"
    );
    assert!(
        words.contains("No status command reads this kind of job"),
        "{words}"
    );
    // Staying there asks no status command, tick after tick.
    let statuses = |fake: &Fake| {
        fake.all_calls()
            .iter()
            .filter(|c| c.command.ends_with(".status") && c.command != "proxy.status")
            .count()
    };
    let before = statuses(&fake);
    tick(&mut sim);
    tick(&mut sim);
    assert_eq!(statuses(&fake), before);
}

// ---- virtualisation ---------------------------------------------------------------

#[test]
fn ten_thousand_fuzz_rows_render_without_materialising() {
    let fake = Fake::default();
    fake.with(|e| {
        e.jobs = vec![job(
            1,
            "fuzz",
            "completed",
            10_000,
            Some(20_000),
            0,
            0,
            None,
        )];
        e.rows.insert(1, Rows::Generated(10_000));
        e.fuzz.insert(1, fuzz_report(1, "completed", 10_000, 10));
    });
    let (mut sim, _feed) = opened(&fake);
    for (w, h) in [SMALL, LARGE] {
        let _ = sim.screen(w, h);
        // Only a screenful of rows was built, and only one window held.
        assert!(
            sim.model().jobs().grid_rows_built() <= usize::from(h),
            "{w}x{h}"
        );
        assert!(sim.model().jobs().grid_rows_built() > 0, "{w}x{h}");
    }
    assert_eq!(sim.model().jobs().fuzz_total(), 10_000);
    assert!(sim.model().jobs().fuzz_held() <= WINDOW);
    assert_eq!(fake.calls("fuzz.results").len(), 1);
    assert_eq!(fake.calls("fuzz.results")[0].args["limit"], json!(WINDOW));
    // A jump to the last row asks for the window there, not the rows between.
    key(&mut sim, KeyCode::Tab);
    sim.key(Key::char('G'));
    let _ = sim.screen(SMALL.0, SMALL.1);
    assert_eq!(sim.model().jobs().fuzz_selected().row, 9_999);
    assert!(sim.model().jobs().fuzz_held() <= WINDOW);
    assert!(sim.model().jobs().grid_rows_built() <= usize::from(SMALL.1));
    let last = fake.calls("fuzz.results").last().cloned().expect("a call");
    assert!(last.args["offset"].as_u64().expect("offset") >= 9_800);
    assert!(flat(&sim.screen(SMALL.0, SMALL.1)).contains("p9999"));
    // Paging through the middle holds one window at a time.
    sim.key(Key::char('g'));
    sim.key(Key::char('g'));
    for _ in 0..200 {
        key(&mut sim, KeyCode::PageDown);
        let _ = sim.screen(SMALL.0, SMALL.1);
        assert!(sim.model().jobs().fuzz_held() <= WINDOW);
        assert!(sim.model().jobs().grid_rows_built() <= usize::from(SMALL.1));
    }
    let row = sim.model().jobs().fuzz_selected().row;
    assert!(row > 1_000, "{row}");
    assert!(flat(&sim.screen(SMALL.0, SMALL.1)).contains(&format!("p{row}")));
    // Every call asked for one window, never for the whole run.
    for call in fake.calls("fuzz.results") {
        assert_eq!(call.args["limit"], json!(WINDOW));
    }
    // The 40 windows of the page-through are far fewer than the rows.
    assert!(fake.calls("fuzz.results").len() < 200);
}

#[test]
fn two_hundred_thousand_fuzz_rows_are_paged_by_the_command() {
    let fake = Fake::default();
    fake.with(|e| {
        e.jobs = vec![job(
            1,
            "fuzz",
            "running",
            200_000,
            Some(300_000),
            0,
            0,
            None,
        )];
        e.rows.insert(1, Rows::Generated(200_000));
        e.fuzz.insert(1, fuzz_report(1, "running", 200_000, 200));
    });
    let (mut sim, _feed) = opened(&fake);
    let _ = sim.screen(LARGE.0, LARGE.1);
    assert_eq!(sim.model().jobs().fuzz_total(), 200_000);
    assert!(sim.model().jobs().fuzz_held() <= WINDOW);
    assert!(sim.model().jobs().grid_rows_built() <= usize::from(LARGE.1));
    key(&mut sim, KeyCode::Tab);
    sim.key(Key::char('G'));
    let words = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("p199999"), "{words}");
    assert!(sim.model().jobs().fuzz_held() <= WINDOW);
    // A running job refreshes only its window.
    let before = fake.calls("fuzz.results").len();
    tick(&mut sim);
    assert_eq!(fake.calls("fuzz.results").len(), before + 1);
    // The view sorts nothing itself: a sort is a new ask for the same window.
    sim.key(Key::char('l'));
    sim.key(Key::char('l'));
    sim.key(Key::char('s'));
    assert_eq!(
        fake.calls("fuzz.results").last().expect("a call").args["sort"],
        "length"
    );
    assert!(sim.model().jobs().fuzz_held() <= WINDOW);
}

// ---- calls ------------------------------------------------------------------------

#[test]
fn a_tick_asks_at_most_the_list_the_status_and_one_window() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    // A running fuzz job selected: three calls per tick.
    let count = |sim: &mut Simulator<App>, fake: &Fake| {
        let before = fake.jobs_calls();
        tick(sim);
        fake.jobs_calls() - before
    };
    assert_eq!(
        count(&mut sim, &fake),
        3,
        "jobs list, fuzz status, one window"
    );
    assert_eq!(count(&mut sim, &fake), 3);
    // A running scan: the list and its status.
    sim.key(Key::char('j'));
    assert_eq!(sim.model().jobs().selected_id(), Some(8));
    assert_eq!(count(&mut sim, &fake), 2, "jobs list, scan status");
    // A crawl that has ended: read once, then the list alone.
    select(&mut sim, 7);
    assert_eq!(count(&mut sim, &fake), 1, "the ended job is not read again");
    // A race or a compare: no status command, the list alone.
    select(&mut sim, 5);
    assert_eq!(count(&mut sim, &fake), 1);
    // A tick before the period is over asks nothing.
    sim.model_mut()
        .jobs_mut()
        .set_refresh(Duration::from_secs(3600));
    let before = fake.jobs_calls();
    for _ in 0..20 {
        sim.event(&Event::Tick);
    }
    assert_eq!(fake.jobs_calls(), before);
}

#[test]
fn a_job_that_ends_while_shown_is_read_once_more() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    sim.key(Key::char('j'));
    let before = fake.calls("scan.status").len();
    fake.with(|e| {
        let j = e.jobs.iter_mut().find(|j| j.id == 8).expect("job 8");
        "completed".clone_into(&mut j.state);
        e.scans.get_mut(&8).expect("scan").state = "completed".to_owned();
    });
    tick(&mut sim);
    // The list showed it ended: its status is read for the new state (the
    // tick's own read began before the list answered, so one more may follow)...
    let after = fake.calls("scan.status").len();
    assert!(
        (before + 1..=before + 2).contains(&after),
        "{before} {after}"
    );
    // ...and then none while it stays ended.
    tick(&mut sim);
    tick(&mut sim);
    assert_eq!(fake.calls("scan.status").len(), after);
}

#[test]
fn a_session_that_never_opens_the_view_costs_nothing() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = app(&fake);
    sim.model_mut().jobs_mut().set_refresh(Duration::ZERO);
    for digit in ['1', '2', '3', '4', '5', '6', '1'] {
        sim.key(Key::char(digit));
        for _ in 0..10 {
            sim.event(&Event::Tick);
        }
    }
    assert_eq!(fake.jobs_calls(), 0, "{:?}", fake.all_calls());
    assert_eq!(sim.model().jobs().list_calls(), 0);
    // After the view was open and left, it reads nothing either.
    sim.key(Key::char('7'));
    sim.event(&Event::Tick);
    sim.key(Key::char('1'));
    let after_open = fake.jobs_calls();
    assert!(after_open > 0);
    for _ in 0..50 {
        sim.event(&Event::Tick);
    }
    assert_eq!(fake.jobs_calls(), after_open);
}

// ---- hostile text -----------------------------------------------------------------

#[test]
fn hostile_text_is_escaped_and_bounded_everywhere_it_is_drawn() {
    let fake = Fake::default();
    shop(&fake);
    let evil = "a\u{1b}[31mred\u{202e}rtl\u{200b}z\u{7}";
    let huge = format!("{}\u{1b}[2J", "A".repeat(1 << 20));
    fake.with(|e| {
        let mut jobs = job(
            11,
            "fu\u{1b}[2Jzz",
            "running",
            5,
            Some(10),
            0,
            0,
            Some(evil),
        );
        jobs.session = Some(evil.to_owned());
        e.jobs.push(jobs);
        e.jobs
            .push(job(12, "crawl", "completed", 1, None, 0, 0, Some(&huge)));
        let mut rows = fuzz_rows(4);
        rows[0].payloads = vec![evil.to_owned(), huge.clone()];
        rows[1].payloads = vec![huge.clone()];
        rows[1].extracted.insert(evil.to_owned(), huge.clone());
        rows[2].outcome = evil.to_owned();
        rows[2].diff = Some(huge.clone());
        rows[3].matched = true;
        rows[3].payloads = vec![format!("{evil}{evil}")];
        e.rows.insert(9, Rows::Held(rows));
        let mut report = fuzz_report(9, "running", 4, 1);
        report.path = format!("/x{evil}{huge}");
        report.method = evil.to_owned();
        e.fuzz.insert(9, report);
        let mut scan = scan_report(8);
        scan.endpoints[0].template = format!("/{evil}{huge}");
        scan.endpoints[0].origin = evil.to_owned();
        scan.blocked_hosts = vec![evil.to_owned(), huge.clone()];
        scan.methods.command = Some(CommandLine::with_classed(
            "teapot scan start {}",
            &[(ArgClass::Filter, &evil)],
        ));
        e.scans.insert(8, scan);
        let mut crawl = crawl_report(7);
        crawl.seeds = vec![huge.clone()];
        crawl.sitemap = Some(CommandLine::with_classed(
            "{}",
            &[(ArgClass::Filter, &evil)],
        ));
        e.crawls.insert(7, crawl);
    });
    let (mut sim, _feed) = opened(&fake);
    let mut seen = Vec::new();
    for id in [9, 8, 7, 11, 12] {
        select(&mut sim, id);
        for (w, h) in [SMALL, LARGE] {
            seen.push(sim.screen(w, h).text());
        }
    }
    sim.key(Key::char('7'));
    select(&mut sim, 9);
    key(&mut sim, KeyCode::Tab);
    for _ in 0..4 {
        for (w, h) in [SMALL, LARGE] {
            seen.push(sim.screen(w, h).text());
        }
        key(&mut sim, KeyCode::Down);
    }
    // The stop dialog of the hostile job.
    select(&mut sim, 11);
    sim.key(Key::char('x'));
    seen.push(sim.screen(SMALL.0, SMALL.1).text());
    for text in &seen {
        for bad in ['\u{1b}', '\u{7}', '\u{202e}', '\u{200b}'] {
            assert!(!text.contains(bad), "{bad:?} reached the screen:\n{text}");
        }
    }
    let all = seen.join("\n");
    assert!(
        all.contains("\\x1b") || all.contains("\\u{1b}") || all.contains("␛"),
        "{all}"
    );
    // A megabyte string is never held whole.
    assert!(sim.model().jobs().fuzz_longest_value() <= MAX_CELL_CHARS);
}

/// bn-y6tby: the outcome column of a fuzz grid holds text of any width, and
/// the columns after it still line up and no control byte is drawn.
#[test]
fn the_outcome_column_lines_up_for_wide_emoji_combining_and_control_text() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let mut rows = fuzz_rows(6);
        for (row, text) in rows.iter_mut().zip(super::support::HARD_TEXT) {
            row.outcome = text.to_owned();
        }
        for row in &mut rows {
            row.flow = Some(47);
        }
        e.rows.insert(9, Rows::Held(rows));
        e.fuzz.insert(9, fuzz_report(9, "completed", 6, 0));
    });
    let (mut sim, _feed) = opened(&fake);
    select(&mut sim, 9);
    key(&mut sim, KeyCode::Tab);
    // The grid scrolls to the flow column, the last, past the outcome.
    for _ in 0..8 {
        sim.key(Key::char('l'));
    }
    for (w, h) in [SMALL, LARGE] {
        let screen = sim.screen(w, h);
        super::support::assert_no_control(&screen, "the outcome column");
        if w == LARGE.0 {
            assert!(screen.contains("日本語"), "{}", screen.text());
            // Every row of the grid ends at the same flow column.
            super::support::assert_aligned(&screen, "#47", 6, "the flow column");
        }
    }
}

#[test]
fn a_field_the_view_does_not_know_is_never_drawn() {
    let fake = Fake::default();
    shop(&fake);
    fake.with(|e| {
        let mut j = job(13, "fuzz", "completed", 1, None, 0, 0, None);
        j.session = Some("alice".to_owned());
        e.jobs.push(j);
        let mut report = fuzz_report(13, "completed", 1, 0);
        report.notes = vec![MARKER.to_owned()];
        report.results = CommandLine::with_classed("{}", &[(ArgClass::Filter, &MARKER)]);
        e.fuzz.insert(13, report);
        e.rows.insert(13, Rows::Held(fuzz_rows(1)));
    });
    let (mut sim, _feed) = opened(&fake);
    select(&mut sim, 13);
    for (w, h) in [SMALL, LARGE] {
        assert!(!sim.screen(w, h).text().contains(MARKER));
    }
}

// ---- the mouse ----------------------------------------------------------------------

#[test]
fn a_click_selects_a_job_or_a_result_cell_and_the_wheel_moves() {
    let fake = Fake::default();
    shop(&fake);
    let (mut sim, _feed) = opened(&fake);
    let screen = sim.screen(LARGE.0, LARGE.1);
    // A click on a job's line selects it and reads its status.
    let (x, y) = screen.find("#7 ").expect("job 7's line");
    sim.click(x, y);
    assert_eq!(sim.model().jobs().selected_id(), Some(7));
    assert_eq!(sim.model().jobs().pane(), Pane::List);
    assert_eq!(fake.calls("crawl.status").len(), 1);
    // A click on a result cell selects the cell and moves the keys there.
    let (x, y) = screen.find("#9 ").expect("job 9's line");
    sim.click(x, y);
    assert_eq!(sim.model().jobs().selected_id(), Some(9));
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("!admin").expect("the matched payload");
    sim.click(x + 1, y);
    assert_eq!(sim.model().jobs().pane(), Pane::Detail);
    assert_eq!(
        sim.model().jobs().fuzz_selected(),
        GridPos { row: 1, col: 0 }
    );
    // The wheel over the list moves the selection.
    let (x, y) = screen.find("#8 ").expect("job 8's line");
    sim.event(&Event::Mouse(Mouse::new(MouseKind::ScrollDown, x, y)));
    assert_ne!(sim.model().jobs().selected_id(), Some(9));
}
