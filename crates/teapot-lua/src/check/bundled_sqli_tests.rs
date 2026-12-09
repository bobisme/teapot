//! Built-answer tests for the three bundled SQL-injection checks (bn-3v0p).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use teapot_core::findings::{Confidence, EvidenceRole};
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
};
use teapot_core::points::{Options, points};
use teapot_core::session::logged_out::CompiledRule;

use super::*;
use crate::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, PointEdit, ReportRequest, ResponseClass,
    TimingRequest, TimingResult,
};
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner, OpValue};
use crate::script::{Generation, ScriptId, Source};

const HANG: Duration = Duration::from_secs(30);
const MYSQL_ERROR: &str =
    "You have an error in your SQL syntax; check the manual near input at line 1";

type Site = Box<dyn Fn(&str) -> CheckResponse + Send + Sync>;

struct Fake {
    original: String,
    site: Site,
    /// bn-a86r: one result per `ctx:timing` call, in order; the shape
    /// ladder asks again after a not-suspected screen, so a run may ask
    /// several times. An empty queue panics: the check asked for more
    /// measurements than the test prepared.
    timing_results: Mutex<std::collections::VecDeque<TimingResult>>,
    timing_requests: Mutex<Vec<TimingRequest>>,
    sent: Mutex<Vec<String>>,
    /// bn-10kc: edits that were not appended writes (`append = true`):
    /// every SQL probe keeps the captured value as captured, so none.
    joined: AtomicU64,
    /// bn-10kc: appended edits; on a macro scan, none.
    appended: AtomicU64,
    reports: Mutex<Vec<ReportRequest>>,
}

impl Fake {
    /// The value the site reads for `edit`: an appended edit is the
    /// captured value, then the tail (what the engine's write gives,
    /// `write::write_appended`).
    fn resolve(&self, edit: &mut PointEdit) {
        if edit.append {
            self.appended.fetch_add(1, Ordering::Relaxed);
            let mut value = self.original.as_bytes().to_vec();
            value.extend_from_slice(&edit.payload);
            edit.payload = value;
            edit.append = false;
        } else {
            self.joined.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn answer(status: u16, body: impl AsRef<[u8]>, flow: u64) -> CheckResponse {
    let body = body.as_ref();
    let mut headers = Headers::new();
    headers.push("Content-Type", "application/json");
    CheckResponse {
        class: ResponseClass::Answered,
        status: Some(status),
        headers,
        body: body.to_vec(),
        length: body.len() as u64,
        truncated: false,
        elapsed: Duration::from_millis(5),
        blocked: None,
        flow: Some(FlowId(flow)),
        refused: None,
        message: None,
    }
}

fn timing(verdict: &str) -> TimingResult {
    let confirmed = verdict == TimingResult::CONFIRMED;
    TimingResult {
        verdict: verdict.to_owned(),
        reason: (!confirmed).then(|| "order".to_owned()),
        message: verdict.to_owned(),
        confidence: confirmed.then_some(Confidence::Firm),
        detail: serde_json::json!({
            "latency_ms": 5,
            "tolerance_ms": 500,
            "rounds": [{"control_ms": 5, "delay_ms": [2005, 4005]}],
        }),
        evidence: if confirmed {
            vec![
                (answer(200, br#"{"count":1}"#, 50), EvidenceRole::Control),
                (answer(200, br#"{"count":1}"#, 51), EvidenceRole::Evidence),
                (answer(200, br#"{"count":1}"#, 52), EvidenceRole::Evidence),
            ]
        } else {
            Vec::new()
        },
    }
}

impl OpRunner for Fake {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let OpRequest::Check(op) = request else {
            panic!("only check ops are expected");
        };
        let value = match op {
            CheckOp::Send(mut edit) => {
                self.resolve(&mut edit);
                let payload = String::from_utf8_lossy(&edit.payload).into_owned();
                let flow = {
                    let mut sent = self.sent.lock().expect("lock");
                    sent.push(payload.clone());
                    100 + sent.len() as u64
                };
                let mut response = (self.site)(&payload);
                if response.flow.is_some() {
                    response.flow = Some(FlowId(flow));
                }
                CheckValue::Response(Box::new(response))
            }
            CheckOp::Baseline => {
                let samples = (0..3)
                    .map(|i| {
                        let mut response = (self.site)(&self.original);
                        response.flow = Some(FlowId(10 + i));
                        response
                    })
                    .collect();
                CheckValue::Baseline(samples)
            }
            CheckOp::Timing(mut request) => {
                self.resolve(&mut request.control);
                for (edit, _) in &mut request.delays {
                    self.resolve(edit);
                }
                let result = self
                    .timing_results
                    .lock()
                    .expect("lock")
                    .pop_front()
                    .expect("a timing result the test prepared");
                self.timing_requests.lock().expect("lock").push(*request);
                CheckValue::Timing(Box::new(result))
            }
            CheckOp::Report(report) => {
                self.reports.lock().expect("lock").push(*report);
                CheckValue::Reported {
                    finding: 1,
                    new: true,
                }
            }
        };
        done(Ok(OpValue::Check(value)));
    }

    fn cancel(&self, _job: JobId) {}
}

fn pack() -> crate::check::Setup {
    Box::new(|lua: &Lua| {
        check_setup(crate::loader::bundled::LIBRARY)(lua)?;
        let files: Vec<ScriptFile> = ALL
            .iter()
            .map(|bundled| {
                ScriptFile::new(
                    ScriptId::new(bundled.name, Source::Bundled, None),
                    bundled.text.as_bytes().to_vec(),
                )
            })
            .collect();
        let prepared = prepare(lua, Generation(1), &files, &|| {});
        for (result, file) in prepared.iter().zip(&files) {
            assert!(result.is_ok(), "{}: {result:?}", file.id.name);
        }
        let plan: Vec<Planned> = files
            .iter()
            .map(|file| Planned {
                name: file.id.name.clone(),
                choice: Choice::New,
            })
            .collect();
        commit(lua, Generation(1), &plan).map_err(|e| mlua::Error::runtime(format!("{e:?}")))?;
        Ok(())
    })
}

fn pct(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
            out.push(char::from(byte));
        } else {
            write!(&mut out, "%{byte:02X}").expect("string write");
        }
    }
    out
}

fn snapshot(original: &str, captured_body: &str) -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(7),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: Some(Destination {
                scheme: Scheme::Http,
                host: "shop.example.com".to_owned(),
                port: 80,
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: "GET".into(),
                    target: format!("/probe?q={}", pct(original)).into_bytes().into(),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing: timing.clone(),
            },
            request_sent: None,
            response: Some(Response {
                line: Some(StatusLine {
                    version: HttpVersion::Http11,
                    status: 200,
                    reason: "".into(),
                }),
                headers: Headers::default(),
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing,
            }),
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: BodyState::None,
        response_body: BodyState::Buffered {
            decoded: captured_body.as_bytes().to_vec(),
            raw: None,
        },
        in_scope: true,
    }
}

struct Outcome {
    sent: Vec<String>,
    /// bn-a86r: every `ctx:timing` request, in order (the shape ladder).
    timing: Vec<TimingRequest>,
    reports: Vec<ReportRequest>,
}

fn run_with_captured(
    check: &str,
    original: &str,
    captured_body: &str,
    site: Site,
    results: Vec<TimingResult>,
) -> Outcome {
    run_on(check, original, captured_body, site, results, false)
}

/// bn-10kc (review cr-wbzw8t round 6): the run on a macro step's endpoint
/// (`ctx.macro`), where the engine refuses append edits.
fn run_macro(check: &str, original: &str, site: Site) -> Outcome {
    run_on(check, original, r#"{"count":1}"#, site, vec![], true)
}

fn run_on(
    check: &str,
    original: &str,
    captured_body: &str,
    site: Site,
    results: Vec<TimingResult>,
    macro_target: bool,
) -> Outcome {
    let fake = Arc::new(Fake {
        original: original.to_owned(),
        site,
        timing_results: Mutex::new(results.into()),
        timing_requests: Mutex::new(Vec::new()),
        sent: Mutex::new(Vec::new()),
        joined: AtomicU64::new(0),
        appended: AtomicU64::new(0),
        reports: Mutex::new(Vec::new()),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&fake) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, pack()).expect("start");
    let snap = snapshot(original, captured_body);
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .find(|point| point.name == "q")
        .expect("query point");
    let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target,
            script: "active-sqli".to_owned(),
            check: check.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("active-sqli".to_owned()),
            depth: 0,
        },
        done: Box::new(move |value| {
            let _ = tx.send((JobId(1), value));
        }),
    })
    .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    result.unwrap_or_else(|error| panic!("the run failed: {error:?}"));
    host.stop();
    let sent = fake.sent.lock().expect("lock").clone();
    let timing = fake.timing_requests.lock().expect("lock").clone();
    let reports = fake.reports.lock().expect("lock").clone();
    if macro_target {
        assert_eq!(
            fake.appended.load(Ordering::Relaxed),
            0,
            "no probe on a macro step is an appended write"
        );
    } else {
        assert_eq!(
            fake.joined.load(Ordering::Relaxed),
            0,
            "every probe is an appended write"
        );
    }
    Outcome {
        sent,
        timing,
        reports,
    }
}

fn run(check: &str, original: &str, site: Site, results: Vec<TimingResult>) -> Outcome {
    run_with_captured(check, original, r#"{"count":1}"#, site, results)
}

/// The delay payloads of one `ctx:timing` request, the two shapes as text.
fn delay_texts(request: &TimingRequest) -> (String, String) {
    (
        String::from_utf8_lossy(&request.delays[0].0.payload).into_owned(),
        String::from_utf8_lossy(&request.delays[1].0.payload).into_owned(),
    )
}

fn json_count(count: u64, token: Option<u64>) -> CheckResponse {
    let csrf = token.map_or_else(String::new, |n| format!(r#", "csrf":"tok-{n:06}""#));
    answer(200, format!(r#"{{"count":{count}{csrf}}}"#), 1)
}

/// bn-36jp: a site whose `SLEEP(n)` answers take `n` seconds (the
/// screen's request is the only ordinary send that carries one).
fn sleeping_site() -> Site {
    Box::new(|payload: &str| {
        let mut r = json_count(1, None);
        if let Some(n) = payload
            .split_once("SLEEP(")
            .and_then(|(_, rest)| rest.split_once(')'))
            .and_then(|(n, _)| n.parse::<u64>().ok())
        {
            r.elapsed = Duration::from_millis(n * 1000 + 5);
        }
        r
    })
}

fn boolean_site(mode: &'static str) -> Site {
    let serial = AtomicU64::new(0);
    Box::new(move |payload| {
        let n = serial.fetch_add(1, Ordering::Relaxed);
        let count = match mode {
            "planted" => {
                if payload == "tea" || payload == "tea' AND '1'='1" {
                    3
                } else {
                    0
                }
            }
            "parameter" => {
                if payload == "tea" {
                    3
                } else {
                    0
                }
            }
            "varying-only" => 3,
            "one-off" => {
                if payload == "tea' AND '1'='2" && n == 4 {
                    0
                } else {
                    3
                }
            }
            other => panic!("unknown mode: {other}"),
        };
        let token = matches!(mode, "varying-only").then_some(n);
        json_count(count, token)
    })
}

#[test]
fn error_signatures_need_a_clean_control_and_two_matching_observations() {
    let site: Site = Box::new(|payload| match payload {
        "1'" | "1')" => answer(500, MYSQL_ERROR, 1),
        _ => json_count(1, None),
    });
    let outcome = run("sqli.error", "1", site, vec![]);
    assert_eq!(outcome.sent, ["1", "1''", "1'", "1')"]);
    assert_eq!(outcome.reports.len(), 1);
    let report = &outcome.reports[0];
    assert_eq!(report.detail["technique"], "error");
    assert_eq!(report.detail["signature"], "mysql-syntax");
    assert_eq!(
        report.evidence.len(),
        7,
        "three baseline flows and four sends"
    );
    let roles: Vec<EvidenceRole> = report.evidence.iter().map(|e| e.role).collect();
    assert_eq!(
        roles,
        [
            EvidenceRole::Baseline,
            EvidenceRole::Baseline,
            EvidenceRole::Baseline,
            EvidenceRole::Control,
            EvidenceRole::Control,
            EvidenceRole::Evidence,
            EvidenceRole::Evidence,
        ]
    );
    CompiledRule::parse(report.detail["verify"].as_str().expect("verify")).expect("response rule");
    let stored = format!("{:?}", report.detail);
    assert!(!stored.contains(MYSQL_ERROR));
    assert!(!stored.contains("1')"));
}

#[test]
fn database_signatures_present_before_probing_are_silent() {
    let would_look_vulnerable = || {
        Box::new(|payload: &str| match payload {
            "1'" | "1')" => answer(500, MYSQL_ERROR, 1),
            _ => json_count(1, None),
        }) as Site
    };
    let captured = run_with_captured(
        "sqli.error",
        "1",
        MYSQL_ERROR,
        would_look_vulnerable(),
        vec![],
    );
    assert_eq!(captured.sent.len(), 0, "captured signature: no probe");
    assert_eq!(captured.reports.len(), 0);

    let repeated_original: Site = Box::new(|payload| match payload {
        "1" | "1'" | "1')" => answer(500, MYSQL_ERROR, 1),
        _ => json_count(1, None),
    });
    let repeated = run("sqli.error", "1", repeated_original, vec![]);
    assert_eq!(
        repeated.sent,
        ["1"],
        "the readable original control stops it"
    );
    assert_eq!(repeated.reports.len(), 0);
}

#[test]
fn generic_errors_static_signatures_and_one_off_signatures_are_silent() {
    let generic: Site = Box::new(|_| answer(500, "Something went wrong", 1));
    assert_eq!(run("sqli.error", "1", generic, vec![]).reports.len(), 0);

    let static_signature: Site = Box::new(|_| answer(500, MYSQL_ERROR, 1));
    assert_eq!(
        run("sqli.error", "1", static_signature, vec![])
            .reports
            .len(),
        0
    );

    let one_off: Site = Box::new(|payload| {
        if payload == "1'" {
            answer(500, MYSQL_ERROR, 1)
        } else {
            json_count(1, None)
        }
    });
    assert_eq!(run("sqli.error", "1", one_off, vec![]).reports.len(), 0);
}

#[test]
fn every_database_signature_category_has_a_parsing_reproduction_rule() {
    for (body, kind) in [
        (MYSQL_ERROR, "mysql-syntax"),
        ("ERROR: syntax error at or near input", "postgresql-syntax"),
        ("SQLite error: SQL logic error", "sqlite-syntax"),
        (
            "Unclosed quotation mark after the string",
            "sql-server-syntax",
        ),
        (
            "ORA-01756: quoted string not properly terminated",
            "oracle-syntax",
        ),
    ] {
        let site: Site = Box::new(move |payload| {
            if matches!(payload, "1'" | "1')") {
                answer(500, body, 1)
            } else {
                json_count(1, None)
            }
        });
        let outcome = run("sqli.error", "1", site, vec![]);
        assert_eq!(outcome.reports.len(), 1, "{kind}");
        let report = &outcome.reports[0];
        assert_eq!(report.detail["signature"], kind);
        CompiledRule::parse(report.detail["verify"].as_str().expect("verify"))
            .unwrap_or_else(|error| panic!("{kind}: {error}"));
    }
}

#[test]
fn refusals_stop_error_and_boolean_checks_without_retry() {
    let refused = |original: &'static str| {
        Box::new(move |payload: &str| {
            if payload == original {
                json_count(1, None)
            } else {
                CheckResponse::refused("payload-ceiling", "refused")
            }
        }) as Site
    };
    let error = run("sqli.error", "1", refused("1"), vec![]);
    assert_eq!(error.sent, ["1", "1''"]);
    assert_eq!(error.reports.len(), 0);
    let boolean = run("sqli.boolean", "tea", refused("tea"), vec![]);
    assert_eq!(boolean.sent.len(), 1);
    assert_eq!(boolean.reports.len(), 0);
}

#[test]
fn boolean_differential_repeats_true_and_false_against_the_baseline() {
    let outcome = run("sqli.boolean", "tea", boolean_site("planted"), vec![]);
    assert_eq!(
        outcome.sent,
        [
            "tea' AND '1'='1",
            "tea' AND '1'='2",
            "tea' AND '1'='1",
            "tea' AND '1'='2",
        ]
    );
    assert_eq!(outcome.reports.len(), 1);
    let report = &outcome.reports[0];
    assert_eq!(report.detail["technique"], "boolean-differential");
    assert_eq!(
        report.detail["variant"], "string",
        "the planted form is the string shape"
    );
    assert_eq!(report.detail["repeated"], true);
    assert_eq!(
        report.evidence.len(),
        7,
        "three baseline flows and four sends"
    );
    let roles: Vec<EvidenceRole> = report.evidence.iter().map(|e| e.role).collect();
    assert_eq!(
        roles,
        [
            EvidenceRole::Baseline,
            EvidenceRole::Baseline,
            EvidenceRole::Baseline,
            EvidenceRole::Control,
            EvidenceRole::Evidence,
            EvidenceRole::Control,
            EvidenceRole::Evidence,
        ]
    );
    assert!(report.detail.get("verify").is_none());
    let stored = format!("{:?}", report.detail);
    assert!(!stored.contains("AND"));
    assert!(!stored.contains("tea"));
}

#[test]
fn parameterised_varying_and_one_off_boolean_pages_are_silent() {
    for mode in ["parameter", "varying-only", "one-off"] {
        let outcome = run("sqli.boolean", "tea", boolean_site(mode), vec![]);
        assert_eq!(outcome.reports.len(), 0, "{mode}");
    }
}

#[test]
fn time_based_detection_uses_only_timing_with_a_control_and_two_delays() {
    let outcome = run("sqli.time", "1", sleeping_site(), vec![timing("confirmed")]);
    // bn-36jp: no ordinary send: the screen (the shorter delay) is sent by
    // ctx:timing on the lane.
    assert!(outcome.sent.is_empty(), "{:?}", outcome.sent);
    assert_eq!(outcome.timing.len(), 1, "a confirmed shape ends the ladder");
    let request = &outcome.timing[0];
    assert!(request.screen);
    assert_eq!(String::from_utf8_lossy(&request.control.payload), "1");
    assert_eq!(
        String::from_utf8_lossy(&request.delays[0].0.payload),
        "1 AND SLEEP(2)"
    );
    assert_eq!(
        String::from_utf8_lossy(&request.delays[1].0.payload),
        "1 AND SLEEP(4)"
    );
    assert_eq!(request.delays[0].1, Duration::from_secs(2));
    assert_eq!(request.delays[1].1, Duration::from_secs(4));
    assert_eq!(outcome.reports.len(), 1);
    assert_eq!(outcome.reports[0].detail["technique"], "time");
    assert_eq!(outcome.reports[0].detail["shape"], "mysql-numeric");
    assert!(outcome.reports[0].detail.get("verify").is_none());
}

/// bn-a86r (G3): a shape the site answers fast is not-suspected and the
/// ladder moves to the next shape; the quoted form (DVWA's string context,
/// where `1 AND SLEEP(2)` is a syntax error) is what confirms.
#[test]
fn the_quoted_shape_is_tried_after_a_fast_screen() {
    let outcome = run(
        "sqli.time",
        "1",
        sleeping_site(),
        vec![timing(TimingResult::NOT_SUSPECTED), timing("confirmed")],
    );
    assert!(outcome.sent.is_empty(), "{:?}", outcome.sent);
    assert_eq!(
        outcome.timing.len(),
        2,
        "the ladder moved to the next shape"
    );
    assert_eq!(outcome.reports.len(), 1);
    assert_eq!(outcome.reports[0].detail["shape"], "mysql-string");
    let (first, second) = delay_texts(&outcome.timing[1]);
    assert_eq!(first, "1' AND SLEEP(2)-- -");
    assert_eq!(second, "1' AND SLEEP(4)-- -");
    // The first shape asked the numeric form and only screened it.
    let (numeric, _) = delay_texts(&outcome.timing[0]);
    assert_eq!(numeric, "1 AND SLEEP(2)");
}

/// bn-a86r (G3): every screen fast: all four shapes ask, nothing reports.
#[test]
fn every_shape_is_tried_until_the_ladder_ends() {
    let outcome = run(
        "sqli.time",
        "1",
        sleeping_site(),
        vec![timing(TimingResult::NOT_SUSPECTED); 4],
    );
    assert!(outcome.sent.is_empty(), "{:?}", outcome.sent);
    assert_eq!(outcome.reports.len(), 0);
    let shapes: Vec<&str> = outcome
        .timing
        .iter()
        .map(|request| delay_texts(request).0)
        .map(|payload| {
            if payload.contains("WAITFOR") {
                "mssql"
            } else if payload.contains("pg_sleep") {
                "postgres"
            } else if payload.ends_with("-- -") {
                "mysql-string"
            } else {
                "mysql-numeric"
            }
        })
        .collect();
    assert_eq!(
        shapes,
        vec!["mysql-numeric", "mysql-string", "postgres", "mssql"]
    );
    // The mssql shape carries the WAITFOR window.
    let (_, last) = delay_texts(&outcome.timing[3]);
    assert_eq!(last, "1'; WAITFOR DELAY '0:0:4'-- -");
}

/// bn-a86r (G3): a measurement that does not confirm ends the run: the
/// ladder does not ask for a second shape (a real run's ceiling refuses
/// the second screen once one measurement spent the allowance).
#[test]
fn a_measured_shape_ends_the_ladder() {
    let outcome = run(
        "sqli.time",
        "1",
        sleeping_site(),
        vec![timing("not-confirmed")],
    );
    assert_eq!(outcome.reports.len(), 0);
    assert_eq!(
        outcome.timing.len(),
        1,
        "the ladder stopped at the measured shape"
    );
}

/// bn-36jp: a screen the engine judged no suspect reports nothing, and
/// the check sends nothing else. bn-a86r (G3): the ladder tries every
/// shape, each screened on the lane.
#[test]
fn a_not_suspected_screen_reports_nothing() {
    let outcome = run(
        "sqli.time",
        "1",
        sleeping_site(),
        vec![timing(TimingResult::NOT_SUSPECTED); 4],
    );
    assert!(outcome.sent.is_empty(), "{:?}", outcome.sent);
    assert_eq!(outcome.timing.len(), 4);
    for request in &outcome.timing {
        assert!(request.screen);
        assert_eq!(request.delays[0].1, Duration::from_secs(2));
        assert_eq!(request.delays[1].1, Duration::from_secs(4));
    }
    assert_eq!(outcome.reports.len(), 0);
}

#[test]
fn unconfirmed_refused_and_preexisting_sql_text_never_report() {
    let site = sleeping_site;
    assert_eq!(
        run("sqli.time", "1", site(), vec![timing("not-confirmed")])
            .reports
            .len(),
        0
    );
    assert_eq!(
        run(
            "sqli.time",
            "1",
            site(),
            vec![TimingResult::refused("payload-ceiling", "refused")],
        )
        .reports
        .len(),
        0
    );
    let unsafe_original = run("sqli.time", "1;DROP", site(), vec![timing("confirmed")]);
    assert!(
        unsafe_original.timing.is_empty(),
        "the unsafe base sends nothing"
    );
    assert_eq!(unsafe_original.reports.len(), 0);
}

/// bn-a86r (G1): the SQLite error text Node (sqlite3, Sequelize) and
/// Python (sqlite3 module) report -- `SQLITE_ERROR: near ...` and
/// `sqlite3.OperationalError: unrecognized token` -- is a category the
/// check recognises, with a verify rule that parses.
#[test]
fn node_and_python_sqlite_error_spellings_are_recognised() {
    for body in [
        r#"SQLITE_ERROR: near "%'": syntax error"#,
        "sqlite3.OperationalError: unrecognized token: \"'\"",
    ] {
        let site: Site = Box::new(move |payload| {
            if matches!(payload, "1'" | "1')") {
                answer(500, body, 1)
            } else {
                json_count(1, None)
            }
        });
        let outcome = run("sqli.error", "1", site, vec![]);
        assert_eq!(outcome.reports.len(), 1, "{body}");
        let report = &outcome.reports[0];
        assert_eq!(report.detail["signature"], "sqlite-syntax", "{body}");
        CompiledRule::parse(report.detail["verify"].as_str().expect("verify"))
            .unwrap_or_else(|error| panic!("{body}: {error}"));
    }
}

const DRIVER_PAGE: &str = "<h2><em>500</em> Error</h2><ul id=\"stacktrace\"><li>at Database.&lt;anonymous&gt; \
    (/juice-shop/node_modules/sequelize/lib/dialects/sqlite/query.js:185:27)</li></ul>";

/// bn-20f3 (Juice Shop POST /rest/user/login, JSON `email`): the 500 page of
/// a production build keeps the Sequelize SQLite stack frames and drops the
/// message. The frame names the driver, not a syntax error: `sqli.error`
/// stays silent, and the separate `sqli.driver-error` reports one tentative
/// lead with no single-response verify rule.
#[test]
fn a_driver_frame_only_page_is_a_tentative_unknown_class_lead() {
    let site = || -> Site {
        Box::new(|payload| {
            if matches!(payload, "1'" | "1')") {
                answer(500, DRIVER_PAGE, 1)
            } else {
                answer(401, "Invalid email or password.", 1)
            }
        })
    };
    assert!(
        run("sqli.error", "1", site(), vec![]).reports.is_empty(),
        "a driver frame is no firm SQL signature"
    );
    let outcome = run("sqli.driver-error", "1", site(), vec![]);
    assert_eq!(outcome.reports.len(), 1);
    let report = &outcome.reports[0];
    assert_eq!(report.confidence, Confidence::Tentative);
    assert_eq!(report.detail["signature"], "sqlite-driver-error");
    assert_eq!(report.detail["confirmed"], false);
    assert!(report.detail.get("verify").is_none(), "no honest rule");
    assert!(
        report.detail["note"]
            .as_str()
            .is_some_and(|n| n.contains("any driver failure"))
    );
}

/// The reviewer's case (cr-2f9jas): a bound write whose constraint rejects
/// odd quote counts, with only the driver path on the page. It never makes a
/// firm finding or a `sqlite-syntax` one: `sqli.error` is silent.
#[test]
fn a_driver_failure_is_never_a_firm_sql_signature() {
    let site: Site = Box::new(|payload| {
        if payload.matches('\'').count() % 2 == 1 {
            answer(500, DRIVER_PAGE, 1)
        } else {
            answer(200, "saved", 1)
        }
    });
    let outcome = run("sqli.error", "1", site, vec![]);
    assert!(outcome.reports.is_empty(), "{:?}", outcome.reports);
}

/// The same page for the balanced pair too is not evidence for either check.
#[test]
fn a_stack_page_that_the_control_also_shows_is_silent() {
    for check in ["sqli.error", "sqli.driver-error"] {
        let site: Site = Box::new(move |_| answer(500, DRIVER_PAGE, 1));
        let outcome = run(check, "1", site, vec![]);
        assert!(
            outcome.reports.is_empty(),
            "{check}: a page the balanced control shows too is no evidence"
        );
    }
}

/// A real SQL message beside the frame is `sqli.error`'s firm finding, not
/// the weaker lead's.
#[test]
fn a_page_with_a_sql_message_is_left_to_the_error_check() {
    let site = || -> Site {
        Box::new(|payload| {
            if matches!(payload, "1'" | "1')") {
                answer(500, format!("SQLITE_ERROR: near \"'\" {DRIVER_PAGE}"), 1)
            } else {
                json_count(1, None)
            }
        })
    };
    let weaker = run("sqli.driver-error", "1", site(), vec![]);
    assert!(weaker.reports.is_empty(), "{:?}", weaker.reports);
    assert_eq!(run("sqli.error", "1", site(), vec![]).reports.len(), 1);
}

/// bn-a86r (cr-yp1k2w): a generic `unrecognized token` from a non-SQL
/// parser is not a SQLite signature on its own. The needle requires the
/// `sqlite3.operationalerror` context, so an unrelated parser error stays
/// silent instead of becoming a firm SQL-injection finding.
#[test]
fn a_bare_unrecognized_token_is_not_a_sqlite_signature() {
    let site: Site = Box::new(|payload| {
        if matches!(payload, "1'" | "1')") {
            answer(500, "TemplateError: unrecognized token at line 1", 1)
        } else {
            json_count(1, None)
        }
    });
    let outcome = run("sqli.error", "1", site, vec![]);
    assert!(
        outcome.reports.is_empty(),
        "a bare `unrecognized token` is not a SQL-injection finding"
    );
}

/// bn-a86r (G2 / Juice Shop search): the value sits in `LIKE '%q%'`. The
/// string pair is a syntax error there -- hidden, no rows -- so its round
/// one fails and the like variant decides.
#[test]
fn a_like_context_is_found_by_the_like_variant() {
    let site: Site = Box::new(|payload| match payload {
        "juice" | "juice%' AND 1=1 AND '%'='" => json_count(2, None),
        _ => json_count(0, None),
    });
    let outcome = run("sqli.boolean", "juice", site, vec![]);
    assert_eq!(outcome.reports.len(), 1);
    assert_eq!(outcome.reports[0].detail["variant"], "like");
    // The string variant ran first and failed silently: six sends before
    // the like variant confirmed.
    assert_eq!(
        &outcome.sent[..2],
        ["juice' AND '1'='1", "juice' AND '1'='2",],
        "the string variant was tried first"
    );
    assert!(
        outcome
            .sent
            .contains(&"juice%' AND 1=1 AND '%'='".to_owned())
    );
}

/// bn-a86r (G2): a numeric context (`WHERE id=<q>`) -- the quoted forms
/// are syntax errors there, so a numeric base is tried in the numeric
/// form first.
#[test]
fn a_numeric_context_is_found_by_the_numeric_variant() {
    let site: Site = Box::new(|payload| match payload {
        "5" | "5 AND 1=1" => json_count(1, None),
        _ => json_count(0, None),
    });
    let outcome = run("sqli.boolean", "5", site, vec![]);
    assert_eq!(outcome.reports.len(), 1);
    assert_eq!(outcome.reports[0].detail["variant"], "numeric");
    assert_eq!(
        outcome.sent,
        ["5 AND 1=1", "5 AND 1=2", "5 AND 1=1", "5 AND 1=2",]
    );
}

/// bn-a86r (G2): a doubly-parenthesised context (`WHERE ((x='<q>'))`):
/// the paren variant balances the context's parens.
#[test]
fn a_parenthesised_context_is_found_by_the_paren_variant() {
    let site: Site = Box::new(|payload| match payload {
        "tea" | "tea')) OR (('1'='1" => json_count(3, None),
        _ => json_count(0, None),
    });
    let outcome = run("sqli.boolean", "tea", site, vec![]);
    assert_eq!(outcome.reports.len(), 1);
    assert_eq!(outcome.reports[0].detail["variant"], "paren");
}

/// bn-a86r (G4 / Juice Shop login): an email value is tested, not
/// skipped: the grammar of before rejected every value carrying `@`.
/// A value carrying a metacharacter is still skipped.
#[test]
fn an_email_base_is_tested_and_a_metacharacter_base_is_still_skipped() {
    let site: Site = Box::new(|payload| match payload {
        "nobody@juice-sh.op" | "nobody@juice-sh.op' AND '1'='1" => json_count(3, None),
        _ => json_count(0, None),
    });
    let outcome = run("sqli.boolean", "nobody@juice-sh.op", site, vec![]);
    assert_eq!(outcome.reports.len(), 1, "the email point is tested");
    assert!(
        outcome
            .sent
            .contains(&"nobody@juice-sh.op' AND '1'='1".to_owned())
    );

    let skipped = run("sqli.boolean", "a;b", json_site(), vec![]);
    assert!(skipped.sent.is_empty(), "`;` still stops a base");
    assert!(skipped.reports.is_empty(), "and reports nothing");
}

/// bn-10kc (was bn-a86r's `a_slash_or_plus_base_is_skipped`, cr-yp1k2w):
/// a base carrying a decoded slash (%2F), plus (%2B) or percent (%25) is
/// probed. Every probe is an appended write, so the captured value goes as
/// captured (the `Fake` asserts no probe joins the value itself); the
/// write layer's tests (`points::write::tests::appended`) and the lab
/// (`active_sqli.rs`) show the route and value are kept on the wire.
#[test]
fn a_slash_plus_or_percent_base_is_probed() {
    for base in ["a/b", "a+b", "https://host/a+b", "100%"] {
        let probed = run("sqli.boolean", base, json_site(), vec![]);
        assert!(!probed.sent.is_empty(), "{base} is probed");
        assert_eq!(probed.sent[0], format!("{base}' AND '1'='1"), "{base}");
    }

    let base = "https://host/a+b";
    let site: Site = Box::new(move |payload| match payload {
        p if p == base || p == format!("{base}' AND '1'='1") => json_count(3, None),
        _ => json_count(0, None),
    });
    let outcome = run("sqli.boolean", base, site, vec![]);
    assert_eq!(outcome.reports.len(), 1, "a URL-valued point is tested");
}

/// bn-10kc (review cr-wbzw8t round 6): on a macro scan the checks keep
/// what they did before this bone: every probe writes the whole value
/// (`base .. tail`, no append edit, which the engine refuses there), and
/// the grammar of before still skips a base with `/`, `+` or `%`.
#[test]
fn a_macro_scan_writes_whole_values_with_the_grammar_of_before() {
    let error_site = || -> Site {
        Box::new(|payload| match payload {
            "1'" | "1')" => answer(500, MYSQL_ERROR, 1),
            _ => json_count(1, None),
        })
    };
    let outcome = run_macro("sqli.error", "1", error_site());
    assert_eq!(outcome.sent, ["1", "1''", "1'", "1')"]);
    assert_eq!(outcome.reports.len(), 1);

    let driver = run_macro("sqli.driver-error", "1", json_site());
    assert_eq!(driver.sent, ["1", "1''", "1'"]);

    let site: Site = Box::new(|payload| match payload {
        "tea" | "tea' AND '1'='1" => json_count(3, None),
        _ => json_count(0, None),
    });
    let boolean = run_macro("sqli.boolean", "tea", site);
    assert_eq!(boolean.reports.len(), 1);
    assert_eq!(boolean.sent[0], "tea' AND '1'='1");

    for check in ["sqli.error", "sqli.driver-error", "sqli.boolean"] {
        for base in ["a/b", "a+b", "https://host/a+b", "100%"] {
            let skipped = run_macro(check, base, json_site());
            assert!(
                skipped.sent.is_empty(),
                "{check} {base}: {:?}",
                skipped.sent
            );
        }
    }
}

fn json_site() -> Site {
    Box::new(|_| json_count(1, None))
}
