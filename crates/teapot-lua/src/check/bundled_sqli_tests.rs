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
    ActiveCall, CheckOp, CheckResponse, CheckValue, ReportRequest, ResponseClass, TimingRequest,
    TimingResult,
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
    timing_result: Mutex<Option<TimingResult>>,
    timing_request: Mutex<Option<TimingRequest>>,
    sent: Mutex<Vec<String>>,
    reports: Mutex<Vec<ReportRequest>>,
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
            CheckOp::Send(edit) => {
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
            CheckOp::Timing(request) => {
                *self.timing_request.lock().expect("lock") = Some(*request);
                CheckValue::Timing(Box::new(
                    self.timing_result
                        .lock()
                        .expect("lock")
                        .take()
                        .expect("timing result"),
                ))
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
    timing: Option<TimingRequest>,
    reports: Vec<ReportRequest>,
}

fn run_with_captured(
    check: &str,
    original: &str,
    captured_body: &str,
    site: Site,
    result: Option<TimingResult>,
) -> Outcome {
    let fake = Arc::new(Fake {
        original: original.to_owned(),
        site,
        timing_result: Mutex::new(result),
        timing_request: Mutex::new(None),
        sent: Mutex::new(Vec::new()),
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
    let timing = fake.timing_request.lock().expect("lock").clone();
    let reports = fake.reports.lock().expect("lock").clone();
    Outcome {
        sent,
        timing,
        reports,
    }
}

fn run(check: &str, original: &str, site: Site, result: Option<TimingResult>) -> Outcome {
    run_with_captured(check, original, r#"{"count":1}"#, site, result)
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
    let outcome = run("sqli.error", "1", site, None);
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
        None,
    );
    assert_eq!(captured.sent.len(), 0, "captured signature: no probe");
    assert_eq!(captured.reports.len(), 0);

    let repeated_original: Site = Box::new(|payload| match payload {
        "1" | "1'" | "1')" => answer(500, MYSQL_ERROR, 1),
        _ => json_count(1, None),
    });
    let repeated = run("sqli.error", "1", repeated_original, None);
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
    assert_eq!(run("sqli.error", "1", generic, None).reports.len(), 0);

    let static_signature: Site = Box::new(|_| answer(500, MYSQL_ERROR, 1));
    assert_eq!(
        run("sqli.error", "1", static_signature, None).reports.len(),
        0
    );

    let one_off: Site = Box::new(|payload| {
        if payload == "1'" {
            answer(500, MYSQL_ERROR, 1)
        } else {
            json_count(1, None)
        }
    });
    assert_eq!(run("sqli.error", "1", one_off, None).reports.len(), 0);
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
        let outcome = run("sqli.error", "1", site, None);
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
    let error = run("sqli.error", "1", refused("1"), None);
    assert_eq!(error.sent, ["1", "1''"]);
    assert_eq!(error.reports.len(), 0);
    let boolean = run("sqli.boolean", "tea", refused("tea"), None);
    assert_eq!(boolean.sent.len(), 1);
    assert_eq!(boolean.reports.len(), 0);
}

#[test]
fn boolean_differential_repeats_true_and_false_against_the_baseline() {
    let outcome = run("sqli.boolean", "tea", boolean_site("planted"), None);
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
        let outcome = run("sqli.boolean", "tea", boolean_site(mode), None);
        assert_eq!(outcome.reports.len(), 0, "{mode}");
    }
}

#[test]
fn time_based_detection_uses_only_timing_with_a_control_and_two_delays() {
    let outcome = run("sqli.time", "1", sleeping_site(), Some(timing("confirmed")));
    // bn-36jp: no ordinary send: the screen (the shorter delay) is sent by
    // ctx:timing on the lane.
    assert!(outcome.sent.is_empty(), "{:?}", outcome.sent);
    let request = outcome.timing.expect("timing request");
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
    assert!(outcome.reports[0].detail.get("verify").is_none());
}

/// bn-36jp: a screen the engine judged no suspect reports nothing, and
/// the check sends nothing else.
#[test]
fn a_not_suspected_screen_reports_nothing() {
    let outcome = run(
        "sqli.time",
        "1",
        sleeping_site(),
        Some(timing(TimingResult::NOT_SUSPECTED)),
    );
    assert!(outcome.sent.is_empty(), "{:?}", outcome.sent);
    assert!(outcome.timing.is_some_and(|r| r.screen));
    assert_eq!(outcome.reports.len(), 0);
}

#[test]
fn unconfirmed_refused_and_preexisting_sql_text_never_report() {
    let site = sleeping_site;
    assert_eq!(
        run("sqli.time", "1", site(), Some(timing("not-confirmed")))
            .reports
            .len(),
        0
    );
    assert_eq!(
        run(
            "sqli.time",
            "1",
            site(),
            Some(TimingResult::refused("payload-ceiling", "refused")),
        )
        .reports
        .len(),
        0
    );
    let unsafe_original = run("sqli.time", "1;DROP", site(), Some(timing("confirmed")));
    assert!(unsafe_original.timing.is_none());
    assert_eq!(unsafe_original.reports.len(), 0);
}
