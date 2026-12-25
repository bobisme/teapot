//! Built-answer tests for the bundled path-traversal check (bn-3s39).

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
};
use teapot_core::points::{Options, points};
use teapot_core::session::logged_out::CompiledRule;

use super::*;
use crate::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, ReportRequest, ResponseClass,
};
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner, OpValue};
use crate::script::{Generation, ScriptId, Source};

const HANG: Duration = Duration::from_secs(30);
const CHECK: &str = "traversal.file";
const CONTROL: &str = "tpt-file-control-4d7a.txt";
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nsecret-file-row-8d41f\n";
const WIN_INI: &str = "; fixture\r\n[fonts]\r\n[extensions]\r\nsecret-file-row-8d41f\r\n";

const PROBES: [(&str, &str, &str); 11] = [
    ("../../../../../../../../etc/passwd", "etc-passwd", "plain"),
    (
        "..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd",
        "etc-passwd",
        "url-encoded",
    ),
    (
        "..%252F..%252F..%252F..%252F..%252F..%252F..%252F..%252Fetc%252Fpasswd",
        "etc-passwd",
        "double-encoded",
    ),
    ("/etc/passwd", "etc-passwd", "absolute"),
    (
        "....//....//....//....//....//....//....//....//etc/passwd",
        "etc-passwd",
        "nested-dots",
    ),
    (
        "..;/..;/..;/..;/..;/..;/..;/..;/etc/passwd",
        "etc-passwd",
        "semicolon",
    ),
    (
        "../../../../../../../../etc/passwd%00",
        "etc-passwd",
        "null-byte",
    ),
    (
        "..\\..\\..\\..\\..\\..\\..\\..\\windows\\win.ini",
        "win-ini",
        "plain",
    ),
    (
        "..%5C..%5C..%5C..%5C..%5C..%5C..%5C..%5Cwindows%5Cwin.ini",
        "win-ini",
        "url-encoded",
    ),
    (
        "..%255C..%255C..%255C..%255C..%255C..%255C..%255C..%255Cwindows%255Cwin.ini",
        "win-ini",
        "double-encoded",
    ),
    ("C:\\Windows\\win.ini", "win-ini", "absolute"),
];

type Site = Box<dyn Fn(&str) -> CheckResponse + Send + Sync>;

struct Fake {
    site: Site,
    sent: Mutex<Vec<String>>,
    reports: Mutex<Vec<ReportRequest>>,
}

fn answer(status: u16, body: &[u8], flow: u64) -> CheckResponse {
    let mut headers = Headers::new();
    headers.push("Content-Type", "text/plain");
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

impl OpRunner for Fake {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let OpRequest::Check(op) = request else {
            panic!("only check ops are expected");
        };
        let value = match op {
            CheckOp::Send(edit) => {
                let payload = String::from_utf8_lossy(&edit.payload).into_owned();
                let count = {
                    let mut sent = self.sent.lock().expect("lock");
                    sent.push(payload.clone());
                    sent.len() as u64
                };
                let mut response = (self.site)(&payload);
                if response.flow.is_some() {
                    response.flow = Some(FlowId(100 + count));
                }
                CheckValue::Response(Box::new(response))
            }
            CheckOp::Baseline => CheckValue::Baseline(vec![
                answer(200, b"Welcome to documents\n", 10),
                answer(200, b"Welcome to documents\n", 11),
            ]),
            CheckOp::Report(report) => {
                self.reports.lock().expect("lock").push(*report);
                CheckValue::Reported {
                    finding: 1,
                    new: true,
                }
            }
            // bn-3bhm added CheckOp::Readback; only stored checks issue it.
            CheckOp::Readback(_) => unreachable!("only a stored check uses ctx:readback"),
            CheckOp::Oob => unreachable!("only a blind check uses ctx:oob"),
            CheckOp::Timing(_) => {
                unreachable!("the path-traversal check does not use ctx:timing")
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
            .map(|b| {
                ScriptFile::new(
                    ScriptId::new(b.name, Source::Bundled, None),
                    b.text.as_bytes().to_vec(),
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

fn snapshot(response_body: &str) -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    let mut headers = Headers::default();
    headers.push("Content-Type", b"text/plain".to_vec());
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
                    target: "/read?name=readme.txt".into(),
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
                headers,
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
            decoded: response_body.as_bytes().to_vec(),
            raw: None,
        },
        in_scope: true,
    }
}

struct Outcome {
    sent: Vec<String>,
    reports: Vec<ReportRequest>,
}

fn run_on(site: Site) -> Outcome {
    let fake = Arc::new(Fake {
        site,
        sent: Mutex::new(Vec::new()),
        reports: Mutex::new(Vec::new()),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&fake) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, pack()).expect("start");
    let snap = snapshot("Welcome to documents\n");
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .find(|point| point.name == "name")
        .expect("query point");
    let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: String::new(),
            script: "active-path-traversal".to_owned(),
            check: CHECK.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("active-path-traversal".to_owned()),
            depth: 0,
        },
        done: Box::new(move |result| {
            let _ = tx.send((JobId(1), result));
        }),
    })
    .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    result.unwrap_or_else(|e| panic!("the run failed: {e:?}"));
    host.stop();
    let sent = fake.sent.lock().expect("lock").clone();
    let reports = fake.reports.lock().expect("lock").clone();
    Outcome { sent, reports }
}

fn silent(outcome: &Outcome) {
    assert!(
        outcome.reports.is_empty(),
        "no finding expected: {:?}",
        outcome.reports
    );
}

#[test]
fn every_required_variant_is_confirmed_by_file_shape() {
    for (payload, signature, variant) in PROBES {
        let body = if signature == "etc-passwd" {
            PASSWD
        } else {
            WIN_INI
        };
        let site: Site = Box::new(move |input| {
            if input == payload {
                answer(200, body.as_bytes(), 0)
            } else {
                answer(404, b"no such file\n", 0)
            }
        });
        let outcome = run_on(site);
        assert_eq!(outcome.reports.len(), 1, "{payload}: {:?}", outcome.sent);
        let report = &outcome.reports[0];
        assert_eq!(report.confidence, teapot_core::findings::Confidence::Firm);
        assert_eq!(report.detail["kind"], signature);
        assert_eq!(report.detail["variant"], variant);
        assert_eq!(report.detail["confirmed"], true);
        assert_eq!(report.evidence.len(), 5, "baseline + two hits + control");
        assert_eq!(outcome.sent.last().map(String::as_str), Some(payload));
    }
}

#[test]
fn the_payload_set_is_read_only_local_and_has_all_four_forms() {
    let outcome = run_on(Box::new(|_| answer(404, b"no such file\n", 0)));
    silent(&outcome);
    assert_eq!(outcome.sent[0], CONTROL);
    assert_eq!(
        outcome.sent[1..],
        PROBES.map(|(payload, _, _)| payload),
        "the complete bounded payload set"
    );
    for payload in &outcome.sent {
        let lower = payload.to_ascii_lowercase();
        assert!(!lower.contains("http://") && !lower.contains("https://"));
        assert!(!lower.contains("write") && !lower.contains("delete"));
    }
    for required in ["plain", "url-encoded", "double-encoded", "absolute"] {
        assert!(PROBES.iter().any(|(_, _, variant)| *variant == required));
    }
}

/// bn-384g9: the account's full name may be in any charset.
#[test]
fn a_passwd_file_in_any_charset_is_found() {
    for name in [&b"Op\xe9rateur"[..], "Opérateur".as_bytes()] {
        let file = [b"root:x:0:0:", name, b":/root:/bin/sh\n"].concat();
        let outcome = run_on(Box::new(move |input| {
            if input == PROBES[0].0 {
                answer(200, &file, 0)
            } else {
                answer(404, b"no such file\n", 0)
            }
        }));
        assert_eq!(outcome.reports.len(), 1, "{name:?}");
        assert_eq!(outcome.reports[0].detail["kind"], "etc-passwd");
    }
}

#[test]
fn a_status_change_without_a_signature_is_silent() {
    let outcome = run_on(Box::new(|input| {
        if input == CONTROL {
            answer(404, b"missing\n", 0)
        } else {
            answer(200, b"generic error page\n", 0)
        }
    }));
    silent(&outcome);
}

#[test]
fn a_signature_on_the_control_page_is_silent() {
    let outcome = run_on(Box::new(|_| answer(200, PASSWD.as_bytes(), 0)));
    silent(&outcome);
    assert_eq!(outcome.sent, [CONTROL], "the control ends the run");
}

#[test]
fn one_odd_file_shaped_answer_is_not_confirmed() {
    let hits = std::sync::atomic::AtomicUsize::new(0);
    let outcome = run_on(Box::new(move |input| {
        if input == PROBES[0].0 && hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            answer(200, PASSWD.as_bytes(), 0)
        } else {
            answer(404, b"missing\n", 0)
        }
    }));
    silent(&outcome);
    assert_eq!(outcome.sent, [CONTROL, PROBES[0].0, PROBES[0].0]);
}

#[test]
fn the_finding_keeps_only_shape_and_a_working_verify_rule() {
    let outcome = run_on(Box::new(|input| {
        if input == PROBES[0].0 {
            answer(200, PASSWD.as_bytes(), 0)
        } else {
            answer(404, b"missing\n", 0)
        }
    }));
    let report = &outcome.reports[0];
    let detail = format!("{:?}", report.detail);
    assert!(
        !detail.contains("secret-file-row"),
        "no returned bytes: {detail}"
    );
    assert!(!detail.contains(PROBES[0].0), "no payload value: {detail}");
    let verify = report.detail["verify"].as_str().expect("verify");
    let rule = CompiledRule::parse(verify).expect("response rule");
    let matches = |body: &str| {
        let snap = snapshot(body);
        rule.matches(
            snap.flow.response.as_ref().expect("response"),
            body.as_bytes(),
            true,
        )
    };
    assert!(matches(PASSWD));
    assert!(!matches("no such file\n"));
}

/// How many `../` a payload climbs before it names `etc/passwd` (None when
/// it is not that shape). Evasion forms are not counted.
fn climbs(input: &str) -> Option<usize> {
    let rest = input.strip_suffix("etc/passwd")?;
    let n = rest.matches("../").count();
    (rest == "../".repeat(n)).then_some(n)
}

#[test]
fn a_file_five_levels_down_is_found_by_the_plain_form_and_two_levels_would_not() {
    // DVWA's shape (bn-35jk): the document directory is five levels below
    // the root, so fewer than five `../` stay inside it.
    let site: Site = Box::new(|input| match climbs(input) {
        Some(n) if n >= 5 => answer(200, PASSWD.as_bytes(), 0),
        _ => answer(404, b"no such file\n", 0),
    });
    let outcome = run_on(site);
    assert_eq!(outcome.reports.len(), 1, "{:?}", outcome.sent);
    assert_eq!(outcome.reports[0].detail["variant"], "plain");
    assert_eq!(climbs("../../etc/passwd"), Some(2));
    assert_eq!(outcome.sent.len(), 3, "control, hit, confirmation");
}

#[test]
fn a_filter_that_strips_the_pattern_once_is_found_by_the_nested_form() {
    // `....//` becomes `../` after one pass of `replace("../", "")`.
    let site: Site = Box::new(|input| {
        let once = input.replacen("../", "", usize::MAX);
        if once.starts_with("../") && once.ends_with("etc/passwd") && input.contains("....//") {
            answer(200, PASSWD.as_bytes(), 0)
        } else {
            answer(404, b"no such file\n", 0)
        }
    });
    let outcome = run_on(site);
    assert_eq!(outcome.reports.len(), 1, "{:?}", outcome.sent);
    assert_eq!(outcome.reports[0].detail["variant"], "nested-dots");
}

#[test]
fn a_forced_extension_is_found_by_the_null_byte_form_and_only_there() {
    let site: Site = Box::new(|input| match input.strip_suffix("%00") {
        Some(name) if climbs(name).is_some() => answer(200, PASSWD.as_bytes(), 0),
        _ => answer(404, b"no such file\n", 0),
    });
    let outcome = run_on(site);
    assert_eq!(outcome.reports.len(), 1, "{:?}", outcome.sent);
    assert_eq!(outcome.reports[0].detail["variant"], "null-byte");
}

#[test]
fn the_worst_case_is_thirteen_requests_a_point() {
    // Control, eleven probes, and a confirmation of the last one.
    let outcome = run_on(Box::new(|input| {
        if input == PROBES[10].0 {
            answer(200, WIN_INI.as_bytes(), 0)
        } else {
            answer(404, b"no such file\n", 0)
        }
    }));
    assert_eq!(outcome.reports.len(), 1);
    assert_eq!(outcome.sent.len(), 13);
}
