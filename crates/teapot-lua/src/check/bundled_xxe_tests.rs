//! Built-answer tests for the bundled in-band XXE check (bn-3bdi).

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
    ActiveCall, CheckOp, CheckResponse, CheckValue, PointEdit, ReportRequest, ResponseClass,
};
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner, OpValue};
use crate::script::{Generation, ScriptId, Source};

const HANG: Duration = Duration::from_secs(30);
const CHECK: &str = "xxe.inband";
const XML: &str = "<r>tea</r>";
const MARK_A: &str = "tpt-xxe-expanded-4d7a";
const MARK_B: &str = "tpt-xxe-expanded-9c31";
const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\nreturned-secret-row\n";

type Site = Box<dyn Fn(&str) -> CheckResponse + Send + Sync>;

struct Fake {
    site: Site,
    sent: Mutex<Vec<PointEdit>>,
    reports: Mutex<Vec<ReportRequest>>,
}

fn answer(status: u16, body: &[u8], flow: u64) -> CheckResponse {
    let mut headers = Headers::new();
    headers.push("Content-Type", "application/xml");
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
                    sent.push(edit);
                    sent.len() as u64
                };
                let mut response = (self.site)(&payload);
                if response.flow.is_some() {
                    response.flow = Some(FlowId(100 + count));
                }
                CheckValue::Response(Box::new(response))
            }
            CheckOp::Baseline => CheckValue::Baseline(vec![
                answer(200, b"<result><text>tea</text></result>", 10),
                answer(200, b"<result><text>tea</text></result>", 11),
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
            CheckOp::Timing(_) => unreachable!("the XXE check does not use ctx:timing"),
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

fn snapshot() -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    let mut request_headers = Headers::default();
    request_headers.push("Content-Type", b"application/xml".to_vec());
    let mut response_headers = Headers::default();
    response_headers.push("Content-Type", b"application/xml".to_vec());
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
                    method: "POST".into(),
                    target: "/parse".into(),
                    version: HttpVersion::Http11,
                }),
                headers: request_headers,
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
                headers: response_headers,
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
        request_body: BodyState::Buffered {
            decoded: XML.as_bytes().to_vec(),
            raw: None,
        },
        response_body: BodyState::Buffered {
            decoded: b"<result><text>tea</text></result>".to_vec(),
            raw: None,
        },
        in_scope: true,
    }
}

struct Outcome {
    sent: Vec<PointEdit>,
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
    let snap = snapshot();
    let point = points(&snap.flow.request, XML.as_bytes(), &Options::default())
        .into_iter()
        .find(|point| point.location.as_str() == "xml")
        .expect("XML point");
    let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: String::new(),
            script: "active-xxe".to_owned(),
            check: CHECK.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("active-xxe".to_owned()),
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

fn payload(edit: &PointEdit) -> &str {
    std::str::from_utf8(&edit.payload).expect("UTF-8 XML")
}

fn silent(outcome: &Outcome) {
    assert!(
        outcome.reports.is_empty(),
        "no finding expected: {:?}",
        outcome.reports
    );
}

fn vulnerable() -> Site {
    Box::new(|input| {
        if input.contains("file:///etc/passwd") {
            answer(
                200,
                format!("<result><text>{PASSWD}</text></result>").as_bytes(),
                0,
            )
        } else if input.contains(MARK_A) {
            answer(200, format!("<result>{MARK_A}</result>").as_bytes(), 0)
        } else if input.contains(MARK_B) {
            answer(200, format!("<result>{MARK_B}</result>").as_bytes(), 0)
        } else {
            answer(400, b"<error>bad document</error>", 0)
        }
    })
}

#[test]
fn local_file_expansion_is_confirmed_and_named() {
    let outcome = run_on(vulnerable());
    assert_eq!(outcome.sent.len(), 4);
    assert!(outcome.sent.iter().all(|edit| edit.document && !edit.jwt));
    assert_eq!(outcome.reports.len(), 1, "{:?}", outcome.reports);
    let report = &outcome.reports[0];
    assert_eq!(report.confidence, teapot_core::findings::Confidence::Firm);
    assert_eq!(report.detail["technique"], "file entity");
    assert_eq!(report.detail["kind"], "local-account-file-shape");
    assert_eq!(report.detail["confirmed"], 2);
    assert_eq!(
        report.evidence.len(),
        6,
        "two baseline flows, two DTD controls and two file hits"
    );
}

#[test]
fn harmless_internal_expansion_alone_is_silent() {
    let outcome = run_on(Box::new(|input| {
        if input.contains(MARK_A) {
            answer(200, MARK_A.as_bytes(), 0)
        } else if input.contains(MARK_B) {
            answer(200, MARK_B.as_bytes(), 0)
        } else {
            answer(400, b"DTD refused", 0)
        }
    }));
    silent(&outcome);
}

#[test]
fn dtd_refusal_reflection_and_one_odd_answer_are_silent() {
    let safe = run_on(Box::new(|_| {
        answer(
            400,
            b"DOCTYPE declarations are not allowed; /etc/passwd is an example",
            0,
        )
    }));
    silent(&safe);

    let reflected = run_on(Box::new(|input| answer(200, input.as_bytes(), 0)));
    silent(&reflected);

    let hits = std::sync::atomic::AtomicUsize::new(0);
    let odd = run_on(Box::new(move |input| {
        if input.contains("file:///etc/passwd")
            && hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0
        {
            answer(200, PASSWD.as_bytes(), 0)
        } else {
            answer(400, b"DTD refused", 0)
        }
    }));
    silent(&odd);
}

#[test]
fn payloads_are_local_single_entity_documents_only() {
    let outcome = run_on(Box::new(|_| answer(400, b"DTD refused", 0)));
    assert_eq!(outcome.sent.len(), 4);
    for edit in &outcome.sent {
        let text = payload(edit);
        let lower = text.to_ascii_lowercase();
        assert!(edit.document && !edit.jwt);
        assert!(!lower.contains("http://") && !lower.contains("https://"));
        assert!(!text.contains("<!ENTITY %"), "no parameter entity: {text}");
        assert_eq!(text.matches("<!ENTITY").count(), 1, "one entity: {text}");
        assert!(!lower.contains("lol") && !lower.contains("billion"));
        if text.contains("SYSTEM") {
            assert!(text.contains("SYSTEM \"file:///etc/passwd\""), "{text}");
        }
    }
    assert_eq!(
        outcome
            .sent
            .iter()
            .filter(|e| payload(e).contains("SYSTEM"))
            .count(),
        2
    );
}

#[test]
fn findings_keep_shape_not_returned_bytes_and_verify_rules_compile() {
    let file = run_on(vulnerable());
    let report = &file.reports[0];
    let detail = format!("{:?}", report.detail);
    assert!(!detail.contains("returned-secret-row"), "{detail}");
    assert!(!detail.contains("file:///etc/passwd"), "{detail}");
    let verify = report.detail["verify"].as_str().expect("verify");
    let rule = CompiledRule::parse(verify).expect("response rule");
    let snap = snapshot();
    let response = snap.flow.response.as_ref().expect("response");
    assert!(rule.matches(response, PASSWD.as_bytes(), true));
    assert!(!rule.matches(response, b"DOCTYPE refused", true));
    assert!(!rule.matches(response, payload(&file.sent[2]).as_bytes(), true));
}
