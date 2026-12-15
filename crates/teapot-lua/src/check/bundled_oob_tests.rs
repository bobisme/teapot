//! Built-answer tests for the bundled blind checks (bn-283t): what each one
//! sends with a label, that every payload is the documented fixed one, and
//! that nothing is sent without a label or after a refusal.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Timing, WireBytes,
};
use teapot_core::points::{Options, points};

use super::*;
use crate::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, OobResult, PointEdit, ResponseClass,
};
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner, OpValue};
use crate::script::{Generation, ScriptId, Source};

const HANG: Duration = Duration::from_secs(30);
const XML: &str = "<r>tea</r>";
const LABEL: &str = "abcdefghijklmnopqrstuvwxyz";
const HTTP: &str = "http://203.0.113.5/abcdefghijklmnopqrstuvwxyz/";
const HOST: &str = "http://abcdefghijklmnopqrstuvwxyz.oob.test/";
const HTTPS: &str = "https://abcdefghijklmnopqrstuvwxyz.oob.test/";
const DNS: &str = "abcdefghijklmnopqrstuvwxyz.oob.test";

struct Fake {
    oob: OobResult,
    /// The send (1-based) answered with a challenge, if any.
    block_at: Option<usize>,
    oob_calls: Mutex<u32>,
    sent: Mutex<Vec<PointEdit>>,
    reports: Mutex<u32>,
}

fn answer(flow: u64) -> CheckResponse {
    CheckResponse {
        class: ResponseClass::Answered,
        status: Some(200),
        headers: Headers::new(),
        body: b"ok".to_vec(),
        length: 2,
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
            CheckOp::Oob => {
                *self.oob_calls.lock().expect("lock") += 1;
                CheckValue::Oob(Box::new(self.oob.clone()))
            }
            CheckOp::Send(edit) => {
                let count = {
                    let mut sent = self.sent.lock().expect("lock");
                    sent.push(edit);
                    sent.len()
                };
                let mut r = answer(100 + count as u64);
                if self.block_at == Some(count) {
                    r.class = ResponseClass::Blocked;
                    r.status = Some(403);
                    r.blocked = Some("cloudflare/cloudflare-mitigated".to_owned());
                }
                CheckValue::Response(Box::new(r))
            }
            CheckOp::Report(_) => {
                *self.reports.lock().expect("lock") += 1;
                CheckValue::Reported {
                    finding: 1,
                    new: true,
                }
            }
            CheckOp::Baseline | CheckOp::Timing(_) | CheckOp::Readback(_) => {
                unreachable!("a blind check sends no baseline, timing or read-back")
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

/// `POST /parse?url=x` with an XML body.
fn snapshot() -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    let mut headers = Headers::default();
    headers.push("Content-Type", b"application/xml".to_vec());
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
                    target: "/parse?url=x".into(),
                    version: HttpVersion::Http11,
                }),
                headers,
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing,
            },
            request_sent: None,
            response: None,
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
        response_body: BodyState::None,
        in_scope: true,
    }
}

fn every_name() -> OobResult {
    OobResult {
        label: LABEL.to_owned(),
        http: Some(HTTP.to_owned()),
        host: Some(HOST.to_owned()),
        https: Some(HTTPS.to_owned()),
        dns: Some(DNS.to_owned()),
        refused: None,
        message: None,
    }
}

fn http_only() -> OobResult {
    OobResult {
        label: LABEL.to_owned(),
        http: Some(HTTP.to_owned()),
        ..OobResult::default()
    }
}

struct Outcome {
    oob_calls: u32,
    sent: Vec<PointEdit>,
    reports: u32,
}

impl Outcome {
    fn payloads(&self) -> Vec<String> {
        self.sent
            .iter()
            .map(|e| String::from_utf8(e.payload.clone()).expect("UTF-8"))
            .collect()
    }
}

fn run(check: &str, location: &str, oob: OobResult, block_at: Option<usize>) -> Outcome {
    let fake = Arc::new(Fake {
        oob,
        block_at,
        oob_calls: Mutex::new(0),
        sent: Mutex::new(Vec::new()),
        reports: Mutex::new(0),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&fake) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, pack()).expect("start");
    let snap = snapshot();
    let point = points(&snap.flow.request, XML.as_bytes(), &Options::default())
        .into_iter()
        .find(|p| p.location.as_str() == location)
        .expect("the point");
    let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: String::new(),
            script: "active-oob".to_owned(),
            check: check.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("active-oob".to_owned()),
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
    let out = Outcome {
        oob_calls: *fake.oob_calls.lock().expect("lock"),
        sent: fake.sent.lock().expect("lock").clone(),
        reports: *fake.reports.lock().expect("lock"),
    };
    assert_eq!(out.reports, 0, "a blind check never reports by itself");
    out
}

#[test]
fn ssrf_sends_each_callback_name_the_server_has_as_the_whole_value() {
    let all = run("ssrf.oob", "query", every_name(), None);
    assert_eq!(all.oob_calls, 1);
    assert_eq!(all.payloads(), [HTTP, HOST, HTTPS, DNS]);
    assert!(all.sent.iter().all(|e| !e.document && !e.append && !e.jwt));
    let plain = run("ssrf.oob", "query", http_only(), None);
    assert_eq!(plain.payloads(), [HTTP]);
}

#[test]
fn xxe_sends_two_external_entity_documents_at_an_xml_point_only() {
    let out = run("xxe.oob", "xml", every_name(), None);
    let docs = out.payloads();
    assert_eq!(
        docs,
        [
            format!(
                r#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY tpt_oob SYSTEM "{HTTP}">]><r>&tpt_oob;</r>"#
            ),
            format!(
                r#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY % tpt_oob SYSTEM "{HTTP}"> %tpt_oob;]><r/>"#
            ),
        ]
    );
    assert!(out.sent.iter().all(|e| e.document));
    assert!(docs.iter().all(|d| !d.contains("file:")));
    // A query point is no XML document: no label is asked for.
    let none = run("xxe.oob", "query", every_name(), None);
    assert_eq!((none.oob_calls, none.sent.len()), (0, 0));
}

#[test]
fn command_injection_runs_only_one_lookup_or_fetch_of_the_label() {
    let out = run("cmdi.oob", "query", every_name(), None);
    let lookup = format!("nslookup {DNS}");
    let fetch = format!("curl -s {HTTP}");
    let shape = |c: &str| format!("127.0.0.1;{c}|{c}&&{c}`{c}`$({c})");
    assert_eq!(out.payloads(), [shape(&lookup), shape(&fetch)]);
    // Without DNS, the fetch alone.
    let plain = run("cmdi.oob", "query", http_only(), None);
    assert_eq!(plain.payloads(), [shape(&fetch)]);
    // Every command after a separator is the one lookup or fetch.
    for payload in out.payloads() {
        let rest = payload.strip_prefix("127.0.0.1").expect("the benign start");
        let commands: Vec<&str> = rest
            .split([';', '|', '&', '`', '$', '(', ')'])
            .filter(|c| !c.is_empty())
            .collect();
        assert!(
            commands.iter().all(|c| *c == lookup || *c == fetch),
            "{payload}"
        );
    }
}

#[test]
fn template_injection_sends_only_fetching_constructs() {
    let out = run("ssti.oob", "query", every_name(), None);
    assert_eq!(
        out.payloads(),
        [
            format!(r#"{{fetch file="{HTTP}"}}"#),
            format!(r#"<esi:include src="{HTTP}"/>"#),
        ]
    );
}

#[test]
fn no_label_sends_nothing_and_a_challenge_ends_the_run() {
    for check in ["ssrf.oob", "cmdi.oob", "ssti.oob"] {
        let out = run(
            check,
            "query",
            OobResult::refused("oob-not-configured", "no [oob] server"),
            None,
        );
        assert_eq!((out.oob_calls, out.sent.len()), (1, 0), "{check}");
    }
    let out = run(
        "xxe.oob",
        "xml",
        OobResult::refused("oob-unreachable", "down"),
        None,
    );
    assert_eq!(out.sent.len(), 0);
    let blocked = run("ssrf.oob", "query", every_name(), Some(1));
    assert_eq!(blocked.sent.len(), 1, "nothing after a challenge");
}
