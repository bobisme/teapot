//! The bundled second-order checks `xss.stored` and `ssti.stored`
//! (`bundled/active-stored.lua`; bn-3bhm) run on built answers through a
//! fake sender: the submission is kept by a fake site and shown on a fake
//! read-back page. Found when the page shows the live form, silent on an
//! escaped display, on a marker echoed as text and on a product beside no
//! marker. The same checks against the testbed through a real scan are
//! `teapot-engine`'s `lab/active_stored.rs`.
//!
//! The harness is a trimmed copy of the one of `bundled_ssti_tests.rs`, with
//! `ctx:readback` answered from the stored value.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use teapot_core::findings::Confidence;
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
};
use teapot_core::points::{Options, points};

use super::*;
use crate::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, ReadPage, ReadbackResult, ReportRequest,
    ResponseClass,
};
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner, OpValue};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

/// The run's random letters, as the engine would draw them.
const NONCE: &str = "qwertyuiop";

/// What the read-back page makes of the stored value: its content type
/// (none when empty, a field for each line) and body.
type Board = Box<dyn Fn(&str) -> (&'static str, String) + Send + Sync>;

/// Answers each check op and keeps what the check did.
struct Fake {
    board: Board,
    /// `Some(word)`: `ctx:readback` is refused with that word.
    refuse: Option<&'static str>,
    sent: Mutex<Vec<String>>,
    readbacks: Mutex<u32>,
    reports: Mutex<Vec<ReportRequest>>,
}

fn answer(ctype: &str, body: &[u8], flow: u64) -> CheckResponse {
    let mut headers = Headers::new();
    for value in ctype.lines() {
        headers.push("Content-Type", value);
    }
    CheckResponse {
        class: ResponseClass::Answered,
        status: Some(200),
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
                self.sent.lock().expect("lock").push(payload);
                // The submission's own answer shows nothing of the value.
                CheckValue::Response(Box::new(answer("text/html", b"<p>saved</p>", 100)))
            }
            CheckOp::Readback(request) => {
                *self.readbacks.lock().expect("lock") += 1;
                assert_eq!(request.from.len(), 1, "one submission named");
                assert_eq!(request.from[0].flow, Some(FlowId(100)));
                let result = self.refuse.map_or_else(
                    || {
                        let stored = self.sent.lock().expect("lock").last().cloned();
                        let (ctype, body) = (self.board)(&stored.unwrap_or_default());
                        ReadbackResult {
                            pages: vec![
                                ReadPage {
                                    path: "/other".to_owned(),
                                    response: answer("text/html", b"<p>nothing here</p>", 200),
                                },
                                ReadPage {
                                    path: "/board".to_owned(),
                                    response: answer(ctype, body.as_bytes(), 201),
                                },
                            ],
                            read: 2,
                            unread: 0,
                            cap: 8,
                            refused: None,
                            message: None,
                            unread_reasons: Vec::new(),
                        }
                    },
                    |word| ReadbackResult {
                        refused: Some(word.to_owned()),
                        message: Some("refused".to_owned()),
                        cap: 8,
                        ..ReadbackResult::default()
                    },
                );
                CheckValue::Readback(Box::new(result))
            }
            CheckOp::Report(report) => {
                self.reports.lock().expect("lock").push(*report);
                CheckValue::Reported {
                    finding: 1,
                    new: true,
                }
            }
            CheckOp::Baseline | CheckOp::Timing(_) | CheckOp::Oob => {
                unreachable!("the stored checks send no baseline, no timing and no oob")
            }
        };
        done(Ok(OpValue::Check(value)));
    }

    fn cancel(&self, _job: JobId) {}
}

/// The bundled scripts, loaded as the engine loads them.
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
        for (p, f) in prepared.iter().zip(&files) {
            assert!(p.is_ok(), "{}: {p:?}", f.id.name);
        }
        let plan: Vec<Planned> = files
            .iter()
            .map(|f| Planned {
                name: f.id.name.clone(),
                choice: Choice::New,
            })
            .collect();
        commit(lua, Generation(1), &plan).map_err(|e| mlua::Error::runtime(format!("{e:?}")))?;
        Ok(())
    })
}

/// The base flow: `GET /comment?text=tea`.
fn snapshot() -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-12-14T10:00:00Z","headers_done":null,"body_done":null}"#,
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
                    target: "/comment?text=tea".into(),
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
            decoded: b"<p>saved</p>".to_vec(),
            raw: None,
        },
        in_scope: true,
    }
}

/// What one run did.
struct Outcome {
    sent: Vec<String>,
    readbacks: u32,
    reports: Vec<ReportRequest>,
    result: JobResult,
}

fn run(check: &str, nonce: &str, board: Board, refuse: Option<&'static str>) -> Outcome {
    let fake = Arc::new(Fake {
        board,
        refuse,
        sent: Mutex::new(Vec::new()),
        readbacks: Mutex::new(0),
        reports: Mutex::new(Vec::new()),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&fake) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, pack()).expect("start");
    let snap = snapshot();
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .find(|p| p.name == "text")
        .expect("the query point");
    let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: nonce.to_owned(),
            script: "active-stored".to_owned(),
            check: check.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("active-stored".to_owned()),
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send((JobId(1), r));
        }),
    })
    .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    host.stop();
    Outcome {
        sent: fake.sent.lock().expect("lock").clone(),
        readbacks: *fake.readbacks.lock().expect("lock"),
        reports: fake.reports.lock().expect("lock").clone(),
        result,
    }
}

fn run_ok(check: &str, board: Board) -> Outcome {
    let o = run(check, NONCE, board, None);
    if let Err(e) = &o.result {
        panic!("the run failed: {e:?}");
    }
    o
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A board that writes the stored value as it is.
fn raw(ctype: &'static str) -> Board {
    Box::new(move |v: &str| (ctype, format!("<ul><li>{v}</li></ul>")))
}

/// A board that writes the stored value escaped.
fn escaped() -> Board {
    Box::new(|v: &str| ("text/html", format!("<ul><li>{}</li></ul>", escape(v))))
}

/// A board that evaluates `a*b` in the syntaxes `enabled` (open, close),
/// then escapes the result.
fn engine(enabled: &'static [(&'static str, &'static str)]) -> Board {
    Box::new(move |v: &str| {
        let mut text = v.to_owned();
        for (open, close) in enabled {
            while let Some(start) = text.find(open) {
                let Some(len) = text[start + open.len()..].find(close) else {
                    break;
                };
                let inner = &text[start + open.len()..start + open.len() + len];
                let product: Option<i64> = inner.split_once('*').and_then(|(a, b)| {
                    Some(a.trim().parse::<i64>().ok()? * b.trim().parse::<i64>().ok()?)
                });
                let Some(product) = product else { break };
                text.replace_range(
                    start..start + open.len() + len + close.len(),
                    &product.to_string(),
                );
            }
        }
        ("text/html", format!("<p>{}</p>", escape(&text)))
    })
}

fn one(o: &Outcome) -> &ReportRequest {
    assert_eq!(o.reports.len(), 1, "one finding: {:?}", o.reports);
    &o.reports[0]
}

fn silent(o: &Outcome) {
    assert!(o.reports.is_empty(), "no finding expected: {:?}", o.reports);
}

/// Both flows are in the evidence and named in the detail.
fn names_both_flows(r: &ReportRequest) {
    let flows: Vec<u64> = r.evidence.iter().map(|e| e.flow.0).collect();
    assert_eq!(flows, [100, 201], "submission, then the read-back page");
    assert_eq!(r.detail["submitted"], "GET /comment", "{:?}", r.detail);
    assert_eq!(r.detail["read_back"], "GET /board", "{:?}", r.detail);
    assert!(r.detail.get("verify").is_none(), "{:?}", r.detail);
}

// ---- xss.stored -------------------------------------------------------------

#[test]
fn stored_xss_is_found_on_the_read_back_page_with_both_flows() {
    let o = run_ok("xss.stored", raw("text/html; charset=utf-8"));
    assert_eq!(o.sent.len(), 1, "one submission: {:?}", o.sent);
    assert_eq!(o.readbacks, 1);
    let r = one(&o);
    assert_eq!(r.confidence, Confidence::Firm);
    names_both_flows(r);
    let marker = format!("tps{NONCE}a");
    assert_eq!(r.detail["marker"], marker.as_str());
    assert_eq!(r.detail["proof"], "element");
    assert_eq!(
        o.sent[0],
        format!("'\"><tp-{marker}></tp-{marker}>"),
        "an inert custom element holding the marker"
    );
}

#[test]
fn the_xss_payload_is_inert() {
    let o = run_ok("xss.stored", escaped());
    let payload = o.sent[0].to_ascii_lowercase();
    // No script, no URL, and no attribute at all (so no event handler).
    assert!(!payload.contains("script"), "{payload}");
    assert!(!payload.contains(':'), "{payload}");
    assert!(!payload.contains('='), "{payload}");
}

#[test]
fn an_escaped_display_of_the_stored_value_is_silent() {
    silent(&run_ok("xss.stored", escaped()));
}

#[test]
fn the_marker_as_text_alone_is_silent() {
    // The page keeps the marker but drops every tag: no element.
    let board: Board = Box::new(|v: &str| {
        let text: String = v.chars().filter(|c| !"<>".contains(*c)).collect();
        ("text/html", format!("<p>{text}</p>"))
    });
    silent(&run_ok("xss.stored", board));
}

#[test]
fn a_page_that_is_not_html_is_silent_and_one_with_no_type_is_tentative() {
    silent(&run_ok("xss.stored", raw("text/plain")));
    silent(&run_ok("xss.stored", raw("application/json")));
    // bn-384g9: a word in a parameter is no type.
    silent(&run_ok("xss.stored", raw("text/plain; note=\"text/html\"")));
    silent(&run_ok(
        "xss.stored",
        raw("text/plain; note=\"a, text/html\""),
    ));
    // th-3j441l: of several types a browser takes the last valid one.
    for types in ["text/plain, text/html", "text/plain\ntext/html"] {
        let o = run_ok("xss.stored", raw(types));
        assert_eq!(o.reports.len(), 1, "{types}");
        assert_eq!(one(&o).confidence, Confidence::Firm, "{types}");
    }
    let o = run_ok("xss.stored", raw(""));
    assert_eq!(one(&o).confidence, Confidence::Tentative);
}

#[test]
fn a_refused_read_back_ends_the_run_with_no_finding() {
    for word in ["macro-target", "readback-once"] {
        let o = run("xss.stored", NONCE, raw("text/html"), Some(word));
        assert!(o.result.is_ok(), "{:?}", o.result);
        assert_eq!(o.readbacks, 1);
        silent(&o);
    }
}

#[test]
fn markers_are_unique_to_the_run() {
    let a = run("xss.stored", "aaaaaaaaaa", escaped(), None);
    let b = run("xss.stored", "bbbbbbbbbb", escaped(), None);
    assert_ne!(a.sent, b.sent);
    assert!(a.sent[0].contains("tpsaaaaaaaaaaa"), "{:?}", a.sent);
    assert!(b.sent[0].contains("tpsbbbbbbbbbba"), "{:?}", b.sent);
}

#[test]
fn a_run_with_no_random_letters_sends_nothing() {
    for nonce in ["", "short", "UPPERCASEX", "0123456789"] {
        let o = run("xss.stored", nonce, raw("text/html"), None);
        let Err(e) = &o.result else {
            panic!("{nonce:?}: the run should fail");
        };
        assert!(format!("{e:?}").contains("no-random-source"), "{e:?}");
        assert!(o.sent.is_empty(), "{:?}", o.sent);
        assert_eq!(o.readbacks, 0);
    }
}

// ---- ssti.stored ------------------------------------------------------------

#[test]
fn stored_ssti_is_found_in_the_syntax_the_page_evaluates() {
    let o = run_ok("ssti.stored", engine(&[("{{", "}}")]));
    assert_eq!(o.sent.len(), 1, "one submission: {:?}", o.sent);
    let r = one(&o);
    assert_eq!(r.confidence, Confidence::Firm);
    names_both_flows(r);
    assert_eq!(r.detail["syntaxes"], serde_json::json!(["{{ }}"]));
    assert_eq!(r.detail["product"], "1337");
    // Four syntaxes in one value, each after its own marker.
    let m = |c: char| format!("tps{NONCE}{c}");
    assert_eq!(
        o.sent[0],
        format!(
            "{}{{{{7*191}}}} {}${{7*191}} {}<%= 7*191 %> {}#{{7*191}}",
            m('a'),
            m('b'),
            m('c'),
            m('d')
        )
    );
}

#[test]
fn every_evaluated_syntax_is_named() {
    let o = run_ok(
        "ssti.stored",
        engine(&[("{{", "}}"), ("${", "}"), ("<%=", "%>"), ("#{", "}")]),
    );
    assert_eq!(
        one(&o).detail["syntaxes"],
        serde_json::json!(["{{ }}", "${ }", "<%= %>", "#{ }"])
    );
}

#[test]
fn an_escaped_or_plain_display_is_silent() {
    silent(&run_ok("ssti.stored", escaped()));
    silent(&run_ok("ssti.stored", raw("text/html")));
}

#[test]
fn a_product_beside_no_marker_is_silent() {
    // The page holds 1337 by itself and echoes the value as written.
    let board: Board =
        Box::new(|v: &str| ("text/html", format!("<p>1337 {}</p><p>1337</p>", escape(v))));
    silent(&run_ok("ssti.stored", board));
}

#[test]
fn the_evaluated_value_is_found_beside_its_stored_source() {
    // Review cr-1338pw: an edit field shows the stored source, a preview
    // the evaluated value. The product right after the marker is the proof.
    let board: Board = Box::new(|v: &str| {
        let preview = v.replace("{{7*191}}", "1337");
        (
            "text/html",
            format!("<input value=\"{}\"><p>{}</p>", escape(v), escape(&preview)),
        )
    });
    let o = run_ok("ssti.stored", board);
    assert_eq!(one(&o).detail["syntaxes"], serde_json::json!(["{{ }}"]));
}

/// A page of `pad` bytes of harmless text, then `inner`.
fn padded(pad: usize, inner: &str) -> String {
    format!("<p>{}</p>{inner}<p>end</p>", "a".repeat(pad))
}

#[test]
fn a_large_page_is_searched_to_its_end() {
    // Review cr-1338pw: 300 KiB, the stored value after 270 KiB.
    const PAD: usize = 270 * 1024;
    let xss: Board = Box::new(|v: &str| ("text/html", padded(PAD, &format!("<li>{v}</li>"))));
    let o = run_ok("xss.stored", xss);
    assert_eq!(one(&o).detail["proof"], "element");
    let ssti: Board = Box::new(|v: &str| {
        let shown = v.replace("{{7*191}}", "1337");
        (
            "text/html",
            padded(PAD, &format!("<li>{}</li>", escape(&shown))),
        )
    });
    let o = run_ok("ssti.stored", ssti);
    assert_eq!(one(&o).detail["syntaxes"], serde_json::json!(["{{ }}"]));
}
