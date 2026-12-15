//! The bundled active checks of host header injection and CORS origin
//! reflection (`bundled/active-host-cors.lua`; bn-3vn4) on built answers.
//!
//! A fake runner answers every `ctx:send` from a function of the point and
//! the payload, and keeps every operation it saw: what the check sent, how
//! often, and what it reported. The testbed pages are covered end to end by
//! `teapot-engine`'s `lab/active_host_cors.rs`; these tests reach the cases a
//! testbed does not plant (a flaky echo, a challenge, a refusal, hostile
//! bytes).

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
    ActiveCall, CheckOp, CheckResponse, CheckValue, GivenBaseline, ResponseClass,
};
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::limits::Limits;
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only.
const HANG: Duration = Duration::from_secs(30);

const SCRIPT: &str = "active-host-cors";

type Answer = Box<dyn Fn(&str, &str) -> CheckResponse + Send + Sync>;

/// Answers sends from `answer(point name, payload)` and keeps every op.
struct Fake {
    answer: Answer,
    point: String,
    seen: Mutex<Vec<CheckOp>>,
}

fn response(status: u16, headers: &[(&str, &str)], body: &str) -> CheckResponse {
    let mut h = Headers::new();
    for (n, v) in headers {
        h.push(*n, *v);
    }
    CheckResponse {
        class: ResponseClass::Answered,
        status: Some(status),
        headers: h,
        body: body.as_bytes().to_vec(),
        length: body.len() as u64,
        truncated: false,
        elapsed: Duration::from_millis(5),
        blocked: None,
        flow: Some(FlowId(20)),
        refused: None,
        message: None,
    }
}

impl OpRunner for Fake {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let OpRequest::Check(op) = request else {
            panic!("a check op only");
        };
        let value = match &op {
            CheckOp::Send(edit) => {
                let payload = String::from_utf8_lossy(&edit.payload).into_owned();
                CheckValue::Response(Box::new((self.answer)(&self.point, &payload)))
            }
            CheckOp::Baseline => {
                let sample = response(200, &[("Content-Type", "text/html")], "<p>home</p>");
                let baseline =
                    teapot_core::baseline::Baseline::of(&[sample.sample(), sample.sample()])
                        .expect("baseline");
                CheckValue::Given(GivenBaseline {
                    baseline: Arc::new(baseline),
                    flows: vec![FlowId(40), FlowId(41)],
                    blocked: false,
                })
            }
            CheckOp::Report(_) => CheckValue::Reported {
                finding: 5,
                new: true,
            },
            // bn-bgg0 added CheckOp::Timing; these checks never issue it.
            // bn-3bhm added CheckOp::Readback; only stored checks issue it.
            CheckOp::Readback(_) => unreachable!("only a stored check uses ctx:readback"),
            CheckOp::Oob => unreachable!("only a blind check uses ctx:oob"),
            CheckOp::Timing(_) => unreachable!("host/CORS checks do not use ctx:timing"),
        };
        self.seen.lock().expect("lock").push(op);
        done(Ok(OpValue::Check(value)));
    }

    fn cancel(&self, _job: JobId) {}
}

fn loaded() -> Setup {
    Box::new(|lua: &Lua| {
        check_setup(crate::loader::bundled::LIBRARY)(lua)?;
        let b = ALL.iter().find(|b| b.name == SCRIPT).expect("registered");
        let file = ScriptFile::new(
            ScriptId::new(b.name, Source::Bundled, None),
            b.text.as_bytes().to_vec(),
        );
        let prepared = prepare(lua, Generation(1), &[file], &|| {});
        assert!(prepared[0].is_ok(), "{:?}", prepared[0]);
        commit(
            lua,
            Generation(1),
            &[Planned {
                name: b.name.to_owned(),
                choice: Choice::New,
            }],
        )
        .map_err(|e| mlua::Error::runtime(format!("{e:?}")))?;
        Ok(())
    })
}

fn snapshot() -> FlowSnapshot {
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
                scheme: Scheme::Https,
                host: "shop.example.com".to_owned(),
                port: 443,
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: "GET".into(),
                    target: "/account".into(),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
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
        request_body: BodyState::None,
        response_body: BodyState::None,
        in_scope: true,
    }
}

/// What a run left: the payloads sent, and the reports.
struct Ran {
    sent: Vec<String>,
    reports: Vec<crate::api::check_ctx::ReportRequest>,
}

/// Runs `check` at the header point `point` with `answer` as the server.
fn run(
    check: &str,
    point: &str,
    answer: impl Fn(&str, &str) -> CheckResponse + Send + Sync + 'static,
) -> Ran {
    let fake = Arc::new(Fake {
        answer: Box::new(answer),
        point: point.to_ascii_lowercase(),
        seen: Mutex::new(Vec::new()),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&fake) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, loaded()).expect("start");
    let (tx, rx) = mpsc::channel();
    let snap = snapshot();
    let options = Options {
        headers: vec![
            "Host".to_owned(),
            "X-Forwarded-Host".to_owned(),
            "X-Forwarded-For".to_owned(),
            "Origin".to_owned(),
        ],
        session_cookies: Vec::new(),
    };
    let wanted = point.to_ascii_lowercase();
    let at = points(&snap.flow.request, b"", &options)
        .into_iter()
        .find(|p| p.name == wanted)
        .expect("the header point");
    let id = JobId(1);
    host.submit(Job {
        id,
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: String::new(),
            script: SCRIPT.to_owned(),
            check: check.to_owned(),
            flow: Arc::new(snap),
            point: Some(at),
            probe: None,
        })),
        caller: Caller {
            script: Some(SCRIPT.to_owned()),
            depth: 0,
        },
        done: Box::new(move |r: JobResult| {
            let _ = tx.send((id, r));
        }),
    })
    .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    result.expect("the run returned");
    let ops = std::mem::take(&mut *fake.seen.lock().expect("lock"));
    let mut ran = Ran {
        sent: Vec::new(),
        reports: Vec::new(),
    };
    for op in ops {
        match op {
            CheckOp::Send(e) => ran
                .sent
                .push(String::from_utf8_lossy(&e.payload).into_owned()),
            CheckOp::Report(r) => ran.reports.push(*r),
            CheckOp::Baseline | CheckOp::Timing(_) | CheckOp::Readback(_) | CheckOp::Oob => {}
        }
    }
    ran
}

// ---- host.header --------------------------------------------------------------------------

/// A server that builds its links from the forwarded host.
fn reset_page(point: &str, payload: &str) -> CheckResponse {
    if point == "x-forwarded-host" || point == "host" {
        response(
            200,
            &[("Content-Type", "text/html")],
            &format!("<p><a href=\"http://{payload}/confirm?token=1\">reset</a></p>"),
        )
    } else {
        response(200, &[("Content-Type", "text/html")], "<p>home</p>")
    }
}

#[test]
fn a_link_built_from_the_forwarded_host_is_found_firm_with_a_control() {
    let ran = run("host.header", "X-Forwarded-Host", reset_page);
    assert_eq!(ran.sent.len(), 2, "{:?}", ran.sent);
    assert_ne!(ran.sent[0], ran.sent[1], "the control is a different name");
    for v in &ran.sent {
        assert!(v.ends_with(".example.invalid"), "a reserved name: {v}");
    }
    assert_eq!(ran.reports.len(), 1);
    let r = &ran.reports[0];
    assert_eq!(r.confidence, teapot_core::findings::Confidence::Firm);
    assert_eq!(r.detail["appears"], "link");
    assert_eq!(r.detail["control_appears"], "link");
    assert_eq!(
        r.detail["verify"],
        format!("res.body:{}", ran.sent[0]),
        "the retest rule"
    );
    // The baseline, the changed answer and the control.
    assert_eq!(r.evidence.len(), 4, "two baseline samples, answer, control");
    // No body text in the detail: names and kinds only.
    assert!(!r.detail.to_string().contains("confirm"), "{}", r.detail);
}

#[test]
fn the_host_header_point_is_judged_the_same_way() {
    let ran = run("host.header", "Host", reset_page);
    assert_eq!(ran.sent.len(), 2);
    assert_eq!(ran.reports.len(), 1);
}

#[test]
fn a_redirect_to_the_foreign_host_is_found_and_retested_by_its_header() {
    let ran = run("host.header", "X-Forwarded-Host", |_, v| {
        response(
            302,
            &[("Location", &format!("https://{v}/login"))],
            "<p>moved</p>",
        )
    });
    assert_eq!(ran.reports.len(), 1);
    assert_eq!(
        ran.reports[0].detail["verify"],
        format!("res.header:location={}", ran.sent[0])
    );
}

#[test]
fn a_page_that_only_echoes_the_name_as_text_is_tentative() {
    let ran = run("host.header", "X-Forwarded-Host", |_, v| {
        response(200, &[], &format!("<p>debug: forwarded host {v}</p>"))
    });
    assert_eq!(ran.reports.len(), 1);
    assert_eq!(
        ran.reports[0].confidence,
        teapot_core::findings::Confidence::Tentative
    );
    assert_eq!(ran.reports[0].detail["appears"], "echo");
}

#[test]
fn a_page_that_lists_the_request_headers_is_not_host_header_injection() {
    // phpinfo's variable table prints every request header beside its name
    // (bn-g3fx). The value is text, not a URL the server built.
    for (point, row) in [
        ("X-Forwarded-Host", "HTTP_X_FORWARDED_HOST"),
        ("Host", "HTTP_HOST"),
    ] {
        let ran = run("host.header", point, move |_, v| {
            response(
                200,
                &[("Content-Type", "text/html")],
                &format!(
                    "<table><tr><td class=\"e\">{row} </td><td class=\"v\">{v} </td></tr>\n<tr><td class=\"e\">$_SERVER['{row}']</td><td class=\"v\">{v}</td></tr></table>"
                ),
            )
        });
        assert_eq!(ran.reports.len(), 0, "{point}: {:?}", ran.reports);
    }
}

#[test]
fn a_truncated_header_dump_is_not_an_echo() {
    for (point, row) in [
        ("X-Forwarded-Host", "HTTP_X_FORWARDED_HOST"),
        ("Host", "HTTP_HOST"),
    ] {
        let ran = run("host.header", point, move |_, v| {
            let mut r = response(
                200,
                &[("Content-Type", "text/html")],
                &format!(
                    "<table><tr><td class=\"e\">{row} </td><td class=\"v\">{v} </td></tr></table>"
                ),
            );
            r.truncated = true;
            r
        });
        assert_eq!(ran.reports.len(), 0, "{point}: {:?}", ran.reports);
    }
}

#[test]
fn prose_that_names_the_host_is_an_echo_and_is_never_a_header_dump() {
    // A bare label near the value is no dump structure (bn-g3fx).
    for (point, text) in [
        ("Host", "<p>Canonical host: @V@</p>"),
        ("Host", "<p>host=@V@</p>"),
        ("X-Forwarded-Host", "<p>Forwarded host is @V@</p>"),
        ("X-Forwarded-Host", "<p>x-forwarded-host: @V@</p>"),
        // Near misses: another name that ends in the variable, and no separator.
        ("Host", "<p>MYHTTP_HOST:@V@</p>"),
        ("Host", "<p>HTTP_HOST@V@</p>"),
        ("X-Forwarded-Host", "<p>XHTTP_X_FORWARDED_HOST: @V@</p>"),
        ("X-Forwarded-Host", "<p>HTTP_X_FORWARDED_HOST@V@</p>"),
    ] {
        let ran = run("host.header", point, move |_, v| {
            response(
                200,
                &[("Content-Type", "text/html")],
                &text.replace("@V@", v),
            )
        });
        assert_eq!(ran.reports.len(), 1, "{text}: {:?}", ran.reports);
    }
}

#[test]
fn a_cut_body_without_the_name_is_never_a_host_header_report() {
    // Two truncated answers that differ from the baseline and from each
    // other, and show neither name: inconclusive, so nothing is reported (the
    // active-check API has no coverage channel; docs/limits.md says so).
    for point in ["X-Forwarded-Host", "Host"] {
        let ran = run("host.header", point, |_, v| {
            let mut r = response(
                200,
                &[("Content-Type", "text/html")],
                &format!(
                    "<p>{}</p>",
                    "x".repeat(v.len() % 7 + 100 + usize::from(v.contains("4408")))
                ),
            );
            r.truncated = true;
            r
        });
        assert_eq!(ran.reports.len(), 0, "{point}: {:?}", ran.reports);
    }
}

#[test]
fn a_cut_body_that_holds_the_name_still_reports_it() {
    let ran = run("host.header", "X-Forwarded-Host", |_, v| {
        let mut r = response(
            200,
            &[("Content-Type", "text/html")],
            &format!("<a href=\"http://{v}/reset\">reset</a>"),
        );
        r.truncated = true;
        r
    });
    assert_eq!(ran.reports.len(), 1);
    let d = &ran.reports[0].detail;
    assert_eq!(d["appears"], "link", "{d}");
    assert!(d.get("incomplete").is_none(), "{d}");
}

#[test]
fn fifty_labelled_rows_and_one_more_marker_is_not_suppressed() {
    // A server must not steer the dump rule with a large page (bn-g3fx).
    let ran = run("host.header", "X-Forwarded-Host", |_, v| {
        let rows = format!("<td>HTTP_X_FORWARDED_HOST </td><td>{v}</td>\n").repeat(50);
        let body = format!("{rows}<p>Welcome to {v}</p>");
        response(200, &[("Content-Type", "text/html")], &body)
    });
    assert_eq!(ran.reports.len(), 1);
}

#[test]
fn a_header_dump_that_also_builds_a_link_or_prints_the_name_elsewhere_still_counts() {
    // The same dump, but the page also builds a reset link from the header.
    let ran = run("host.header", "X-Forwarded-Host", |_, v| {
        response(
            200,
            &[("Content-Type", "text/html")],
            &format!("<td>X-Forwarded-Host</td><td>{v}</td><a href=\"http://{v}/reset\">reset</a>"),
        )
    });
    assert_eq!(ran.reports.len(), 1);
    assert_eq!(ran.reports[0].detail["appears"], "link");
    // A second echo of the name that no header label sits beside is still an echo.
    let ran = run("host.header", "X-Forwarded-Host", |_, v| {
        response(
            200,
            &[],
            &format!("<td>X-Forwarded-Host</td><td>{v}</td><p>Welcome to {v}</p>"),
        )
    });
    assert_eq!(ran.reports.len(), 1);
}

#[test]
fn a_page_with_a_fixed_site_name_is_silent_after_one_send() {
    let ran = run("host.header", "X-Forwarded-Host", |_, _| {
        response(
            200,
            &[("Content-Type", "text/html")],
            "<a href=\"http://testbed.example.test/confirm\">reset</a>",
        )
    });
    assert_eq!(ran.sent.len(), 1);
    assert_eq!(ran.reports.len(), 0);
}

#[test]
fn an_echo_that_does_not_repeat_for_the_control_is_not_a_finding() {
    let ran = run("host.header", "X-Forwarded-Host", |p, v| {
        if v.contains("9137") {
            reset_page(p, v)
        } else {
            response(200, &[("Content-Type", "text/html")], "<p>home</p>")
        }
    });
    assert_eq!(ran.sent.len(), 2);
    assert_eq!(ran.reports.len(), 0, "one odd answer is not a finding");
}

#[test]
fn a_refused_send_stops_the_host_check_at_once() {
    let ran = run("host.header", "Host", |_, _| {
        CheckResponse::refused("host-disagrees", "the Host disagrees with the target")
    });
    assert_eq!(ran.sent.len(), 1, "never tries another way");
    assert_eq!(ran.reports.len(), 0);
}

#[test]
fn a_challenged_answer_is_never_evidence() {
    let ran = run("host.header", "X-Forwarded-Host", |_, v| {
        let mut r = response(403, &[], &format!("Just a moment {v}"));
        r.class = ResponseClass::Blocked;
        r.blocked = Some("cloudflare/cloudflare-mitigated".to_owned());
        r
    });
    assert_eq!(ran.sent.len(), 1);
    assert_eq!(ran.reports.len(), 0);
}

#[test]
fn the_other_header_points_send_nothing() {
    for point in ["Origin", "X-Forwarded-For"] {
        let ran = run("host.header", point, reset_page);
        assert_eq!(ran.sent.len(), 0, "{point}: {:?}", ran.sent);
        assert_eq!(ran.reports.len(), 0);
    }
}

#[test]
fn a_huge_hostile_body_is_read_in_bounds() {
    // 1 MiB with the pieces of a link and no name: no match, no report.
    let junk = "href=\"//".repeat(128 * 1024);
    let ran = run("host.header", "X-Forwarded-Host", move |_, _| {
        response(200, &[], &junk)
    });
    assert_eq!(ran.sent.len(), 1);
    assert_eq!(ran.reports.len(), 0);
}

// ---- cors.reflect -------------------------------------------------------------------------

fn cors_answer(credentials: bool) -> impl Fn(&str, &str) -> CheckResponse + Send + Sync {
    move |_, origin| {
        let mut h = vec![("Access-Control-Allow-Origin", origin)];
        if credentials {
            h.push(("Access-Control-Allow-Credentials", "true"));
        }
        response(200, &h, "{\"balance\":1}")
    }
}

#[test]
fn an_echoed_origin_with_credentials_is_found_firm_and_high() {
    let ran = run("cors.reflect", "Origin", cors_answer(true));
    assert_eq!(ran.sent.len(), 2);
    assert_ne!(ran.sent[0], ran.sent[1]);
    assert_eq!(ran.reports.len(), 1);
    let r = &ran.reports[0];
    assert_eq!(r.confidence, teapot_core::findings::Confidence::Firm);
    assert_eq!(r.severity, Some(teapot_core::findings::Severity::High));
    assert_eq!(r.detail["credentials"], true);
    assert_eq!(
        r.detail["verify"],
        format!("res.header:access-control-allow-origin={}", ran.sent[0])
    );
}

#[test]
fn an_echoed_origin_without_credentials_is_tentative_and_low() {
    let ran = run("cors.reflect", "Origin", cors_answer(false));
    assert_eq!(ran.reports.len(), 1);
    let r = &ran.reports[0];
    assert_eq!(r.confidence, teapot_core::findings::Confidence::Tentative);
    assert_eq!(r.severity, Some(teapot_core::findings::Severity::Low));
    assert_eq!(r.detail["credentials"], false);
}

#[test]
fn a_fixed_allow_list_origin_is_not_reported() {
    let ran = run("cors.reflect", "Origin", |_, origin| {
        // Only the one partner is echoed; everything else gets no CORS headers.
        if origin == "https://app.testbed.test" {
            response(
                200,
                &[
                    ("Access-Control-Allow-Origin", "https://app.testbed.test"),
                    ("Access-Control-Allow-Credentials", "true"),
                ],
                "{}",
            )
        } else {
            response(200, &[("Vary", "Origin")], "{}")
        }
    });
    assert_eq!(ran.sent.len(), 1, "stops at the first answer");
    assert_eq!(ran.reports.len(), 0);
}

#[test]
fn a_wildcard_or_null_policy_is_left_to_the_passive_pack() {
    for policy in ["*", "null"] {
        let ran = run("cors.reflect", "Origin", move |_, _| {
            response(
                200,
                &[
                    ("Access-Control-Allow-Origin", policy),
                    ("Access-Control-Allow-Credentials", "true"),
                ],
                "{}",
            )
        });
        assert_eq!(ran.reports.len(), 0, "{policy}");
        assert_eq!(ran.sent.len(), 1, "{policy}");
    }
}

#[test]
fn an_echo_that_does_not_repeat_for_the_control_is_not_a_cors_finding() {
    let ran = run("cors.reflect", "Origin", |p, origin| {
        // A cache that kept the first answer.
        if origin.contains("9137") {
            cors_answer(true)(p, origin)
        } else {
            response(
                200,
                &[
                    (
                        "Access-Control-Allow-Origin",
                        "https://tpt-cors-9137.example.invalid",
                    ),
                    ("Access-Control-Allow-Credentials", "true"),
                ],
                "{}",
            )
        }
    });
    assert_eq!(ran.sent.len(), 2);
    assert_eq!(ran.reports.len(), 0);
}

#[test]
fn a_refused_or_challenged_cors_send_gives_nothing() {
    let refused = run("cors.reflect", "Origin", |_, _| {
        CheckResponse::refused("out-of-scope", "not in scope")
    });
    assert_eq!(refused.sent.len(), 1);
    assert_eq!(refused.reports.len(), 0);
    let blocked = run("cors.reflect", "Origin", |_, origin| {
        let mut r = response(403, &[("Access-Control-Allow-Origin", origin)], "challenge");
        r.class = ResponseClass::Blocked;
        r.blocked = Some("cloudflare/cloudflare-mitigated".to_owned());
        r
    });
    assert_eq!(blocked.sent.len(), 1);
    assert_eq!(blocked.reports.len(), 0);
}

#[test]
fn the_cors_check_sends_nothing_at_other_header_points() {
    for point in ["X-Forwarded-Host", "Host", "X-Forwarded-For"] {
        let ran = run("cors.reflect", point, cors_answer(true));
        assert_eq!(ran.sent.len(), 0, "{point}");
    }
}

// ---- The retest rules are valid filters ---------------------------------------------------

#[test]
fn every_verify_rule_parses_as_a_response_filter() {
    use teapot_core::filter::Filter;
    for rule in [
        "res.body:tpt-hdr-9137.example.invalid",
        "res.header:location=tpt-hdr-9137.example.invalid",
        "res.header:access-control-allow-origin=https://tpt-cors-9137.example.invalid",
    ] {
        assert!(Filter::parse(rule).is_ok(), "{rule}");
    }
}
