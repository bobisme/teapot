//! The active ctx in the real check state with a fake runner (bn-2hj1):
//! what reaches the runner, what the script sees, and the registration
//! fields the planner and the ceiling read.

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
use crate::api::check::{CheckKind, CheckReg, DEFAULT_PAYLOADS, Payloads};
use crate::check::CheckHost;
use crate::handoff::{BodyState, OpId};
use crate::limits::Limits;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only.
const HANG: Duration = Duration::from_secs(30);

/// Answers each check op at once and keeps what it saw.
#[derive(Default)]
struct Fake {
    seen: Mutex<Vec<CheckOp>>,
    /// Answer `ctx:baseline` with a scan-given baseline.
    given: bool,
}

fn answered(body: &[u8], flow: u64) -> CheckResponse {
    let mut headers = Headers::new();
    headers.push("Content-Type", "text/plain");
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

/// bn-3bhm: the fake's `ctx:readback` answer: one page read, two unread.
fn one_page_read() -> ReadbackResult {
    ReadbackResult {
        pages: vec![ReadPage {
            path: "/board".to_owned(),
            response: answered(b"the board", 31),
        }],
        read: 1,
        unread: 2,
        cap: 8,
        refused: None,
        message: None,
        unread_reasons: vec!["readback-override-header: carries X-Original-URL".to_owned()],
    }
}

/// bn-283t: the label `ctx:oob` gets from the fake.
fn oob_result() -> OobResult {
    OobResult {
        label: "abcdefghijklmnopqrstuvwxyz".to_owned(),
        http: Some("http://203.0.113.5/abcdefghijklmnopqrstuvwxyz/".to_owned()),
        host: None,
        https: None,
        dns: Some("abcdefghijklmnopqrstuvwxyz.oob.test".to_owned()),
        refused: None,
        message: None,
    }
}

impl OpRunner for Fake {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let OpRequest::Check(op) = request else {
            done(Err(OpError {
                code: 1,
                reason: "unexpected".to_owned(),
                message: "not a check op".to_owned(),
                fix: None,
            }));
            return;
        };
        let value = match &op {
            CheckOp::Send(edit) => match edit.payload.as_slice() {
                b"refuse" => CheckResponse::refused("out-of-scope", "not in scope"),
                b"block" => {
                    let mut r = answered(b"Just a moment...", 30);
                    r.status = Some(403);
                    r.class = ResponseClass::Blocked;
                    r.blocked = Some("cloudflare/cloudflare-mitigated".to_owned());
                    r
                }
                b"end" => {
                    done(Err(OpError {
                        code: 4,
                        reason: "budget".to_owned(),
                        message: "the job's request budget is spent".to_owned(),
                        fix: None,
                    }));
                    self.seen.lock().expect("lock").push(op);
                    return;
                }
                other => {
                    let mut body = b"hello ".to_vec();
                    body.extend_from_slice(other);
                    answered(&body, 20)
                }
            },
            CheckOp::Baseline if self.given => {
                self.seen.lock().expect("lock").push(op);
                let sample = answered(b"hello world", 40);
                let baseline =
                    teapot_core::baseline::Baseline::of(&[sample.sample(), sample.sample()])
                        .expect("baseline");
                done(Ok(OpValue::Check(CheckValue::Given(GivenBaseline {
                    baseline: Arc::new(baseline),
                    flows: vec![FlowId(40), FlowId(41)],
                    blocked: false,
                }))));
                return;
            }
            CheckOp::Baseline => {
                self.seen.lock().expect("lock").push(op);
                done(Ok(OpValue::Check(CheckValue::Baseline(vec![
                    answered(b"hello world", 10),
                    answered(b"hello world", 11),
                ]))));
                return;
            }
            CheckOp::Report(_) => {
                self.seen.lock().expect("lock").push(op);
                done(Ok(OpValue::Check(CheckValue::Reported {
                    finding: 5,
                    new: true,
                })));
                return;
            }
            // bn-3bhm: one page read, two left unread.
            CheckOp::Readback(_) => {
                self.seen.lock().expect("lock").push(op);
                done(Ok(OpValue::Check(CheckValue::Readback(Box::new(
                    one_page_read(),
                )))));
                return;
            }
            // bn-283t: a label with an HTTP URL and a DNS name.
            CheckOp::Oob => {
                self.seen.lock().expect("lock").push(op);
                done(Ok(OpValue::Check(CheckValue::Oob(Box::new(oob_result())))));
                return;
            }
            // bn-bgg0: a confirmation with one control and one delay as
            // evidence.
            CheckOp::Timing(_) => {
                self.seen.lock().expect("lock").push(op);
                done(Ok(OpValue::Check(CheckValue::Timing(Box::new(
                    TimingResult {
                        verdict: TimingResult::CONFIRMED.to_owned(),
                        reason: None,
                        message: "confirmed".to_owned(),
                        confidence: Some(Confidence::Firm),
                        detail: serde_json::json!({"tolerance_ms": 50}),
                        evidence: vec![
                            (answered(b"c", 50), EvidenceRole::Control),
                            (answered(b"d", 51), EvidenceRole::Evidence),
                        ],
                    },
                )))));
                return;
            }
        };
        self.seen.lock().expect("lock").push(op);
        done(Ok(OpValue::Check(CheckValue::Response(Box::new(value)))));
    }

    fn cancel(&self, _job: JobId) {}
}

const PROBE: &str = r#"local t = require("teapot")
t.check.active{
  id = "probe.ctx", title = "Ctx", severity = "low", payloads = 3, baselines = 2,
  run = function(ctx)
    local out = {
      check = ctx.check, name = ctx.point.name, value = ctx.point.value,
      class = ctx.point.class, location = ctx.point.location, path = ctx.flow.request.path,
    }
    local base = ctx:baseline()
    out.samples = base.samples
    local r = ctx:send(ctx.point:with("<x>"))
    out.status, out.rclass, out.body, out.flow = r.status, r.class, r.body, r.flow
    out.ctype = r:header("content-type")
    out.diff, out.verdict = ctx:differs(base, r)
    out.same = ctx:differs(base, ctx:send(ctx.point:with("world")))
    local b = ctx:send(ctx.point:with("block"))
    out.blocked, out.challenge = b.blocked, b.challenge
    out.blocked_diff, out.blocked_verdict = ctx:differs(base, b)
    out.blocked_ref = ctx:differs(b, r)
    local f = ctx:send(ctx.point:with("refuse"))
    out.refused, out.refused_class = f.refused, f.class
    out.refused_diff = ctx:differs(base, f)
    local ok, e = pcall(ctx.timing, ctx, {})
    out.timing = e.reason
    local rep = ctx:report{ confidence = "firm", evidence = { base, r, { b, role = "control" } }, detail = { marker = "<x>" } }
    out.finding, out.new = rep.finding, rep.new
    local bad = {}
    for _, f in ipairs({
      function() ctx:report{ evidence = { r } } end,
      function() ctx:report{ confidence = "firm", severty = "high" } end,
      function() ctx:send("not an edit") end,
      function() ctx.point:with(string.rep("a", 4 * 1024 * 1024 + 1)) end,
      function() ctx.point:with("x", { jwt = 1 }) end,
      function() ctx:differs(r, base) end,
    }) do
      local ok, e = pcall(f)
      bad[#bad + 1] = { ok = ok, reason = type(e) == "table" and e.reason or tostring(e), message = type(e) == "table" and e.message or nil }
    end
    out.bad = bad
    return out
  end,
}
t.check.active{
  id = "probe.timing", title = "Timing", severity = "high", timing = true,
  run = function(ctx)
    local t = ctx:timing{ control = "1", delays = { { ctx.point:with("1 AND SLEEP(3)"), 3 }, { "1 AND SLEEP(6)", 6.5 } } }
    local out = { confirmed = t.confirmed, verdict = t.verdict, reason = t.reason,
                  confidence = t.confidence, tolerance = t.detail.tolerance_ms,
                  evidence = #t.evidence, role = t.evidence[1].role }
    local rep = ctx:report{ confidence = t.confidence, evidence = t.evidence, detail = { timing = t.detail } }
    out.finding = rep.finding
    local bad = {}
    for _, args in ipairs({
      { control = "1" },
      { control = "1", delays = { { "a", 3 } } },
      { control = "1", delays = { { "a", 3 }, { "b", 3 } } },
      { control = "1", delays = { { "a", 0 }, { "b", 3 } } },
      { control = "1", delays = { { "a", 11 }, { "b", 3 } } },
      { control = "1", delays = { { "a", "3" }, { "b", 4 } } },
      { control = 7.5, delays = { { "a", 3 }, { "b", 4 } } },
      { control = "1", delays = { { "a", 3 }, { "b", 4 } }, extra = 1 },
    }) do
      local ok, e = pcall(ctx.timing, ctx, args)
      bad[#bad + 1] = ok and "ok" or e.reason
    end
    out.bad = bad
    return out
  end,
}
t.check.active{
  id = "probe.stored", title = "Stored", severity = "low", stored = true,
  run = function(ctx)
    local out = { markers = {} }
    for i = 1, 3 do out.markers[i] = ctx:marker() end
    local r = ctx:send(ctx.point:with(out.markers[1]))
    local many = {}
    for i = 1, 17 do many[i] = r end
    local bad = {}
    for _, args in ipairs({ {}, { "x" }, { r, ctx.point:with("y") }, many }) do
      local ok, e = pcall(ctx.readback, ctx, args)
      bad[#bad + 1] = ok and "ok" or tostring(e.message)
    end
    local ok, e = pcall(ctx.readback, ctx)
    bad[#bad + 1] = ok and "ok" or tostring(e.message)
    out.bad = bad
    local rb = ctx:readback{ r }
    out.read, out.unread, out.cap, out.pages = rb.read, rb.unread, rb.cap, #rb.pages
    out.path, out.body, out.flow = rb.pages[1].path, rb.pages[1].response.body, rb.pages[1].response.flow
    out.refused = rb.refused == nil
    out.reasons = rb.unread_reasons
    -- 3 made; 61 more reach the cap of 64, the next raises.
    for i = 1, 61 do ctx:marker() end
    local ok, e = pcall(ctx.marker, ctx)
    out.past_cap = ok and "ok" or tostring(e.message)
    return out
  end,
}
t.check.active{
  id = "probe.oob", title = "Oob", severity = "high", oob = true,
  run = function(ctx)
    local cb = ctx:oob()
    local ok, e = pcall(ctx.oob, ctx, "x")
    return { label = cb.label, http = cb.http, host = cb.host, dns = cb.dns,
             refused = cb.refused, bad = ok and "ok" or e.reason }
  end,
}
t.check.active{
  id = "probe.ended", title = "Ended", severity = "low",
  run = function(ctx)
    local ok, e = pcall(ctx.send, ctx, ctx.point:with("end"))
    return { ok = ok, reason = e.reason, code = e.code }
  end,
}
"#;

fn loaded() -> crate::check::Setup {
    Box::new(|lua: &Lua| {
        check_setup(&[])(lua)?;
        let file = ScriptFile::new(
            ScriptId::new("probe", Source::User, None),
            PROBE.as_bytes().to_vec(),
        );
        let prepared = prepare(lua, Generation(1), &[file], &|| {});
        assert!(prepared[0].is_ok(), "{:?}", prepared[0]);
        commit(
            lua,
            Generation(1),
            &[Planned {
                name: "probe".to_owned(),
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
                    target: "/cart?id=3".into(),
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

fn active(id: u64, check: &str, results: &mpsc::Sender<(JobId, JobResult)>) -> Job {
    let results = results.clone();
    let id = JobId(id);
    let snap = snapshot();
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .find(|p| p.name == "id")
        .expect("the query point");
    Job {
        id,
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: "abcdefghij".to_owned(),
            script: "probe".to_owned(),
            check: check.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("probe".to_owned()),
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = results.send((id, r));
        }),
    }
}

fn run(check: &str) -> (serde_json::Value, Vec<CheckOp>) {
    run_with(check, false)
}

fn run_with(check: &str, given: bool) -> (serde_json::Value, Vec<CheckOp>) {
    let fake = Arc::new(Fake {
        given,
        ..Fake::default()
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&fake) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, loaded()).expect("start");
    let (tx, rx) = mpsc::channel();
    host.submit(active(1, check, &tx)).expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    let value = result.expect("run returned");
    let seen = std::mem::take(&mut *fake.seen.lock().expect("lock"));
    (value, seen)
}

/// bn-283t: `ctx:oob()` yields one op and gives the label and the callback
/// names; an argument is refused before anything yields.
#[test]
fn ctx_oob_reaches_the_runner_and_returns_the_label_and_its_names() {
    let (out, seen) = run("probe.oob");
    assert_eq!(out["label"], "abcdefghijklmnopqrstuvwxyz", "{out}");
    assert_eq!(
        out["http"],
        "http://203.0.113.5/abcdefghijklmnopqrstuvwxyz/"
    );
    assert_eq!(out["dns"], "abcdefghijklmnopqrstuvwxyz.oob.test");
    assert!(
        out.get("host").is_none() && out.get("refused").is_none(),
        "{out}"
    );
    assert_eq!(out["bad"], "bad-argument");
    assert_eq!(seen, [CheckOp::Oob], "the bad call never yields");
}

#[test]
fn a_check_sends_compares_and_reports_through_its_ctx() {
    let (out, seen) = run("probe.ctx");
    assert_eq!(out["check"], "probe.ctx");
    assert_eq!(
        (&out["name"], &out["value"], &out["class"], &out["location"]),
        (
            &serde_json::json!("id"),
            &serde_json::json!("3"),
            &serde_json::json!("query"),
            &serde_json::json!("query")
        )
    );
    assert_eq!(out["path"], "/cart");
    assert_eq!(out["samples"], 2);
    assert_eq!(
        (&out["status"], &out["rclass"], &out["body"], &out["flow"]),
        (
            &serde_json::json!(200),
            &serde_json::json!("answered"),
            &serde_json::json!("hello <x>"),
            &serde_json::json!(20)
        )
    );
    assert_eq!(out["ctype"], "text/plain");
    assert_eq!(out["diff"], true, "{out}");
    assert_eq!(out["verdict"]["class"], "different");
    assert_eq!(out["same"], false, "same body as the baseline: {out}");
    // A challenge is data, and never different.
    assert_eq!(out["blocked"], true);
    assert_eq!(out["challenge"], "cloudflare/cloudflare-mitigated");
    assert_eq!(out["blocked_diff"], false);
    assert_eq!(out["blocked_verdict"]["class"], "blocked");
    assert_eq!(out["blocked_ref"], false);
    // A refusal is data too.
    assert_eq!(out["refused"], "out-of-scope");
    assert_eq!(out["refused_class"], "refused");
    assert_eq!(out["refused_diff"], false);
    assert_eq!(out["timing"], "bad-argument", "an empty ctx:timing table");
    assert_eq!(
        (&out["finding"], &out["new"]),
        (&serde_json::json!(5), &serde_json::json!(true))
    );

    let bad = out["bad"].as_array().expect("bad");
    let reasons: Vec<&str> = bad
        .iter()
        .map(|b| b["reason"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(reasons, ["bad-argument"; 6], "{out}");
    assert!(
        bad[0]["message"]
            .as_str()
            .is_some_and(|m| m.contains("needs `confidence`"))
    );
    assert!(
        bad[1]["message"]
            .as_str()
            .is_some_and(|m| m.contains("Did you mean `severity`?"))
    );

    // What reached the runner: the baseline, four sends, one report; no
    // failed call reached it.
    assert_eq!(seen.len(), 6, "{seen:?}");
    assert_eq!(seen[0], CheckOp::Baseline);
    let CheckOp::Send(edit) = &seen[1] else {
        panic!("a send: {seen:?}");
    };
    assert_eq!(
        (edit.payload.as_slice(), edit.jwt, edit.document),
        (b"<x>".as_slice(), false, false)
    );
    let CheckOp::Report(report) = &seen[5] else {
        panic!("a report: {seen:?}");
    };
    assert_eq!(report.confidence, Confidence::Firm);
    assert_eq!(report.detail, serde_json::json!({"marker": "<x>"}));
    let evidence: Vec<(u64, EvidenceRole)> =
        report.evidence.iter().map(|e| (e.flow.0, e.role)).collect();
    assert_eq!(
        evidence,
        [
            (10, EvidenceRole::Baseline),
            (11, EvidenceRole::Baseline),
            (20, EvidenceRole::Evidence),
            (30, EvidenceRole::Control),
        ]
    );
}

#[test]
fn a_scan_given_baseline_compares_and_is_evidence() {
    let (out, seen) = run_with("probe.ctx", true);
    assert_eq!(out["samples"], 2, "{out}");
    assert_eq!(out["diff"], true, "{out}");
    assert_eq!(out["same"], false, "{out}");
    let Some(CheckOp::Report(report)) = seen.last() else {
        panic!("a report: {seen:?}");
    };
    let flows: Vec<(u64, EvidenceRole)> =
        report.evidence.iter().map(|e| (e.flow.0, e.role)).collect();
    assert_eq!(
        flows[..2],
        [(40, EvidenceRole::Baseline), (41, EvidenceRole::Baseline)]
    );
}

#[test]
fn ctx_timing_reaches_the_runner_once_and_its_result_feeds_a_report() {
    let (out, seen) = run("probe.timing");
    assert_eq!(out["confirmed"], true, "{out}");
    assert_eq!(out["verdict"], "confirmed", "{out}");
    assert!(out["reason"].is_null(), "{out}");
    assert_eq!(out["confidence"], "firm", "{out}");
    assert_eq!(out["tolerance"], 50, "{out}");
    assert_eq!(out["evidence"], 2, "{out}");
    assert_eq!(out["role"], "control", "{out}");
    assert_eq!(out["finding"], 5, "{out}");
    assert_eq!(
        out["bad"],
        serde_json::json!(vec!["bad-argument"; 8]),
        "no bad table reaches the engine: {out}"
    );
    assert_eq!(seen.len(), 2, "one timing, one report: {seen:?}");
    let CheckOp::Timing(req) = &seen[0] else {
        panic!("a timing op: {seen:?}");
    };
    assert_eq!(req.control.payload, b"1");
    assert_eq!(req.delays[0].0.payload, b"1 AND SLEEP(3)");
    assert_eq!(req.delays[0].1, Duration::from_secs(3));
    assert_eq!(req.delays[1].1, Duration::from_millis(6_500));
    let CheckOp::Report(report) = &seen[1] else {
        panic!("a report: {seen:?}");
    };
    let flows: Vec<(u64, EvidenceRole)> =
        report.evidence.iter().map(|e| (e.flow.0, e.role)).collect();
    assert_eq!(
        flows,
        [(50, EvidenceRole::Control), (51, EvidenceRole::Evidence)]
    );
    assert_eq!(report.detail["timing"]["tolerance_ms"], 50);
}

#[test]
fn a_timing_check_declares_one_measurement_to_the_planner() {
    let regs = register(
        "t.check.active{ id = 'a.t', title = 'x', severity = 'low', timing = true, run = function() end }\n\
         t.check.active{ id = 'a.u', title = 'x', severity = 'low', run = function() end }",
    )
    .expect("loads");
    assert_eq!(regs[0].spec().map(|s| s.timing), Some(TIMING_PROBES));
    assert_eq!(regs[1].spec().map(|s| s.timing), Some(0));
}

// ---- ctx:marker and ctx:readback (bn-3bhm) ---------------------------------------

#[test]
fn markers_carry_the_runs_letters_and_count_in_letters() {
    let (out, _) = run("probe.stored");
    assert_eq!(
        out["markers"],
        serde_json::json!(["tpsabcdefghija", "tpsabcdefghijb", "tpsabcdefghijc"])
    );
    assert!(
        out["past_cap"]
            .as_str()
            .is_some_and(|m| m.contains("at most 64 markers")),
        "{out}"
    );
}

#[test]
fn ctx_readback_reaches_the_runner_once_with_the_submission_and_returns_pages() {
    let (out, seen) = run("probe.stored");
    let readbacks: Vec<&ReadbackRequest> = seen
        .iter()
        .filter_map(|op| match op {
            CheckOp::Readback(r) => Some(&**r),
            _ => None,
        })
        .collect();
    assert_eq!(readbacks.len(), 1, "bad arguments never yield: {seen:?}");
    let from = &readbacks[0].from;
    assert_eq!(from.len(), 1);
    assert_eq!(
        (from[0].flow, from[0].status),
        (Some(FlowId(20)), Some(200))
    );
    assert_eq!(
        (&out["read"], &out["unread"], &out["cap"], &out["pages"]),
        (
            &serde_json::json!(1),
            &serde_json::json!(2),
            &serde_json::json!(8),
            &serde_json::json!(1)
        )
    );
    assert_eq!(
        (&out["path"], &out["body"], &out["flow"]),
        (
            &serde_json::json!("/board"),
            &serde_json::json!("the board"),
            &serde_json::json!(31)
        )
    );
    assert_eq!(out["refused"], true, "no refusal: {out}");
    assert_eq!(
        out["reasons"],
        serde_json::json!(["readback-override-header: carries X-Original-URL"]),
        "{out}"
    );
    let bad: Vec<String> = serde_json::from_value(out["bad"].clone()).expect("list");
    assert_eq!(bad.len(), 5);
    assert!(bad[0].contains("one list"), "empty list: {bad:?}");
    assert!(bad[1].contains("entry 1 is not a response"), "{bad:?}");
    assert!(bad[2].contains("entry 2 is not a response"), "{bad:?}");
    assert!(bad[3].contains("at most 16"), "{bad:?}");
    assert!(bad[4].contains("one list"), "no argument: {bad:?}");
}

#[test]
fn a_stored_check_declares_its_read_back_to_the_planner() {
    let regs = register(
        "t.check.active{ id = 'a.s', title = 'x', severity = 'low', stored = true, run = function() end }\n\
         t.check.active{ id = 'a.u', title = 'x', severity = 'low', run = function() end }",
    )
    .expect("loads");
    assert!(regs[0].stored);
    assert_eq!(
        regs[0].spec().map(|s| s.readback),
        Some(teapot_core::scan::READBACK_PER_RUN)
    );
    assert!(!regs[1].stored);
    assert_eq!(regs[1].spec().map(|s| s.readback), Some(0));
}

#[test]
fn an_ended_job_raises_its_state_word() {
    let (out, seen) = run("probe.ended");
    assert_eq!(out["ok"], false);
    assert_eq!(out["reason"], "budget");
    assert_eq!(out["code"], 4);
    assert_eq!(seen.len(), 1);
}

#[test]
fn debug_shows_sizes_never_bytes() {
    let edit = PointEdit {
        payload: b"secret-token-value".to_vec(),
        jwt: false,
        document: false,
        append: false,
    };
    let text = format!("{edit:?}");
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("18 bytes"), "{text}");
    let r = answered(b"secret-token-value", 1);
    let text = format!("{r:?}");
    assert!(!text.contains("secret"), "{text}");
    let snap = snapshot();
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .next()
        .expect("a point");
    let call = ActiveCall {
        macro_target: false,
        nonce: String::new(),
        script: "s".to_owned(),
        check: "a.b".to_owned(),
        flow: Arc::new(snap),
        point: Some(point),
        probe: None,
    };
    assert!(!format!("{call:?}").contains("\"3\""));
}

#[test]
fn headers_are_bounded() {
    let mut many = Headers::new();
    for n in 0..(MAX_HEADERS + 50) {
        many.push(format!("x-{n}"), vec![b'a'; MAX_HEADER_VALUE * 2]);
    }
    let bounded = CheckResponse::bounded_headers(&many);
    assert_eq!(bounded.len(), MAX_HEADERS);
    assert!(bounded.iter().all(|h| h.value().len() == MAX_HEADER_VALUE));
}

// ---- Registration fields ----------------------------------------------------------

fn register(text: &str) -> Result<Vec<CheckReg>, String> {
    let lua = Lua::new();
    (check_setup(&[]))(&lua).expect("setup");
    let file = ScriptFile::new(
        ScriptId::new("reg", Source::User, None),
        format!("local t = require('teapot')\n{text}").into_bytes(),
    );
    prepare(&lua, Generation(1), &[file], &|| {})
        .remove(0)
        .map(|r| r.checks)
        .map_err(|e| e.to_string())
}

#[test]
fn active_registration_declares_payloads_baselines_and_flags() {
    let regs = register(
        "t.check.active{ id = 'a.b', title = 'x', severity = 'low', run = function() end }\n\
         t.check.active{ id = 'a.c', title = 'x', severity = 'low', payloads = 5, baselines = 3, \
           needs_reaction = true, foreign_host = true, points = {'header'}, run = function() end }\n\
         t.check.active{ id = 'a.d', title = 'x', severity = 'low', payloads = { thorough = 100 }, \
           run = function() end }\n\
         t.check.passive{ id = 'a.e', title = 'x', severity = 'low', run = function() end }",
    )
    .expect("loads");
    let plain = &regs[0];
    assert_eq!(plain.payloads, DEFAULT_PAYLOADS);
    assert_eq!(
        (plain.baselines, plain.needs_reaction, plain.foreign_host),
        (0, false, false)
    );
    let spec = regs[1].spec().expect("active");
    assert_eq!(spec.payloads, Payloads::flat(5));
    assert_eq!(
        (spec.baselines, spec.needs_reaction, spec.foreign_host),
        (3, true, true)
    );
    assert_eq!(spec.classes, [teapot_core::points::PointClass::Header]);
    assert_eq!(spec.id, "a.c");
    assert_eq!(
        regs[2].payloads,
        Payloads {
            thorough: 100,
            ..DEFAULT_PAYLOADS
        }
    );
    assert_eq!(regs[3].kind, CheckKind::Passive);
    assert!(regs[3].spec().is_none());
}

#[test]
fn the_baseline_ceiling_is_the_baseline_modules_own() {
    assert_eq!(
        usize::try_from(crate::api::check::MAX_BASELINES).ok(),
        Some(teapot_core::baseline::MAX_SAMPLES)
    );
}

#[test]
fn bad_declarations_fail_the_load() {
    for (text, want) in [
        (
            "payloads = -1",
            "`payloads` is a whole number from 0 to 1000",
        ),
        ("payloads = 1001", "from 0 to 1000"),
        ("payloads = 1.5", "from 0 to 1000"),
        ("payloads = { deep = 3 }", "not `deep`"),
        ("payloads = { 3 }", "keyed by integer"),
        ("baselines = 9", "`baselines` is a whole number from 0 to 8"),
        (
            "needs_reaction = 'yes'",
            "`needs_reaction` is true or false",
        ),
        ("foreign_host = 1", "`foreign_host` is true or false"),
        ("stored = 'yes'", "`stored` is true or false"),
    ] {
        let error = register(&format!(
            "t.check.active{{ id = 'a.b', title = 'x', severity = 'low', {text}, run = function() end }}"
        ))
        .expect_err(text);
        assert!(error.contains(want), "{text}: {error}");
    }
    let error = register(
        "t.check.passive{ id = 'a.b', title = 'x', severity = 'low', payloads = 3, run = function() end }",
    )
    .expect_err("passive");
    assert!(error.contains("`payloads` is for active checks"), "{error}");
    let error = register(
        "t.check.passive{ id = 'a.b', title = 'x', severity = 'low', stored = true, run = function() end }",
    )
    .expect_err("passive");
    assert!(error.contains("`stored` is for active checks"), "{error}");
}
