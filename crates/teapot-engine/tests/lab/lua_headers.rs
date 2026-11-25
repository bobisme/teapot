//! Lab tests of bn-s57n (M3, notes/m3-layout.md).
//!
//! Headers-phase hooks: an edit on a large body reaches the peer,
//! `flow:stream()`, reading the body raises, scope and pass apply.
//!
//! Through the production HTTP/1 loop with the real Lua host, on the
//! harness of `lua_stage.rs` (bn-39op): scripts loaded by the engine's
//! loader, the stage the engine installs, hook calls answered by
//! [`crate::lua_stage::Blocking`] (virtual time held across the hop to the
//! hook thread) or, for the deadline case, by the engine's own caller.
//!
//! Owner: bn-s57n.

use std::time::Duration;

use teapot_core::flow::{Delivery, Flow, FlowState, Provenance};
use teapot_engine::gate::RelayPolicy;
use teapot_engine::lua::stage::{ERROR_TAG, SKIPPED_TAG, STREAMED_TAG, TIMEOUT_TAG};
use teapot_engine::pipeline::driver::BODY_STAGES_SKIPPED_TAG;
use teapot_engine::pipeline::headers_phase::{BodyLimits, DEFAULT_CAPTURE_CAP};
use teapot_engine::pipeline::provenance::{EDITED_CONTENT_TAG, EDITED_DESTINATION_TAG};
use teapot_lua::error::body_not_read;
use teapot_store::config::lua::LuaConfig;

use crate::lua_stage::{
    APP, APP_IP, HeldHook, STAGING, STAGING_IP, ScriptHost, Setup, THIRD_IP, Waiting, get, has_tag,
    head_of, header, post, run_limited, scope, send, sock,
};

fn setup(host: &ScriptHost) -> Setup<'_> {
    Setup {
        pass: false,
        relay: RelayPolicy::Allow,
        scope: scope(&[APP, STAGING]),
        host,
        waiting: Waiting::Blocking,
    }
}

fn path_of(flow: &Flow) -> String {
    flow.request.line.as_ref().map_or_else(String::new, |l| {
        String::from_utf8_lossy(l.target.as_bytes()).into_owned()
    })
}

fn flow_at<'a>(flows: &'a [Flow], path: &str) -> &'a Flow {
    flows
        .iter()
        .find(|f| path_of(f) == path)
        .unwrap_or_else(|| panic!("no flow for {path}"))
}

// ---- 1. an edit on a body over the buffer limit -------------------------------------

#[test]
fn a_headers_hook_edits_a_header_on_a_body_over_the_buffer_limit_and_the_edit_reaches_the_peer() {
    // Body hooks exist too, so the bodies would be buffered if they fitted:
    // over the limit they are streamed, and only the headers hooks run.
    const HEADS: &str = r"local t = require('teapot')
t.on('request_headers', function(flow)
  flow.request.headers:set('X-Head', 'req')
end)
t.on('response_headers', function(flow)
  flow.response.headers:add('X-Resp', 'resp')
end)
t.on('request', function(flow) flow:tag('request-body-ran') end)
t.on('response', function(flow) flow:tag('response-body-ran') end)
";
    let host = ScriptHost::load(&[("heads", HEADS)]);
    let limits = BodyLimits {
        buffer_limit: 1,
        capture_cap: DEFAULT_CAPTURE_CAP,
    };
    let big = "x".repeat(64);
    let body = format!("{{\"pad\":\"{big}\"}}");
    let sent = body.clone();
    let (ran, net) = run_limited(1, &setup(&host), Some(limits), |_cx, net| async move {
        // A request body of 76 bytes and responses of 2 and 6 bytes: all
        // above the 1-byte buffer limit.
        let posted = send(&net, &post("/upload", APP, &sent)).await;
        let staged = send(&net, &get("/big", STAGING)).await;
        (posted, staged)
    });
    let (posted, staged) = ran.out;
    let posted = posted.expect("reply");
    assert_eq!(posted.body, "ok");
    assert!(posted.head.contains("X-Resp: resp\r\n"), "{}", posted.head);
    let staged = staged.expect("reply");
    assert_eq!(
        staged.body, "staged",
        "the streamed response reached the client"
    );
    assert!(
        staged.head.contains("X-Resp: resp\r\n"),
        "the response header edit reached the client: {}",
        staged.head
    );

    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    let head = head_of(&seen[0]);
    assert!(head.contains("X-Head: req\r\n"), "{head}");
    assert_eq!(seen[0].body, body.as_bytes(), "the body streamed whole");
    let staging = net.handle(sock(STAGING_IP, 80)).requests();
    assert!(head_of(&staging[0]).contains("X-Head: req\r\n"));

    let upload = flow_at(&ran.flows, "/upload");
    assert_eq!(upload.provenance, Provenance::Originated, "a header edit");
    assert!(has_tag(upload, EDITED_CONTENT_TAG));
    assert_eq!(header(&upload.request, "x-head"), None, "as received");
    assert_eq!(
        upload
            .request_sent
            .as_ref()
            .and_then(|r| header(r, "x-head")),
        Some(&b"req"[..]),
        "both forms recorded"
    );
    for flow in &ran.flows {
        assert!(
            has_tag(flow, BODY_STAGES_SKIPPED_TAG),
            "{:?}",
            flow.annotations
        );
        assert!(has_tag(flow, SKIPPED_TAG), "{:?}", flow.annotations);
        assert!(
            !has_tag(flow, "response-body-ran"),
            "no body hook ran on a streamed body: {:?}",
            flow.annotations
        );
        assert_eq!(flow.state, FlowState::Complete);
    }
    assert!(
        !has_tag(upload, "request-body-ran"),
        "{:?}",
        upload.annotations
    );
    // A request with no body section goes through the body phase as usual.
    assert!(has_tag(flow_at(&ran.flows, "/big"), "request-body-ran"));
    // Two flows, a request headers and a response headers call each, and
    // the bodiless GET's request hook.
    assert_eq!(host.set.table.calls_run(), 5);
}

// ---- 2. flow:stream() --------------------------------------------------------------

#[test]
fn flow_stream_makes_an_otherwise_buffered_message_stream_and_the_body_hooks_do_not_run() {
    const STREAMER: &str = r"local t = require('teapot')
t.on('request_headers', { filter = 'path:/up' }, function(flow) flow:stream() end)
t.on('response_headers', { filter = 'path:/down' }, function(flow) flow:stream() end)
t.on('request', function(flow) flow:tag('request-ran') end)
t.on('response', function(flow) flow:tag('response-ran') end)
";
    let host = ScriptHost::load(&[("streamer", STREAMER)]);
    let (ran, net) = run_limited(2, &setup(&host), None, |_cx, net| async move {
        let down = send(&net, &get("/down", APP)).await;
        let up = send(&net, &post("/up", APP, r#"{"a":1}"#)).await;
        let plain = send(&net, &get("/plain", APP)).await;
        (down, up, plain)
    });
    let (down, up, plain) = ran.out;
    for reply in <[_; 3]>::from((down, up, plain)) {
        assert_eq!(reply.expect("reply").body, "ok");
    }
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(
        seen[1].body, br#"{"a":1}"#,
        "the streamed request body went whole"
    );

    let down = flow_at(&ran.flows, "/down");
    assert!(
        has_tag(down, &format!("{STREAMED_TAG}:streamer")),
        "the flow names the script that streamed it: {:?}",
        down.annotations
    );
    assert!(
        has_tag(down, BODY_STAGES_SKIPPED_TAG),
        "{:?}",
        down.annotations
    );
    assert!(has_tag(down, SKIPPED_TAG));
    assert!(
        !has_tag(down, "response-ran"),
        "the response hook did not run"
    );
    assert!(
        has_tag(down, "request-ran"),
        "its request was buffered as usual"
    );
    assert_eq!(
        down.provenance,
        Provenance::Relayed,
        "streaming is not an edit"
    );
    assert_eq!(down.state, FlowState::Complete);
    assert_eq!(
        down.response_sent
            .as_ref()
            .and_then(|r| r.body.as_ref())
            .map(|b| (b.captured_len, b.delivery)),
        Some((2, Delivery::Streamed { from: 0 })),
        "the body was streamed, and captured"
    );

    let up = flow_at(&ran.flows, "/up");
    assert!(has_tag(up, &format!("{STREAMED_TAG}:streamer")));
    assert!(has_tag(up, BODY_STAGES_SKIPPED_TAG));
    assert!(!has_tag(up, "request-ran"), "the request hook did not run");
    assert!(has_tag(up, "response-ran"));
    assert_eq!(up.provenance, Provenance::Relayed);

    let plain = flow_at(&ran.flows, "/plain");
    assert!(has_tag(plain, "request-ran") && has_tag(plain, "response-ran"));
    assert!(
        !has_tag(plain, BODY_STAGES_SKIPPED_TAG),
        "{:?}",
        plain.annotations
    );
    assert!(
        !plain
            .annotations
            .tags
            .iter()
            .any(|t| t.starts_with(STREAMED_TAG)),
        "{:?}",
        plain.annotations
    );
    // /down: response_headers + request; /up: request_headers + response;
    // /plain: request + response. A headers filter that does not match
    // sends nothing.
    assert_eq!(host.set.table.calls_run(), 6);
}

// ---- 3. reading the body raises --------------------------------------------------------

#[test]
fn reading_the_body_in_a_headers_hook_raises_the_documented_error() {
    const CAREFUL: &str = r"local t = require('teapot')
t.on('request_headers', { filter = 'path:/careful' }, function(flow)
  local ok, e = pcall(function() return flow.request.body end)
  if not ok then flow.note = tostring(e) end
  flow:tag(flow.request.body_state)
end)
t.on('response_headers', { filter = 'path:/careful' }, function(flow)
  local ok, e = pcall(function() return flow.response:json() end)
  if not ok then flow:tag('response-raised') end
end)
";
    // No pcall: the hook fails, the flow goes on unedited and is tagged.
    const CARELESS: &str = r"local t = require('teapot')
t.on('request_headers', { filter = 'path:/careless' }, function(flow)
  flow.request.headers:set('X-Before', '1')
  local _ = flow.request:text()
  flow.request.headers:set('X-After', '1')
end)
";
    let host = ScriptHost::load(&[("careful", CAREFUL), ("careless", CARELESS)]);
    let (ran, net) = run_limited(3, &setup(&host), None, |_cx, net| async move {
        let careful = send(&net, &post("/careful", APP, "{}")).await;
        let careless = send(&net, &post("/careless", APP, "{}")).await;
        (careful, careless)
    });
    let (careful, careless) = ran.out;
    assert_eq!(careful.expect("reply").body, "ok");
    assert_eq!(careless.expect("reply").body, "ok", "fail-open");

    let careful = flow_at(&ran.flows, "/careful");
    let note = careful.annotations.note.as_deref().unwrap_or_default();
    assert!(
        note.contains(&body_not_read("flow.request.body", false)),
        "{note}"
    );
    assert!(
        note.contains("t.on(\"request\""),
        "it names the body hook: {note}"
    );
    assert!(has_tag(careful, "not_read"), "{:?}", careful.annotations);
    assert!(has_tag(careful, "response-raised"));
    assert_eq!(careful.provenance, Provenance::Relayed);

    let careless = flow_at(&ran.flows, "/careless");
    assert!(
        has_tag(careless, &format!("{ERROR_TAG}:careless")),
        "{:?}",
        careless.annotations
    );
    // As for a body hook: the failing hook's own edits are not applied.
    let seen = net.handle(sock(APP_IP, 80)).requests();
    let head = head_of(&seen[1]);
    assert!(
        !head.contains("X-Before") && !head.contains("X-After"),
        "{head}"
    );
    assert_eq!(careless.provenance, Provenance::Relayed);
    assert_eq!(seen[1].body, b"{}");
}

// ---- 4. scope and pass -------------------------------------------------------------------

/// The three edits of bn-39op's scope and unit tests, in a hook of `event`.
fn edits_in(event: &str) -> String {
    format!(
        r"local t = require('teapot')
t.on('{event}', {{ filter = 'path:/out' }}, function(flow)
  flow.request.host = 'third.example.net'
end)
t.on('{event}', {{ filter = 'path:/content' }}, function(flow)
  flow.request.headers:set('X-Edited', '1')
end)
t.on('{event}', {{ filter = 'path:/moved' }}, function(flow)
  flow.request.host = 'staging.example.test'
end)
"
    )
}

#[derive(Debug, PartialEq, Eq)]
struct Judged {
    replies: Vec<(u16, Option<String>, String)>,
    ledger: u64,
    handed: u64,
    third: usize,
    app: Vec<bool>,
    flows: Vec<(Provenance, bool, bool, bool)>,
}

fn judged(event: &str, seed: u64) -> Judged {
    let script = edits_in(event);
    let host = ScriptHost::load(&[("edits", script.as_str())]);
    // `relay = "block"`: an edited request is not relayed traffic, so the
    // pass's destination list lets it out and the ledger is the pass's own.
    let setup = Setup {
        pass: true,
        relay: RelayPolicy::Block,
        ..setup(&host)
    };
    let (ran, net) = run_limited(seed, &setup, None, |_cx, net| async move {
        let out = send(&net, &get("/out", APP)).await;
        let content = send(&net, &post("/content", APP, r#"{"qty":1}"#)).await;
        let moved = send(&net, &get("/moved", APP)).await;
        [out, content, moved]
    });
    let replies = ran
        .out
        .iter()
        .map(|r| {
            let r = r.as_ref().expect("reply");
            let body = if r.status == 200 {
                r.body.clone()
            } else {
                String::new()
            };
            (r.status, r.code(), body)
        })
        .collect();
    let app = net
        .handle(sock(APP_IP, 80))
        .requests()
        .iter()
        .map(|r| head_of(r).contains("X-Edited: 1\r\n"))
        .collect();
    Judged {
        replies,
        ledger: ran.ledger,
        handed: ran.handed,
        third: net.handle(sock(THIRD_IP, 80)).requests().len(),
        app,
        flows: ran
            .flows
            .iter()
            .map(|f| {
                (
                    f.provenance,
                    has_tag(f, EDITED_CONTENT_TAG),
                    has_tag(f, EDITED_DESTINATION_TAG),
                    f.request_sent.is_some(),
                )
            })
            .collect(),
    }
}

#[test]
fn scope_and_pass_rules_apply_to_a_headers_phase_edit_exactly_as_to_a_body_phase_edit() {
    let headers = judged("request_headers", 4);
    assert_eq!(
        headers.replies,
        [
            (403, Some("out-of-scope".to_owned()), String::new()),
            (200, None, "ok".to_owned()),
            (200, None, "staged".to_owned()),
        ],
        "{headers:?}"
    );
    assert_eq!(headers.third, 0, "the out-of-scope edit sent nothing");
    assert_eq!(
        (headers.ledger, headers.handed),
        (1, 1),
        "the content edit spent no unit, the move one"
    );
    assert_eq!(headers.app, [true], "only the content edit reached the app");
    assert_eq!(
        headers.flows,
        [
            (Provenance::Originated, false, true, false),
            (Provenance::Originated, true, false, true),
            (Provenance::Originated, false, true, true),
        ]
    );
    let body = judged("request", 4);
    assert_eq!(headers, body, "the same rules, the same outcome");
}

// ---- wire fidelity and limits ----------------------------------------------------------------

#[test]
fn a_headers_hook_that_changes_nothing_leaves_the_wire_bytes_identical() {
    const ELSEWHERE: &str = "local t = require('teapot')\nt.on('start', function() end)\n";
    const READER: &str = r"local t = require('teapot')
t.on('request_headers', function(flow)
  local _ = flow.request.method .. flow.request.path .. #flow.request.headers
  for name, value in flow.request.headers:iter() do local _ = name .. value end
end)
t.on('response_headers', function(flow)
  local _ = flow.response.status .. (flow.response.headers:get('content-length') or '')
end)
";
    let request = "POST /v1/items?x=1 HTTP/1.1\r\nHost: app.example.test\r\nx-Odd-CASE: spaced\r\nX-Dup: 1\r\nx-dup: 2\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"a\":[1,2]}";
    let exchange = |script: &str, seed: u64| {
        let host = ScriptHost::load(&[("s", script)]);
        let (ran, net) = run_limited(seed, &setup(&host), None, move |_cx, net| async move {
            send(&net, request.as_bytes()).await
        });
        let seen = net.handle(sock(APP_IP, 80)).requests();
        let reply = ran.out.expect("reply");
        (
            seen[0].head.clone(),
            seen[0].body.clone(),
            reply.head,
            reply.body,
            ran.flows[0].provenance,
            host.set.table.calls_run(),
        )
    };
    let plain = exchange(ELSEWHERE, 5);
    let hooked = exchange(READER, 5);
    assert_eq!(hooked.5, 2, "both headers hooks ran");
    assert_eq!(hooked.0, plain.0, "request head byte-identical");
    assert_eq!(hooked.1, plain.1, "request body byte-identical");
    assert_eq!(hooked.2, plain.2, "response head byte-identical");
    assert_eq!(hooked.3, plain.3, "response body byte-identical");
    assert_eq!(hooked.4, Provenance::Relayed);
}

#[test]
fn a_headers_hook_is_held_to_the_instruction_limit_and_the_deadline() {
    const SPIN: &str = "local t = require('teapot')\nt.on('request_headers', { filter = 'path:/spin' }, function(flow)\n  flow.request.headers:set('X-Spun', '1')\n  while true do end\nend)\n";
    const HELD: &str = "local t = require('teapot')\nt.on('request_headers', { filter = 'path:/spin' }, function(flow)\n  flow.request.headers:set('X-Spun', '1')\n  teapot_lab_hold()\nend)";
    // The instruction limit: the hook fails, the flow goes on unedited.
    let host = ScriptHost::load(&[("spin", SPIN)]);
    let (ran, net) = run_limited(6, &setup(&host), None, |_cx, net| async move {
        send(&net, &get("/spin", APP)).await
    });
    assert_eq!(ran.out.expect("reply").body, "ok");
    let flow = &ran.flows[0];
    assert!(
        has_tag(flow, &format!("{ERROR_TAG}:spin")),
        "{:?}",
        flow.annotations
    );
    assert!(
        !head_of(&net.handle(sock(APP_IP, 80)).requests()[0]).contains("X-Spun"),
        "the failing hook's own edits are not kept"
    );

    // The deadline: hold the hook after its edit, using the engine's caller.
    let deadline = Duration::from_millis(100);
    let host = ScriptHost::load_with(
        &[("spin", HELD)],
        LuaConfig {
            hook_deadline: deadline,
            hook_instructions: u64::MAX,
            ..LuaConfig::default()
        },
    );
    let hold = HeldHook::install(&host.lua);
    let (ran, _net) = run_limited(
        7,
        &Setup {
            waiting: Waiting::Held(&hold),
            ..setup(&host)
        },
        None,
        |cx, net| async move {
            let began = cx.now();
            let reply = send(&net, &get("/spin", APP)).await;
            let took = Duration::from_nanos(cx.now().duration_since(began));
            (reply.map(|r| r.body), took)
        },
    );
    let (body, took) = ran.out;
    assert_eq!(body.as_deref(), Some("ok"), "fail-open");
    assert!(
        took >= deadline && took < deadline * 2,
        "the flow waited {took:?}, about the deadline"
    );
    let flow = &ran.flows[0];
    assert!(
        has_tag(flow, &format!("{TIMEOUT_TAG}:spin")),
        "{:?}",
        flow.annotations
    );
    assert_eq!(flow.provenance, Provenance::Relayed, "unedited");
    assert_eq!(flow.state, FlowState::Complete);
}
