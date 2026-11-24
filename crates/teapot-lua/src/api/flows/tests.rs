//! `t.flows` against a fake runner: the arguments that reach the engine,
//! the list type, and the hook-state error.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Timing, WireBytes,
};

use super::*;
use crate::check::{CheckHost, install_module};
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::limits::Limits;
use crate::ops::{
    Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpError, OpResult, OpRunner,
};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

fn snapshot(id: u64, path: &str, body: BodyState) -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(id),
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
                    target: path.into(),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
                body: Some(Body::complete_bytes(b"hello".to_vec())),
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
        request_body: body,
        response_body: BodyState::None,
        in_scope: true,
    }
}

/// Records each request and answers it with `answer`.
struct Fake {
    seen: Mutex<Vec<OpRequest>>,
    answer: Box<dyn Fn(&OpRequest) -> OpResult + Send + Sync>,
}

impl OpRunner for Fake {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let result = (self.answer)(&request);
        self.seen.lock().expect("lock").push(request);
        done(result);
    }

    fn cancel(&self, _job: JobId) {}
}

/// Runs `chunk` as a job in the check state and returns its result and
/// the requests the fake saw.
fn run(
    chunk: &str,
    answer: impl Fn(&OpRequest) -> OpResult + Send + Sync + 'static,
) -> (JobResult, Vec<OpRequest>) {
    let fake = Arc::new(Fake {
        seen: Mutex::default(),
        answer: Box::new(answer),
    });
    let host = CheckHost::start(
        Limits::default(),
        Arc::clone(&fake) as Arc<dyn OpRunner>,
        install_module(),
    )
    .expect("start");
    let (tx, rx) = mpsc::channel();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Eval {
            chunk: format!("local t = require('teapot') {chunk}"),
        },
        caller: Caller {
            script: None,
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send(r);
        }),
    })
    .expect("queued");
    let result = rx.recv_timeout(HANG).expect("result");
    host.stop();
    let seen = fake.seen.lock().expect("lock").clone();
    (result, seen)
}

fn three(cut: bool) -> impl Fn(&OpRequest) -> OpResult + Send + Sync {
    move |_| {
        Ok(OpValue::Flows {
            flows: vec![
                snapshot(3, "/v1/orders/3", BodyState::NotRead),
                snapshot(2, "/v1/users/2", BodyState::NotRead),
                snapshot(1, "/v1/orders/1", BodyState::NotRead),
            ],
            cut,
            next: cut.then(|| "1".to_owned()),
        })
    }
}

#[test]
fn the_8_1_command_maps_a_list_to_paths() {
    let chunk = r#"
        local paths = t.flows.list("path:/v1/orders/*"):map(function(f) return f.request.path end)
        assert(#paths == 3, "count " .. #paths)
        return table.concat(paths, ",")
    "#;
    let (result, seen) = run(chunk, three(false));
    assert_eq!(
        result.expect("ok"),
        serde_json::json!("/v1/orders/3,/v1/users/2,/v1/orders/1")
    );
    assert_eq!(
        seen,
        vec![OpRequest::FlowsList {
            filter: "path:/v1/orders/*".into(),
            limit: 1_000,
            after: None,
        }]
    );
}

#[test]
fn the_list_offers_map_filter_each_len_and_says_when_it_was_cut() {
    let chunk = r#"
        local l = t.flows.list("host:shop.example.com", { limit = 3 })
        assert(#l == 3 and l.cut == true and l.next == "1")
        local orders = l:filter(function(f) return f.request.path:find("orders", 1, true) end)
        assert(#orders == 2 and orders.cut == true and orders.next == "1")
        local ids = orders:map(function(f, i) return f.id * 10 + i end)
        assert(ids[1] == 31 and ids[2] == 12)
        local seen = 0
        local back = l:each(function(f, i) seen = seen + i end)
        assert(seen == 6 and back == l)
        -- nil results of map are skipped
        local few = l:map(function(f) if f.id == 2 then return nil end return f.id end)
        assert(#few == 2 and few[2] == 1)
        -- a flow from a list has no bodies
        assert(l[1].request.body == nil and l[1].request.body_state == "not_read")
        -- a wrong callback says what is wrong
        local ok, e = pcall(l.map, l, 5)
        assert(not ok and tostring(e):find("needs a function", 1, true), tostring(e))
        return true
    "#;
    let (result, seen) = run(chunk, three(true));
    assert_eq!(result.expect("ok"), serde_json::json!(true));
    assert!(matches!(
        &seen[0],
        OpRequest::FlowsList {
            limit: 3,
            after: None,
            ..
        }
    ));
}

#[test]
fn an_uncut_list_says_so_and_after_reaches_the_engine() {
    let chunk = r#"
        local l = t.flows.list(nil, { after = "7" })
        assert(l.cut == false and l.next == nil)
        return true
    "#;
    let (result, seen) = run(chunk, three(false));
    assert_eq!(result.expect("ok"), serde_json::json!(true));
    assert_eq!(
        seen,
        vec![OpRequest::FlowsList {
            filter: String::new(),
            limit: 1_000,
            after: Some("7".into()),
        }]
    );
}

#[test]
fn bad_arguments_raise_before_anything_is_asked() {
    let chunk = r#"
        local function fails(f, needle)
          local ok, e = pcall(f)
          assert(not ok and tostring(e):find(needle, 1, true), tostring(e))
        end
        fails(function() t.flows.list("x", { limit = 0 }) end, "limit must be 1 to 10000")
        fails(function() t.flows.list("x", { limit = 10001 }) end, "limit must be 1 to 10000")
        fails(function() t.flows.list("x", { limit = "5" }) end, "limit must be an integer")
        fails(function() t.flows.list(5) end, "the filter is a string")
        fails(function() t.flows.list("x", 5) end, "the options are a table")
        fails(function() t.flows.get("abc") end, "flow number")
        fails(function() t.flows.get(0) end, "flow number")
        fails(function() t.flows.get() end, "flow number")
        return true
    "#;
    let (result, seen) = run(chunk, three(false));
    assert_eq!(result.expect("ok"), serde_json::json!(true));
    assert!(seen.is_empty(), "{seen:?}");
}

#[test]
fn the_largest_limit_is_allowed() {
    let (result, seen) = run(
        "t.flows.list('', { limit = 10000 }); return true",
        three(false),
    );
    assert_eq!(result.expect("ok"), serde_json::json!(true));
    assert!(matches!(
        &seen[0],
        OpRequest::FlowsList { limit: 10_000, .. }
    ));
}

#[test]
fn get_returns_a_flow_with_its_bodies_and_a_missing_flow_raises() {
    let chunk = r#"
        local f = t.flows.get(42)
        assert(f.id == 42 and f.request.body == "hello" and f.request.body_state == "buffered")
        assert(t.flows.get("42").id == 42)
        local ok, e = pcall(t.flows.get, 7)
        assert(not ok and e.reason == "no-such-flow" and e.code == 1, tostring(e))
        assert(e.fix == "teapot flows list")
        return f.request.path
    "#;
    let (result, seen) = run(chunk, |request| match request {
        OpRequest::FlowsGet { id } if id.0 == 42 => Ok(OpValue::Flow(Box::new(snapshot(
            42,
            "/v1/orders/42",
            BodyState::Buffered {
                decoded: b"hello".to_vec(),
                raw: None,
            },
        )))),
        _ => Err(OpError {
            code: 1,
            reason: "no-such-flow".into(),
            message: "no flow 7".into(),
            fix: Some("teapot flows list".into()),
        }),
    });
    assert_eq!(result.expect("ok"), serde_json::json!("/v1/orders/42"));
    assert_eq!(seen.len(), 3);
}

#[test]
fn in_a_hook_both_raise_the_defined_error_and_pcall_catches_it() {
    let lua = mlua::Lua::new();
    lua.globals()
        .set("t", crate::api::module(&lua, Role::Hook).expect("module"))
        .expect("set");
    let (ok, list, get): (bool, String, String) = lua
        .load(
            r#"
            local a, e1 = pcall(t.flows.list, "path:/x")
            local b, e2 = pcall(t.flows.get, 1)
            return (not a) and (not b), tostring(e1), tostring(e2)
            "#,
        )
        .eval()
        .expect("runs");
    assert!(ok);
    assert!(
        list.contains("t.flows.list is not available in hooks"),
        "{list}"
    );
    assert!(
        get.contains("t.flows.get is not available in hooks"),
        "{get}"
    );
}

#[test]
fn outside_a_coroutine_it_raises_the_defined_error() {
    let lua = mlua::Lua::new();
    lua.globals()
        .set("t", crate::api::module(&lua, Role::Check).expect("module"))
        .expect("set");
    let message: String = lua
        .load(r#"local ok, e = pcall(t.flows.list, ""); return tostring(e)"#)
        .eval()
        .expect("runs");
    assert!(
        message.contains("t.flows.list must be called inside"),
        "{message}"
    );
}

#[test]
fn the_reference_lists_both_as_check_only() {
    for name in ["t.flows.list", "t.flows.get"] {
        let entry = crate::api::reference::entry(name).expect("listed");
        assert_eq!(
            entry.availability,
            crate::api::reference::Availability::CheckOnly
        );
    }
}
