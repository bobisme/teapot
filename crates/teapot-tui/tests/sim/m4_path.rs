//! The M4 views end to end in the simulator. Owner: bn-1eo8 (M4,
//! notes/m4-layout.md).
//!
//! One scripted path, as `m2_path.rs` is for M2, against a stand-in engine
//! with fixture data: open Sitemap, select a node, filter Flows by it, open
//! Sessions, read the matrix, open the surprising cell's diff, close it, run
//! a compare through the dialog and the confirm, see the header's jobs count
//! rise and fall and the matrix read again when the job ends. Each step that
//! matters is a snapshot at 80x24 and 160x48.
//!
//! The stand-in answers by command name and records every call. `sitemap
//! show` is the real offline handler over a project whose site map rows are
//! written directly (as `sitemap_view.rs` does); everything else is answered
//! from memory: `proxy.status` (the header's jobs count), `sessions
//! list|show`, `authz matrix|compare`, `jobs list`, `macros list`, `flows
//! list|show|diff`. It can be told to be gone (every call answers
//! `engine-unreachable`, as the attachment's client does when the engine
//! stops).
//!
//! Beside the path, what the views' own tests (`sitemap_view.rs`,
//! `sessions_view.rs`, `header_session.rs`) left:
//!
//! - the mouse on the new widgets: tree expanders and rows (and the wheel)
//!   after a resize, the matrix's cells and wheel, the panel names, a
//!   session line, the header's `jobs: N`, the compare dialog's choices;
//! - the new views' keys in help and in the footer;
//! - a compare dry run that selects no flow: the status line says so and
//!   nothing is asked;
//! - Enter on an evidence flow that the Flows filter hides (the filter is
//!   cleared, the flow selected), and on one the flow list does not hold at
//!   all (a toast);
//! - a resize between 80x24 and 160x48 in the middle of each panel and of
//!   the tree: the selection stays on screen;
//! - terminals smaller than 80x24 (what the product does is pinned below);
//! - the engine going away while the Sessions view is open, and coming back;
//! - from the lead's hand-over notes: an IPv6 host and a non-default port,
//!   more than [`MAX_OPEN`] open branches, the follower behind in words, a
//!   session paused by another client while the TUI is open, and the
//!   80-column header with everything in it.
//!
//! The stall test of the two views (the UI stalled 10 s while the store
//! changes; resident memory flat as `stall.rs` measures it) needs a real
//! engine under load and is `#[ignore]`d with the other stall tests; see
//! [`a_ui_stalled_10_s_on_the_sitemap_and_sessions_views_holds_its_rss`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::flows::{FlowCount, FlowRow, FlowsListArgs};
use teapot_api::registry::{
    Advice, AdviceLevel, Client, ClientKind, CollectItems, CommandError, Envelope, ItemSink,
    Request,
};
use teapot_api::socket::protocol::reason;
use teapot_core::diff::{DiffOptions, NoStore, diff_flows};
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Flow, FlowId, FlowState, HttpVersion, Origin, Provenance,
    Request as FlowRequest, RequestLine, Response, StatusLine, Timing, WireBytes,
};
use teapot_engine::commands::{Offline, offline_registry};
use teapot_store::project::ProjectDir;
use teapot_tui::app::App;
use teapot_tui::app::actions::{ACTIONS, SESSIONS, SITEMAP};
use teapot_tui::app::client::{Call, CommandClient, RegistryClient, SharedClient};
use teapot_tui::app::keymap::Keymap;
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{
    Event, Key, KeyCode, LogBuffer, Mouse, MouseKind, Role, Screen, Simulator,
};
use teapot_tui::shell::STATUS_EVERY;
use teapot_tui::views::View;
use teapot_tui::views::sessions::{DIALOG, Panel, SessionLine};
use teapot_tui::views::sitemap::MAX_OPEN;
use time::macros::datetime;

use crate::support::{LARGE, SMALL, assert_snapshot, done, noise_count_reply};

/// A marker the fixture carries where a credential would be (cookie
/// values, a request head): no frame may ever hold it.
const MARKER: &str = "m4-path-cookie-7e3d";

/// The sizes every step is drawn at.
const SIZES: [((u16, u16), &str); 2] = [(SMALL, "80x24"), (LARGE, "160x48")];

fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a handler waited"),
    }
}

// ---- the site map rows ---------------------------------------------------------

/// One row of `sitemap_nodes`: host, scheme, port, method, template.
struct Node {
    host: String,
    scheme: &'static str,
    port: u16,
    method: &'static str,
    template: String,
    count: u32,
}

fn node(method: &'static str, template: &str, count: u32) -> Node {
    Node {
        host: "shop.test".to_owned(),
        scheme: "https",
        port: 443,
        method,
        template: template.to_owned(),
        count,
    }
}

/// The shape key of node number `i`.
fn shape(i: usize) -> String {
    format!("s1-{i:032x}")
}

/// The shop: the index of each node is its shape key's number.
fn shop_nodes() -> Vec<Node> {
    vec![
        node("GET", "/", 1),
        node("GET", "/login", 1),
        node("GET", "/api/orders/{id}", 4),
        node("GET", "/api/invoices/{id}", 3),
        node("GET", "/api/profile", 1),
    ]
}

const ORDERS: usize = 2;
const INVOICES: usize = 3;
const PROFILE: usize = 4;

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// Writes `nodes` into the project's site map, numbering keys from `first`.
fn put(dir: &std::path::Path, nodes: &[Node], first: usize) {
    use std::fmt::Write as _;
    let dir = ProjectDir::new(dir);
    let acquired = dir.acquire("test").expect("acquire");
    let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
    let mut sql = String::from("BEGIN;\n");
    for (i, n) in nodes.iter().enumerate() {
        let _ = writeln!(
            sql,
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, \
             operation, first_at, last_at, count, refused, blocked, statuses, content_types, \
             origins, sessions, in_scope) VALUES ({}, {}, {}, {}, {}, {}, NULL, \
             1763719200000000000, 1763722800000000000, {}, 0, 0, '{{\"200\":1}}', \
             '[\"application/json\"]', '[\"proxy\"]', '[\"alice\"]', 1);",
            quote(&shape(first + i)),
            quote(n.scheme),
            quote(&n.host),
            n.port,
            quote(n.method),
            quote(&n.template),
            n.count,
        );
    }
    sql.push_str("COMMIT;\n");
    conn.execute_batch(&sql).expect("nodes");
}

// ---- the flows -------------------------------------------------------------------

fn flow_row(id: u64, path: &str, status: u16) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-21T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "shop.test",
        "port": 443, "path": path, "status": status, "size": "131b",
        "length": 131, "type": "json", "time": "8ms", "time_ms": 8,
    }))
    .expect("a flow row")
}

/// The shop's flows and their shapes: alice read `/`, logged in, read her
/// order twice, her invoice twice and her profile; the earlier comparison
/// sent the order as bob (59) and anonymously (60), the invoice as bob (63).
fn shop_flows() -> Vec<(String, FlowRow)> {
    vec![
        (shape(0), flow_row(50, "/", 200)),
        (shape(1), flow_row(51, "/login", 200)),
        (shape(ORDERS), flow_row(57, "/api/orders/1001", 200)),
        (shape(ORDERS), flow_row(58, "/api/orders/1001", 200)),
        (shape(ORDERS), flow_row(59, "/api/orders/1001", 200)),
        (shape(ORDERS), flow_row(60, "/api/orders/1001", 401)),
        (shape(INVOICES), flow_row(61, "/api/invoices/1001", 200)),
        (shape(INVOICES), flow_row(62, "/api/invoices/1001", 200)),
        (shape(INVOICES), flow_row(63, "/api/invoices/1001", 403)),
        (shape(PROFILE), flow_row(64, "/api/profile", 200)),
    ]
}

/// A stored flow for the diff: `GET path`, answered `status` with `body`.
fn stored(id: u64, path: &str, cookie: &str, status: u16, body: &str) -> Flow {
    let at = datetime!(2026-11-21 10:00:00 UTC);
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(id),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: None,
        connection: ConnectionFacts::default(),
        request: FlowRequest {
            line: Some(RequestLine {
                method: "GET".into(),
                target: path.into(),
                version: HttpVersion::Http11,
            }),
            headers: [("Host", "shop.test"), ("Cookie", cookie)]
                .into_iter()
                .collect(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: Timing::starting(at),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status,
                reason: "OK".into(),
            }),
            headers: std::iter::once(("Content-Type", "application/json")).collect(),
            body: Some(Body::complete_bytes(body.as_bytes().to_vec())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: Timing {
                start: at,
                headers_done: Some(at + time::Duration::milliseconds(6)),
                body_done: Some(at + time::Duration::milliseconds(8)),
            },
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

/// What `flows diff 57 59` answers: alice's order as alice and as bob, the
/// same body (the IDOR), different cookies. A stored flow is shown whole to
/// its owner (plan 6.6: the store stays complete; only outputs for other
/// people are redacted), so the diff draws the two `Cookie` headers: the
/// fixture's values there are not the marker, which stands for values the
/// TUI must never draw (a session's own fields, the matrix's extras).
fn idor_diff() -> Value {
    let order = r#"{"order":1001,"owner":"alice","total":42}"#;
    let a = stored(57, "/api/orders/1001", "sid=alice-1", 200, order);
    let b = stored(59, "/api/orders/1001", "sid=bob-1", 200, order);
    let diff = diff_flows(&a, &b, &NoStore, &DiffOptions::default());
    let mut value = serde_json::to_value(&diff).expect("the diff serializes");
    value["a"] = json!(57);
    value["b"] = json!(59);
    value["text"] = json!("");
    value
}

// ---- sessions and the matrix -----------------------------------------------------

fn session(name: &str, default: bool, paused: bool) -> Value {
    json!({"name": name, "default": default, "state": if paused { "paused" } else { "active" },
        "cookies": 1, "sends": "cookies-only", "origins": [], "headers": 0, "secrets": 0,
        "login": null, "rule": "status:401", "last_used": null,
        // Never drawn: a stand-in for a field a later engine adds.
        "cookie_value": MARKER})
}

fn paused_show(name: &str, evidence: &[u64]) -> Value {
    json!({"name": name, "default": false, "state": "paused",
        "paused_reason": "logged out twice in a row (status:401)",
        "paused_evidence": evidence, "sends": "cookies-only", "origins": [],
        "cookies": [{"name": "sid", "domain": "shop.test", "host_only": true, "path": "/",
            "expires": null, "secure": false, "http_only": true}],
        "headers": [], "secrets": [], "csrf_tokens": 0, "login": null,
        "logged_out": "status:401", "logins": 0, "created_at": "2026-11-21T09:00:00Z",
        "last_used_at": null})
}

#[allow(
    clippy::too_many_arguments,
    reason = "a test fixture: one argument per field"
)]
fn cell(
    session: &str,
    state: &str,
    mark: &str,
    status: Option<u16>,
    refs: &[u64],
    candidate: Option<u64>,
    surprise: Option<&str>,
    reason: Option<&str>,
) -> Value {
    let diff = match (refs.first(), candidate) {
        (Some(r), Some(c)) => json!(format!("teapot flows diff {r} {c}")),
        _ => Value::Null,
    };
    let mut evidence: Vec<u64> = refs.to_vec();
    evidence.extend(candidate);
    json!({"session": session, "state": state,
        "class": if matches!(state, "reference" | "untested") { Value::Null } else { json!(state) },
        "mark": mark, "reason": reason, "status": status, "length": status.map(|_| 131),
        "similarity": null, "at": status.map(|_| "2026-11-21T10:05:00Z"), "job": 7,
        "flow": refs.first(), "candidate": candidate, "references": refs, "evidence": evidence,
        "diff": diff, "surprising": surprise.is_some(), "surprise": surprise,
        "response_body": MARKER})
}

#[allow(clippy::needless_pass_by_value)] // `vec![...]` at each call reads as the row
fn mrow(i: usize, path: &str, cells: Vec<Value>) -> Value {
    let surprising = cells.iter().any(|c| c["surprising"] == json!(true));
    let reasons: Vec<Value> = cells
        .iter()
        .filter_map(|c| c["surprise"].as_str().map(|s| json!(s)))
        .collect();
    json!({"shape_key": shape(i), "method": "GET", "host": "https://shop.test", "path": path,
        "operation": null, "seen_in": ["alice"], "reference": "alice", "surprising": surprising,
        "reasons": reasons, "cells": cells,
        "flows_command": format!("teapot flows list shape:{}", shape(i)),
        "request_head": format!("Cookie: sid={MARKER}")})
}

/// The matrix of the earlier comparison: bob reads alice's order (the
/// IDOR, surprising), the invoice is denied to bob and anon (the control).
fn matrix_before() -> Vec<Value> {
    vec![
        mrow(
            ORDERS,
            "/api/orders/{id}",
            vec![
                cell("alice", "reference", "R", None, &[], None, None, None),
                cell(
                    "bob",
                    "same",
                    "So",
                    Some(200),
                    &[57, 58],
                    Some(59),
                    Some("seen-only-as"),
                    None,
                ),
                cell(
                    "anon",
                    "denied",
                    "N",
                    Some(401),
                    &[57, 58],
                    Some(60),
                    None,
                    Some("unauthorized"),
                ),
            ],
        ),
        mrow(
            INVOICES,
            "/api/invoices/{id}",
            vec![
                cell("alice", "reference", "R", None, &[], None, None, None),
                cell(
                    "bob",
                    "denied",
                    "N",
                    Some(403),
                    &[61, 62],
                    Some(63),
                    None,
                    Some("forbidden"),
                ),
                cell("anon", "untested", ".", None, &[], None, None, None),
            ],
        ),
    ]
}

/// After the compare this path runs: the profile row is new.
fn matrix_after() -> Vec<Value> {
    let mut rows = matrix_before();
    rows.push(mrow(
        PROFILE,
        "/api/profile",
        vec![
            cell("alice", "reference", "R", None, &[], None, None, None),
            cell(
                "bob",
                "different",
                "D",
                Some(200),
                &[64],
                Some(65),
                None,
                None,
            ),
            cell(
                "anon",
                "denied",
                "N",
                Some(401),
                &[64],
                Some(66),
                None,
                Some("unauthorized"),
            ),
        ],
    ));
    rows
}

// ---- the stand-in engine ---------------------------------------------------------

#[derive(Default)]
struct State {
    calls: Vec<Call>,
    flows: Vec<(String, FlowRow)>,
    sessions: Vec<Value>,
    shows: BTreeMap<String, Value>,
    matrix_sessions: Vec<String>,
    matrix_rows: Vec<Value>,
    /// The rows the matrix has once the running job ends.
    after_job: Option<Vec<Value>>,
    macros: Vec<Value>,
    running: Vec<u64>,
    /// Flows the compare dry run says it would send.
    dry_flows: u64,
    /// Every call answers `engine-unreachable`.
    gone: bool,
    /// The site map's backlog and follower state, laid over the real answer.
    behind: Option<(u64, &'static str)>,
    recording: Option<Value>,
}

/// The stand-in: the real offline registry for `sitemap show`, the rest
/// from [`State`].
#[derive(Clone)]
struct Engine {
    state: Arc<Mutex<State>>,
    registry: Arc<Mutex<RegistryClient<Offline>>>,
}

fn envelope(value: Value) -> Envelope {
    Envelope { value, ..done() }
}

impl State {
    fn matrix(&self, args: &Value) -> Envelope {
        let surprising = args["surprising"].as_bool().unwrap_or(false);
        let limit = usize::try_from(args["limit"].as_u64().unwrap_or(50)).expect("limit");
        let after: usize = args["after"]
            .as_str()
            .map_or(0, |a| a.parse().expect("a cursor"));
        let rows: Vec<&Value> = self
            .matrix_rows
            .iter()
            .filter(|r| !surprising || r["surprising"] == json!(true))
            .collect();
        let page: Vec<Value> = rows
            .iter()
            .skip(after)
            .take(limit)
            .map(|r| (*r).clone())
            .collect();
        let more = after + page.len() < rows.len();
        let empty = self.matrix_rows.is_empty();
        let mut env = envelope(json!({
            "empty": empty, "sessions": self.matrix_sessions,
            "abbreviations": self.matrix_sessions, "sessions_not_shown": 0, "filter": [],
            "surprising_only": surprising, "order": "surprising first", "shown": page.len(),
            "surprising": page.iter().filter(|r| r["surprising"] == json!(true)).count(),
            "more": more, "next_cursor": more.then(|| (after + page.len()).to_string()),
            "rows": page,
            "legend": [
                {"mark": "Sp", "meaning": "public"}, {"mark": "So", "meaning": "seen only as"},
                {"mark": "S!", "meaning": "check"}, {"mark": "D", "meaning": "different"},
                {"mark": "N", "meaning": "denied"}, {"mark": "B", "meaning": "blocked"},
                {"mark": "K", "meaning": "skipped"}, {"mark": "R", "meaning": "reference"},
                {"mark": ".", "meaning": "untested"}],
            "text": format!("the text grid {MARKER}"),
        }));
        if empty {
            env.advice.push(Advice::new(
                AdviceLevel::Info,
                "next",
                "Next: teapot authz compare 'host:shop.test' --sessions bob,anon --wait",
            ));
        }
        env
    }

    /// `flows list`: by `shape:` when the filter names one, else every flow;
    /// newest first, paged by `after`.
    fn flows_list(&self, args: &FlowsListArgs) -> Envelope {
        let key = args.filter.iter().find_map(|f| f.strip_prefix("shape:"));
        let hits: Vec<&FlowRow> = self
            .flows
            .iter()
            .rev()
            .filter(|(s, _)| key.is_none_or(|k| s == k))
            .map(|(_, r)| r)
            .collect();
        if args.count {
            let n = hits.len() as u64;
            let count = FlowCount {
                matched: n,
                at_most: n,
                complete: true,
            };
            return envelope(serde_json::to_value(count).expect("json"));
        }
        let after: Option<u64> = args.after.as_ref().map(|a| a.parse().expect("an id"));
        let limit = args.limit as usize;
        let mut page: Vec<&FlowRow> = hits
            .into_iter()
            .filter(|r| after.is_none_or(|a| r.id < a))
            .take(limit + 1)
            .collect();
        let mut env = envelope(json!([]));
        if page.len() > limit {
            page.truncate(limit);
            let last = page.last().map_or(0, |r| r.id);
            env.advice.push(Advice::new(
                AdviceLevel::Info,
                "next-page",
                format!("after {last}"),
            ));
        }
        env.value = serde_json::to_value(page).expect("json");
        env
    }

    fn flow_show(&self, id: u64) -> Value {
        let path = self
            .flows
            .iter()
            .find(|(_, r)| r.id == id)
            .and_then(|(_, r)| r.path.clone())
            .unwrap_or_else(|| "/".to_owned());
        let info = json!({"kind": "json", "content_type": "application/json", "captured": 2,
            "observed": 2, "shown": 2, "capture": "complete", "decoding": "as-stored",
            "whole": true, "binary": false, "omitted": null, "rest": null});
        json!({
            "id": id, "state": "complete", "origin": "proxy", "provenance": "relayed",
            "method": "GET", "url": format!("https://shop.test{path}"), "status": 200,
            "reason": "OK", "refused": null, "started_at": "2026-11-21T10:00:00Z",
            "time_ms": 8, "error": null, "tags": [], "websocket_messages": null,
            "request_head": format!("GET {path} HTTP/1.1\nHost: shop.test\nCookie: (redacted)"),
            "request_body": "", "request_body_info": info,
            "response_head": "HTTP/1.1 200 OK\nContent-Length: 2", "response_body": "{}",
            "response_body_info": info,
        })
    }

    fn compare(&mut self, args: &Value) -> Value {
        let dry = args["dry_run"].as_bool().unwrap_or(false);
        let sessions: Vec<&str> = args["sessions"].as_str().unwrap_or("").split(',').collect();
        if !dry {
            self.running.push(12);
        }
        let flows = self.dry_flows;
        let units = flows * sessions.len() as u64;
        json!({"job": if dry { Value::Null } else { json!(12) },
            "state": if dry { "planned" } else { "running" }, "dry_run": dry,
            "sessions": sessions, "reference": null, "methods": "get", "matched": flows + 1,
            "flows": flows, "not_taken": 0, "skipped_state_changing": 0,
            "skipped_no_reference": 1, "state_changing_per_session": 0, "units": units,
            "units_left": 100 - units, "max_requests": 10000, "within_ceiling": true,
            "sent": 0, "counts": {"same": 0, "different": 0, "denied": 0, "blocked": 0,
                "skipped": 0},
            "summary": "", "rows": []})
    }

    fn answer(&mut self, call: &Call) -> Result<Envelope, CommandError> {
        let name = call.args["name"].as_str().unwrap_or("").to_owned();
        let value = match call.command.as_str() {
            "proxy.status" => json!({
                "running": true, "project": "/work/shop",
                "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
                "health": {"pending": {"active_jobs": self.running.len(), "index_backlog": null,
                    "playpen_last_drops": null}, "macro_recording": self.recording}
            }),
            "sessions.list" => Value::Array(self.sessions.clone()),
            "sessions.show" => self.shows.get(&name).cloned().unwrap_or_else(|| json!({})),
            "authz.matrix" => return Ok(self.matrix(&call.args)),
            "authz.compare" => self.compare(&call.args),
            "jobs.list" => Value::Array(
                self.running
                    .iter()
                    .map(|id| json!({"id": id, "kind": "authz-compare", "state": "running"}))
                    .collect(),
            ),
            "macros.list" => Value::Array(self.macros.clone()),
            "flows.list" => {
                let args: FlowsListArgs =
                    serde_json::from_value(call.args.clone()).expect("flows.list args");
                return Ok(self.flows_list(&args));
            }
            "flows.show" => {
                let id = call.args["flow"]
                    .as_str()
                    .and_then(|f| f.parse().ok())
                    .or_else(|| call.args["flow"].as_u64())
                    .unwrap_or(0);
                self.flow_show(id)
            }
            "flows.diff" => {
                if call.args["a"] == "57" && call.args["b"] == "59" {
                    idor_diff()
                } else {
                    return Err(CommandError::usage("no-such-flow", "not in this fixture"));
                }
            }
            _ => json!({}),
        };
        Ok(envelope(value))
    }

    /// The job ends: the matrix becomes what the job wrote.
    fn finish_job(&mut self) {
        self.running.clear();
        if let Some(rows) = self.after_job.take() {
            self.matrix_rows = rows;
        }
    }
}

impl Engine {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().expect("lock"))
    }

    fn calls(&self, command: &str) -> Vec<Call> {
        self.with(|s| {
            s.calls
                .iter()
                .filter(|c| c.command == command)
                .cloned()
                .collect()
        })
    }

    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }
}

impl CommandClient for Engine {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let (gone, behind) = self.with(|s| {
            s.calls.push(call.clone());
            (s.gone, s.behind)
        });
        if gone {
            // What the attachment's client answers once the engine stopped.
            return Err(CommandError::system(
                reason::ENGINE_UNREACHABLE,
                teapot_tui::app::attach::ENGINE_STOPPED,
            ));
        }
        if let Some(count) = noise_count_reply(call) {
            return Ok(count);
        }
        if call.command == "sitemap.show" {
            let mut env = self.registry.lock().expect("lock").invoke(call, items)?;
            if let Some((backlog, follower)) = behind {
                env.value["backlog"] = json!(backlog);
                env.value["follower"] = json!(follower);
            }
            return Ok(env);
        }
        self.with(|s| s.answer(call))
    }
}

// ---- the rig -----------------------------------------------------------------------

struct Rig {
    sim: Simulator<App>,
    engine: Engine,
    _feed: Feed,
    _tmp: tempfile::TempDir,
}

/// The app with the real key table over the stand-in: a project holding
/// `nodes` with `shop.test` in scope, `flows` in the flow list and in the
/// stand-in, the shop's sessions and matrix.
fn rig_with(nodes: &[Node], flows: Vec<(String, FlowRow)>) -> Rig {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("shop");
    let at = datetime!(2026-11-21 12:00 UTC);
    let registry = || offline_registry(Some(dir.clone())).expect("registry");
    let context = || Offline::new(Some(dir.clone()));
    let run = |command: &str, args: Value| {
        let request = Request::new(command, args, Client::new(ClientKind::Cli), at);
        block_on(registry().invoke(&context(), &request, &mut CollectItems::default()))
            .unwrap_or_else(|e| panic!("{command}: {e:?}"))
    };
    run("projects.init", json!({}));
    run("scope.add", json!({"target": "shop.test"}));
    put(&dir, nodes, 0);
    let rows: Vec<FlowRow> = flows.iter().map(|(_, r)| r.clone()).collect();
    let state = State {
        flows,
        sessions: vec![session("alice", true, false), session("bob", false, false)],
        matrix_sessions: vec!["alice".into(), "bob".into(), "anon".into()],
        matrix_rows: matrix_before(),
        after_job: Some(matrix_after()),
        macros: vec![
            json!({"name": "login-alice", "status": "verified", "steps": 2, "state_changing": 1,
            "last_run": "2026-11-21T09:30:00Z", "last_run_state": "completed",
            "verified_cleared": false, "reason": null, "line": null, "column": null,
            "error": null}),
        ],
        dry_flows: 4,
        ..State::default()
    };
    let engine = Engine {
        state: Arc::new(Mutex::new(state)),
        registry: Arc::new(Mutex::new(RegistryClient::new(
            registry(),
            context(),
            Box::new(move || at),
        ))),
    };
    let (bridge, feed) = Bridge::new(1_000);
    let mut app = App::new(LogBuffer::default())
        .with_keymap(Keymap::defaults(ACTIONS))
        .with_bridge(bridge)
        .with_client(engine.handle())
        .with_noise_hidden(false);
    app.sitemap_mut().set_refresh_every(Duration::ZERO);
    let mut sim = Simulator::new(app);
    feed.commit(rows);
    sim.event(&Event::Dirty);
    Rig {
        sim,
        engine,
        _feed: feed,
        _tmp: tmp,
    }
}

fn rig() -> Rig {
    rig_with(&shop_nodes(), shop_flows())
}

impl Rig {
    fn key(&mut self, code: KeyCode) {
        self.sim.key(Key::new(code));
    }

    fn press(&mut self, c: char) {
        self.sim.key(Key::char(c));
    }

    fn tick(&mut self, n: usize) {
        for _ in 0..n {
            self.sim.event(&Event::Tick);
        }
    }

    /// One status poll of the shell (the header's `jobs: N`).
    fn poll(&mut self) {
        self.sim
            .model_mut()
            .age_shell(STATUS_EVERY + Duration::from_millis(1));
        self.sim
            .model()
            .sessions_read()
            .set_poll_every(Duration::ZERO);
        self.sim.event(&Event::Tick);
    }

    fn top(&self) -> Option<&'static str> {
        self.sim.model().overlays().top()
    }

    fn status(&self) -> String {
        self.sim.model().shell().status().unwrap_or("").to_owned()
    }

    fn table(&self) -> Vec<u64> {
        self.sim
            .model()
            .bridge()
            .rows()
            .iter()
            .map(|r| r.id)
            .collect()
    }

    fn labels(&self) -> Vec<String> {
        self.sim
            .model()
            .sitemap()
            .labels()
            .into_iter()
            .map(|(_, l)| l)
            .collect()
    }

    /// The selected tree row's index.
    fn position(&self) -> Option<usize> {
        let s = self.sim.model().sitemap();
        let sel = s.selected()?;
        s.idents().iter().position(|i| *i == sel)
    }

    /// Moves the tree's selection to row `at` by the arrow keys.
    fn select_at(&mut self, at: usize) {
        let now = self.position().unwrap_or(0);
        let (code, steps) = if at >= now {
            (KeyCode::Down, at - now)
        } else {
            (KeyCode::Up, now - at)
        };
        for _ in 0..steps {
            self.key(code);
        }
        assert_eq!(self.position(), Some(at), "{:?}", self.labels());
    }

    /// Selects the tree row labelled `label`.
    fn select(&mut self, label: &str) {
        let at = self
            .labels()
            .iter()
            .position(|l| l == label)
            .unwrap_or_else(|| panic!("no row {label:?} in {:?}", self.labels()));
        self.select_at(at);
    }

    /// Selects the endpoint `method path`.
    fn select_node(&mut self, method: &str, path: &str) {
        let at = self
            .sim
            .model()
            .sitemap()
            .idents()
            .iter()
            .position(|i| i.method.as_deref() == Some(method) && i.path == path)
            .unwrap_or_else(|| panic!("no {method} {path} in {:?}", self.labels()));
        self.select_at(at);
    }

    /// Draws both sizes, checks no frame holds the marker, and snapshots
    /// each as `m4_path_<name>_<size>`. Returns the two screens.
    fn shots(&mut self, name: &str) -> [Screen; 2] {
        let screens = SIZES.map(|((w, h), size)| {
            let screen = self.sim.screen(w, h);
            assert_clean(&screen, size);
            assert_snapshot(&format!("m4_path_{name}_{size}"), &screen);
            screen
        });
        // Leave the next step drawn at the small size, as a resize would.
        let _ = self.sim.screen(SMALL.0, SMALL.1);
        screens
    }

    fn resize(&mut self, (w, h): (u16, u16)) -> Screen {
        self.sim.event(&Event::Resize {
            width: w,
            height: h,
        });
        self.sim.screen(w, h)
    }

    fn mouse(&mut self, kind: MouseKind, x: u16, y: u16) {
        self.sim.event(&Event::Mouse(Mouse::new(kind, x, y)));
    }
}

/// No credential marker and no control character in a frame.
fn assert_clean(screen: &Screen, size: &str) {
    let text = screen.text();
    assert!(
        !text.contains(MARKER),
        "a credential marker at {size}:\n{text}"
    );
    assert!(
        !text.contains("7e3d"),
        "part of the marker at {size}:\n{text}"
    );
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "a control character at {size}:\n{text}"
    );
}

/// The screen's text with box borders gone and runs of blanks as one.
fn flat(screen: &Screen) -> String {
    screen
        .text()
        .replace(['│', '┃', '║'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

// ---- the path ------------------------------------------------------------------------

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one continuous session, step by step, is the point of the test"
)]
fn sitemap_node_to_flows_to_the_matrix_diff_and_a_compare_job_in_one_session() {
    let mut r = rig();
    r.poll();
    assert!(
        r.sim
            .screen(SMALL.0, SMALL.1)
            .row(0)
            .contains("session: alice")
    );

    // ---- Sitemap: the tree, then the IDOR endpoint selected.
    r.press('3');
    assert_eq!(r.sim.model().shell().view(), View::Sitemap);
    r.tick(1);
    for want in ["https://shop.test", "/api", "/login"] {
        assert!(
            r.labels().iter().any(|l| l == want),
            "{want}: {:?}",
            r.labels()
        );
    }
    r.shots("sitemap");
    r.select("/api");
    r.press('l');
    r.select("/orders");
    r.key(KeyCode::Right);
    r.select_node("GET", "/api/orders/{id}");
    // The flows pane follows once the selection settles.
    r.tick(3);
    assert_eq!(
        r.sim.model().sitemap().shown_shape(),
        Some(shape(ORDERS).as_str())
    );
    assert_eq!(r.sim.model().sitemap().pane_flows(), [57, 58, 59, 60]);
    let [small, large] = r.shots("sitemap_node");
    for screen in [&small, &large] {
        assert!(screen.contains("4 flows of GET /api/"), "{}", screen.text());
    }

    // ---- Flows filtered by the node.
    r.press('f');
    assert_eq!(r.sim.model().shell().view(), View::Flows);
    let applied = r.sim.model().filter().applied().expect("a filter");
    assert_eq!(applied.text, format!("shape:{}", shape(ORDERS)));
    r.sim.event(&Event::Dirty);
    let mut ids = r.table();
    ids.sort_unstable();
    assert_eq!(ids, [57, 58, 59, 60], "only the node's flows");
    let [small, _] = r.shots("flows");
    assert!(small.contains("/api/orders/1001"), "{}", small.text());
    assert!(!small.contains("/api/profile"), "{}", small.text());

    // ---- Sessions: the sessions, then the matrix.
    r.press('4');
    assert_eq!(r.sim.model().shell().view(), View::Sessions);
    r.tick(1);
    assert_eq!(r.sim.model().sessions().session_names(), ["alice", "bob"]);
    let [small, _] = r.shots("sessions");
    assert!(small.contains("* alice"), "the default: {}", small.text());
    r.key(KeyCode::Tab);
    assert_eq!(r.sim.model().sessions().panel(), Panel::Matrix);
    assert_eq!(r.sim.model().sessions().matrix_rows(), 2);
    let [small, large] = r.shots("matrix");
    for screen in [&small, &large] {
        let text = screen.text();
        assert!(text.contains("GET /api/orders/{id}"), "{text}");
        assert!(text.contains("!So 200"), "the IDOR, marked: {text}");
        assert!(text.contains("N 403"), "the control: {text}");
        let (x, y) = screen.find("!So 200").expect("the cell");
        assert_eq!(
            screen.style_at(x, y).expect("a cell").fg,
            Role::Warning.style().fg
        );
    }

    // ---- The surprising cell's diff, then closed.
    r.key(KeyCode::Right);
    assert_eq!(
        r.sim.model().sessions().selected_cell(),
        Some((shape(ORDERS), "bob".to_owned()))
    );
    let words = flat(&r.sim.screen(LARGE.0, LARGE.1));
    assert!(words.contains("Enter: diff #57 and #59"), "{words}");
    r.key(KeyCode::Enter);
    assert_eq!(r.top(), Some("diff"));
    let diffs = r.engine.calls("flows.diff");
    assert_eq!(diffs.len(), 2);
    assert_eq!(
        (diffs[0].args["a"].clone(), diffs[0].args["b"].clone()),
        (json!("57"), json!("59"))
    );
    let [small, large] = r.shots("diff");
    for screen in [&small, &large] {
        assert!(screen.contains("#57"), "{}", screen.text());
        assert!(screen.contains("#59"), "{}", screen.text());
    }
    r.key(KeyCode::Esc);
    assert_eq!(r.top(), None);
    assert_eq!(r.sim.model().shell().view(), View::Sessions);
    assert_eq!(
        r.sim.model().sessions().selected_cell(),
        Some((shape(ORDERS), "bob".to_owned())),
        "the cursor is where it was"
    );

    // ---- A compare through the dialog and the confirm, on the Flows filter.
    r.press('a');
    assert_eq!(r.top(), Some(DIALOG));
    let [small, large] = r.shots("compare_dialog");
    // Each choice line keeps the dialog's right border (a choice was once
    // drawn to the screen's edge, erasing it and the view beside it).
    for screen in [&small, &large] {
        let (_, top) = screen.find("Flows: ").expect("the dialog");
        let edge = screen.row(top).trim_end().chars().count();
        for name in ["[x] alice", "[x] bob", "[x] anon"] {
            let (_, y) = screen.find(name).expect("a choice");
            let row: Vec<char> = screen.row(y).chars().collect();
            assert_eq!(row.get(edge - 1), Some(&'│'), "{name}:\n{}", screen.text());
        }
    }
    let words = flat(&large);
    assert!(words.contains("[x] alice"), "{words}");
    assert!(words.contains("[x] bob"), "{words}");
    assert!(words.contains("[x] anon (no credentials)"), "{words}");
    // alice off: compare as bob and anon.
    r.press(' ');
    r.key(KeyCode::Enter);
    let dry = r.engine.calls("authz.compare");
    assert_eq!(dry.len(), 1);
    assert_eq!(dry[0].args["dry_run"], true);
    assert_eq!(dry[0].args["sessions"], "bob,anon");
    assert_eq!(dry[0].args["methods"], "get");
    assert_eq!(
        dry[0].args["filter"],
        json!([format!("shape:{}", shape(ORDERS))])
    );
    assert_eq!(r.top(), Some("confirm"));
    let [_, large] = r.shots("compare_confirm");
    let words = flat(&large);
    assert!(words.contains("Compare 4 flows"), "{words}");
    assert!(words.contains("as bob, anon"), "{words}");
    assert!(words.contains("8 requests (8 units; 92 left"), "{words}");
    assert_eq!(
        r.engine.calls("jobs.list").len(),
        0,
        "nothing runs before the yes"
    );
    r.press('y');
    let runs = r.engine.calls("authz.compare");
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[1].args["dry_run"], false);
    assert_eq!(runs[1].args["methods"], "get", "never --methods all");
    assert!(r.status().contains("started as job 12"), "{}", r.status());
    assert_eq!(r.sim.model().sessions().running_jobs(), [12]);

    // ---- The header's jobs count rises with the job ...
    r.poll();
    let [small, large] = r.shots("job_running");
    for screen in [&small, &large] {
        assert!(screen.row(0).contains("jobs: 1"), "{}", screen.text());
    }
    // ... the view asks `jobs list` while it runs, and reads nothing else ...
    r.sim
        .model_mut()
        .sessions_mut()
        .set_job_poll(Duration::ZERO);
    let reads = r.engine.calls("authz.matrix").len();
    r.tick(1);
    assert_ne!(r.engine.calls("jobs.list").len(), 0);
    assert_eq!(r.engine.calls("authz.matrix").len(), reads);
    // ... and when it ends, the matrix is read again and the count goes.
    r.engine.with(State::finish_job);
    r.tick(1);
    assert_eq!(r.engine.calls("authz.matrix").len(), reads + 1);
    assert_eq!(r.sim.model().sessions().running_jobs(), [] as [u64; 0]);
    assert!(r.status().contains("job 12 ended"), "{}", r.status());
    r.poll();
    assert_eq!(r.sim.model().sessions().matrix_rows(), 3);
    let [small, large] = r.shots("refreshed");
    for screen in [&small, &large] {
        assert!(!screen.row(0).contains("jobs"), "{}", screen.text());
        assert!(screen.contains("GET /api/profile"), "{}", screen.text());
        assert!(screen.contains("!So 200"), "{}", screen.text());
    }
    // No call ever asked for a value.
    for call in r.engine.with(|s| s.calls.clone()) {
        assert_ne!(call.args.get("values"), Some(&json!(true)), "{call:?}");
    }
}

// ---- the mouse ---------------------------------------------------------------------

#[test]
fn the_mouse_opens_tree_branches_and_selects_rows_after_a_resize_and_the_wheel_moves() {
    let mut r = rig();
    r.press('3');
    r.tick(1);
    // At 80x24: a click on `/api`'s expander opens it (one branch read).
    let screen = r.resize(SMALL);
    let (x, y) = screen.find("▸ /api").expect("the closed /api row");
    let reads = r.engine.calls("sitemap.show").len();
    r.sim.click(x, y);
    assert_eq!(r.engine.calls("sitemap.show").len(), reads + 1);
    assert!(
        r.labels().iter().any(|l| l == "/orders"),
        "{:?}",
        r.labels()
    );
    // Resized to 160x48: the hit targets are the new frame's.
    let screen = r.resize(LARGE);
    let (x, y) = screen.find("▸ /orders").expect("the closed /orders row");
    r.sim.click(x, y);
    assert!(
        r.sim
            .model()
            .sitemap()
            .idents()
            .iter()
            .any(|i| i.path == "/api/orders/{id}"),
        "{:?}",
        r.labels()
    );
    // A click on a row's text selects it and reads nothing.
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("/login").expect("the /login row");
    let reads = r.engine.calls("sitemap.show").len();
    r.sim.click(x + 2, y);
    let at = r.position().expect("a selection");
    assert_eq!(r.labels()[at], "/login");
    assert_eq!(r.engine.calls("sitemap.show").len(), reads);
    // Back at 80x24: the wheel over the tree moves the selection.
    let screen = r.resize(SMALL);
    let (x, y) = screen.find("https://shop.test").expect("the host row");
    r.select_at(0);
    r.mouse(MouseKind::ScrollDown, x, y);
    assert!(r.position() > Some(0), "the wheel moved it");
    r.mouse(MouseKind::ScrollUp, x, y);
    assert_eq!(r.position(), Some(0));
}

#[test]
fn the_mouse_picks_panels_lines_cells_the_header_jobs_and_the_compare_choices() {
    let mut r = rig();
    r.press('4');
    r.tick(1);
    // A session line.
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("bob").expect("bob's line");
    r.sim.click(x, y);
    assert_eq!(
        r.sim.model().sessions().selected_session_line(),
        Some(SessionLine::Session(1))
    );
    // A panel name.
    let screen = r.sim.screen(SMALL.0, SMALL.1);
    let (x, y) = screen.find(" Matrix ").expect("the panel bar");
    r.sim.click(x + 2, y);
    assert_eq!(r.sim.model().sessions().panel(), Panel::Matrix);
    // A cell, at both sizes.
    for (w, h) in [SMALL, LARGE] {
        let screen = r.sim.screen(w, h);
        let (x, y) = screen.find("N 403").expect("the control cell");
        r.sim.click(x, y);
        assert_eq!(
            r.sim.model().sessions().selected_cell(),
            Some((shape(INVOICES), "bob".to_owned())),
            "{w}x{h}"
        );
        let screen = r.sim.screen(w, h);
        let (x, y) = screen.find("!So 200").expect("the IDOR cell");
        r.sim.click(x, y);
        assert_eq!(
            r.sim.model().sessions().selected_cell(),
            Some((shape(ORDERS), "bob".to_owned())),
            "{w}x{h}"
        );
    }
    // The wheel over the grid moves the cursor a row.
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("!So 200").expect("the IDOR cell");
    r.mouse(MouseKind::ScrollDown, x, y);
    assert_eq!(
        r.sim.model().sessions().selected_cell().map(|c| c.0),
        Some(shape(INVOICES))
    );
    r.mouse(MouseKind::ScrollUp, x, y);
    assert_eq!(
        r.sim.model().sessions().selected_cell().map(|c| c.0),
        Some(shape(ORDERS))
    );

    // The compare dialog: a click on a choice toggles it.
    r.press('a');
    assert_eq!(r.top(), Some(DIALOG));
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("[x] bob").expect("bob's choice");
    r.sim.click(x + 4, y);
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("[ ] bob"), "{}", screen.text());
    // A click beside the dialog's lines changes nothing.
    r.sim.click(0, LARGE.1 - 1);
    assert_eq!(r.top(), Some(DIALOG));
    r.key(KeyCode::Enter);
    let dry = r.engine.calls("authz.compare");
    assert_eq!(
        dry.last().expect("a dry run").args["sessions"],
        "alice,anon"
    );
    r.press('y');
    // The header's jobs count is a hit target: it shows the Jobs view (bn-20dy;
    // it opened the result overlay before) and reads `jobs list`.
    r.poll();
    let screen = r.sim.screen(SMALL.0, SMALL.1);
    let (x, y) = screen.find("jobs: 1").expect("the jobs item");
    let before = r.engine.calls("jobs.list").len();
    r.sim.click(x, y);
    assert_eq!(r.top(), None);
    assert_eq!(r.sim.model().shell().view(), View::Jobs);
    assert_eq!(r.engine.calls("jobs.list").len(), before + 1);
}

// ---- the keys ------------------------------------------------------------------------

/// Every page of the help overlay, joined.
fn help_text(r: &mut Rig) -> String {
    r.press('?');
    assert_eq!(r.top(), Some("help"));
    let mut text = String::new();
    for _ in 0..30 {
        let screen = r.sim.screen(LARGE.0, LARGE.1);
        text.push_str(&flat(&screen));
        text.push(' ');
        if !screen.contains("more below") {
            break;
        }
        r.key(KeyCode::PageDown);
    }
    r.key(KeyCode::Esc);
    text
}

#[test]
fn the_sitemap_and_sessions_keys_are_in_help_and_in_the_footer() {
    // The footer's order (the fix of this bone, `Keymap::footer_order`):
    // a view's own keys right behind quit and stop. Before it the M4 views
    // showed only global keys and navigation at any width, since their
    // actions come last in the table and the footer drops from the end.
    let keymap = Keymap::defaults(ACTIONS);
    let chords = |context: &str| -> Vec<String> {
        keymap
            .footer(&[context])
            .into_iter()
            .map(|k| k.chord)
            .take(5)
            .collect()
    };
    // (The keys that only show another view go last among the view's own.)
    assert_eq!(chords(SITEMAP), ["q", "Ctrl+c", "Ctrl+x", "↑↓", "l"]);
    assert_eq!(chords(SESSIONS), ["q", "Ctrl+c", "Ctrl+x", "↑↓←→", "Tab"]);
    // Flows, whose first keys come before the second global block, keeps
    // table order.
    assert_eq!(
        chords(teapot_tui::app::actions::FLOWS),
        ["q", "Ctrl+c", "Ctrl+x", "r", "f"]
    );
    let mut r = rig();
    for (view_key, context, small, large) in [
        (
            '3',
            SITEMAP,
            &["l open", "? help"][..],
            &["l open", "h close", "Tab pane", "f filter flows", "? help"][..],
        ),
        (
            '4',
            SESSIONS,
            &["Tab panel", "? help"][..],
            &[
                "Enter details",
                "c check",
                "u use",
                "R resume",
                "a compare",
                "? help",
            ][..],
        ),
    ] {
        r.press(view_key);
        r.tick(1);
        let help = help_text(&mut r);
        for def in ACTIONS {
            if def.help.is_empty() || !def.keys.iter().any(|(c, _)| *c == context) {
                continue;
            }
            let wanted = def.group.map_or(def.help, |g| g.help);
            // A long label wraps: compare a prefix that fits on one row.
            let head: String = wanted.chars().take(40).collect();
            let head = head.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                help.contains(&head),
                "{} ({context}) not in help: {help}",
                def.id
            );
        }
        for ((w, h), footer) in [(SMALL, small), (LARGE, large)] {
            let screen = r.sim.screen(w, h);
            let last = screen.row(h - 1);
            for hint in footer {
                assert!(
                    last.contains(hint),
                    "{hint} in the {context} footer at {w}x{h}: {last}"
                );
            }
        }
        r.press('1');
    }
}

// ---- compare: a dry run with nothing to send ---------------------------------------

#[test]
fn a_dry_run_that_selects_no_flow_says_so_on_the_status_line_and_asks_nothing() {
    let mut r = rig();
    r.engine.with(|s| s.dry_flows = 0);
    r.press('4');
    r.tick(1);
    r.press('a');
    r.key(KeyCode::Enter);
    let calls = r.engine.calls("authz.compare");
    assert_eq!(calls.len(), 1, "the dry run only");
    assert_eq!(calls[0].args["dry_run"], true);
    // bn-2g1x: no confirm; the dialog opens again with why and the fix.
    assert_eq!(r.top(), Some("sessions.compare"), "no confirm");
    let line = r.status();
    assert!(line.contains("authz compare: nothing to send"), "{line}");
    assert!(line.contains("Fix: r in the compare dialog"), "{line}");
    assert!(line.contains("1 flow matched"), "{line}");
    assert!(line.contains("1 without a reference session"), "{line}");
    assert_eq!(r.sim.model().sessions().running_jobs(), &[] as &[u64]);
    for (w, h) in [SMALL, LARGE] {
        let screen = r.sim.screen(w, h);
        assert!(screen.contains("nothing to send"), "{}", screen.text());
    }
}

// ---- evidence flows and the Flows filter --------------------------------------------

#[test]
fn an_evidence_flow_the_filter_hides_clears_the_filter_and_one_not_listed_is_a_toast() {
    let mut flows = shop_flows();
    flows.push((shape(1), flow_row(41, "/account", 401)));
    flows.sort_by_key(|(_, r)| r.id);
    let mut r = rig_with(&shop_nodes(), flows);
    r.engine.with(|s| {
        s.sessions.push(session("carol", false, true));
        s.shows
            .insert("carol".to_owned(), paused_show("carol", &[41, 99]));
    });
    // A filter that hides flow 41.
    r.press('f');
    r.sim.type_text(&format!("shape:{}", shape(ORDERS)));
    r.key(KeyCode::Enter);
    r.sim.event(&Event::Dirty);
    assert!(!r.table().contains(&41), "{:?}", r.table());
    r.press('4');
    r.tick(1);
    let lines = r.sim.model().sessions().session_lines();
    let at = lines
        .iter()
        .position(|l| matches!(l, SessionLine::Evidence(_, 41)))
        .unwrap_or_else(|| panic!("flow 41's line in {lines:?}"));
    for _ in 0..at {
        r.press('j');
    }
    r.key(KeyCode::Enter);
    assert_eq!(r.sim.model().shell().view(), View::Flows);
    // The filter is cleared, then the flow is selected once it lands.
    assert_eq!(
        r.sim.model().filter().applied().map(|a| a.text),
        Some(String::new())
    );
    r.sim.event(&Event::Dirty);
    r.sim.event(&Event::Dirty);
    assert!(r.table().contains(&41), "{:?}", r.table());
    assert_eq!(r.sim.model().selected_flow(), Some(41));

    // Flow 99 is not in the flow list at all: a toast with the command.
    r.press('4');
    let lines = r.sim.model().sessions().session_lines();
    let at = lines
        .iter()
        .position(|l| matches!(l, SessionLine::Evidence(_, 99)))
        .expect("flow 99's line");
    let now = lines
        .iter()
        .position(|l| Some(*l) == r.sim.model().sessions().selected_session_line())
        .expect("the selection");
    for _ in now..at {
        r.press('j');
    }
    r.key(KeyCode::Enter);
    r.sim.event(&Event::Dirty);
    let toasts: Vec<String> = r
        .sim
        .model()
        .shell()
        .toasts()
        .items()
        .iter()
        .map(|t| t.text.clone())
        .collect();
    assert!(
        toasts
            .iter()
            .any(|t| t.contains("flow 99 is not in the flow list")
                && t.contains("teapot flows show 99")),
        "{toasts:?}"
    );
    assert_ne!(r.sim.model().selected_flow(), Some(99));
}

// ---- resizes in the middle of each panel ------------------------------------------------

fn big(r: &Rig) {
    r.engine.with(|s| {
        s.sessions = (0..30)
            .map(|i| session(&format!("user-{i:02}"), i == 0, false))
            .collect();
        s.matrix_sessions = (0..8).map(|i| format!("user-{i:02}")).collect();
        s.matrix_rows = (0..120)
            .map(|row| {
                let cells = (0..8)
                    .map(|c| {
                        let name = format!("user-{c:02}");
                        if c == 0 {
                            cell(&name, "reference", "R", None, &[], None, None, None)
                        } else {
                            cell(&name, "denied", "N", Some(403), &[1], Some(2), None, None)
                        }
                    })
                    .collect();
                let mut v = mrow(0, &format!("/api/item/{row:03}"), cells);
                v["shape_key"] = json!(format!("s1-{row:03}"));
                v
            })
            .collect();
        s.macros = (0..40)
            .map(|i| {
                json!({"name": format!("macro-{i:02}"), "status": "verified", "steps": 1,
                "state_changing": 0, "last_run": null, "last_run_state": null,
                "verified_cleared": false, "reason": null, "line": null, "column": null,
                "error": null})
            })
            .collect();
    });
}

#[test]
fn a_resize_between_80x24_and_160x48_mid_panel_keeps_the_selection_on_screen() {
    let mut r = rig();
    big(&r);
    r.press('4');
    r.tick(1);
    // Sessions: the 26th of 30, chosen at 160x48.
    let _ = r.resize(LARGE);
    for _ in 0..25 {
        r.press('j');
    }
    for size in [SMALL, LARGE, SMALL] {
        let screen = r.resize(size);
        assert!(screen.contains("user-25"), "{size:?}:\n{}", screen.text());
    }
    assert_eq!(
        r.sim.model().sessions().selected_session_line(),
        Some(SessionLine::Session(25))
    );
    // Matrix: row 41, the last column, chosen at 80x24.
    r.key(KeyCode::Tab);
    let _ = r.resize(SMALL);
    for _ in 0..40 {
        r.press('j');
    }
    for _ in 0..7 {
        r.press('l');
    }
    for size in [LARGE, SMALL, LARGE] {
        let screen = r.resize(size);
        let text = screen.text();
        assert!(text.contains("GET /api/item/040"), "{size:?}:\n{text}");
        assert!(text.contains("row 41 of"), "{size:?}:\n{text}");
        let (_, heads) = screen.find("Endpoint").expect("the corner");
        assert!(screen.row(heads).contains("user-07"), "{size:?}:\n{text}");
        assert!(
            screen.row(heads).starts_with("Endpoint"),
            "{size:?}:\n{text}"
        );
    }
    assert_eq!(
        r.sim.model().sessions().selected_cell(),
        Some(("s1-040".to_owned(), "user-07".to_owned()))
    );
    // Back at 160x48 every column fits: the offset is back in range.
    let offset = r.sim.model().sessions().matrix_col_offset();
    assert!(offset < 8, "{offset}");
    // Macros: the last of 40, chosen at 160x48.
    r.key(KeyCode::Tab);
    assert_eq!(r.sim.model().sessions().panel(), Panel::Macros);
    let _ = r.resize(LARGE);
    r.key(KeyCode::End);
    for size in [SMALL, LARGE, SMALL] {
        let screen = r.resize(size);
        assert!(screen.contains("macro-39"), "{size:?}:\n{}", screen.text());
    }
}

#[test]
fn a_resize_with_a_deep_tree_branch_selected_keeps_it_on_screen() {
    let mut nodes = shop_nodes();
    // 19 children: under the fold of 20, so every one is listed.
    for i in 0..18 {
        nodes.push(node("GET", &format!("/api/orders/{i:02}/lines"), 1));
    }
    let mut r = rig_with(&nodes, shop_flows());
    r.press('3');
    r.tick(1);
    let _ = r.resize(LARGE);
    r.select("/api");
    r.key(KeyCode::Right);
    r.select("/orders");
    r.key(KeyCode::Right);
    r.select("/15");
    r.key(KeyCode::Right);
    r.select_node("GET", "/api/orders/15/lines");
    let selected = r.sim.model().sitemap().selected();
    for size in [SMALL, LARGE, SMALL] {
        let screen = r.resize(size);
        assert!(screen.contains("/lines"), "{size:?}:\n{}", screen.text());
        assert_eq!(r.sim.model().sitemap().selected(), selected);
    }
}

// ---- smaller than 80x24 ------------------------------------------------------------------

/// What the product does below 80x24: it has no minimum size and no "too
/// small" screen. It lays out what fits, clips the rest, never panics, and
/// never draws outside the frame; a dialog wider than the terminal is cut
/// at its edge. Pinned here at 40x12 (snapshots) and checked at sizes down
/// to 1x1 in every view, panel and the new overlays.
#[test]
fn a_terminal_smaller_than_80x24_is_drawn_clipped_without_a_panic() {
    let sizes: [(u16, u16); 7] = [
        (79, 23),
        (60, 20),
        (40, 12),
        (24, 8),
        (20, 6),
        (10, 3),
        (1, 1),
    ];
    let mut r = rig();
    let check = |r: &mut Rig, what: &str| {
        for (w, h) in sizes {
            let screen = r.resize((w, h));
            assert_eq!(
                (screen.width(), screen.height()),
                (w, h),
                "{what} at {w}x{h}"
            );
            let text = screen.text();
            assert!(
                text.lines().count() <= usize::from(h),
                "{what} at {w}x{h}:\n{text}"
            );
            for line in text.lines() {
                assert!(
                    line.chars().count() <= usize::from(w),
                    "{what} at {w}x{h}: {line:?}"
                );
            }
            assert_clean(&screen, what);
        }
    };
    r.press('3');
    r.tick(1);
    check(&mut r, "sitemap");
    let screen = r.resize((40, 12));
    assert_snapshot("m4_path_sitemap_40x12", &screen);
    r.press('4');
    r.tick(1);
    check(&mut r, "sessions");
    for _ in 0..2 {
        r.key(KeyCode::Tab);
        check(&mut r, "a panel");
    }
    r.key(KeyCode::Tab);
    r.key(KeyCode::Tab);
    assert_eq!(r.sim.model().sessions().panel(), Panel::Matrix);
    let screen = r.resize((40, 12));
    assert_snapshot("m4_path_matrix_40x12", &screen);
    r.key(KeyCode::Right);
    r.key(KeyCode::Enter);
    assert_eq!(r.top(), Some("diff"));
    check(&mut r, "the diff");
    r.key(KeyCode::Esc);
    r.press('a');
    assert_eq!(r.top(), Some(DIALOG));
    check(&mut r, "the compare dialog");
    let screen = r.resize((40, 12));
    assert_snapshot("m4_path_compare_dialog_40x12", &screen);
    r.key(KeyCode::Enter);
    assert_eq!(r.top(), Some("confirm"));
    check(&mut r, "the compare confirm");
    // It still works at its size: no is no.
    r.press('n');
    assert_eq!(r.engine.calls("authz.compare").len(), 1);
}

// ---- the engine goes away ----------------------------------------------------------------

#[test]
fn the_engine_going_away_is_said_in_each_panel_and_the_view_recovers_when_it_returns() {
    let mut r = rig();
    r.press('4');
    r.tick(1);
    r.engine.with(|s| s.gone = true);
    r.sim.key(Key::ctrl('r'));
    for panel in Panel::ALL {
        while r.sim.model().sessions().panel() != panel {
            r.key(KeyCode::Tab);
        }
        for (w, h) in [SMALL, LARGE] {
            let words = flat(&r.sim.screen(w, h));
            assert!(
                words.contains("the engine has stopped"),
                "{panel:?} at {w}x{h}: {words}"
            );
        }
    }
    // Actions say so too, and send nothing that could land later.
    r.key(KeyCode::Tab);
    assert_eq!(r.sim.model().sessions().panel(), Panel::Sessions);
    r.press('c');
    assert!(
        r.status().contains("the engine has stopped"),
        "{}",
        r.status()
    );
    // The engine is back: one reread and every panel has its rows again.
    r.engine.with(|s| s.gone = false);
    r.sim.key(Key::ctrl('r'));
    assert_eq!(r.sim.model().sessions().session_names(), ["alice", "bob"]);
    // (The status line keeps the last action's answer until the next one.)
    let text = r.sim.screen(LARGE.0, LARGE.1).text();
    assert!(!text.contains("could not read"), "{text}");
    assert!(
        text.contains("c check · u use"),
        "the panel's own note: {text}"
    );
    r.key(KeyCode::Tab);
    assert_eq!(r.sim.model().sessions().matrix_rows(), 2);
    assert!(r.sim.screen(SMALL.0, SMALL.1).contains("!So 200"));
    r.key(KeyCode::Tab);
    assert!(r.sim.screen(SMALL.0, SMALL.1).contains("login-alice"));
    // The Sitemap says it could not read, and reads again after.
    r.engine.with(|s| s.gone = true);
    r.press('3');
    r.press('r');
    r.tick(1);
    let text = r.sim.screen(SMALL.0, SMALL.1).text();
    assert!(
        text.contains("could not be read") || text.contains("stopped"),
        "{text}"
    );
    r.engine.with(|s| s.gone = false);
    r.press('r');
    r.tick(1);
    assert!(r.labels().iter().any(|l| l == "/api"), "{:?}", r.labels());
}

// ---- from the lead's hand-over notes ----------------------------------------------------

#[test]
fn an_ipv6_host_and_a_non_default_port_are_labelled_with_brackets_and_port() {
    let mut nodes = shop_nodes();
    nodes.push(Node {
        host: "::1".to_owned(),
        port: 8443,
        ..node("GET", "/v6", 1)
    });
    nodes.push(Node {
        host: "shop.test".to_owned(),
        scheme: "http",
        port: 8080,
        ..node("GET", "/alt", 1)
    });
    let mut r = rig_with(&nodes, shop_flows());
    // `::1` is not in scope (never judged here): shown.
    r.press('3');
    r.tick(1);
    let labels = r.labels();
    assert!(
        labels.iter().any(|l| l == "https://[::1]:8443"),
        "{labels:?}"
    );
    assert!(
        labels.iter().any(|l| l == "http://shop.test:8080"),
        "{labels:?}"
    );
    for (w, h) in [SMALL, LARGE] {
        let screen = r.sim.screen(w, h);
        assert!(screen.contains("https://[::1]:8443"), "{}", screen.text());
    }
}

/// The lead's note said the oldest branch is dropped past [`MAX_OPEN`]; the
/// view instead refuses the next one with a toast (its module docs: "at
/// most `MAX_OPEN` open branches"), and an opened fold (`--all`) holds one
/// of the slots. Pinned as the view does it; closing one lets another open.
#[test]
fn past_max_open_branches_the_next_is_refused_with_a_toast_and_reads_stay_bounded() {
    let mut nodes = Vec::new();
    for i in 0..=MAX_OPEN {
        nodes.push(node("GET", &format!("/d{i:02}/leaf"), 1));
    }
    let mut r = rig_with(&nodes, vec![]);
    r.press('3');
    r.tick(1);
    // The first level folds after 20: show every directory (`--all`).
    let fold = r
        .labels()
        .into_iter()
        .find(|l| l.contains("more"))
        .expect("the fold row");
    r.select(&fold);
    r.key(KeyCode::Enter);
    // Open every directory in order: MAX_OPEN + 1 of them.
    for i in 0..=MAX_OPEN {
        r.select(&format!("/d{i:02}"));
        r.key(KeyCode::Right);
    }
    let leaves = |r: &Rig| -> Vec<String> {
        r.sim
            .model()
            .sitemap()
            .idents()
            .iter()
            .filter(|i| i.method.is_some())
            .map(|i| i.path.clone())
            .collect()
    };
    // The host's fold holds one slot: 31 directories open, the rest refused.
    let open = leaves(&r);
    assert_eq!(open.len(), MAX_OPEN - 1, "{open:?}");
    assert!(open.contains(&"/d00/leaf".to_owned()), "{open:?}");
    assert!(!open.contains(&format!("/d{MAX_OPEN:02}/leaf")), "{open:?}");
    let toasts: Vec<String> = r
        .sim
        .model()
        .shell()
        .toasts()
        .items()
        .iter()
        .map(|t| t.text.clone())
        .collect();
    assert!(
        toasts
            .iter()
            .any(|t| t.contains("32 branches are open: close one to open another")),
        "{toasts:?}"
    );
    // A refresh asks only what is open: the first level and each branch.
    let before = r.engine.calls("sitemap.show").len();
    r.sim.event(&Event::Dirty);
    r.tick(1);
    let asked = r.engine.calls("sitemap.show").len() - before;
    assert!(asked <= 1 + MAX_OPEN, "bounded by MAX_OPEN: {asked}");
    // Closing one lets the refused one open.
    r.select("/d00");
    r.press('h');
    r.select(&format!("/d{MAX_OPEN:02}"));
    r.key(KeyCode::Right);
    let open = leaves(&r);
    assert!(open.contains(&format!("/d{MAX_OPEN:02}/leaf")), "{open:?}");
    assert!(!open.contains(&"/d00/leaf".to_owned()), "{open:?}");
}

#[test]
fn the_follower_behind_is_said_in_words_at_both_sizes() {
    let mut r = rig();
    r.engine.with(|s| s.behind = Some((3, "waiting")));
    r.press('3');
    r.tick(1);
    for ((w, h), size) in SIZES {
        let row = r.sim.screen(w, h).row(2);
        assert!(row.contains("3 flows"), "{size}: {row}");
        assert!(!row.contains("up to date"), "{size}: {row}");
    }
    r.engine.with(|s| s.behind = Some((7, "stopped")));
    r.press('r');
    r.tick(1);
    let row = r.sim.screen(SMALL.0, SMALL.1).row(2);
    assert!(row.contains("behind by 7 flows, stopped"), "{row}");
    let row = r.sim.screen(LARGE.0, LARGE.1).row(2);
    assert!(row.contains("nothing is adding them now"), "{row}");
}

#[test]
fn a_session_paused_by_another_client_turns_the_header_to_warning_within_one_poll() {
    let mut r = rig();
    r.poll();
    let screen = r.sim.screen(SMALL.0, SMALL.1);
    let (x, y) = screen.find("session: alice").expect("the header item");
    assert_ne!(
        screen.style_at(x, y).expect("a cell").fg,
        Role::Warning.style().fg
    );
    // `sessions pause alice` from a CLI in another terminal.
    r.engine
        .with(|s| s.sessions[0] = session("alice", true, true));
    r.poll();
    let screen = r.sim.screen(SMALL.0, SMALL.1);
    let (x, y) = screen
        .find("session: alice (paused)")
        .unwrap_or_else(|| panic!("{}", screen.text()));
    assert_eq!(
        screen.style_at(x, y).expect("a cell").fg,
        Role::Warning.style().fg
    );
}

#[test]
fn an_80_column_header_with_a_paused_session_intercept_two_jobs_and_a_recording_keeps_the_order() {
    let mut r = rig();
    r.engine.with(|s| {
        s.sessions[0] = session("alice", true, true);
        s.running = vec![12, 13];
        s.recording = Some(
            json!({"name": "checkout", "started_at": "2026-11-21T10:00:00Z",
            "after_flow": 7, "session": null}),
        );
    });
    r.sim
        .model_mut()
        .set_intercept(Some(teapot_tui::shell::header::Intercept {
            on: true,
            active_rules: 1,
            paused: 1,
        }));
    r.poll();
    let large = r.sim.screen(LARGE.0, LARGE.1).row(0);
    for item in ["session: alice (paused)", "jobs: 2", "rec: checkout"] {
        assert!(large.contains(item), "{item} at 160: {large}");
    }
    let small = r.sim.screen(SMALL.0, SMALL.1);
    let line = small.row(0);
    assert!(line.chars().count() <= 80, "{line}");
    // The warnings stay; what goes first is plain.
    assert!(line.contains("(paused)"), "{line}");
    assert!(line.contains("rec: checkout"), "{line}");
    assert_snapshot("m4_path_header_full_80x24", &small);
}

// ---- the stall -----------------------------------------------------------------------------

/// The UI stall of `stall.rs` with the Sitemap view and then the Sessions
/// view in front: a real engine in a child process under the 5,000 a
/// second load (so the site map's follower changes the store all the
/// time), and during the stall the sessions change from a CLI connection
/// too. The TUI handles nothing for 10 s; its RSS at the end of the stall
/// and 5 s after is within 1 MiB of before it, and it reads again after.
/// Real time and a release build, like the other stall tests:
///
/// ```text
/// cargo test --release -p teapot-tui --test sim m4_path::a_ui_stalled -- --ignored --test-threads=1 --nocapture
/// ```
#[test]
#[ignore = "real time: about 80 s at 5,000 requests/s; run alone in release (stall.rs docs)"]
fn a_ui_stalled_10_s_on_the_sitemap_and_sessions_views_holds_its_rss() {
    use super::stall::{self, LIMIT_KIB, SETTLE, STALL, WARM_UP};
    // In the system temp directory, as stall.rs does: the engine's socket is
    // under it and a socket path is short (under the target directory the
    // engine does not start). The directory is removed at the end.
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = stall::Engine::start(tmp.path());
    let (mut sim, attachment) = stall::tui(&engine);
    sim.model_mut()
        .sitemap_mut()
        .set_refresh_every(Duration::ZERO);
    let me = std::process::id().to_string();
    for (view_key, view) in [('3', View::Sitemap), ('4', View::Sessions)] {
        sim.key(Key::char(view_key));
        assert_eq!(sim.model().shell().view(), view);
        sim.event(&Event::Tick);
        if view == View::Sitemap {
            // Open the load's host and its first directory, so a refresh has
            // branches to ask for.
            sim.key(Key::new(KeyCode::Right));
            sim.key(Key::new(KeyCode::Down));
            sim.key(Key::new(KeyCode::Right));
        }
        stall::run_ui(&mut sim, WARM_UP);
        let before = stall::rss_kib(&me);
        let asked = sim.model().sitemap().asked();
        let began = std::time::Instant::now();
        // The stall: this thread does not touch the TUI; the store changes.
        let mut n = 0;
        let mut samples = Vec::new();
        while began.elapsed() < STALL {
            n += 1;
            let created = engine.call(
                "sessions.create",
                &json!({
                    "name": format!("stall-{}-{n}", view.title().to_ascii_lowercase()),
                    "domain": ["127.0.0.1"],
                }),
            );
            assert!(created.is_ok(), "{created:?}");
            samples.push(stall::rss_kib(&me));
            std::thread::sleep(Duration::from_millis(500));
        }
        let during = stall::rss_kib(&me);
        // Each view's own reread (`r` on the Sitemap, Ctrl+r on Sessions);
        // the read runs while the UI settles.
        sim.key(if view == View::Sitemap {
            Key::char('r')
        } else {
            Key::ctrl('r')
        });
        stall::run_ui(&mut sim, SETTLE);
        let after = stall::rss_kib(&me);
        eprintln!(
            "{view:?} stall: TUI RSS KiB before {before}, end of stall {during}, +5 s {after}; \
             every 0.5 s {samples:?}; {n} sessions created"
        );
        assert!(
            during.saturating_sub(before) <= LIMIT_KIB,
            "{view:?}: the TUI grew {} KiB during the stall",
            during - before
        );
        assert!(
            after.saturating_sub(before) <= LIMIT_KIB,
            "{view:?}: the TUI grew {} KiB after the stall",
            after - before
        );
        if view == View::Sitemap {
            assert!(sim.model().sitemap().asked() > asked, "it read again after");
        } else {
            let names = sim.model().sessions().session_names();
            assert!(
                names.iter().any(|n| n.starts_with("stall-sessions")),
                "the reread shows the new sessions: {names:?}"
            );
        }
    }
    drop(sim);
    drop(attachment);
}
