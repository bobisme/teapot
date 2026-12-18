//! Lab tests of bn-1plx (M3, notes/m3-layout.md).
//!
//! A hook that changes nothing leaves the wire bytes identical; respond and
//! drop.
//!
//! The Lua stage is the engine's own (`teapot_engine::lua::stage`, bn-39op):
//! the scripts are loaded by the engine's loader into a real hook thread
//! (`lua_stage::ScriptHost`), the stage answers `StageOutcome::Call`, and
//! the harness sends each `Action::CallHook` and feeds the reply back, as
//! the proxy loop does. The production driver (`pipeline::driver::Exchange`)
//! runs the exchange sans-I/O on the real runtime (the hook thread is a real
//! thread; `lua_host.rs` says why not the lab's), so the bytes compared are
//! the bytes the proxy loop would write.
//!
//! "One edit model": a Lua edit and an intercept resume made of the same
//! change give the same upstream bytes and the same gate judgement
//! (provenance, edit scope, unit), and a Lua drop gives the client a reply of
//! the intercept drop's status and shape that names the script (lead
//! decision on bn-39op).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use teapot_core::codec::event::Event;
use teapot_core::codec::limits::Limits;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::codec::serialize::NextHop;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Origin, Provenance,
    Request, Response,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::intercept::Intercept;
use teapot_engine::intercept::queue::{Decided, Decision};
use teapot_engine::lua::change::{self, DROPPED_TAG};
use teapot_engine::lua::stage::{HookSend, INTERCEPT_OFF_TAG, INTERCEPTED_TAG};
use teapot_engine::pipeline::capture::CaptureEvent;
use teapot_engine::pipeline::driver::{
    Action, Exchange, ExchangeParts, HoldRequest, Input, Upstream, Want,
};
use teapot_engine::pipeline::gate::{GateQuery, GateVerdict, RequestGate};
use teapot_engine::pipeline::headers_phase::BodyLimits;
use teapot_engine::pipeline::provenance::{
    EDITED_CONTENT_TAG, EDITED_DESTINATION_TAG, EditScope, FlowProvenance, ListenerRole,
};
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_lab::clock::LabClock;
use teapot_lua::flow::edit::{Access, run_once};
use teapot_lua::handoff::{BodyState, FlowChange, FlowSnapshot};
use teapot_store::config::intercept::{
    Direction as RuleDirection, Intercept as InterceptSection, InterceptRule,
};
use teapot_store::record::{BodyContent, MessageKind};

use crate::lua_stage::{ScriptHost, on_runtime};

const APP: &str = "app.example.test";

/// A proxied request: absolute form, odd casing, repeated headers, a body.
const REQUEST: &[u8] = b"POST http://app.example.test/v1/items?x=1 HTTP/1.1\r\n\
Host: app.example.test\r\n\
x-Odd-CASE:  spaced \r\n\
X-Dup: 1\r\n\
x-dup: 2\r\n\
Content-Type: application/json\r\n\
Content-Length: 11\r\n\
\r\n\
{\"a\":[1,2]}";

/// The server's answer: repeated `Set-Cookie`, odd casing, a body.
pub const RESPONSE: &[u8] = b"HTTP/1.1 200 Fine\r\n\
Set-Cookie: a=1\r\n\
set-cookie: b=2\r\n\
CONTENT-type: application/json\r\n\
Content-Length: 9\r\n\
\r\n\
{\"ok\":1}\n";

/// Reads everything a script can read and changes nothing.
const READ_ONLY: &str = r"
local f = ...
local r = f.request
local _ = r.method, r.url, r.path, r.query, r.body, r:json(), r:text(), r:form()
local _ = r.headers:get('x-dup'), r.headers:get_all('X-DUP'), r.headers:names(), #r.headers
for _ in r.headers:iter() do end
local _ = f.tags, f.note, f.id
if f.response then
  local s = f.response
  local _ = s.status, s.reason, s.body, s:json(), s.headers:get_all('set-cookie')
end
";

// ---- the scripts --------------------------------------------------------------

/// The hook script for a request and a response hook body; each body gets
/// the flow as `...`, as `run_once` passes it. The request hook's `t.on` is
/// on line 2.
fn hook_script(request: &str, response: &str) -> String {
    format!(
        "local t = require('teapot')\nt.on('request', function(...)\n{request}\nend)\nt.on('response', function(...)\n{response}\nend)\n"
    )
}

fn snapshot_of(
    request: &Request,
    request_body: Option<&[u8]>,
    destination: Option<&Destination>,
) -> FlowSnapshot {
    let body = |b: Option<&[u8]>| {
        b.map_or(BodyState::None, |b| BodyState::Buffered {
            decoded: b.to_vec(),
            raw: None,
        })
    };
    let mut request = request.clone();
    request.body = request_body.map(|b| Body::complete_bytes(b.to_vec()));
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(1),
            state: FlowState::Live,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: destination.cloned(),
            connection: ConnectionFacts::default(),
            request,
            request_sent: None,
            response: None,
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: body(request_body),
        response_body: BodyState::None,
        in_scope: true,
    }
}

/// A script's change, run once outside the engine: how the intercept
/// editor's change is made from the same edit (`resume_with`).
fn hook(script: &str, snapshot: FlowSnapshot, access: Access) -> FlowChange {
    run_once("lua-edit-test", script, snapshot, access).unwrap_or_else(|e| panic!("{e}"))
}

/// Allows everything and records how it judged each request.
#[derive(Default)]
struct Spy(Mutex<Vec<(Provenance, EditScope, bool, String)>>);

impl RequestGate for Spy {
    fn check(&self, q: &GateQuery<'_>) -> GateVerdict {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push((
            q.provenance.policy(),
            q.provenance.edit(),
            q.provenance.spends_unit(),
            q.destination.host.clone(),
        ));
        GateVerdict::allow()
    }
}

// ---- driving one exchange ---------------------------------------------------------

/// One side's bytes and its reader.
struct Side {
    reader: MessageReader,
    bytes: Vec<u8>,
    pos: usize,
}

impl Side {
    fn new(reader: MessageReader, bytes: &[u8]) -> Self {
        Self {
            reader,
            bytes: bytes.to_vec(),
            pos: 0,
        }
    }

    fn next(&mut self) -> Option<Event> {
        match self.reader.feed(&self.bytes[self.pos..]) {
            Step::Event {
                event, consumed, ..
            } => {
                self.pos += consumed;
                Some(event)
            }
            Step::NeedMore => {
                // Everything was fed; the peer closes.
                self.pos = self.bytes.len();
                self.reader.close()
            }
            Step::Paused { .. } | Step::Stopped { .. } => None,
        }
    }
}

/// What one exchange did.
struct Run {
    actions: Vec<Action>,
    judged: Vec<(Provenance, EditScope, bool, String)>,
    calls: usize,
}

impl Run {
    fn upstream(&self) -> Vec<u8> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                Action::WriteUpstream { bytes, .. } => Some(bytes.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    fn client(&self) -> Vec<u8> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                Action::WriteClient(bytes) => Some(bytes.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    fn dials(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| matches!(a, Action::Dial(_)))
            .count()
    }

    fn captures(&self) -> impl Iterator<Item = &CaptureEvent> {
        self.actions.iter().filter_map(|a| match a {
            Action::Capture(c) => Some(c),
            _ => None,
        })
    }

    fn tags(&self) -> Vec<String> {
        self.captures()
            .filter_map(|c| match c {
                CaptureEvent::Tag(t) => Some(t.clone()),
                _ => None,
            })
            .collect()
    }

    fn end(&self) -> Option<(FlowState, Option<String>)> {
        self.captures().find_map(|c| match c {
            CaptureEvent::End(end) => Some((end.state, end.error.clone())),
            _ => None,
        })
    }

    fn response_head(&self, kind: MessageKind) -> Option<Response> {
        self.captures().find_map(|c| match c {
            CaptureEvent::ResponseHead(k, r) if *k == kind => Some((**r).clone()),
            _ => None,
        })
    }

    fn body(&self, kind: MessageKind) -> Option<Vec<u8>> {
        self.captures().find_map(|c| match c {
            CaptureEvent::Body(b) if b.kind == kind => match &b.content {
                BodyContent::Bytes(bytes) => Some(bytes.clone()),
                _ => None,
            },
            _ => None,
        })
    }
}

fn server() -> SocketAddr {
    "192.0.2.10:80".parse().expect("addr")
}

/// The stages: the Lua stage (request and response hooks), the intercept
/// stage, or a stage that only buffers both bodies (so a run without Lua
/// relays the same way as one with it).
#[derive(Clone, Copy)]
struct Setup {
    scripts: Option<(&'static str, &'static str)>,
    intercept: bool,
    /// The Lua stage pauses `flow:intercept()` flows in an intercept queue
    /// with no rules, its switch on (`true`) or off.
    lua_intercept: Option<bool>,
}

impl Setup {
    const fn buffering() -> Self {
        Self {
            scripts: None,
            intercept: false,
            lua_intercept: None,
        }
    }

    /// `script` on the request; the response hook only reads.
    const fn lua(script: &'static str) -> Self {
        Self {
            scripts: Some((script, READ_ONLY)),
            intercept: false,
            lua_intercept: None,
        }
    }

    /// `script` on the response; the request hook only reads.
    const fn lua_response(script: &'static str) -> Self {
        Self {
            scripts: Some((READ_ONLY, script)),
            intercept: false,
            lua_intercept: None,
        }
    }

    const fn intercept() -> Self {
        Self {
            scripts: None,
            intercept: true,
            lua_intercept: None,
        }
    }
}

/// Wants both bodies whole and does nothing else.
struct Buffers;

impl Stage for Buffers {
    fn name(&self) -> &'static str {
        "buffers"
    }

    fn wants_request_body(&self) -> bool {
        true
    }

    fn wants_response_body(&self) -> bool {
        true
    }
}

fn scope_snapshot() -> ScopeSnapshot {
    let mut scope = Scope::default();
    scope
        .add(ScopeEntry::parse(APP).expect("entry"))
        .expect("scope");
    ScopeSnapshot::new(scope)
}

fn intercept_stage(clock: &LabClock) -> Arc<dyn Stage> {
    let mut section = InterceptSection::default();
    section.rules.push(InterceptRule::new(
        "all-requests",
        Some("method:POST"),
        RuleDirection::Request,
    ));
    let intercept = Intercept::load(&section, scope_snapshot(), clock.shared(), None);
    Arc::new(intercept.stage())
}

/// Runs one exchange: the client sends `request`, the server answers
/// `response`. A held request is decided by `decide`.
fn exchange(
    setup: Setup,
    request: &'static [u8],
    response: &'static [u8],
    decide: fn(&HoldRequest) -> Decision,
) -> Run {
    let script = setup.scripts.map(|(q, r)| hook_script(q, r));
    let scripts: Vec<(&str, &str)> = script
        .as_deref()
        .map_or_else(Vec::new, |s| vec![("lua-edit-test", s)]);
    exchange_scripts(setup, &scripts, (request, response), decide)
}

/// As [`exchange`], with the scripts given as whole files, in load order.
fn exchange_scripts(
    setup: Setup,
    scripts: &[(&str, &str)],
    (request, response): (&'static [u8], &'static [u8]),
    decide: fn(&HoldRequest) -> Decision,
) -> Run {
    let host = (!scripts.is_empty()).then(|| ScriptHost::load(scripts));
    let run = exchange_on(host.as_ref(), setup, (request, response), decide);
    drop(host);
    run
}

/// What one exchange through a host's stage did, for `lua_health.rs`
/// (bn-30oe): the tags the flow got, the bytes sent upstream and to the
/// client, the hook calls made.
pub struct Flowed {
    pub tags: Vec<String>,
    pub upstream: Vec<u8>,
    pub client: Vec<u8>,
    pub calls: usize,
}

/// One buffered exchange (`REQUEST`, answered by `RESPONSE`) through
/// `host`'s own stage: the host, and so its health record, outlives it.
pub fn flow_through(host: &ScriptHost) -> Flowed {
    let run = exchange_on(Some(host), Setup::buffering(), (REQUEST, RESPONSE), forward);
    Flowed {
        tags: run.tags(),
        upstream: run.upstream(),
        client: run.client(),
        calls: run.calls,
    }
}

/// The exchange of [`exchange_scripts`], on a host that is already loaded.
fn exchange_on(
    host: Option<&ScriptHost>,
    setup: Setup,
    (request, response): (&'static [u8], &'static [u8]),
    decide: fn(&HoldRequest) -> Decision,
) -> Run {
    let clock = LabClock::default();
    let mut stages: Vec<(StageSlot, Arc<dyn Stage>)> = Vec::new();
    if let Some(host) = host {
        let mut stage = host.lua.stage(scope_snapshot());
        if let Some(enabled) = setup.lua_intercept {
            let section = InterceptSection {
                enabled,
                ..InterceptSection::default()
            };
            stage = stage.with_intercept(Intercept::load(
                &section,
                scope_snapshot(),
                clock.shared(),
                None,
            ));
        }
        stages.push((StageSlot::Lua, Arc::new(stage)));
    } else {
        stages.push((StageSlot::Rules, Arc::new(Buffers)));
    }
    if setup.intercept {
        stages.push((StageSlot::Intercept, intercept_stage(&clock)));
    }
    let spy = Arc::new(Spy::default());
    let mut ex = Exchange::new(ExchangeParts {
        clock: clock.shared(),
        facts: ConnectionFacts::default(),
        provenance: FlowProvenance::from_listener(ListenerRole::Main),
        stages: Stages::new(stages),
        gate: Arc::clone(&spy) as Arc<dyn RequestGate>,
        limits: BodyLimits::default(),
        next_hop: NextHop::Origin,
        started_at: clock.shared().now_utc(),

        client_cookies: None,
    });
    let mut client = Side::new(MessageReader::requests(Limits::default()), request);
    let mut upstream: Option<Side> = None;
    let mut paused: Option<HoldRequest> = None;
    let mut calling: Option<HookSend> = None;
    let mut actions = Vec::new();
    let mut calls = 0;
    on_runtime(async |cx| {
        for _ in 0..10_000 {
            let input = match ex.wants() {
                Want::Nothing => break,
                Want::Request => client.next().map_or(Input::ClientGone, Input::Request),
                Want::Decision => {
                    let request = paused.take().expect("a held message");
                    Input::Decision(Box::new(Decided {
                        decision: decide(&request),
                        timed_out: false,
                    }))
                }
                Want::HookReply => {
                    let send = calling.take().expect("a hook call");
                    Input::HookReply(Box::new(send.call(cx).await))
                }
                Want::Connection => Input::Connected(Upstream {
                    server_addr: server(),
                    server_tls: None,
                    off_pass: false,
                }),
                Want::Response | Want::RequestOrResponse => upstream
                    .as_mut()
                    .and_then(Side::next)
                    .map_or(Input::UpstreamClosed, Input::Response),
            };
            for action in ex.handle(input) {
                match &action {
                    Action::Dial(dial) => {
                        upstream = Some(Side::new(
                            MessageReader::responses(&dial.method, Limits::default()),
                            response,
                        ));
                    }
                    Action::Hold(asked) => paused = Some((**asked).clone()),
                    Action::CallHook(send) => {
                        calls += 1;
                        calling = Some((**send).clone());
                    }
                    _ => {}
                }
                actions.push(action);
            }
        }
    });
    let judged = spy.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
    Run {
        actions,
        judged,
        calls,
    }
}

const fn forward(_: &HoldRequest) -> Decision {
    Decision::Forward
}

const fn drop_it(_: &HoldRequest) -> Decision {
    Decision::Drop
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// ---- acceptance -------------------------------------------------------------------

#[test]
fn a_hook_that_changes_nothing_leaves_the_wire_bytes_identical() {
    {
        let plain = exchange(Setup::buffering(), REQUEST, RESPONSE, forward);
        let hooked = exchange(Setup::lua(READ_ONLY), REQUEST, RESPONSE, forward);
        assert_eq!(
            hooked.calls, 2,
            "the hook ran on the request and the response"
        );
        assert_eq!(
            text(&hooked.upstream()),
            text(&plain.upstream()),
            "upstream bytes"
        );
        assert_eq!(hooked.upstream(), plain.upstream());
        // What the relay sends for this request with no hook: origin form,
        // header value whitespace trimmed by the head parser.
        assert_eq!(
            text(&hooked.upstream()),
            "POST /v1/items?x=1 HTTP/1.1\r\nHost: app.example.test\r\nx-Odd-CASE: spaced\r\nX-Dup: 1\r\nx-dup: 2\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"a\":[1,2]}"
        );
        assert_eq!(hooked.client(), plain.client(), "client bytes");
        assert_eq!(
            hooked.client(),
            RESPONSE,
            "the response is relayed byte for byte"
        );
        assert!(
            text(&hooked.upstream()).contains("x-Odd-CASE: spaced\r\nX-Dup: 1\r\nx-dup: 2\r\n"),
            "order, casing and duplicates kept: {}",
            text(&hooked.upstream())
        );
        assert_eq!(
            hooked.judged,
            [(Provenance::Relayed, EditScope::None, false, APP.to_owned())],
            "still relayed: no edit, no unit"
        );
        let tags = hooked.tags();
        assert!(
            !tags.contains(&EDITED_CONTENT_TAG.to_owned())
                && !tags.contains(&EDITED_DESTINATION_TAG.to_owned()),
            "{tags:?}"
        );
        assert_eq!(hooked.end().map(|e| e.0), Some(FlowState::Complete));
    }
}

/// The hook's own edit, replayed as an intercept resume: the change type the
/// intercept editor sends.
fn resume_with_header_edit(hold: &HoldRequest) -> Decision {
    resume_with(hold, HEADER_EDIT)
}

fn resume_with_host_edit(hold: &HoldRequest) -> Decision {
    resume_with(hold, HOST_EDIT)
}

fn resume_with(hold: &HoldRequest, script: &str) -> Decision {
    let s = &hold.snapshot;
    let snap = snapshot_of(&s.request, s.request_body.as_deref(), Some(&s.destination));
    let out = hook(script, snap, Access::Request)
        .request
        .expect("the script edits the request");
    Decision::Request(Box::new(change::request_change(out)))
}

const HEADER_EDIT: &str =
    "local f = ...; f.request.headers:set('X-Dup', 'lua'); f.request.headers:add('X-New', 'n')";

const HOST_EDIT: &str = "local f = ...; f.request.host = 'other.example.test'";

#[test]
fn a_header_edit_is_judged_as_an_intercept_edit_is() {
    let lua = exchange(Setup::lua(HEADER_EDIT), REQUEST, RESPONSE, forward);
    let held = exchange(
        Setup::intercept(),
        REQUEST,
        RESPONSE,
        resume_with_header_edit,
    );
    assert_eq!(
        lua.judged,
        [(
            Provenance::Originated,
            EditScope::Content,
            false,
            APP.to_owned()
        )],
        "originated: scope and pass checked, no unit"
    );
    assert_eq!(
        lua.judged, held.judged,
        "the same judgement as an intercept edit"
    );
    assert_eq!(lua.upstream(), held.upstream(), "the same bytes upstream");
    let sent = text(&lua.upstream());
    assert!(
        sent.contains("x-Odd-CASE: spaced\r\nX-Dup: lua\r\nContent-Type"),
        "first keeps its place, the duplicate goes: {sent}"
    );
    assert!(sent.contains("X-New: n\r\n"), "{sent}");
    assert!(lua.tags().contains(&EDITED_CONTENT_TAG.to_owned()));
}

#[test]
fn a_host_change_is_a_new_request_as_for_an_intercept_edit() {
    let lua = exchange(Setup::lua(HOST_EDIT), REQUEST, RESPONSE, forward);
    let held = exchange(Setup::intercept(), REQUEST, RESPONSE, resume_with_host_edit);
    assert_eq!(
        lua.judged,
        [(
            Provenance::Originated,
            EditScope::Destination,
            true,
            "other.example.test".to_owned()
        )],
        "a destination change spends one unit"
    );
    assert_eq!(lua.judged, held.judged);
    assert_eq!(lua.upstream(), held.upstream());
    assert!(text(&lua.upstream()).contains("Host: other.example.test\r\n"));
    assert!(lua.tags().contains(&EDITED_DESTINATION_TAG.to_owned()));
}

#[test]
fn a_body_edit_goes_out_with_its_content_length_corrected() {
    const SET_BODY: &str = r"
        local f = ...
        f.request:set_json({a = {1, 2, 3}})
        f.request.headers:set('Content-Length', '999')
    ";
    let run = exchange(Setup::lua(SET_BODY), REQUEST, RESPONSE, forward);
    let sent = text(&run.upstream());
    assert!(sent.ends_with("\r\n\r\n{\"a\":[1,2,3]}"), "{sent}");
    assert!(sent.contains("Content-Length: 13\r\n"), "{sent}");
    assert!(!sent.contains("999"), "{sent}");
    assert_eq!(
        run.judged,
        [(
            Provenance::Originated,
            EditScope::Content,
            false,
            APP.to_owned()
        )]
    );
}

#[test]
fn respond_answers_locally_and_nothing_is_sent_upstream() {
    const RESPOND: &str = "local f = ...; f:respond{status = 418, headers = {{'X-From', 'lua'}, {'Content-Length', '1'}}, body = 'short and stout'}";
    let run = exchange(Setup::lua(RESPOND), REQUEST, RESPONSE, forward);
    assert_eq!(run.dials(), 0, "no connection");
    assert!(run.upstream().is_empty(), "nothing sent upstream");
    assert!(run.judged.is_empty(), "never reached the gate");
    let got = text(&run.client());
    assert!(got.starts_with("HTTP/1.1 418 I'm a teapot\r\n"), "{got}");
    assert!(got.contains("X-From: lua\r\n"), "{got}");
    assert!(
        got.contains("Content-Length: 15\r\n"),
        "the pipeline's length: {got}"
    );
    assert!(got.ends_with("\r\n\r\nshort and stout"), "{got}");
    assert_eq!(run.end().map(|e| e.0), Some(FlowState::Complete));
}

/// The head lines of `reply` but `Content-Length`, and its body.
fn shape(reply: &[u8]) -> (Vec<String>, String) {
    let text = text(reply);
    let (head, body) = text.split_once("\r\n\r\n").expect("a head");
    let head = head
        .split("\r\n")
        .filter(|l| !l.to_ascii_lowercase().starts_with("content-length:"))
        .map(str::to_owned)
        .collect();
    (head, body.to_owned())
}

#[test]
fn a_script_drop_has_the_intercept_drops_status_and_shape_and_names_the_script() {
    let lua = exchange(
        Setup::lua("local f = ...; f:drop()"),
        REQUEST,
        RESPONSE,
        forward,
    );
    let held = exchange(Setup::intercept(), REQUEST, RESPONSE, drop_it);
    assert_ne!(
        held.client(),
        Vec::<u8>::new(),
        "the intercept drop answered"
    );
    let (lua_head, lua_body) = shape(&lua.client());
    let (held_head, held_body) = shape(&held.client());
    assert_eq!(lua_head, held_head, "the same status and headers");
    assert!(lua_head[0].starts_with("HTTP/1.1 502 "), "{lua_head:?}");
    assert!(
        held_body.contains("intercept queue"),
        "the intercept's words: {held_body}"
    );
    assert!(
        !lua_body.contains("intercept"),
        "not the queue's words: {lua_body}"
    );
    assert!(lua_body.contains("code: script-dropped\n"), "{lua_body}");
    assert!(
        lua_body.contains(
            "message: the request was dropped by script lua-edit-test (hook at line 2); nothing was sent\n"
        ),
        "{lua_body}"
    );
    for run in [&lua, &held] {
        assert_eq!(run.dials(), 0);
        assert_eq!(run.upstream(), Vec::<u8>::new(), "nothing sent upstream");
        assert_eq!(run.end().map(|e| e.0), Some(FlowState::Error));
    }
    assert!(
        lua.tags().contains(&DROPPED_TAG.to_owned()),
        "{:?}",
        lua.tags()
    );
    assert_eq!(
        lua.end().and_then(|e| e.1).as_deref(),
        Some("dropped by script lua-edit-test (hook at line 2)")
    );
}

#[test]
fn a_note_set_by_a_hook_is_recorded_on_the_flow() {
    let run = exchange(
        Setup::lua("local f = ...; f.note = 'seen by lua'"),
        REQUEST,
        RESPONSE,
        forward,
    );
    let notes: Vec<&str> = run
        .captures()
        .filter_map(|c| match c {
            CaptureEvent::Note(n) => Some(n.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(notes, ["seen by lua"]);
    assert_eq!(
        run.judged,
        [(Provenance::Relayed, EditScope::None, false, APP.to_owned())],
        "a note is no edit of the request"
    );
}

#[test]
fn flow_intercept_holds_the_flow_in_the_intercept_queue_as_a_rule_would() {
    const ASK: &str = "local f = ...; f.request.headers:set('X-Asked', '1'); f:intercept()";
    let on = exchange(
        Setup {
            lua_intercept: Some(true),
            ..Setup::lua(ASK)
        },
        REQUEST,
        RESPONSE,
        forward,
    );
    let held: Vec<&HoldRequest> = on
        .actions
        .iter()
        .filter_map(|a| match a {
            Action::Hold(h) => Some(&**h),
            _ => None,
        })
        .collect();
    assert_eq!(held.len(), 1, "held once");
    assert_eq!(held[0].hold.rule, "script:lua-edit-test");
    assert_eq!(
        held[0].snapshot.request.headers.get(b"x-asked"),
        Some(&b"1"[..]),
        "held with the hook's edit"
    );
    assert!(
        on.tags()
            .contains(&format!("{INTERCEPTED_TAG}:lua-edit-test")),
        "{:?}",
        on.tags()
    );
    assert!(
        text(&on.upstream()).contains("X-Asked: 1\r\n"),
        "forwarded after"
    );
    assert_eq!(on.end().map(|e| e.0), Some(FlowState::Complete));

    // The intercept switch off: nothing is paused, and the flow says why.
    let off = exchange(
        Setup {
            lua_intercept: Some(false),
            ..Setup::lua(ASK)
        },
        REQUEST,
        RESPONSE,
        forward,
    );
    assert!(!off.actions.iter().any(|a| matches!(a, Action::Hold(_))));
    assert!(off.tags().contains(&INTERCEPT_OFF_TAG.to_owned()));
    assert!(text(&off.upstream()).contains("X-Asked: 1\r\n"));
}

#[test]
fn two_hooks_on_one_event_see_each_others_edits_and_the_wire_carries_both() {
    let first = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-One', '1')\nend)\n";
    let second = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-Two', flow.request.headers:get('X-One') .. '+2')\nend)\n";
    let run = exchange_scripts(
        Setup::lua(READ_ONLY),
        &[("a-first", first), ("b-second", second)],
        (REQUEST, RESPONSE),
        forward,
    );
    assert_eq!(run.calls, 1, "one hand-off for both hooks");
    let sent = text(&run.upstream());
    assert!(sent.contains("X-One: 1\r\n"), "{sent}");
    assert!(sent.contains("X-Two: 1+2\r\n"), "{sent}");
}

#[test]
fn a_failing_hook_keeps_the_edits_before_it_and_tags_the_flow() {
    let first = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-One', '1')\nend)\n";
    let second = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-Two', '2')\n  error('boom')\nend)\n";
    let run = exchange_scripts(
        Setup::lua(READ_ONLY),
        &[("a-first", first), ("b-broken", second)],
        (REQUEST, RESPONSE),
        forward,
    );
    let sent = text(&run.upstream());
    assert!(sent.contains("X-One: 1\r\n"), "{sent}");
    assert!(
        !sent.contains("X-Two"),
        "the failing hook's own edit is not kept: {sent}"
    );
    assert!(
        run.tags().contains(&"script-error:b-broken".to_owned()),
        "{:?}",
        run.tags()
    );
    assert_eq!(
        run.end().map(|e| e.0),
        Some(FlowState::Complete),
        "it goes on"
    );
}

#[test]
fn the_intercept_resume_and_a_lua_edit_put_a_request_the_same_way() {
    // One implementation (`change::put_request`): a Host edit with no
    // explicit destination moves the request in both.
    let lua = exchange(Setup::lua(HOST_EDIT), REQUEST, RESPONSE, forward);
    let held = exchange(Setup::intercept(), REQUEST, RESPONSE, resume_with_host_edit);
    assert_eq!(lua.dials(), 1);
    assert_eq!(held.dials(), 1);
    let dial_host = |run: &Run| {
        run.actions.iter().find_map(|a| match a {
            Action::Dial(d) => Some(d.destination.host.clone()),
            _ => None,
        })
    };
    assert_eq!(dial_host(&lua), dial_host(&held));
    assert_eq!(dial_host(&lua).as_deref(), Some("other.example.test"));
}

#[test]
fn edits_to_a_response_never_change_what_is_stored_as_received() {
    const EDIT_RESPONSE: &str = r"
        local f = ...
        if f.response then
          f.response.status = 201
          f.response.headers:set('Set-Cookie', 'x=9')
          f.response:set_body('{}')
        end
    ";
    let run = exchange(
        Setup::lua_response(EDIT_RESPONSE),
        REQUEST,
        RESPONSE,
        forward,
    );
    let received = run
        .response_head(MessageKind::Response)
        .expect("received head");
    assert_eq!(received.status(), Some(200));
    assert_eq!(
        received.headers.get_all(b"set-cookie").collect::<Vec<_>>(),
        [&b"a=1"[..], b"b=2"],
        "as the server sent them"
    );
    assert_eq!(
        run.body(MessageKind::Response).as_deref(),
        Some(&b"{\"ok\":1}\n"[..]),
        "the received body"
    );
    let sent = run
        .response_head(MessageKind::ResponseSent)
        .expect("sent head");
    assert_eq!(sent.status(), Some(201));
    assert_eq!(
        sent.headers.get_all(b"set-cookie").collect::<Vec<_>>(),
        [&b"x=9"[..]]
    );
    assert_eq!(
        run.body(MessageKind::ResponseSent).as_deref(),
        Some(&b"{}"[..])
    );
    let got = text(&run.client());
    assert!(got.starts_with("HTTP/1.1 201 Fine\r\n"), "{got}");
    assert!(got.ends_with("Content-Length: 2\r\n\r\n{}"), "{got}");
    // The request was not edited: still relayed.
    assert_eq!(
        run.judged,
        [(Provenance::Relayed, EditScope::None, false, APP.to_owned())]
    );
}
