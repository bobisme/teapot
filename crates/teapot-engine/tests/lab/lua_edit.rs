//! Lab tests of bn-1plx (M3, notes/m3-layout.md).
//!
//! A hook that changes nothing leaves the wire bytes identical; respond and
//! drop.
//!
//! The Lua pipeline stage is bn-39op's; until it lands these tests stand one
//! in: a stage in `StageSlot::Lua` that hands the working message to a Lua
//! chunk as a `FlowSnapshot` (`teapot_lua::flow::edit::run_once`, a fresh
//! state per call on the calling thread) and applies the `FlowChange` with
//! `teapot_engine::lua::change`, the code the real stage will call. The
//! production driver (`pipeline::driver::Exchange`) runs the exchange,
//! sans-I/O, on the lab runtime, so the bytes compared are the bytes the
//! proxy loop would write.
//!
//! "One edit model": a Lua edit and an intercept resume made of the same
//! change give the same upstream bytes and the same gate judgement
//! (provenance, edit scope, unit), and a Lua drop gives the client the same
//! bytes as an intercept drop.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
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
use teapot_engine::pipeline::capture::CaptureEvent;
use teapot_engine::pipeline::driver::{
    Action, Exchange, ExchangeParts, HoldRequest, Input, Upstream, Want,
};
use teapot_engine::pipeline::gate::{GateQuery, GateVerdict, RequestGate};
use teapot_engine::pipeline::headers_phase::BodyLimits;
use teapot_engine::pipeline::provenance::{
    EDITED_CONTENT_TAG, EDITED_DESTINATION_TAG, EditScope, FlowProvenance, ListenerRole,
};
use teapot_engine::pipeline::stage::{
    RequestEdit, ResponseEdit, Stage, StageOutcome, StageSlot, Stages,
};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lua::flow::edit::{Access, run_once};
use teapot_lua::handoff::{BodyState, FlowChange, FlowSnapshot};
use teapot_store::config::intercept::{
    Direction as RuleDirection, Intercept as InterceptSection, InterceptRule,
};
use teapot_store::record::{BodyContent, MessageKind};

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
const RESPONSE: &[u8] = b"HTTP/1.1 200 Fine\r\n\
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

// ---- a stand-in for bn-39op's Lua stage ---------------------------------------

/// Runs `request` on every buffered request and `response` on every
/// buffered response.
struct LuaStage {
    request: &'static str,
    response: &'static str,
    calls: Arc<AtomicUsize>,
}

fn snapshot_of(
    request: &Request,
    request_body: Option<&[u8]>,
    destination: Option<&Destination>,
    response: Option<(&Response, Option<&[u8]>)>,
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
            id: FlowId(1),
            state: FlowState::Live,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: destination.cloned(),
            connection: ConnectionFacts::default(),
            request,
            request_sent: None,
            response: response.map(|(r, _)| r.clone()),
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: body(request_body),
        response_body: response.map_or(BodyState::None, |(_, b)| body(b)),
        in_scope: true,
    }
}

fn hook(script: &str, snapshot: FlowSnapshot, access: Access) -> FlowChange {
    run_once("lua-edit-test", script, snapshot, access).unwrap_or_else(|e| panic!("{e}"))
}

impl Stage for LuaStage {
    fn name(&self) -> &'static str {
        "lua-edit-test"
    }

    fn wants_request_body(&self) -> bool {
        true
    }

    fn wants_response_body(&self) -> bool {
        true
    }

    fn request_body(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let body = edit.body().flatten().map(<[u8]>::to_vec);
        let snap = snapshot_of(
            edit.request(),
            body.as_deref(),
            Some(edit.destination()),
            None,
        );
        let change = hook(self.request, snap, Access::Request);
        change::apply_request(change, edit).outcome
    }

    fn response_body(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let body = edit.body().flatten().map(<[u8]>::to_vec);
        let snap = snapshot_of(
            edit.request(),
            None,
            edit.destination(),
            Some((edit.response(), body.as_deref())),
        );
        let change = hook(self.response, snap, Access::Response);
        change::apply_response(change, edit).outcome
    }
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

/// The stages: the Lua stand-in (request and response scripts), the
/// intercept stage, or a stage that only buffers both bodies (so a run
/// without Lua relays the same way as one with it).
#[derive(Clone, Copy)]
struct Setup {
    scripts: Option<(&'static str, &'static str)>,
    intercept: bool,
}

impl Setup {
    const fn buffering() -> Self {
        Self {
            scripts: None,
            intercept: false,
        }
    }

    /// `script` on the request; the response hook only reads.
    const fn lua(script: &'static str) -> Self {
        Self {
            scripts: Some((script, READ_ONLY)),
            intercept: false,
        }
    }

    /// `script` on the response; the request hook only reads.
    const fn lua_response(script: &'static str) -> Self {
        Self {
            scripts: Some((READ_ONLY, script)),
            intercept: false,
        }
    }

    const fn intercept() -> Self {
        Self {
            scripts: None,
            intercept: true,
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

fn intercept_stage(clock: &LabClock) -> Arc<dyn Stage> {
    let mut section = InterceptSection::default();
    section.rules.push(InterceptRule::new(
        "all-requests",
        Some("method:POST"),
        RuleDirection::Request,
    ));
    let mut scope = Scope::default();
    scope
        .add(ScopeEntry::parse(APP).expect("entry"))
        .expect("scope");
    let intercept = Intercept::load(&section, ScopeSnapshot::new(scope), clock.shared(), None);
    Arc::new(intercept.stage())
}

/// Runs one exchange: the client sends `request`, the server answers
/// `response`. A held request is decided by `decide`.
fn exchange(
    seed: u64,
    setup: Setup,
    request: &'static [u8],
    response: &'static [u8],
    decide: fn(&HoldRequest) -> Decision,
) -> Run {
    let run = Lab::new("lua-edit").run(seed, move |cx| async move {
        let clock = LabClock::default();
        clock.observe(&cx);
        let calls = Arc::new(AtomicUsize::new(0));
        let mut stages: Vec<(StageSlot, Arc<dyn Stage>)> = Vec::new();
        if let Some((request, response)) = setup.scripts {
            stages.push((
                StageSlot::Lua,
                Arc::new(LuaStage {
                    request,
                    response,
                    calls: Arc::clone(&calls),
                }),
            ));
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
        });
        let mut client = Side::new(MessageReader::requests(Limits::default()), request);
        let mut upstream: Option<Side> = None;
        let mut paused: Option<HoldRequest> = None;
        let mut actions = Vec::new();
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
                    _ => {}
                }
                actions.push(action);
            }
        }
        let judged = spy.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
        Run {
            actions,
            judged,
            calls: calls.load(Ordering::Relaxed),
        }
    });
    run.output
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
    for seed in [1, 2, 3] {
        let plain = exchange(seed, Setup::buffering(), REQUEST, RESPONSE, forward);
        let hooked = exchange(seed, Setup::lua(READ_ONLY), REQUEST, RESPONSE, forward);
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
    let snap = snapshot_of(
        &s.request,
        s.request_body.as_deref(),
        Some(&s.destination),
        None,
    );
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
    let lua = exchange(4, Setup::lua(HEADER_EDIT), REQUEST, RESPONSE, forward);
    let held = exchange(
        4,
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
    let lua = exchange(5, Setup::lua(HOST_EDIT), REQUEST, RESPONSE, forward);
    let held = exchange(
        5,
        Setup::intercept(),
        REQUEST,
        RESPONSE,
        resume_with_host_edit,
    );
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
    let run = exchange(6, Setup::lua(SET_BODY), REQUEST, RESPONSE, forward);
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
    let run = exchange(7, Setup::lua(RESPOND), REQUEST, RESPONSE, forward);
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

#[test]
fn drop_gives_the_client_the_same_local_error_as_an_intercept_drop() {
    let lua = exchange(
        8,
        Setup::lua("local f = ...; f:drop()"),
        REQUEST,
        RESPONSE,
        forward,
    );
    let held = exchange(8, Setup::intercept(), REQUEST, RESPONSE, drop_it);
    assert_ne!(
        held.client(),
        Vec::<u8>::new(),
        "the intercept drop answered"
    );
    assert_eq!(lua.client(), held.client(), "the same bytes to the client");
    assert!(text(&lua.client()).starts_with("HTTP/1.1 502 "));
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
        Some(change::DROPPED_TEXT)
    );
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
        9,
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
