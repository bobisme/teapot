//! Lab tests of bn-a8jf (M3, notes/m3-layout.md).
//!
//! The Lua host fault suite: runaway, past deadline, erroring on every flow,
//! queue full, reload mid-flow, stop mid-hook, wrong return type, edit into
//! out-of-scope, 10,000 flows with 5 hooks; and the cases the M3 reviews
//! added (bn-a8jf comments).
//!
//! Each case attacks the hook path the way a hostile or careless script
//! would and checks the same things at the boundary: the engine keeps
//! relaying (fail-open), the flow is tagged, health counts it, an unedited
//! flow is byte-identical on the wire to a flow no hook changed, and nothing
//! one script does breaks another script's state or store.
//!
//! Harnesses: [`Host`] loads scripts with the engine's loader into a real
//! Lua host (both states real threads) from a user script directory it can
//! change between loads; [`exchanges`] drives flows through the production
//! exchange driver and the engine's own Lua stage, with the engine's own
//! hook caller and deadline, on the real runtime (as `lua_edit.rs` does).
//! The HTTP/1 loop on the virtual network is `lua_stage::run_limited`. The
//! hook thread is a real thread: a lab case whose hook answers holds the
//! virtual clock across the hop (`Waiting::Blocking`); a lab case whose
//! hook never answers uses the engine's own caller (`Waiting::Real`), where
//! the clock jumping to the deadline is what happens in real time.
//!
//! No assertion reads the wall clock (WORKER rule 11): a wait for a real
//! thread polls a condition under a 30 s hang guard.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use teapot_core::codec::event::Event;
use teapot_core::codec::limits::Limits as CodecLimits;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::codec::serialize::NextHop;
use teapot_core::flow::ConnectionFacts;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::gate::RelayPolicy;
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::intercept::queue::{Decided, Decision};
use teapot_engine::lua::Lua;
use teapot_engine::lua::health::{DISABLED, ScriptHealth};
use teapot_engine::lua::loader::{ScriptDirs, ScriptSet, ScriptStatus};
use teapot_engine::lua::stage::{BUSY_TAG, ERROR_TAG, HookSend, STOPPED_TAG, TIMEOUT_TAG};
use teapot_engine::pipeline::capture::CaptureEvent;
use teapot_engine::pipeline::driver::{Action, Exchange, ExchangeParts, Input, Upstream, Want};
use teapot_engine::pipeline::gate::{GateQuery, GateVerdict, RequestGate};
use teapot_engine::pipeline::headers_phase::BodyLimits;
use teapot_engine::pipeline::provenance::EDITED_CONTENT_TAG;
use teapot_engine::pipeline::provenance::{FlowProvenance, ListenerRole};
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_lab::clock::LabClock;
use teapot_lua::access::ScriptStore;
use teapot_lua::hook::{Refused, StopOutcome, Work};
use teapot_store::config::lua::LuaConfig;

use crate::lua_edit::RESPONSE;
use crate::lua_stage::{
    APP, APP_IP, HANG_GUARD, ScriptHost, Setup, Waiting, get, has_tag, head_of, on_runtime,
    run_limited, scope, send, sock,
};

// ---- the harness ------------------------------------------------------------------

/// A proxied request: absolute form, odd casing, repeated headers, a body
/// (`lua_edit.rs`'s, so byte-identity is judged on an awkward message).
pub const REQUEST: &[u8] = b"POST http://app.example.test/v1/items?x=1 HTTP/1.1\r\n\
Host: app.example.test\r\n\
x-Odd-CASE:  spaced \r\n\
X-Dup: 1\r\n\
x-dup: 2\r\n\
Content-Type: application/json\r\n\
Content-Length: 11\r\n\
\r\n\
{\"a\":[1,2]}";

/// Waits for `what` with a hang guard only (rule 11).
pub fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let began = Instant::now();
    while !ready() {
        assert!(began.elapsed() < HANG_GUARD, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A Lua string literal for `path`.
pub fn lua_path(path: &Path) -> String {
    format!("{:?}", path.to_str().expect("utf-8 path"))
}

/// The deadline only a hang guard; a small instruction budget and memory
/// limit so the limit cases end fast.
pub fn tight() -> LuaConfig {
    LuaConfig {
        hook_deadline: HANG_GUARD,
        hook_instructions: 2_000_000,
        check_instructions: 2_000_000,
        memory_bytes: 48 << 20,
        ..LuaConfig::default()
    }
}

/// A started Lua host whose scripts come from a user script directory the
/// test may change between loads; stopped when dropped.
pub struct Host {
    tmp: tempfile::TempDir,
    pub lua: Arc<Lua>,
}

impl Host {
    /// `scripts` (name, text) loaded under `config`; every one must load.
    pub fn load(scripts: &[(&str, &str)], config: &LuaConfig) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let host = Self {
            lua: Arc::new(Lua::start(config)),
            tmp,
        };
        std::fs::create_dir_all(host.dir()).expect("dir");
        for (name, text) in scripts {
            host.write(name, text);
        }
        let dirs = ScriptDirs {
            user: Some(host.dir()),
            project: None,
        };
        let set = on_runtime(async |cx| host.lua.load_scripts(cx, dirs, None).await.expect("load"));
        for (name, _) in scripts {
            let entry = set
                .entry(name)
                .unwrap_or_else(|| panic!("{name} not found"));
            assert_eq!(entry.status, ScriptStatus::Loaded, "{name}: {entry:?}");
        }
        host
    }

    pub fn dir(&self) -> PathBuf {
        self.tmp.path().join("scripts")
    }

    /// A path for the scripts' marker files.
    pub fn mark(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    pub fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir().join(format!("{name}.lua")), text).expect("write");
    }

    fn remove(&self, name: &str) {
        std::fs::remove_file(self.dir().join(format!("{name}.lua"))).expect("remove");
    }

    pub fn reload(&self) -> Arc<ScriptSet> {
        on_runtime(async |cx| self.lua.reload_scripts(cx, None).await.expect("reload"))
    }

    /// One exchange of [`REQUEST`], answered by `lua_edit::RESPONSE`.
    pub fn flow(&self) -> Exchanged {
        exchanges(&self.lua, &[REQUEST.to_vec()], RESPONSE).remove(0)
    }

    pub fn health(&self, name: &str) -> ScriptHealth {
        self.lua
            .health()
            .report()
            .scripts
            .into_iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no health for {name}"))
    }

    pub fn stored(&self, script: &str, key: &str) -> Option<serde_json::Value> {
        self.lua.access().store().get(script, key)
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.lua.stop();
    }
}

/// Blocks the hook thread (a work item stuck in a native call, as a
/// blocking call from a script would be) until dropped or released.
struct Blocker(Option<mpsc::Sender<()>>);

impl Blocker {
    fn hold(lua: &Lua) -> Self {
        let (release, wait) = mpsc::channel::<()>();
        let (entered, on_thread) = mpsc::channel::<()>();
        let work: Work = Box::new(move |_, _| {
            let _ = entered.send(());
            let _ = wait.recv();
        });
        assert!(lua.hook().try_run(work).is_ok(), "the blocker was queued");
        on_thread
            .recv_timeout(HANG_GUARD)
            .expect("the hook thread took the blocker");
        Self(Some(release))
    }

    fn release(&mut self) {
        self.0.take();
    }
}

impl Drop for Blocker {
    fn drop(&mut self) {
        self.release();
    }
}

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
                self.pos = self.bytes.len();
                self.reader.close()
            }
            Step::Paused { .. } | Step::Stopped { .. } => None,
        }
    }
}

struct AllowAll;

impl RequestGate for AllowAll {
    fn check(&self, _: &GateQuery<'_>) -> GateVerdict {
        GateVerdict::allow()
    }
}

/// What one exchange of [`exchanges`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchanged {
    pub tags: Vec<String>,
    pub upstream: Vec<u8>,
    pub client: Vec<u8>,
    pub calls: usize,
}

impl Exchanged {
    pub fn tagged(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    pub fn any_script_tag(&self) -> bool {
        self.tags.iter().any(|t| t.starts_with("script-"))
    }
}

fn app_scope() -> ScopeSnapshot {
    let mut s = Scope::default();
    s.add(ScopeEntry::parse(APP).expect("entry"))
        .expect("scope");
    ScopeSnapshot::new(s)
}

/// Runs each request of `requests` through `lua`'s own pipeline stage, one
/// after another on one runtime, each answered by `response`: the
/// production driver and the engine's hook caller with its deadline, as the
/// proxy loop does.
pub fn exchanges(lua: &Lua, requests: &[Vec<u8>], response: &[u8]) -> Vec<Exchanged> {
    let stage: Arc<dyn Stage> = Arc::new(lua.stage(app_scope()));
    exchanges_through(&[(StageSlot::Lua, stage)], requests, response)
}

/// [`exchanges`] through `stages`, in the order given (bn-2f2m: a rules
/// stage before the Lua stage).
pub fn exchanges_through(
    stages: &[(StageSlot, Arc<dyn Stage>)],
    requests: &[Vec<u8>],
    response: &[u8],
) -> Vec<Exchanged> {
    on_runtime(async |cx| {
        let mut out = Vec::with_capacity(requests.len());
        for request in requests {
            let clock = LabClock::default();
            let mut ex = Exchange::new(ExchangeParts {
                clock: clock.shared(),
                facts: ConnectionFacts::default(),
                provenance: FlowProvenance::from_listener(ListenerRole::Main),
                stages: Stages::new(
                    stages
                        .iter()
                        .map(|(slot, stage)| (*slot, Arc::clone(stage)))
                        .collect(),
                ),
                gate: Arc::new(AllowAll),
                limits: BodyLimits::default(),
                next_hop: NextHop::Origin,
                started_at: clock.shared().now_utc(),
            });
            let mut client = Side::new(MessageReader::requests(CodecLimits::default()), request);
            let mut upstream: Option<Side> = None;
            let mut calling: Option<HookSend> = None;
            let mut done = Exchanged {
                tags: Vec::new(),
                upstream: Vec::new(),
                client: Vec::new(),
                calls: 0,
            };
            for _ in 0..10_000 {
                let input = match ex.wants() {
                    Want::Nothing => break,
                    Want::Request => client.next().map_or(Input::ClientGone, Input::Request),
                    Want::Decision => Input::Decision(Box::new(Decided {
                        decision: Decision::Forward,
                        timed_out: false,
                    })),
                    Want::HookReply => {
                        let send = calling.take().expect("a hook call");
                        Input::HookReply(Box::new(send.call(cx).await))
                    }
                    Want::Connection => Input::Connected(Upstream {
                        server_addr: "192.0.2.10:80".parse().expect("addr"),
                        server_tls: None,
                        off_pass: false,
                    }),
                    Want::Response | Want::RequestOrResponse => upstream
                        .as_mut()
                        .and_then(Side::next)
                        .map_or(Input::UpstreamClosed, Input::Response),
                };
                for action in ex.handle(input) {
                    match action {
                        Action::Dial(dial) => {
                            upstream = Some(Side::new(
                                MessageReader::responses(&dial.method, CodecLimits::default()),
                                response,
                            ));
                        }
                        Action::CallHook(send) => {
                            done.calls += 1;
                            calling = Some(*send);
                        }
                        Action::WriteUpstream { bytes, .. } => done.upstream.extend(bytes),
                        Action::WriteClient(bytes) => done.client.extend(bytes),
                        Action::Capture(CaptureEvent::Tag(tag)) => done.tags.push(tag),
                        _ => {}
                    }
                }
            }
            out.push(done);
        }
        out
    })
}

/// What a flow that no hook changed looks like on the wire: the bytes the
/// upstream and the client get through a host whose hooks change nothing.
pub fn unedited() -> Exchanged {
    let quiet = Host::load(
        &[(
            "quiet",
            "local t = require('teapot')\nt.on('request', function(flow) end)\nt.on('response', function(flow) end)\n",
        )],
        &tight(),
    );
    let flowed = quiet.flow();
    assert!(flowed.tags.is_empty(), "{:?}", flowed.tags);
    assert_eq!(flowed.client, RESPONSE);
    flowed
}

/// A response hook that counts in a local and in its store and tags each
/// flow `witness-<n>`: proof that another script's failure left its state,
/// its store and its hooks alone.
const WITNESS: &str = "local t = require('teapot')
local n = 0
t.on('response', function(flow)
  n = n + 1
  t.store.set('n', n)
  flow:tag('witness-' .. n)
end)
";

/// A script whose request hook body is `body`, the flow called `flow`.
fn request_hook(body: &str) -> String {
    format!("local t = require('teapot')\nt.on('request', function(flow)\n{body}\nend)\n")
}

/// Adds `X-Fine: 1` to every request.
pub const FINE: &str = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-Fine', '1')\nend)\n";

// ---- erroring on every flow, in every way -------------------------------------------

/// How a hostile hook is expected to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ends {
    /// A Lua error: `errors` counted, `script-error` tag.
    Error,
    /// The instruction or memory limit: `limits` counted, `script-error` tag.
    Limit,
    /// Not a failure: whatever it returned is ignored, nothing is tagged.
    Ignored,
}

/// Request hook bodies a hostile or careless script might have, and how
/// each must end. The flow is unedited in every case (the failing script's
/// own edits before its error are not kept).
const HOSTILE: &[(&str, &str, Ends)] = &[
    ("a plain error", "error('boom')", Ends::Error),
    ("error(nil)", "error(nil)", Ends::Error),
    ("a table as the error", "error({ code = 1 })", Ends::Error),
    (
        "an error whose __tostring raises",
        "error(setmetatable({}, { __tostring = function() error('again') end }))",
        Ends::Error,
    ),
    ("a number as the error", "error(42)", Ends::Error),
    (
        "a one-MiB error message",
        "error(string.rep('x', 1 << 20), 0)",
        Ends::Error,
    ),
    (
        "an error with NUL, invalid UTF-8 and an escape",
        "error('a\\0b\\255\\254\\27[31m')",
        Ends::Error,
    ),
    ("a runaway loop", "while true do end", Ends::Limit),
    (
        "a loop that swallows the limit with pcall",
        "while true do pcall(function() while true do end end) end",
        Ends::Limit,
    ),
    (
        "a runaway loop inside coroutine.wrap",
        "coroutine.wrap(function() while true do end end)()",
        Ends::Limit,
    ),
    (
        "recursion to stack overflow",
        "local function f(n) return 1 + f(n + 1) end\nf(1)",
        Ends::Error,
    ),
    (
        "allocating until the memory limit",
        "local t = {}\nwhile true do t[#t + 1] = string.rep('x', 4096) .. #t end",
        Ends::Limit,
    ),
    (
        "a yield outside any coroutine",
        "coroutine.yield(1)",
        Ends::Error,
    ),
    (
        "an error inside coroutine.wrap",
        "coroutine.wrap(function() error('inner') end)()",
        Ends::Error,
    ),
    (
        "an xpcall whose handler raises, then an error",
        "xpcall(function() error('a') end, function() error('b') end)\nerror('after')",
        Ends::Error,
    ),
    (
        "an error in an __index metamethod",
        "local x = setmetatable({}, { __index = function() error('meta') end })\nreturn x.y",
        Ends::Error,
    ),
    (
        "an error in a table.sort comparator",
        "table.sort({ 3, 1, 2 }, function() error('cmp') end)",
        Ends::Error,
    ),
    (
        "t.http.send in a hook",
        "t.http.send({ method = 'GET', url = 'http://app.example.test/' })",
        Ends::Error,
    ),
    ("t.cmd in a hook", "t.cmd('flows.list', {})", Ends::Error),
    ("t.flows.list in a hook", "t.flows.list('')", Ends::Error),
    (
        "t.on at run time",
        "t.on('request', function() end)",
        Ends::Error,
    ),
    (
        "t.store over its key cap",
        "t.store.set(string.rep('k', 1 << 20), 1)",
        Ends::Error,
    ),
    (
        "an edit, then an error",
        "flow.request.headers:set('X-Partial', '1')\nerror('late')",
        Ends::Error,
    ),
    (
        "a header value with CR LF",
        "flow.request.headers:set('X-A', 'v\\r\\nInjected: 1')",
        Ends::Error,
    ),
    (
        "a header name that is not a token",
        "flow.request.headers:set('Bad Name', 'v')",
        Ends::Error,
    ),
    (
        "a method that is not a token",
        "flow.request.method = 'G E T'",
        Ends::Error,
    ),
    (
        "a respond with a bad status",
        "flow:respond({ status = 'nope' })",
        Ends::Error,
    ),
    ("a tag with NUL", "flow:tag('a\\0b')", Ends::Error),
    ("a table as the note", "flow.note = {}", Ends::Error),
    ("returning a number", "return 42", Ends::Ignored),
    (
        "returning a function",
        "return function() end",
        Ends::Ignored,
    ),
    ("returning the flow", "return flow", Ends::Ignored),
    (
        "returning a coroutine and more",
        "return coroutine.create(function() end), nil, 'x'",
        Ends::Ignored,
    ),
];

/// Every hostile body, alone in its script with a healthy witness beside
/// it, twice: the request goes out byte-identical to an unedited one, the
/// response comes back whole, the failure is tagged and counted against the
/// hostile script only, and the witness's local, store and hook are
/// untouched.
#[test]
fn every_kind_of_hook_failure_fails_open_unedited_tagged_and_counted_against_its_script_only() {
    let clean = unedited();
    let mut wrong = Vec::new();
    for &(what, body, ends) in HOSTILE {
        let hostile = request_hook(body);
        let host = Host::load(&[("a-hostile", &hostile), ("b-witness", WITNESS)], &tight());
        for n in 1..=2_u64 {
            let flowed = host.flow();
            if flowed.upstream != clean.upstream {
                wrong.push(format!(
                    "{what}: flow {n} went out changed:\n{}",
                    text(&flowed.upstream)
                ));
            }
            if flowed.client != RESPONSE {
                wrong.push(format!(
                    "{what}: flow {n}: the client got {}",
                    text(&flowed.client)
                ));
            }
            let failed = flowed.tagged(&format!("{ERROR_TAG}:a-hostile"));
            let others = flowed
                .tags
                .iter()
                .any(|t| t.starts_with("script-") && *t != format!("{ERROR_TAG}:a-hostile"));
            if failed != (ends != Ends::Ignored) || others {
                wrong.push(format!("{what}: flow {n} tags {:?}", flowed.tags));
            }
            if !flowed.tagged(&format!("witness-{n}")) {
                wrong.push(format!(
                    "{what}: flow {n}: the witness did not run as #{n}: {:?}",
                    flowed.tags
                ));
            }
        }
        let health = host.health("a-hostile");
        let want = match ends {
            Ends::Error => (2, 2, 0),
            Ends::Limit => (2, 0, 2),
            Ends::Ignored => (2, 0, 0),
        };
        let got = (health.total.calls, health.total.errors, health.total.limits);
        if got != want {
            wrong.push(format!(
                "{what}: health (calls, errors, limits) {got:?}, want {want:?}: {:?}",
                health.last_failure
            ));
        }
        if let Some(last) = &health.last_failure
            && (last.message.contains('\u{1b}')
                || last.message.contains('\0')
                || last.message.len() > 1024)
        {
            wrong.push(format!(
                "{what}: the failure message is not escaped and cut: {:?}",
                last.message
            ));
        }
        let witness = host.health("b-witness");
        if (
            witness.total.calls,
            witness.total.errors,
            witness.total.limits,
        ) != (2, 0, 0)
        {
            wrong.push(format!("{what}: the witness was charged: {witness:?}"));
        }
        if host.stored("b-witness", "n") != Some(serde_json::json!(2)) {
            wrong.push(format!("{what}: the witness's store changed"));
        }
        if !host.lua.access().store().keys("a-hostile").is_empty() {
            wrong.push(format!(
                "{what}: something was stored for the hostile script"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The two Lua states each have one memory limit for every script in them.
/// A script that keeps what it allocates (in an upvalue) fills the state;
/// its neighbour's hook then fails with the memory error too. The health
/// rule charges an error to the script that raised it, so the neighbour is
/// blamed for memory it does not hold.
#[test]
fn a_script_that_hoards_memory_does_not_get_its_healthy_neighbour_disabled() {
    const HOARD: &str = "local t = require('teapot')
local kept = {}
t.on('request', function(flow)
  for i = 1, 32 do kept[#kept + 1] = string.rep('x', 65536) .. #kept end
end)
";
    let host = Host::load(
        &[("a-hoard", HOARD), ("b-witness", WITNESS)],
        &LuaConfig {
            memory_bytes: 16 << 20,
            disable_after: 5,
            ..tight()
        },
    );
    let clean = unedited();
    for n in 1..=30 {
        let flowed = host.flow();
        assert_eq!(flowed.upstream, clean.upstream, "flow {n}");
        assert_eq!(flowed.client, RESPONSE, "flow {n}");
    }
    let hoard = host.health("a-hoard");
    assert!(
        hoard.total.limits > 0,
        "the hoarder hit the limit: {hoard:?}"
    );
    let witness = host.health("b-witness");
    assert_eq!(
        (
            witness.state.as_str(),
            witness.total.errors,
            witness.total.limits
        ),
        ("running", 0, 0),
        "the neighbour was blamed for the hoarder's memory: {witness:?}"
    );
}

/// A hook that keeps its flow object (in an upvalue) and uses it on the next
/// call: the old object can no longer change anything, the later flow goes
/// out byte-identical, and nothing fails.
#[test]
fn a_flow_object_kept_after_its_hook_returned_cannot_change_any_flow() {
    let keeper = "local t = require('teapot')
local kept, headers
t.on('request', function(flow)
  if kept then
    local results = {}
    for i, f in ipairs({
      function() kept.request.headers:set('X-Late', '1') end,
      function() headers:set('X-Late-Too', '1') end,
      function() kept.request.method = 'DELETE' end,
      function() kept:tag('late') end,
      function() kept:drop() end,
      function() kept.note = 'late' end,
      function() return kept.request.body end,
    }) do
      local ok, err = pcall(f)
      results[i] = ok and 'ok' or tostring(err)
    end
    t.store.set('late', results)
  end
  kept, headers = flow, flow.request.headers
  _G.kept_flow = flow
end)
";
    let host = Host::load(&[("keeper", keeper)], &tight());
    let clean = unedited();
    let first = host.flow();
    let second = host.flow();
    for (n, flowed) in [first, second].iter().enumerate() {
        assert_eq!(text(&flowed.upstream), text(&clean.upstream), "flow {n}");
        assert_eq!(flowed.client, RESPONSE, "flow {n}");
        assert!(flowed.tags.is_empty(), "flow {n}: {:?}", flowed.tags);
    }
    let late = host.stored("keeper", "late").expect("the second call ran");
    // What each use of the stale object did, for the record (no assertion
    // on the words: only that the wire did not change).
    println!("uses of a kept flow object: {late}");
    assert_eq!(host.health("keeper").total.errors, 0);
}

// ---- queue full, stop mid-hook, a thread stuck in a native call -------------------

#[test]
fn a_full_hook_queue_is_busy_at_once_unedited_tagged_and_charged_to_nobody() {
    let host = Host::load(&[("a-fine", FINE)], &tight());
    let clean = unedited();
    let mut blocker = Blocker::hold(&host.lua);
    // Fill the queue behind the blocker (1,024 places).
    let mut queued = 0;
    loop {
        let work: Work = Box::new(|_, _| {});
        match host.lua.hook().try_run(work) {
            Ok(()) => queued += 1,
            Err((Refused::Busy, _)) => break,
            Err((Refused::Stopped, _)) => panic!("stopped"),
        }
    }
    assert_eq!(queued, host.lua.limits().hook_queue);
    let busy = host.flow();
    assert_eq!(busy.upstream, clean.upstream, "unedited");
    assert_eq!(busy.client, RESPONSE);
    assert!(
        busy.tagged(&format!("{BUSY_TAG}:a-fine")),
        "{:?}",
        busy.tags
    );
    let report = host.lua.health().report();
    assert_eq!(report.unattributed.busy, 1, "{report:?}");
    let fine = host.health("a-fine");
    assert_eq!(
        (fine.total.busy, fine.consecutive_failures),
        (0, 0),
        "nobody held the thread for a hook: {fine:?}"
    );
    // Released, the queue drains and the hook edits again. The queue runs in
    // order, so a job queued now runs after the 1,024 before it: its signal
    // says the hook thread is free. Without the wait the next flow can meet
    // a queue that is still full, or miss its deadline behind those jobs,
    // and pass unedited, as it should.
    blocker.release();
    let (drained, wait) = mpsc::channel();
    wait_until("a free place in the queue", || {
        let drained = drained.clone();
        let work: Work = Box::new(move |_, _| {
            let _ = drained.send(());
        });
        host.lua.hook().try_run(work).is_ok()
    });
    wait.recv_timeout(HANG_GUARD).expect("the queue drained");
    let after = host.flow();
    assert!(
        text(&after.upstream).contains("X-Fine: 1"),
        "{}",
        text(&after.upstream)
    );
    assert!(!after.any_script_tag(), "{:?}", after.tags);
}

/// bn-2eis (M3 exit, finding F2): a script that raises on every flow, with
/// the hook queue full of calls that include it before the first one runs.
/// Health's disable comes after a reply; the calls behind it were planned
/// before. The hook thread turns the script off at its threshold and skips
/// it in every call still queued: exactly the threshold of errors, the later
/// flows go out without its edits and untagged by it, its neighbour's hook
/// runs on every flow, and a skipped call counts as neither a call nor an
/// error.
#[test]
fn a_script_disabled_with_a_full_queue_of_its_calls_fails_exactly_the_threshold() {
    const RAISES: &str = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-Raises', '1')\n  error('boom')\nend)\n";
    const SEEN: &str =
        "local t = require('teapot')\nt.on('request', function(flow)\n  flow:tag('seen')\nend)\n";
    const AFTER: u32 = 5;
    const FLOWS: usize = 16;
    let host = Host::load(
        &[("a-raises", RAISES), ("b-seen", SEEN)],
        &LuaConfig {
            disable_after: AFTER,
            ..tight()
        },
    );
    let clean = unedited();
    let mut blocker = Blocker::hold(&host.lua);
    // Leave FLOWS places in the queue (1,024) behind the blocker.
    for _ in 0..host.lua.limits().hook_queue - FLOWS {
        let work: Work = Box::new(|_, _| {});
        assert!(host.lua.hook().try_run(work).is_ok(), "queued");
    }
    // FLOWS + 1 flows at once: FLOWS calls fill the queue and one finds it
    // full and returns at once. When it has, every other call is queued,
    // planned before anything ran.
    let (returned, first) = mpsc::channel();
    #[allow(
        clippy::needless_collect,
        reason = "every flow must be started before the blocker is released"
    )]
    let flows: Vec<_> = (0..=FLOWS)
        .map(|_| {
            let lua = Arc::clone(&host.lua);
            let returned = returned.clone();
            std::thread::spawn(move || {
                let flowed = exchanges(&lua, &[REQUEST.to_vec()], RESPONSE).remove(0);
                let _ = returned.send(());
                flowed
            })
        })
        .collect();
    first
        .recv_timeout(HANG_GUARD)
        .expect("one flow found the queue full");
    assert_eq!(host.health("a-raises").total.errors, 0, "nothing ran yet");
    assert!(!host.lua.health().is_disabled("a-raises"));
    blocker.release();
    let flowed: Vec<Exchanged> = flows
        .into_iter()
        .map(|f| f.join().expect("a flow"))
        .collect();

    let count = |tag: &str| flowed.iter().filter(|f| f.tagged(tag)).count();
    assert_eq!(count(&format!("{BUSY_TAG}:a-raises")), 1);
    assert_eq!(
        count(&format!("{ERROR_TAG}:a-raises")),
        AFTER as usize,
        "exactly the threshold of failed calls"
    );
    assert_eq!(
        count("seen"),
        FLOWS,
        "the neighbour ran on every queued call"
    );
    for (n, f) in flowed.iter().enumerate() {
        assert_eq!(
            text(&f.upstream),
            text(&clean.upstream),
            "flow {n}: unedited"
        );
        assert_eq!(f.client, RESPONSE, "flow {n}");
    }
    let raises = host.health("a-raises");
    assert_eq!(raises.state, DISABLED, "{raises:?}");
    // The busy call counts a call (bn-30oe), charged to nobody; the skipped
    // ones count nothing.
    assert_eq!(
        (
            raises.total.calls,
            raises.total.errors,
            raises.total.busy,
            raises.consecutive_failures
        ),
        (u64::from(AFTER) + 1, u64::from(AFTER), 0, AFTER),
        "{raises:?}"
    );
    assert!(
        raises
            .reason
            .as_deref()
            .is_some_and(|r| r.starts_with("5 failures in a row")),
        "{raises:?}"
    );
    let seen = host.health("b-seen");
    assert_eq!(
        (seen.state.as_str(), seen.total.calls, seen.total.errors),
        ("running", FLOWS as u64 + 1, 0),
        "{seen:?}"
    );
    assert_eq!(host.lua.health().report().unattributed.busy, 1);
    assert!(host.lua.scripts().table.is_switched_off("a-raises"));
    // A reload enables it again: it runs (and fails) on the next flow.
    host.reload();
    assert!(!host.lua.scripts().table.is_switched_off("a-raises"));
    assert!(host.flow().tagged(&format!("{ERROR_TAG}:a-raises")));
}

/// Never returns: with no instruction budget only the stop ends it.
const SPIN: &str =
    "local t = require('teapot')\nt.on('request', function(flow)\n  while true do end\nend)\n";

#[test]
fn engine_stop_mid_hook_answers_stopped_unedited_and_later_flows_pass_unedited() {
    let host = Host::load(
        &[("spin", SPIN)],
        &LuaConfig {
            hook_instructions: u64::MAX,
            ..tight()
        },
    );
    let clean = unedited();
    let (mid, after) = std::thread::scope(|s| {
        let flowing = s.spawn(|| host.flow());
        wait_until("the hook to spin", || {
            host.lua.scripts().table.running_script().is_some()
        });
        host.lua.stop();
        let mid = flowing.join().expect("the flow");
        (mid, host.flow())
    });
    for (what, flowed) in [("in flight", &mid), ("after stop", &after)] {
        assert_eq!(flowed.upstream, clean.upstream, "{what}: unedited");
        assert_eq!(flowed.client, RESPONSE, "{what}");
        assert!(
            flowed.tagged(&format!("{STOPPED_TAG}:spin")),
            "{what}: {:?}",
            flowed.tags
        );
    }
    // A stopped thread is not the script's failure.
    let spin = host.health("spin");
    assert_eq!(
        (
            spin.total.errors,
            spin.total.timeouts,
            spin.consecutive_failures
        ),
        (0, 0, 0),
        "{spin:?}"
    );
}

/// bn-2zkj: a hook thread stuck in a blocking native call cannot be
/// interrupted. Stop gives up on it after its bound (`Detached`), and
/// `Lua::stop` still returns; flows meanwhile go on unedited. (How long
/// `Lua::stop` may block its caller is in the report: it is not asserted,
/// rule 11.)
#[test]
fn a_hook_thread_stuck_in_a_native_call_is_detached_at_stop_and_stop_returns() {
    let host = Host::load(&[("a-fine", FINE)], &tight());
    let clean = unedited();
    let mut blocker = Blocker::hold(&host.lua);
    assert_eq!(host.lua.hook().stop(), StopOutcome::Detached);
    let during = host.flow();
    assert_eq!(during.upstream, clean.upstream);
    assert!(
        during.tagged(&format!("{STOPPED_TAG}:a-fine")),
        "{:?}",
        during.tags
    );
    let (done, wait) = mpsc::channel();
    let lua = Arc::clone(&host.lua);
    std::thread::spawn(move || {
        lua.stop();
        let _ = done.send(());
    });
    wait.recv_timeout(HANG_GUARD)
        .expect("Lua::stop returned with the hook thread stuck");
    // Let the detached thread end (nothing is left running).
    blocker.release();
}

/// bn-2k43: while `Lua::stop` waits on a hook thread stuck in a native
/// call, the runtime's only worker is free: a ticker task on the same
/// one-worker runtime advances (counted, not timed), it is still ticking
/// when stop returns, and stop has finished (hook thread `Detached`, the
/// states stopped) before the awaiting task goes on.
#[test]
fn stop_with_a_stuck_hook_thread_does_not_hold_the_runtime_worker() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const TICKS: usize = 20;
    let host = Host::load(&[("a-fine", FINE)], &tight());
    let mut blocker = Blocker::hold(&host.lua);
    let runtime = asupersync::runtime::RuntimeBuilder::new()
        .worker_threads(1)
        .build()
        .expect("runtime");
    let ticks = Arc::new(AtomicUsize::new(0));
    let quit = Arc::new(AtomicBool::new(false));
    let lua = Arc::clone(&host.lua);
    let (at_stop_end, ticked_while_stopping) = runtime.block_on({
        let ticks = Arc::clone(&ticks);
        let quit = Arc::clone(&quit);
        async move {
            let cx = asupersync::Cx::current().expect("cx");
            let ticker = {
                let ticks = Arc::clone(&ticks);
                let quit = Arc::clone(&quit);
                cx.spawn(move |tcx| async move {
                    while !quit.load(Ordering::SeqCst) {
                        asupersync::time::sleep(tcx.now(), Duration::from_millis(1)).await;
                        ticks.fetch_add(1, Ordering::SeqCst);
                    }
                })
                .expect("ticker")
            };
            let mut ticker = ticker;
            // The ticker has started before stop begins.
            while ticks.load(Ordering::SeqCst) < 1 {
                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
            }
            let before = ticks.load(Ordering::SeqCst);
            let began = Instant::now();
            let stopping = Arc::clone(&lua);
            teapot_engine::lua::stop_off_worker(&cx, move || stopping.stop()).await;
            // A hang guard only (rule 11): the bound is about 3 s.
            assert!(began.elapsed() < HANG_GUARD, "stop outran its bound");
            let after = ticks.load(Ordering::SeqCst);
            // Stop has finished: the hook thread is gone (detached).
            assert_eq!(lua.hook().stop(), StopOutcome::AlreadyStopped);
            quit.store(true, Ordering::SeqCst);
            let _ = ticker.join(&cx).await;
            (after, after - before)
        }
    });
    assert!(
        ticked_while_stopping >= TICKS,
        "the ticker advanced only {ticked_while_stopping} times while stop waited \
         (a blocked worker would not tick at all); total {at_stop_end}"
    );
    blocker.release();
}

// ---- past the deadline: 50 matching flows behind a stuck hook ------------------------

/// bn-39op: what 50 MATCHING flows see behind a hook that holds the one
/// hook thread: each waits the deadline once (not 50 deadlines in a row),
/// goes on unedited and tagged; the staller alone is charged and disabled,
/// its neighbour in the same calls is not; once the thread is free the
/// next flow is not delayed and only the neighbour's hook runs.
#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn fifty_matching_flows_behind_a_stuck_hook_each_wait_one_deadline_and_only_the_staller_is_disabled()
 {
    let marks = tempfile::tempdir().expect("tempdir");
    let go = marks.path().join("go");
    let stall = format!(
        "local t = require('teapot')\nt.on('request', function(flow)\n  while not io.open({}) do end\nend)\n",
        lua_path(&go)
    );
    let zfine = "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-Fine', '1')\nend)\n";
    let deadline = Duration::from_millis(100);
    let host = ScriptHost::load_with(
        &[("astall", &stall), ("zfine", zfine)],
        LuaConfig {
            hook_deadline: deadline,
            hook_instructions: u64::MAX,
            ..LuaConfig::default()
        },
    );
    // Put the thread in the staller first (a real-time flow that times out),
    // so every lab flow below finds it held.
    std::thread::scope(|s| {
        s.spawn(|| exchanges(&host.lua, &[REQUEST.to_vec()], RESPONSE));
        wait_until("the staller to hold the thread", || {
            // The staller is the first user script: after the bundled ones.
            host.lua
                .scripts()
                .table
                .running_script()
                .and_then(|at| usize::try_from(at).ok())
                == Some(teapot_lua::loader::bundled::ALL.len())
        });
    });
    let setup = Setup {
        pass: false,
        relay: RelayPolicy::Allow,
        scope: scope(&[APP]),
        host: &host,
        waiting: Waiting::Real,
    };
    let (ran, net) = run_limited(31, &setup, None, |cx, net| async move {
        let mut tasks = Vec::new();
        for i in 0..50_u32 {
            let net = net.clone();
            let task = cx
                .spawn(move |scx| async move {
                    let began = scx.now();
                    let reply = send(&net, &get(&format!("/m/{i}"), APP)).await;
                    let took = Duration::from_nanos(scx.now().duration_since(began));
                    (reply.map(|r| r.body), took)
                })
                .expect("spawn");
            tasks.push(task);
        }
        let mut out = Vec::new();
        for mut task in tasks {
            out.push(task.join(&cx).await.expect("client"));
        }
        out
    });
    for (i, (body, took)) in ran.out.iter().enumerate() {
        assert_eq!(body.as_deref(), Some("ok"), "flow {i} goes on");
        assert!(
            *took >= deadline && *took < deadline * 2,
            "flow {i} waited {took:?}: one deadline"
        );
    }
    assert_eq!(ran.flows.len(), 50);
    for flow in &ran.flows {
        assert!(
            has_tag(flow, &format!("{TIMEOUT_TAG}:astall")),
            "{:?}",
            flow.annotations
        );
        assert!(
            has_tag(flow, &format!("{TIMEOUT_TAG}:zfine")),
            "{:?}",
            flow.annotations
        );
    }
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 50);
    assert!(
        seen.iter().all(|r| !head_of(r).contains("X-Fine")),
        "unedited"
    );
    let report = host.lua.health().report();
    let by_name = |name: &str| {
        report
            .scripts
            .iter()
            .find(|s| s.name == name)
            .cloned()
            .expect("health")
    };
    let (astall, zfine) = (by_name("astall"), by_name("zfine"));
    assert_eq!(astall.state, DISABLED, "{astall:?}");
    assert_eq!(astall.total.timeouts, 51, "{astall:?}");
    assert_eq!(
        (
            zfine.state.as_str(),
            zfine.total.timeouts,
            zfine.consecutive_failures
        ),
        ("running", 0, 0),
        "{zfine:?}"
    );
    assert_eq!(report.unattributed.timeouts, 0);

    // The thread is let go: the staller's call ends, and the 50 calls
    // queued behind it drain (each answers late; the staller, disabled
    // meanwhile, is skipped in them: bn-2eis).
    std::fs::write(&go, "").expect("go");
    wait_until("the queue to drain", || {
        host.lua.scripts().table.running_script().is_none() && host.lua.hook().late_replies() >= 51
    });
    let (ran, net) = run_limited(
        32,
        &Setup {
            waiting: Waiting::Blocking,
            ..setup
        },
        None,
        |cx, net| async move {
            let began = cx.now();
            let reply = send(&net, &get("/m/after", APP)).await;
            (
                reply.map(|r| r.body),
                Duration::from_nanos(cx.now().duration_since(began)),
            )
        },
    );
    let (body, took) = ran.out;
    assert_eq!(body.as_deref(), Some("ok"));
    assert!(took < deadline, "not delayed: {took:?}");
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert!(
        head_of(&seen[0]).contains("X-Fine: 1\r\n"),
        "{}",
        head_of(&seen[0])
    );
    assert!(
        !ran.flows[0]
            .annotations
            .tags
            .iter()
            .any(|t| t.starts_with("script-")),
        "{:?}",
        ran.flows[0].annotations
    );
}

// ---- reload mid-flow ------------------------------------------------------------------

/// bn-39op: a call matched in one set and run in the next (it was queued
/// across the hook state's commit, before the engine swapped its table) is
/// matched again on the hook thread; its `action_by` then indexes the NEW
/// set, while the stage looked the name up in the set it planned with. A
/// drop then named the wrong script.
///
/// The window is held open on purpose: the new revision's `start` hook in
/// the check state waits for a file, so the reload has committed in the
/// hook state and not yet in the engine while the flow goes through.
#[test]
fn a_flow_matched_before_a_reload_and_run_after_it_names_the_script_that_dropped_it() {
    const QUIET: &str = "local t = require('teapot')\nt.on('request', function(flow) end)\n";
    const DROPS: &str =
        "local t = require('teapot')\nt.on('request', function(flow) flow:drop() end)\n";
    let host = Host::load(
        &[("a-quiet", QUIET), ("b-quiet", QUIET), ("c-drop", DROPS)],
        &LuaConfig {
            check_instructions: u64::MAX,
            ..tight()
        },
    );
    let before = host.flow();
    assert!(
        text(&before.client).contains("dropped by script c-drop"),
        "{}",
        text(&before.client)
    );
    // The next set: `a-quiet` gone (every index after it moves down one) and
    // a gate whose check-state `start` hook holds the reload.
    let (committed, go) = (host.mark("committed"), host.mark("go"));
    host.remove("a-quiet");
    host.write(
        "d-gate",
        &format!(
            "local t = require('teapot')
t.on('start', function(info)
  if info.role == 'hook' then io.open({}, 'w'):close() return end
  while not io.open({}) do end
end)
",
            lua_path(&committed),
            lua_path(&go)
        ),
    );
    let during = std::thread::scope(|s| {
        let reloading = s.spawn(|| host.reload());
        wait_until("the hook state to commit", || committed.exists());
        let generation = host.lua.scripts().generation;
        let during = host.flow();
        assert_eq!(
            host.lua.scripts().generation,
            generation,
            "the engine had not swapped yet: the window was open"
        );
        std::fs::write(&go, "").expect("go");
        let set = reloading.join().expect("reload");
        assert_ne!(set.generation, generation);
        during
    });
    assert!(
        text(&during.client).contains("dropped by script c-drop"),
        "the drop names its script: {}",
        text(&during.client)
    );
    assert!(during.upstream.is_empty(), "nothing was sent");
}

/// bn-2nel: a `stop` hook that never returns is cut at reload by the
/// instruction limit (in both states); the reload goes through and the new
/// revision runs.
#[test]
fn a_stop_hook_that_loops_forever_is_cut_at_reload_by_the_instruction_limit() {
    const LOOPS: &str = "local t = require('teapot')
t.on('stop', function() while true do end end)
t.on('request', function(flow) flow.request.headers:set('X-Rev', REV) end)
";
    let host = Host::load(&[("loops", &LOOPS.replace("REV", "'1'"))], &tight());
    assert!(text(&host.flow().upstream).contains("X-Rev: 1\r\n"));
    host.write("loops", &LOOPS.replace("REV", "'2'"));
    let set = host.reload();
    assert_eq!(
        set.entry("loops").map(|e| &e.status),
        Some(&ScriptStatus::Loaded)
    );
    let stats = host.lua.event_stats();
    assert_eq!((stats.stop.calls, stats.stop.failed), (2, 2), "{stats:?}");
    assert!(text(&host.flow().upstream).contains("X-Rev: 2\r\n"));
}

/// bn-3vtc: a reload racing the engine stop. Whatever either state
/// committed, nothing of it can be seen once the stop returned: hook calls
/// are refused (the flow goes on unedited, tagged), jobs are refused.
#[test]
fn a_reload_racing_engine_stop_leaves_nothing_observable_after_the_stop() {
    let host = Host::load(&[("a-fine", FINE)], &tight());
    let clean = unedited();
    std::thread::scope(|s| {
        let reloading = s.spawn(|| {
            for _ in 0..20 {
                let done = on_runtime(async |cx| host.lua.reload_scripts(cx, None).await.is_ok());
                if !done {
                    break;
                }
            }
        });
        host.lua.stop();
        reloading.join().expect("reloads");
    });
    let flowed = host.flow();
    assert_eq!(flowed.upstream, clean.upstream);
    assert!(
        flowed.tags.iter().all(|t| t.starts_with(STOPPED_TAG)),
        "{:?}",
        flowed.tags
    );
    let (tx, rx) = mpsc::channel();
    let refused = host.lua.submit(teapot_lua::ops::Job {
        id: teapot_engine::lua::next_job_id(),
        kind: teapot_lua::ops::JobKind::Eval {
            chunk: "return 1".to_owned(),
        },
        caller: teapot_lua::ops::Caller {
            script: None,
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send(r);
        }),
    });
    assert!(refused.is_err(), "{refused:?}");
    assert!(rx.recv_timeout(HANG_GUARD).expect("done").is_err());
}

// ---- 10,000 flows with 5 hooks ------------------------------------------------------

/// Script `i` of five: on every POST its request hook adds `X-H<i>` and its
/// response hook tags the flow; nothing for a GET (the filter, in Rust).
fn five(i: usize) -> String {
    format!(
        "local t = require('teapot')
t.on('request', {{ filter = 'method:POST' }}, function(flow)
  flow.request.headers:set('X-H{i}', tostring(#flow.request.headers))
end)
t.on('response', {{ filter = 'method:POST' }}, function(flow)
  flow:tag('h{i}')
end)
"
    )
}

const GET_STATIC: &[u8] =
    b"GET http://app.example.test/static/app.js HTTP/1.1\r\nHost: app.example.test\r\nAccept: */*\r\n\r\n";

/// `n` flows, one in ten a GET no hook wants, through five scripts' hooks:
/// every POST carries the five edits in load order, every GET is
/// byte-identical to one through a host with no hooks for it and costs no
/// hook call (so it is not delayed), every reply is whole, and health
/// counts every call with no failure.
fn many_flows_with_five_hooks(n: usize) {
    let scripts: Vec<(String, String)> = (1..=5).map(|i| (format!("h{i}"), five(i))).collect();
    let named: Vec<(&str, &str)> = scripts
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let host = Host::load(&named, &tight());
    let quiet = Host::load(
        &[(
            "quiet",
            "local t = require('teapot')\nt.on('start', function() end)\n",
        )],
        &tight(),
    );
    let get_clean = exchanges(&quiet.lua, &[GET_STATIC.to_vec()], RESPONSE).remove(0);
    let requests: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            if i % 10 == 3 {
                GET_STATIC.to_vec()
            } else {
                REQUEST.to_vec()
            }
        })
        .collect();
    let ran = exchanges(&host.lua, &requests, RESPONSE);
    let mut posts = 0_u64;
    for (i, (flowed, request)) in ran.iter().zip(&requests).enumerate() {
        assert_eq!(flowed.client, RESPONSE, "flow {i}");
        if request.starts_with(b"GET") {
            assert_eq!(
                flowed.upstream, get_clean.upstream,
                "flow {i}: byte-identical"
            );
            assert_eq!(flowed.calls, 0, "flow {i}: no hook call, no wait");
            assert!(flowed.tags.is_empty(), "flow {i}: {:?}", flowed.tags);
        } else {
            posts += 1;
            let head = text(&flowed.upstream);
            let at: Vec<usize> = (1..=5)
                .map(|h| {
                    head.find(&format!("X-H{h}: "))
                        .unwrap_or_else(|| panic!("flow {i}: X-H{h}: {head}"))
                })
                .collect();
            assert!(
                at.windows(2).all(|w| w[0] < w[1]),
                "flow {i}: load order: {head}"
            );
            assert_eq!(
                flowed.calls, 2,
                "flow {i}: one call per phase for five hooks"
            );
            assert_eq!(
                flowed.tags,
                [EDITED_CONTENT_TAG, "h1", "h2", "h3", "h4", "h5"],
                "flow {i}"
            );
        }
    }
    for i in 1..=5 {
        let h = host.health(&format!("h{i}"));
        assert_eq!(h.total.calls, posts * 2, "{h:?}");
        assert_eq!(
            (
                h.total.errors,
                h.total.limits,
                h.total.timeouts,
                h.total.busy
            ),
            (0, 0, 0, 0),
            "{h:?}"
        );
    }
    assert_eq!(host.lua.hook().late_replies(), 0);
}

/// The bone's size: about 3 s in a debug build.
#[test]
fn ten_thousand_flows_with_five_hooks_are_all_edited_or_byte_identical() {
    many_flows_with_five_hooks(10_000);
}

// ---- on a real engine: the on-disable wiring and the blame rule ---------------------

pub mod real_engine {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::Path;
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread::JoinHandle;

    use teapot_api::registry::{ClientKind, Confirmation, NoItems};
    use teapot_api::socket::client::{ClientConfig, Connection};
    use teapot_api::socket::protocol::Hello;
    use teapot_core::dirs::Env;
    use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
    use teapot_engine::lua::health::DISABLED;
    use teapot_lua::access::ScriptStore;
    use teapot_store::project::ProjectDir;

    use super::{HANG_GUARD, lua_path, wait_until};

    /// An engine running in a thread of this process, with its own project,
    /// user script directory and runtime, data, state and config
    /// directories, all under one temporary directory.
    pub struct Running {
        pub started: Started,
        thread: JoinHandle<Result<Stopped, EngineError>>,
    }

    impl Running {
        pub fn start(dir: &Path, config: &str, scripts: &[(&str, &str)]) -> Self {
            std::fs::create_dir_all(dir.join("p/.teapot")).expect("project");
            std::fs::create_dir_all(dir.join("run")).expect("runtime");
            let user = dir.join("config/teapot/scripts");
            std::fs::create_dir_all(&user).expect("scripts");
            for (name, text) in scripts {
                std::fs::write(user.join(format!("{name}.lua")), text).expect("script");
            }
            std::fs::write(dir.join("p/.teapot/config.toml"), config).expect("config");
            let env = Env::new()
                .with("XDG_RUNTIME_DIR", dir.join("run"))
                .with("XDG_DATA_HOME", dir.join("data"))
                .with("XDG_STATE_HOME", dir.join("state"))
                .with("XDG_CONFIG_HOME", dir.join("config"));
            let mut options = EngineOptions::new(ProjectDir::new(dir.join("p")), env);
            options.handle_signals = false;
            options.log = None;
            let (tx, rx) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                engine::run(options, |started| {
                    tx.send(started.clone()).expect("send started");
                })
            });
            let Ok(started) = rx.recv_timeout(HANG_GUARD) else {
                panic!("the engine did not start: {:?}", thread.join());
            };
            Self { started, thread }
        }

        pub fn stop(self) -> Stopped {
            self.started.shutdown.request();
            self.thread
                .join()
                .expect("engine thread")
                .expect("engine stopped cleanly")
        }

        pub fn call(&self, name: &str) -> serde_json::Value {
            let mut conn = Connection::connect(
                &self.started.control_socket,
                &Hello::new(ClientKind::Cli, Some(self.started.project_id.to_string())),
                &ClientConfig::default(),
            )
            .expect("control socket");
            conn.call(
                name,
                &serde_json::json!({}),
                Confirmation::None,
                &mut NoItems,
            )
            .unwrap_or_else(|e| panic!("{name}: {e:?}"))
            .value
        }

        /// A request through the proxy to `up`, on a new connection; the
        /// whole reply.
        pub fn get(&self, up: SocketAddr, path: &str) -> String {
            let mut s = TcpStream::connect(self.started.listener).expect("connect");
            s.set_read_timeout(Some(HANG_GUARD)).expect("timeout");
            write!(
                s,
                "GET http://{up}{path} HTTP/1.1\r\nHost: {up}\r\nConnection: close\r\n\r\n"
            )
            .expect("write");
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            String::from_utf8_lossy(&got).into_owned()
        }
    }

    /// A loopback upstream that records each request head and answers
    /// `200 ok`.
    pub fn upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let addr = listener.local_addr().expect("addr");
        let heads: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&heads);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut head = Vec::new();
                let mut buf = [0_u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                seen.lock()
                    .expect("heads")
                    .push(String::from_utf8_lossy(&head).into_owned());
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                );
            }
        });
        (addr, heads)
    }

    /// bn-30oe on a real engine: the wiring `Lua::attach` makes (health
    /// disables a script, its `stop` hook runs once through
    /// `Lua::stop_script`), and the blame rule end to end (a stalling script
    /// is disabled, its healthy neighbour in the same calls is not). Then
    /// `scripts reload` over the control socket starts both again.
    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one engine's life in order: failing, stalling, reload, stop"
    )]
    fn a_failing_and_a_stalling_script_are_disabled_their_stop_hooks_run_once_and_reload_starts_them()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let go = tmp.path().join("go");
        let life = "local function bump(key) t.store.set(key, (t.store.get(key) or 0) + 1) end
t.on('start', function(info) bump('start:' .. info.role) end)
t.on('stop', function(info)
  bump('stop:' .. info.role)
  t.log.info('stopping\\0\\27[31m ' .. info.role)
end)
";
        let fails = format!(
            "local t = require('teapot')\n{life}t.on('request', {{ filter = 'path:/fail' }}, function(flow) error('always') end)\n"
        );
        let stalls = format!(
            "local t = require('teapot')\n{life}t.on('request', {{ filter = 'path:/stall' }}, function(flow)\n  while not io.open({}) do end\nend)\n",
            lua_path(&go)
        );
        let fine = "local t = require('teapot')\nt.on('request', function(flow) flow.request.headers:set('X-Fine', '1') end)\n";
        let running = Running::start(
            tmp.path(),
            "[proxy]\nport = 0\nworkers = 2\n\n[lua]\nhook-deadline-ms = 50\nhook-instructions = 10000000000\ndisable-after-failures = 3\n\n[[scope]]\nhost = \"127.0.0.1\"\n",
            &[("afails", &fails), ("bstalls", &stalls), ("zfine", fine)],
        );
        let engine = Arc::clone(&running.started.engine);
        let lua = &engine.lua;
        let store = lua.access().store();
        let count =
            |script: &str, key: &str| store.get(script, key).and_then(|v| v.as_i64()).unwrap_or(0);
        for script in ["afails", "bstalls"] {
            assert_eq!(
                (count(script, "start:hook"), count(script, "start:check")),
                (1, 1),
                "{script} started in both states"
            );
        }
        let (up, heads) = upstream();
        let health = |name: &str| {
            lua.health()
                .report()
                .scripts
                .into_iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("{name}"))
        };

        // A script that fails every call: the flow goes on, the script is
        // disabled at the third failure and its stop hook runs once in each
        // state. (Its neighbour runs after it, so bn-9lfc decides whether
        // the neighbour edits those three; not asserted here.)
        for n in 1..=3 {
            let reply = running.get(up, "/fail");
            assert!(reply.ends_with("ok"), "flow {n}: {reply}");
        }
        assert_eq!(health("afails").state, DISABLED);
        wait_until("the disabled script's stop hooks", || {
            count("afails", "stop:hook") == 1 && count("afails", "stop:check") == 1
        });
        let reply = running.get(up, "/fail");
        assert!(reply.ends_with("ok"), "{reply}");
        let seen = heads.lock().expect("heads").clone();
        assert_eq!(seen.len(), 4);
        assert!(
            seen[3].contains("X-Fine: 1\r\n"),
            "not called now: {}",
            seen[3]
        );
        assert_eq!(
            health("afails").total.calls,
            3,
            "a disabled script is sent nothing"
        );

        // A script that holds the thread: each flow waits the deadline and
        // goes on unedited; the staller is blamed and disabled, the healthy
        // neighbour in the same calls is not.
        for n in 1..=3 {
            let reply = running.get(up, "/stall");
            assert!(reply.ends_with("ok"), "flow {n}: {reply}");
        }
        let stalled = health("bstalls");
        assert_eq!(stalled.state, DISABLED, "{stalled:?}");
        assert_eq!(stalled.total.timeouts, 3, "{stalled:?}");
        let zfine = health("zfine");
        assert_eq!(
            (
                zfine.state.as_str(),
                zfine.consecutive_failures,
                zfine.total.timeouts
            ),
            ("running", 0, 0),
            "{zfine:?}"
        );
        let seen = heads.lock().expect("heads").clone();
        assert!(
            seen[4..].iter().all(|h| !h.contains("X-Fine")),
            "unedited while the thread was held"
        );
        // Let the thread go: what was queued behind the staller drains.
        std::fs::write(&go, "").expect("go");
        wait_until("the stop hook of the staller", || {
            count("bstalls", "stop:hook") == 1 && count("bstalls", "stop:check") == 1
        });
        wait_until("the queue to drain", || {
            lua.scripts().table.running_script().is_none()
        });
        let reply = running.get(up, "/stall");
        assert!(reply.ends_with("ok"), "{reply}");
        assert!(
            heads
                .lock()
                .expect("heads")
                .last()
                .expect("head")
                .contains("X-Fine: 1\r\n"),
            "the neighbour edits again"
        );
        assert_eq!(lua.health().report().disabled, 2);

        // `scripts reload` over the socket: both run again.
        let reloaded = running.call("scripts.reload");
        assert!(reloaded.is_object(), "{reloaded}");
        assert_eq!(lua.health().report().disabled, 0);
        for script in ["afails", "bstalls"] {
            assert_eq!(count(script, "start:hook"), 2, "{script}");
            assert_eq!(count(script, "start:check"), 2, "{script}");
        }
        let reply = running.get(up, "/fail");
        assert!(reply.ends_with("ok"), "{reply}");
        assert_eq!(health("afails").consecutive_failures, 1, "called again");

        // Engine stop: each running revision stops once; the disabled ones
        // were not stopped twice.
        let stopped = running.stop();
        assert!(stopped.proxy.quiescent, "{stopped:?}");
        for script in ["afails", "bstalls"] {
            assert_eq!(
                (count(script, "stop:hook"), count(script, "stop:check")),
                (2, 2),
                "{script}"
            );
        }
    }
}

// ---- hook isolation (bn-9lfc) on every flow stage ------------------------------------

/// A script whose `event` hook edits `side`'s headers with `X-<mark>`, then
/// raises when `raises`.
fn edits(event: &str, side: &str, mark: &str, raises: bool) -> String {
    let raise = if raises { "  error('boom')\n" } else { "" };
    format!(
        "local t = require('teapot')\nt.on('{event}', function(flow)\n  flow.{side}.headers:set('X-{mark}', '1')\n{raise}end)\n"
    )
}

/// bn-9lfc on the production loop, for the headers-phase and the body
/// hooks of both directions: the first script edits and raises, the second
/// edits. The second's edit reaches the peer, the first's does not, the flow
/// is tagged for the first only, and only the first is charged.
#[test]
fn an_ordinary_error_drops_only_its_own_edits_in_every_flow_stage_and_the_later_script_runs() {
    let mut wrong = Vec::new();
    for (event, side) in [
        ("request_headers", "request"),
        ("request", "request"),
        ("response_headers", "response"),
        ("response", "response"),
    ] {
        let host = Host::load(
            &[
                ("a-fails", &edits(event, side, "A", true)),
                ("b-fine", &edits(event, side, "B", false)),
            ],
            &tight(),
        );
        for n in 1..=3_u64 {
            let flowed = host.flow();
            let wire = text(if side == "request" {
                &flowed.upstream
            } else {
                &flowed.client
            });
            if !wire.contains("X-B: 1") || wire.contains("X-A") {
                wrong.push(format!("{event} flow {n}: the {side} went on as\n{wire}"));
            }
            let script_tags: Vec<_> = flowed
                .tags
                .iter()
                .filter(|t| t.starts_with("script-"))
                .collect();
            if script_tags != [&format!("{ERROR_TAG}:a-fails")] {
                wrong.push(format!("{event} flow {n}: tags {:?}", flowed.tags));
            }
        }
        let a = host.health("a-fails");
        let b = host.health("b-fine");
        if (a.total.calls, a.total.errors) != (3, 3)
            || (b.total.calls, b.total.errors, b.consecutive_failures) != (3, 0, 0)
        {
            wrong.push(format!("{event}: health a {a:?}\nb {b:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// bn-9lfc: an ordinary error in the first script, then the instruction
/// limit (still fatal) in the second, in one call: both are tagged and each
/// is charged once for its own kind; the third script does not run (a fatal
/// end stops the call) and is not charged; nothing edited goes on.
#[test]
fn a_soft_failure_then_a_fatal_one_in_one_call_tags_and_charges_each_once() {
    let clean = unedited();
    let host = Host::load(
        &[
            ("a-soft", &edits("request", "request", "A", true)),
            (
                "b-fatal",
                "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-B', '1')\n  while true do end\nend)\n",
            ),
            ("c-after", FINE),
        ],
        &tight(),
    );
    for n in 1..=2_u64 {
        let flowed = host.flow();
        assert_eq!(
            flowed.upstream,
            clean.upstream,
            "flow {n}: {}",
            text(&flowed.upstream)
        );
        assert_eq!(flowed.client, RESPONSE);
        let mut script_tags: Vec<_> = flowed
            .tags
            .iter()
            .filter(|t| t.starts_with("script-"))
            .cloned()
            .collect();
        script_tags.sort();
        assert_eq!(
            script_tags,
            [
                format!("{ERROR_TAG}:a-soft"),
                format!("{ERROR_TAG}:b-fatal")
            ],
            "flow {n}"
        );
        let a = host.health("a-soft");
        let b = host.health("b-fatal");
        let c = host.health("c-after");
        assert_eq!(
            (a.total.calls, a.total.errors, a.total.limits),
            (n, n, 0),
            "{a:?}"
        );
        assert_eq!(
            (b.total.calls, b.total.errors, b.total.limits),
            (n, 0, n),
            "{b:?}"
        );
        assert_eq!(
            (c.total.errors, c.total.limits, c.consecutive_failures),
            (0, 0, 0),
            "{c:?}"
        );
    }
}

// ---- a thread abandoned by the watchdog (bn-240q) --------------------------------------

/// A request hook that sets `X-Late`, and, once the test arms it, spins in
/// a `__close` handler installed by `route` (a route `setmetatable` does
/// not refuse) after the instruction limit: the `__close` runs with the
/// instruction hook off (`teapot_lua::limits`), so only the watchdog sees
/// it. It spins until the test sets `go` in its store, so the thread ends
/// when the test is done with it.
fn sticky(route: &str) -> String {
    format!(
        "local t = require('teapot')
t.on('request', function(flow)
  flow.request.headers:set('X-Late', '1')
  if t.store.get('armed') ~= true then return end
  t.store.set('armed', false)
  local function close()
    t.store.set('in_close', true)
    while t.store.get('go') ~= true do end
  end
{route}
end)
"
    )
}

/// The watchdog's next recovery, run on a thread of its own (a host alone
/// has no engine task to run it: `Lua::recover_next`); its result as text.
fn recover_in_background(lua: &Arc<Lua>) -> mpsc::Receiver<String> {
    let lua = Arc::clone(lua);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let done = on_runtime(async |cx| lua.recover_next(cx, None).await);
        let _ = tx.send(format!("{done:?}"));
    });
    rx
}

/// The hook state stuck in `route`'s `__close` is replaced by the watchdog;
/// the stuck flow went on unedited at its deadline; the stuck script is
/// disabled and the fresh state runs the other script. When the abandoned
/// thread finally answers, its reply is counted late and reaches no flow:
/// every later flow carries the fresh state's edit only.
fn an_abandoned_thread_never_reaches_a_flow(route: &str) {
    let clean = unedited();
    let config = LuaConfig {
        // The watchdog's hook bound is 2 x deadline + 1 s: 1.5 s here.
        hook_deadline: Duration::from_millis(250),
        ..tight()
    };
    let host = Host::load(&[("a-stick", &sticky(route)), ("b-fine", FINE)], &config);
    let recovered = recover_in_background(&host.lua);
    let store = host.lua.access().store();
    let first = host.flow();
    let wire = text(&first.upstream);
    assert!(
        wire.contains("X-Late: 1") && wire.contains("X-Fine: 1"),
        "{wire}"
    );

    store
        .set("a-stick", "armed", serde_json::json!(true))
        .expect("arm");
    let stuck = host.flow();
    assert_eq!(stuck.upstream, clean.upstream, "{}", text(&stuck.upstream));
    assert_eq!(stuck.client, RESPONSE);
    assert!(
        stuck.tags.iter().any(|t| t.starts_with(TIMEOUT_TAG)),
        "{:?}",
        stuck.tags
    );
    assert_eq!(
        store.get("a-stick", "in_close"),
        Some(serde_json::json!(true)),
        "the hook is in its __close"
    );
    let recovery = recovered
        .recv_timeout(HANG_GUARD)
        .expect("the watchdog found the stuck state");
    assert!(
        recovery.contains("Hook") && recovery.contains("a-stick") && recovery.contains("Replaced"),
        "{recovery}"
    );
    assert_eq!(host.health("a-stick").state, DISABLED);
    let late_before = host.lua.hook().late_replies();

    // While the old thread still spins: the fresh state answers.
    let fresh = host.flow();
    let wire = text(&fresh.upstream);
    assert!(
        wire.contains("X-Fine: 1") && !wire.contains("X-Late"),
        "{wire}"
    );
    assert!(!fresh.any_script_tag(), "{:?}", fresh.tags);

    // Let it go: its answer is late and goes nowhere.
    store
        .set("a-stick", "go", serde_json::json!(true))
        .expect("go");
    wait_until("the abandoned thread answered late", || {
        host.lua.hook().late_replies() > late_before
    });
    for (n, flowed) in exchanges(&host.lua, &vec![REQUEST.to_vec(); 20], RESPONSE)
        .into_iter()
        .enumerate()
    {
        let wire = text(&flowed.upstream);
        assert!(
            wire.contains("X-Fine: 1") && !wire.contains("X-Late"),
            "flow {n}: {wire}"
        );
        assert!(!flowed.any_script_tag(), "flow {n}: {:?}", flowed.tags);
    }
    assert_eq!(host.health("b-fine").total.errors, 0);
    assert_eq!(host.health("b-fine").state, "running");
}

/// bn-240q: the generic `for`'s fourth value is a to-be-closed variable; a
/// `__close` put in its metatable after `setmetatable` is not refused.
#[test]
fn a_close_handler_on_a_generic_for_stuck_past_the_limit_is_abandoned_and_never_reaches_a_flow() {
    an_abandoned_thread_never_reaches_a_flow(
        "  local mt = {}
  local o = setmetatable({}, mt)
  mt.__close = close
  for _ in function() return true end, nil, nil, o do while true do end end",
    );
}

/// bn-240q: a `__close` in the shared string metatable makes any string
/// closable.
#[test]
fn a_close_handler_in_the_string_metatable_stuck_past_the_limit_is_abandoned_and_never_reaches_a_flow()
 {
    an_abandoned_thread_never_reaches_a_flow(
        "  getmetatable('').__close = close
  for _ in function() return true end, nil, nil, 'x' do while true do end end",
    );
}

/// bn-240q: a check-state job stuck in one long compile (a huge `load`: a
/// native call, no instruction runs) is ended by the watchdog's fixed
/// bound with a clear error; the next job runs on a fresh state. Heavy (a
/// 200 MB chunk and about 1 GB of Lua memory): `just lua-faults-slow`.
#[test]
#[ignore = "heavy: run with `just lua-faults-slow`"]
fn a_check_job_stuck_in_a_huge_compile_ends_with_an_error_and_the_next_job_runs() {
    use teapot_lua::ops::{Caller, Job, JobId, JobKind, JobResult};
    let config = LuaConfig {
        memory_bytes: 3 << 30,
        check_stuck_after: Duration::from_secs(1),
        ..tight()
    };
    let host = Host::load(&[("b-fine", FINE)], &config);
    let recovered = recover_in_background(&host.lua);
    let (tx, rx) = mpsc::channel::<(u64, JobResult)>();
    let submit = |id: u64, chunk: &str| {
        let tx = tx.clone();
        let _ = host.lua.submit(Job {
            id: JobId(id),
            kind: JobKind::Eval {
                chunk: chunk.to_owned(),
            },
            caller: Caller {
                script: None,
                depth: 0,
            },
            done: Box::new(move |r| {
                let _ = tx.send((id, r));
            }),
        });
    };
    submit(
        1,
        "local s = string.rep('a=1;', 50000000)\nlocal f, e = load(s)\nreturn tostring(f ~= nil) .. ' ' .. tostring(e)",
    );
    let (id, stuck) = rx.recv_timeout(HANG_GUARD).expect("the stuck job ended");
    assert_eq!(id, 1);
    let error = format!("{:?}", stuck.expect_err("the compile was stuck"));
    assert!(
        error.contains("ran longer than 1000 ms in one resume or compile"),
        "{error}"
    );
    let recovery = recovered.recv_timeout(HANG_GUARD).expect("recovered");
    assert!(
        recovery.contains("Check") && recovery.contains("Replaced"),
        "{recovery}"
    );
    let mut answered = None;
    wait_until("a job on the fresh check state", || {
        submit(2, "return 'fresh'");
        answered = rx.recv_timeout(HANG_GUARD).ok().and_then(|(_, r)| r.ok());
        answered.is_some()
    });
    // The hook state was not touched.
    let wire = text(&host.flow().upstream);
    assert!(wire.contains("X-Fine: 1"), "{wire}");
}

// ---- WebSocket edge cases and the scope of flow_error (bn-2nel) ------------------------

mod ws {
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::pin;
    use std::sync::{Arc, mpsc};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use asupersync::Cx;
    use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use asupersync::net::websocket::compute_accept_key;
    use asupersync::signal::ShutdownController;
    use asupersync::time::sleep;
    use teapot_core::scope::{Scope, ScopeEntry};
    use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
    use teapot_engine::engine::NoResolver;
    use teapot_engine::gate::scope::ScopeSnapshot;
    use teapot_engine::gate::{Gate, GateSettings};
    use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
    use teapot_engine::lua::Lua;
    use teapot_engine::lua::call::HookRequest;
    use teapot_engine::lua::events::{LuaEvents, WS_SKIPPED_TAG};
    use teapot_engine::lua::stage::{ERROR_TAG, HookFuture, HookService};
    use teapot_engine::relay::http1::RelayParts;
    use teapot_engine::relay::timeouts::RelayTimeouts;
    use teapot_engine::websocket::WsLimits;
    use teapot_lab::clock::LabClock;
    use teapot_lab::driver::{Lab, name_task};
    use teapot_lab::peer::Peer;
    use teapot_lab::vnet::{NetStream, VirtualNet};
    use teapot_lua::access::ScriptStore;
    use teapot_lua::handoff::{HookOutcome, HookReply};
    use teapot_store::backup::GcGate;
    use teapot_store::blob::BlobConfig;
    use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
    use teapot_store::config::budget::BudgetConfig;
    use teapot_store::open::open_read;
    use teapot_store::project::{Acquired, ProjectDir};
    use teapot_store::writer::WriterConfig;
    use teapot_testbed::endpoints::websocket::{encode_frame, parse_frame};
    use time::OffsetDateTime;

    use crate::lua_stage::{HANG_GUARD, ScriptHost};

    const PROXY: &str = "127.0.0.1:8080";
    const ORIGIN: &str = "192.0.2.10:80";
    const NOBODY: &str = "192.0.2.99";
    const TIMEOUT: Duration = Duration::from_secs(30);
    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("addr")
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    /// The engine's hook caller with the lab's virtual time stopped (as
    /// `lua_hooks.rs`'s `Frozen`); a notification is waited for too.
    struct Frozen(Arc<Lua>);

    impl HookService for Frozen {
        fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a> {
            let reply = wait_frozen(self.0.hook().call(cx, request));
            Box::pin(std::future::ready(reply))
        }

        fn notify(&self, request: HookRequest, done: Box<dyn FnOnce(HookOutcome) + Send>) {
            let (tx, rx) = mpsc::channel();
            self.0.hook().notify(
                request,
                Box::new(move |outcome| {
                    let _ = tx.send(outcome);
                }),
            );
            done(
                rx.recv_timeout(HANG_GUARD)
                    .expect("the hook thread answered"),
            );
        }
    }

    fn wait_frozen(call: impl Future<Output = HookReply>) -> HookReply {
        let mut call = pin!(call);
        let mut poll = Context::from_waker(Waker::noop());
        let began = std::time::Instant::now();
        loop {
            if let Poll::Ready(reply) = call.as_mut().poll(&mut poll) {
                return reply;
            }
            assert!(
                began.elapsed() < HANG_GUARD,
                "the hook thread never answered"
            );
            std::thread::sleep(Duration::from_micros(20));
        }
    }

    fn events(host: &ScriptHost) -> LuaEvents {
        let mut scope = Scope::default();
        scope
            .add(ScopeEntry::parse("192.0.2.10").expect("entry"))
            .expect("scope");
        host.lua
            .events(ScopeSnapshot::new(scope))
            .with_service(Arc::new(Frozen(Arc::clone(&host.lua))))
    }

    fn masked(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let unmasked = encode_frame(fin, opcode, payload);
        let header = unmasked.len() - payload.len();
        let mut out = unmasked[..header].to_vec();
        out[1] |= 0x80;
        out.extend_from_slice(&MASK);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
        out
    }

    /// The upgrade, with a `permessage-deflate` offer (which the relay
    /// strips).
    fn upgrade() -> Vec<u8> {
        format!(
            "GET http://192.0.2.10/ws HTTP/1.1\r\nhost: 192.0.2.10\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {KEY}\r\nsec-websocket-version: 13\r\nsec-websocket-extensions: permessage-deflate\r\n\r\n"
        )
        .into_bytes()
    }

    fn switching(accept: &str, extension: bool) -> Vec<u8> {
        let ext = if extension {
            "Sec-WebSocket-Extensions: permessage-deflate\r\n"
        } else {
            ""
        };
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{ext}\r\n"
        )
        .into_bytes()
    }

    async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut got = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                let rest = got.split_off(at + 4);
                return Some((got, rest));
            }
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
    }

    fn key_of(head: &[u8]) -> String {
        text(head)
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                name.eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| value.trim().to_owned())
            })
            .unwrap_or_default()
    }

    /// A `101` (naming an extension when `extension`, offered or not), then
    /// each frame echoed unmasked, until a close.
    async fn origin<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, extension: bool) {
        let Some((head, mut buf)) = read_head(&mut stream).await else {
            return;
        };
        let accept = compute_accept_key(&key_of(&head));
        if stream
            .write_all(&switching(&accept, extension))
            .await
            .is_err()
        {
            return;
        }
        let mut chunk = vec![0_u8; 65536];
        loop {
            match parse_frame(&buf) {
                Ok(Some((frame, used))) => {
                    buf.drain(..used);
                    if stream
                        .write_all(&encode_frame(frame.fin, frame.opcode, &frame.payload))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if frame.opcode == 8 {
                        let _ = stream.shutdown().await;
                        let _ = stream.read_to_end(&mut Vec::new()).await;
                        return;
                    }
                    continue;
                }
                Ok(None) => {}
                Err(_) => return,
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    struct Store {
        _tmp: tempfile::TempDir,
        dir: ProjectDir,
        _acquired: Acquired,
        supervisor: Option<CaptureSupervisor>,
    }

    impl Store {
        fn start() -> Self {
            let tmp = tempfile::tempdir().expect("tempdir");
            let dir = ProjectDir::new(tmp.path());
            let acquired = dir.acquire("lua-faults-test").expect("acquire");
            let supervisor = CaptureSupervisor::start(
                SupervisorParts {
                    dir: dir.clone(),
                    writer: WriterConfig {
                        batch_window: Duration::from_millis(5),
                        ..WriterConfig::default()
                    },
                    blobs: BlobConfig::default(),
                    budget: BudgetConfig {
                        max_store: 64 * 1024 * 1024,
                        min_free: 16 * 1024 * 1024,
                        check_interval: Duration::from_secs(600),
                        ..BudgetConfig::default()
                    },
                    probes: Arc::new(SystemProbes),
                    clock: Arc::new(|| OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)),
                    gate: GcGate::new(),
                },
                &acquired.lock,
            )
            .expect("supervisor");
            Self {
                _tmp: tmp,
                dir,
                _acquired: acquired,
                supervisor: Some(supervisor),
            }
        }

        fn handle(&self) -> CaptureHandle {
            self.supervisor.as_ref().expect("running").handle()
        }

        /// Stops the writer and reads the first column of every row of `sql`.
        fn column(&mut self, sql: &str) -> Vec<String> {
            if let Some(supervisor) = self.supervisor.take() {
                supervisor.shutdown().expect("writer");
            }
            let conn = open_read(&self.dir).expect("reader");
            let mut stmt = conn.prepare(sql).expect("prepare");
            stmt.query_map((), |r| r.get(0))
                .expect("query")
                .collect::<Result<_, _>>()
                .expect("rows")
        }
    }

    /// The HTTP/1 loop on `net` with `lua` and `websocket` limits, then
    /// `client`, then a quiescent shutdown.
    fn run<T, F, Fut>(
        seed: u64,
        net: &VirtualNet,
        (capture, lua, websocket): (CaptureHandle, LuaEvents, WsLimits),
        client: F,
    ) -> T
    where
        T: Send + 'static,
        F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
        let net = net.clone();
        Lab::new("lua-faults-ws")
            .workers(2)
            .run(seed, move |cx| async move {
                let peers = net.start(&cx).expect("peers");
                let listener = net.listen(addr(PROXY));
                let clock = LabClock::default().shared();
                let gate = Arc::new(Gate::unbound(GateSettings::default(), clock.clone()));
                let ctx = ConnContext {
                    capture: Some(capture),
                    minter: Arc::new(MinterSlot::default()),
                    lua,
                    websocket,
                    relay: RelayTimeouts {
                        upstream_response: TIMEOUT,
                        upstream_idle: TIMEOUT,
                        capture_give_up: TIMEOUT,
                    },
                    ..ConnContext::new(
                        clock,
                        Arc::new(NoResolver),
                        Arc::new(net.clone()),
                        ConnSettings {
                            upstream_timeout: TIMEOUT,
                            ..ConnSettings::new(TIMEOUT, TIMEOUT)
                        },
                    )
                }
                .with_relay(RelayParts::new(gate, vec![addr(PROXY)]));
                let shutdown = Arc::new(ShutdownController::new());
                let mut rx = shutdown.subscribe();
                let mut serve = cx
                    .spawn(move |scx| async move {
                        name_task(&scx, "serve");
                        listener::serve(
                            &scx,
                            listener,
                            Arc::new(Dispatcher),
                            Arc::new(ctx),
                            ServeConfig {
                                max_connections: 16,
                                shutdown_grace: Duration::from_secs(1),
                                regions: RegionMode::Shared,
                            },
                            Arc::new(ListenerStats::default()),
                            async move { rx.wait().await },
                        )
                        .await
                    })
                    .expect("spawn serve");
                let out = client(cx.clone(), net.clone()).await;
                sleep(cx.now(), Duration::from_millis(50)).await;
                shutdown.shutdown();
                let report = serve.join(&cx).await.expect("serve task").expect("serve");
                assert!(report.quiescent, "{report:?}");
                peers.stop(&cx).await;
                out
            })
            .output
    }

    fn client(net: &VirtualNet) -> NetStream {
        net.client(addr(PROXY)).expect("client")
    }

    async fn read_exact<S: AsyncRead + Unpin>(stream: &mut S, n: usize) -> Vec<u8> {
        let mut got = vec![0_u8; n];
        let mut at = 0;
        while at < n {
            match stream.read(&mut got[at..]).await {
                Ok(0) | Err(_) => break,
                Ok(k) => at += k,
            }
        }
        got.truncate(at);
        got
    }

    /// Uppercases every text message.
    const UPPER: &str = "local t = require('teapot')
t.on('websocket_message', function(flow)
  if flow.message.type == 'text' then flow.message.text = flow.message.text:upper() end
end)
";

    /// What one conversation did: the client's frames, the bytes the origin
    /// got after its head, what came back to the client, and the flow's tags.
    struct Conversation {
        sent: Vec<u8>,
        at_origin: Vec<u8>,
        back: Vec<u8>,
        tags: Vec<String>,
    }

    /// The upgrade, then `frames` (masked client frames); `back` is how
    /// many bytes the client waits for.
    fn converse(
        seed: u64,
        host: &ScriptHost,
        (extension, limits): (bool, WsLimits),
        frames: &[Vec<u8>],
        back: usize,
    ) -> Conversation {
        let net = VirtualNet::new();
        net.peer(
            addr(ORIGIN),
            Peer::handler(move |_cx, conn| origin(conn.stream, extension)),
        );
        let mut store = Store::start();
        let sent: Vec<u8> = frames.concat();
        let to_send = sent.clone();
        let got = run(
            seed,
            &net,
            (store.handle(), events(host), limits),
            move |_cx, net| async move {
                let mut c = client(&net);
                c.write_all(&upgrade()).await.expect("write");
                let (_head, mut rest) = read_head(&mut c).await.expect("101");
                c.write_all(&to_send).await.expect("frames");
                let more = read_exact(&mut c, back.saturating_sub(rest.len())).await;
                rest.extend(more);
                let _ = c.shutdown().await;
                let _ = c.read_to_end(&mut Vec::new()).await;
                rest
            },
        );
        let received = net.handle(addr(ORIGIN)).connections()[0]
            .far
            .received
            .clone();
        let at = received
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("head")
            + 4;
        Conversation {
            sent,
            at_origin: received[at..].to_vec(),
            back: got,
            tags: store.column("SELECT tag FROM flow_tags ORDER BY tag"),
        }
    }

    /// The frames of `bytes`, masked client frames: (fin, opcode, payload).
    fn frames_of(mut bytes: &[u8]) -> Vec<(bool, u8, Vec<u8>)> {
        let mut out = Vec::new();
        while let Ok(Some((frame, used))) = parse_frame(bytes) {
            out.push((frame.fin, frame.opcode, frame.payload));
            bytes = &bytes[used..];
        }
        assert!(bytes.is_empty(), "trailing bytes: {}", bytes.len());
        out
    }

    /// bn-2nel: the server names an extension although the relay stripped
    /// the offer. The relay cannot read such frames, so the hook is not
    /// called: the frames pass byte for byte, and the flow says the hook
    /// was skipped.
    #[test]
    fn an_extension_the_server_named_unoffered_skips_the_hook_tags_the_flow_and_passes_bytes() {
        let host = ScriptHost::load(&[("upper", UPPER)]);
        let frames = [
            masked(true, 1, b"hello"),
            masked(true, 2, &[0, 1, 2]),
            masked(true, 8, &1000_u16.to_be_bytes()),
        ];
        let echo = [
            encode_frame(true, 1, b"hello"),
            encode_frame(true, 2, &[0, 1, 2]),
            encode_frame(true, 8, &1000_u16.to_be_bytes()),
        ]
        .concat();
        let seen = converse(41, &host, (true, WsLimits::default()), &frames, echo.len());
        assert_eq!(seen.at_origin, seen.sent, "byte for byte");
        assert_eq!(seen.back, echo);
        assert_eq!(host.lua.event_stats().websocket_message.calls, 0);
        assert!(
            seen.tags.iter().any(|t| t == WS_SKIPPED_TAG),
            "the flow says the hook was skipped: {:?}",
            seen.tags
        );
    }

    /// bn-2nel: a message longer than the hold cap (the capture cap plus
    /// `HOLD_SLACK`, 64 KiB) is not held for its hook: it passes raw and the
    /// flow is tagged; a short message after it is edited as usual.
    #[test]
    fn a_message_over_the_hold_cap_passes_raw_and_tagged_and_the_next_is_edited() {
        let host = ScriptHost::load(&[("upper", UPPER)]);
        let big = vec![b'a'; 70 * 1024];
        let frames = [
            masked(true, 1, &big),
            masked(true, 1, b"after"),
            masked(true, 8, &[]),
        ];
        // Short messages are still captured whole (so held and hooked).
        let limits = WsLimits {
            message_cap: 1024,
            ..WsLimits::default()
        };
        // The long one echoed (and raw again on the way back), AFTER, close.
        let back = encode_frame(true, 1, &big).len()
            + encode_frame(true, 1, b"AFTER").len()
            + encode_frame(true, 8, &[]).len();
        let seen = converse(42, &host, (false, limits), &frames, back);
        assert!(
            seen.at_origin.starts_with(&frames[0]),
            "the long message went on as sent"
        );
        let rest = frames_of(&seen.at_origin[frames[0].len()..]);
        assert_eq!(
            rest,
            [(true, 1, b"AFTER".to_vec()), (true, 8, Vec::new())],
            "the next message is edited"
        );
        let long_echo = encode_frame(true, 1, &big);
        assert!(
            seen.back.starts_with(&long_echo),
            "the long echo came back raw"
        );
        // (The server's frames are unmasked: compared as bytes.)
        assert_eq!(
            seen.back[long_echo.len()..],
            [encode_frame(true, 1, b"AFTER"), encode_frame(true, 8, &[])].concat()
        );
        assert!(
            seen.tags.iter().any(|t| t == WS_SKIPPED_TAG),
            "{:?}",
            seen.tags
        );
        // "AFTER" and its echo; not the long one either way.
        assert_eq!(host.lua.event_stats().websocket_message.calls, 2);
    }

    /// bn-9lfc for `websocket_message`: the first script raises, the second
    /// edits; the second's edit reaches the peer, and only the first is
    /// tagged and charged.
    #[test]
    fn a_websocket_hook_that_raises_does_not_stop_the_next_scripts_edit() {
        let host = ScriptHost::load(&[
            (
                "a-fails",
                "local t = require('teapot')\nt.on('websocket_message', function(flow)\n  flow.message.text = 'from a'\n  error('boom')\nend)\n",
            ),
            ("b-upper", UPPER),
        ]);
        let frames = [masked(true, 1, b"hello"), masked(true, 8, &[])];
        let back = encode_frame(true, 1, b"HELLO").len() + encode_frame(true, 8, &[]).len();
        let seen = converse(44, &host, (false, WsLimits::default()), &frames, back);
        assert_eq!(
            frames_of(&seen.at_origin),
            [(true, 1, b"HELLO".to_vec()), (true, 8, Vec::new())]
        );
        assert!(
            seen.tags.contains(&format!("{ERROR_TAG}:a-fails")),
            "{:?}",
            seen.tags
        );
        assert!(
            !seen.tags.contains(&format!("{ERROR_TAG}:b-upper")),
            "{:?}",
            seen.tags
        );
        let report = host.lua.health().report();
        let of = |name: &str| {
            report
                .scripts
                .iter()
                .find(|s| s.name == name)
                .map(|s| (s.total.calls, s.total.errors))
        };
        // The client's message and its echo.
        assert_eq!(of("a-fails"), Some((2, 2)));
        assert_eq!(of("b-upper"), Some((2, 0)));
    }

    /// bn-2nel: `flow_error` fires for an HTTP/1 exchange that ended in
    /// error, and not for a `CONNECT` whose tunnel could not be opened
    /// (that error flow is the tunnel's, not an exchange of the proxy loop:
    /// documented in `engine/lua/events.rs`). bn-9lfc for a notification:
    /// the first script raises, the second still runs; only the first is
    /// charged.
    #[test]
    fn flow_error_fires_for_an_http1_exchange_and_not_for_a_connect_that_failed() {
        let host = ScriptHost::load(&[
            (
                "a-raises",
                "local t = require('teapot')\nt.on('flow_error', function(flow) error('boom') end)\n",
            ),
            (
                "b-errors",
                "local t = require('teapot')\nt.on('flow_error', function(flow)\n  t.store.set('seen:' .. flow.request.method, true)\nend)\n",
            ),
        ]);
        let net = VirtualNet::new();
        let mut store = Store::start();
        let (http, connect) = run(
            43,
            &net,
            (store.handle(), events(&host), WsLimits::default()),
            |_cx, net| async move {
                let mut one = client(&net);
                one.write_all(
                    format!("GET http://{NOBODY}/gone HTTP/1.1\r\nhost: {NOBODY}\r\nconnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .expect("write");
                let mut http = Vec::new();
                let _ = one.read_to_end(&mut http).await;
                let mut two = client(&net);
                two.write_all(
                    format!("CONNECT {NOBODY}:443 HTTP/1.1\r\nhost: {NOBODY}:443\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .expect("write");
                // The tunnel is accepted before any dial; it then fails at
                // the connection level (no TLS handshake, the client goes).
                let (connect, _) = read_head(&mut two).await.expect("a reply");
                two.write_all(b"not a TLS hello\r\n\r\n")
                    .await
                    .expect("write");
                let _ = two.read_to_end(&mut Vec::new()).await;
                (http, connect)
            },
        );
        assert!(text(&http).starts_with("HTTP/1.1 5"), "{}", text(&http));
        assert!(
            text(&connect).starts_with("HTTP/1.1 200"),
            "{}",
            text(&connect)
        );
        let ended =
            store.column("SELECT state || ' ' || coalesce(method, '?') FROM flows ORDER BY rowid");
        assert_eq!(
            ended.iter().filter(|s| s.starts_with("error")).count(),
            2,
            "both ended in error: {ended:?}"
        );
        let s = host.lua.access().store();
        assert_eq!(s.get("b-errors", "seen:GET"), Some(serde_json::json!(true)));
        assert_eq!(s.get("b-errors", "seen:CONNECT"), None, "{ended:?}");
        let stats = host.lua.event_stats();
        assert_eq!((stats.flow_error.calls, stats.flow_error.failed), (1, 1));
        let report = host.lua.health().report();
        let of = |name: &str| {
            report
                .scripts
                .iter()
                .find(|s| s.name == name)
                .map(|s| (s.total.calls, s.total.errors))
        };
        assert_eq!(of("a-raises"), Some((1, 1)));
        assert_eq!(of("b-errors"), Some((1, 0)));
    }
}
