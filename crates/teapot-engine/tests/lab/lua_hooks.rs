//! Lab tests of bn-2nel (M3, notes/m3-layout.md).
//!
//! `websocket_message`, `flow_error`, `tls_connect`, `start`, `stop`.
//!
//! The WebSocket, `tls_connect` and `flow_error` cases run the production
//! HTTP/1 loop on the virtual network with the real Lua host (scripts
//! loaded by the engine's loader, both states real threads) and the engine's
//! `LuaEvents`, its hook calls answered by [`Frozen`]: the hook thread is a
//! real OS thread, so the call is waited on with virtual time stopped
//! (`lua_stage.rs` explains why; 30 s is only a hang guard). `start` and
//! `stop` run on the real runtime: the loader's commit and `Lua::stop`.
//!
//! Owner: bn-2nel.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::websocket::compute_accept_key;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::browser::gate::CloseCause;
use teapot_engine::browser::sandbox::SandboxGate;
use teapot_engine::connect::ESTABLISHED;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::{Gate, GateSettings};
use teapot_engine::intercept::Intercept;
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::lua::Lua;
use teapot_engine::lua::call::HookRequest;
use teapot_engine::lua::events::{LuaEvents, STOP_HOOKS_BOUND};
use teapot_engine::lua::loader::{ScriptDirs, ScriptStatus};
use teapot_engine::lua::stage::{HookFuture, HookService};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::Peer;
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_lua::access::ScriptStore;
use teapot_lua::handoff::HookOutcome;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::intercept::Intercept as Section;
use teapot_store::config::lua::LuaConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use teapot_testbed::endpoints::websocket::{encode_frame, parse_frame};
use time::OffsetDateTime;

use crate::lua_stage::{HANG_GUARD, ScriptHost, on_runtime, wait_for_hook};

const PROXY: &str = "127.0.0.1:8080";
const ORIGIN: &str = "192.0.2.10:80";
const TLS_ORIGIN: &str = "192.0.2.10:443";
const NOBODY: &str = "192.0.2.99:80";
const TIMEOUT: Duration = Duration::from_secs(30);
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn scope(entries: &[&str]) -> ScopeSnapshot {
    let mut s = Scope::default();
    for e in entries {
        assert_eq!(s.add(ScopeEntry::parse(e).expect("entry")), Ok(true));
    }
    ScopeSnapshot::new(s)
}

// ---- hook calls with virtual time stopped ---------------------------------------------

/// The engine's hook caller, waited on with the lab's virtual time stopped;
/// a `flow_error` notification is waited for too, so the test sees it ran.
struct Frozen(Arc<Lua>);

impl HookService for Frozen {
    fn call<'a>(&'a self, cx: &'a Cx, request: HookRequest) -> HookFuture<'a> {
        let reply = wait_for_hook(&self.0, cx, request);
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
        let outcome = rx
            .recv_timeout(HANG_GUARD)
            .expect("the hook thread never answered");
        done(outcome);
    }
}

fn events(host: &ScriptHost, scope: ScopeSnapshot) -> LuaEvents {
    host.lua
        .events(scope)
        .with_service(Arc::new(Frozen(Arc::clone(&host.lua))))
}

// ---- frames and the echo origin -------------------------------------------------------

/// A masked client frame.
fn masked(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let unmasked = encode_frame(fin, opcode, payload);
    let header = unmasked.len() - payload.len();
    let mut out = unmasked[..header].to_vec();
    out[1] |= 0x80;
    out.extend_from_slice(&MASK);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
    out
}

fn upgrade(origin_form: bool) -> Vec<u8> {
    let target = if origin_form {
        "/ws"
    } else {
        "http://192.0.2.10/ws"
    };
    format!(
        "GET {target} HTTP/1.1\r\nhost: 192.0.2.10\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {KEY}\r\nsec-websocket-version: 13\r\n\r\n"
    )
    .into_bytes()
}

fn switching(accept: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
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

/// A `101`, then each frame echoed (a ping answered with a pong), until a
/// close.
async fn origin<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let Some((head, mut buf)) = read_head(&mut stream).await else {
        return;
    };
    if stream
        .write_all(&switching(&compute_accept_key(&key_of(&head))))
        .await
        .is_err()
    {
        return;
    }
    let mut chunk = [0_u8; 4096];
    loop {
        match parse_frame(&buf) {
            Ok(Some((frame, used))) => {
                buf.drain(..used);
                let reply = match frame.opcode {
                    9 => encode_frame(true, 10, &frame.payload),
                    10 => continue,
                    op => encode_frame(frame.fin, op, &frame.payload),
                };
                if stream.write_all(&reply).await.is_err() {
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

/// The frames in `bytes` after the HTTP head: (fin, opcode, payload).
fn frames_after_head(bytes: &[u8]) -> Vec<(bool, u8, Vec<u8>)> {
    let at = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a head")
        + 4;
    let mut rest = &bytes[at..];
    let mut out = Vec::new();
    while let Ok(Some((frame, used))) = parse_frame(rest) {
        out.push((frame.fin, frame.opcode, frame.payload));
        rest = &rest[used..];
    }
    assert!(rest.is_empty(), "trailing bytes: {rest:?}");
    out
}

// ---- the store -------------------------------------------------------------------------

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
        let acquired = dir.acquire("lua-hooks-test").expect("acquire");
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

    fn stop(&mut self) {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
    }

    /// The stored messages (seq, direction, opcode, payload), in order.
    fn rows(&mut self) -> Vec<(i64, String, String, Vec<u8>)> {
        self.stop();
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare(
                "SELECT w.seq, w.direction, w.opcode, b.inline FROM ws_messages AS w \
                 JOIN blobs AS b ON b.hash = w.payload_hash ORDER BY w.seq",
            )
            .expect("prepare");
        stmt.query_map((), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows")
    }

    /// Every flow's state and error, in order.
    fn endings(&mut self) -> Vec<(String, Option<String>)> {
        self.stop();
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare("SELECT state, error FROM flows ORDER BY id")
            .expect("prepare");
        stmt.query_map((), |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("flows")
    }

    /// Every flow's tags, sorted.
    fn tags(&mut self) -> Vec<String> {
        self.stop();
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare("SELECT tag FROM flow_tags ORDER BY tag")
            .expect("prepare");
        stmt.query_map((), |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("tags")
    }
}

// ---- the proxy ------------------------------------------------------------------------

struct Opts {
    capture: CaptureHandle,
    lua: LuaEvents,
    tls: Option<(LabPki, LabPki)>,
    /// bn-23vf: the browser sandbox gate the listener holds.
    sandbox: Option<SandboxGate>,
}

/// Runs the engine on `net`, then `client`, then shuts down quiescent.
fn run<T, F, Fut>(seed: u64, net: &VirtualNet, opts: Opts, client: F) -> T
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let net = net.clone();
    Lab::new("lua-hooks")
        .workers(2)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let listener = net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let gate = Arc::new(Gate::unbound(GateSettings::default(), clock.clone()));
            let tls = opts.tls.as_ref().map(|(_, origin)| {
                UpstreamTls::new(
                    clock.clone(),
                    &TrustSettings::only(vec![origin.root().cert_der().to_vec()]),
                )
                .expect("upstream tls")
            });
            let minter = Arc::new(
                opts.tls
                    .as_ref()
                    .map_or_else(MinterSlot::default, |(teapot, _)| {
                        MinterSlot::new(teapot.minter())
                    }),
            );
            let ctx = ConnContext {
                capture: Some(opts.capture),
                sandbox_gate: opts.sandbox,
                minter,
                // One scope for both, as the engine has it.
                intercept: Intercept::load(
                    &Section::default(),
                    opts.lua.scope().clone(),
                    clock.clone(),
                    None,
                ),
                lua: opts.lua,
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
            .with_relay(RelayParts {
                tls,
                ..RelayParts::new(gate, vec![addr(PROXY)])
            });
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

/// Sends `frame` and reads back `expect.len()` bytes, which must be `expect`.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, frame: &[u8], expect: &[u8]) {
    stream.write_all(frame).await.expect("write");
    let got = read_exact(stream, expect.len()).await;
    assert_eq!(got, expect, "{}", text(&got));
}

// ---- websocket_message -----------------------------------------------------------------

/// Uppercases client text, drops "drop me", leaves the server's side alone.
const UPPER: &str = r"local t = require('teapot')
t.on('websocket_message', function(flow)
  local m = flow.message
  t.store.set('last', { direction = m.direction, type = m.type, seq = m.seq, length = m.length })
  if m.direction ~= 'client_to_server' then return end
  if m.text == 'drop me' then flow:drop() return end
  if m.type == 'text' then m.text = m.text:upper() end
end)
";

/// The conversation: an edited text, a dropped text (nothing comes back),
/// a fragmented text with a ping between its fragments (the pong comes
/// first, then the whole edited message), a binary left alone, a close.
async fn ws_conversation<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, origin_form: bool) {
    exchange(&mut stream, &upgrade(origin_form), &switching(ACCEPT)).await;
    exchange(
        &mut stream,
        &masked(true, 1, b"hello"),
        &encode_frame(true, 1, b"HELLO"),
    )
    .await;
    // The dropped one never reaches the origin, so nothing is echoed: the
    // next answer is the next message's.
    stream
        .write_all(&masked(true, 1, b"drop me"))
        .await
        .expect("write");
    exchange(
        &mut stream,
        &masked(true, 1, b"after"),
        &encode_frame(true, 1, b"AFTER"),
    )
    .await;
    let mut fragmented = masked(false, 1, b"ab");
    fragmented.extend(masked(true, 9, b"p"));
    fragmented.extend(masked(true, 0, b"cd"));
    let mut back = encode_frame(true, 10, b"p");
    back.extend(encode_frame(true, 1, b"ABCD"));
    exchange(&mut stream, &fragmented, &back).await;
    exchange(
        &mut stream,
        &masked(true, 2, &[0, 0xff]),
        &encode_frame(true, 2, &[0, 0xff]),
    )
    .await;
    exchange(
        &mut stream,
        &masked(true, 8, &1000_u16.to_be_bytes()),
        &encode_frame(true, 8, &1000_u16.to_be_bytes()),
    )
    .await;
    let _ = stream.shutdown().await;
    let _ = stream.read_to_end(&mut Vec::new()).await;
}

/// What the origin must have received after the upgrade: the edits, no
/// dropped message, the ping before the edited fragmented message.
fn origin_frames_edited() -> Vec<(bool, u8, Vec<u8>)> {
    vec![
        (true, 1, b"HELLO".to_vec()),
        (true, 1, b"AFTER".to_vec()),
        (true, 9, b"p".to_vec()),
        (true, 1, b"ABCD".to_vec()),
        (true, 2, vec![0, 0xff]),
        (true, 8, 1000_u16.to_be_bytes().to_vec()),
    ]
}

#[test]
fn a_websocket_hook_uppercases_and_drops_and_the_peer_sees_it_in_order() {
    let host = ScriptHost::load(&[("upper", UPPER)]);
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::handler(|_cx, conn| origin(conn.stream)));
    let mut store = Store::start();
    let opts = Opts {
        capture: store.handle(),
        lua: events(&host, scope(&["192.0.2.10"])),
        tls: None,
        sandbox: None,
    };
    run(21, &net, opts, |_cx, net| {
        ws_conversation(client(&net), false)
    });
    let origin = net.handle(addr(ORIGIN));
    let received = &origin.connections()[0].far.received;
    assert_eq!(frames_after_head(received), origin_frames_edited());
    // Toward the server every new frame is masked (RFC 6455 5.3).
    let at = received
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("head")
        + 4;
    assert_eq!(received[at + 1] & 0x80, 0x80, "the edited frame is masked");
    // The store keeps what was received; the flow is marked.
    let rows = store.rows();
    let client_texts: Vec<_> = rows
        .iter()
        .filter(|r| r.1 == "client_to_server" && r.2 == "text")
        .map(|r| text(&r.3))
        .collect();
    assert_eq!(client_texts, ["hello", "drop me", "after", "abcd"]);
    let tags = store.tags();
    assert!(
        tags.contains(&"script-ws-edited:upper".to_owned()),
        "{tags:?}"
    );
    assert!(
        tags.contains(&"script-ws-dropped:upper".to_owned()),
        "{tags:?}"
    );
    // The hook saw the documented fields; the counts say what happened.
    let last = host.lua.access().store().get("upper", "last").expect("ran");
    assert_eq!(last["direction"], "server_to_client");
    assert_eq!(last["type"], "binary");
    assert_eq!(last["length"], 2);
    let stats = host.lua.event_stats();
    assert_eq!(stats.ws_edited, 3);
    assert_eq!(stats.ws_dropped, 1);
    assert_eq!(stats.websocket_message.failed, 0);
    // 5 client data messages and 4 echoed back.
    assert_eq!(stats.websocket_message.calls, 9);
}

#[test]
fn a_websocket_edit_out_of_scope_is_refused_and_the_original_goes_on() {
    let host = ScriptHost::load(&[("upper", UPPER)]);
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::handler(|_cx, conn| origin(conn.stream)));
    let mut store = Store::start();
    let opts = Opts {
        capture: store.handle(),
        lua: events(&host, scope(&["elsewhere.example.test"])),
        tls: None,
        sandbox: None,
    };
    run(22, &net, opts, |_cx, net| async move {
        let mut c = client(&net);
        exchange(&mut c, &upgrade(false), &switching(ACCEPT)).await;
        exchange(
            &mut c,
            &masked(true, 1, b"hello"),
            &encode_frame(true, 1, b"hello"),
        )
        .await;
        // A drop sends less: allowed out of scope too.
        c.write_all(&masked(true, 1, b"drop me"))
            .await
            .expect("write");
        exchange(&mut c, &masked(true, 8, &[]), &encode_frame(true, 8, &[])).await;
        let _ = c.shutdown().await;
        let _ = c.read_to_end(&mut Vec::new()).await;
    });
    let origin = net.handle(addr(ORIGIN));
    assert_eq!(
        frames_after_head(&origin.connections()[0].far.received),
        [(true, 1, b"hello".to_vec()), (true, 8, Vec::new())]
    );
    let tags = store.tags();
    assert!(
        tags.contains(&"script-ws-refused:upper".to_owned()),
        "{tags:?}"
    );
    assert!(
        tags.contains(&"script-ws-dropped:upper".to_owned()),
        "{tags:?}"
    );
    assert!(
        !tags.iter().any(|t| t.starts_with("script-ws-edited")),
        "{tags:?}"
    );
    assert_eq!(host.lua.event_stats().ws_refused, 1);
}

#[test]
fn a_failing_websocket_hook_changes_nothing_and_is_counted() {
    let host = ScriptHost::load(&[(
        "broken",
        "local t = require('teapot')\nt.on('websocket_message', function(flow)\n  flow.message.text = 'X'\n  error('boom')\nend)\n",
    )]);
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::handler(|_cx, conn| origin(conn.stream)));
    let mut store = Store::start();
    let opts = Opts {
        capture: store.handle(),
        lua: events(&host, scope(&["192.0.2.10"])),
        tls: None,
        sandbox: None,
    };
    run(23, &net, opts, |_cx, net| async move {
        let mut c = client(&net);
        exchange(&mut c, &upgrade(false), &switching(ACCEPT)).await;
        exchange(
            &mut c,
            &masked(true, 1, b"hello"),
            &encode_frame(true, 1, b"hello"),
        )
        .await;
        exchange(&mut c, &masked(true, 8, &[]), &encode_frame(true, 8, &[])).await;
        let _ = c.shutdown().await;
        let _ = c.read_to_end(&mut Vec::new()).await;
    });
    let origin = net.handle(addr(ORIGIN));
    // Not even the bytes changed: the message went on as sent.
    let received = &origin.connections()[0].far.received;
    let mut want = masked(true, 1, b"hello");
    want.extend(masked(true, 8, &[]));
    assert!(received.ends_with(&want), "{}", text(received));
    assert!(store.tags().contains(&"script-error:broken".to_owned()));
    let stats = host.lua.event_stats();
    assert_eq!(stats.websocket_message.failed, 2, "{stats:?}");
    assert_eq!(stats.ws_edited, 0);
}

/// Fails on every message; counts its own `start` and `stop`.
const BROKEN_WS: &str = "local t = require('teapot')
local function bump(key) t.store.set(key, (t.store.get(key) or 0) + 1) end
t.on('start', function(info) bump('start:' .. info.role) end)
t.on('stop', function(info) bump('stop:' .. info.role) end)
t.on('websocket_message', function(flow)
  flow.message.text = 'X'
  error('boom')
end)
";

#[test]
fn a_websocket_hook_that_always_errors_is_disabled_frames_pass_and_stop_runs_once() {
    let host = ScriptHost::load_with(
        &[("broken", BROKEN_WS)],
        LuaConfig {
            hook_deadline: HANG_GUARD,
            disable_after: 3,
            ..LuaConfig::default()
        },
    );
    // What `Lua::attach` does in the engine: a disabled script's `stop` hook runs.
    let lua = Arc::clone(&host.lua);
    host.lua
        .health()
        .on_disable(move |name| lua.stop_script(name));
    assert_eq!(
        counts(&host.lua, "broken")[..2],
        [1, 1],
        "started in both states"
    );

    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::handler(|_cx, conn| origin(conn.stream)));
    let store = Store::start();
    let opts = Opts {
        capture: store.handle(),
        lua: events(&host, scope(&["192.0.2.10"])),
        tls: None,
        sandbox: None,
    };
    run(29, &net, opts, |_cx, net| async move {
        let mut c = client(&net);
        exchange(&mut c, &upgrade(false), &switching(ACCEPT)).await;
        for word in ["one", "two", "three", "four", "five", "six"] {
            exchange(
                &mut c,
                &masked(true, 1, word.as_bytes()),
                &encode_frame(true, 1, word.as_bytes()),
            )
            .await;
        }
        exchange(&mut c, &masked(true, 8, &[]), &encode_frame(true, 8, &[])).await;
        let _ = c.shutdown().await;
        let _ = c.read_to_end(&mut Vec::new()).await;
    });
    // Every frame went on byte for byte, before and after the disable.
    let origin = net.handle(addr(ORIGIN));
    let received = &origin.connections()[0].far.received;
    let mut want = Vec::new();
    for word in ["one", "two", "three", "four", "five", "six"] {
        want.extend(masked(true, 1, word.as_bytes()));
    }
    want.extend(masked(true, 8, &[]));
    assert!(received.ends_with(&want), "{}", text(received));

    // Three calls failed; the rest were not sent to the hook.
    let stats = host.lua.event_stats();
    assert_eq!(stats.websocket_message.calls, 3, "{stats:?}");
    assert_eq!(stats.websocket_message.failed, 3, "{stats:?}");
    let health = host.lua.health().report();
    assert_eq!(health.disabled, 1);
    let broken = health
        .scripts
        .iter()
        .find(|s| s.name == "broken")
        .expect("the broken script");
    assert_eq!(broken.state, "disabled");
    assert_eq!(broken.hooks[0].hook, "websocket_message");
    assert_eq!(broken.total.errors, 3);

    // Its `stop` hook ran once in each state (queued: wait for it).
    let began = std::time::Instant::now();
    while counts(&host.lua, "broken")[2..] != [1, 1] {
        assert!(began.elapsed() < HANG_GUARD, "the stop hook never ran");
        std::thread::sleep(Duration::from_millis(5));
    }

    // `scripts reload` runs `start` again and the script is enabled; the
    // stopped revision is not stopped twice.
    on_runtime(async |cx| host.lua.reload_scripts(cx, None).await.expect("reload"));
    assert_eq!(counts(&host.lua, "broken"), [2, 2, 1, 1]);
    assert_eq!(host.lua.health().report().disabled, 0);
    let report = host.lua.health().report();
    let broken = report.scripts.iter().find(|s| s.name == "broken");
    assert_eq!(broken.map(|s| s.state.as_str()), Some("running"));
    // At engine stop the new revision stops, once.
    host.lua.stop();
    assert_eq!(counts(&host.lua, "broken"), [2, 2, 2, 2]);
}

// ---- tls_connect -----------------------------------------------------------------------

#[test]
fn tls_connect_sees_the_connect_and_its_tags_mark_the_connections_flows() {
    let host = ScriptHost::load(&[
        (
            "tls",
            "local t = require('teapot')\nt.on('tls_connect', function(flow)\n  t.store.set('seen', { method = flow.request.method, host = flow.request.host, port = flow.request.port, in_scope = flow.in_scope })\n  flow:tag('tls-seen')\nend)\n",
        ),
        ("upper", UPPER),
    ]);
    let teapot = LabPki::new(80, LabClock::default().shared()).expect("teapot pki");
    let origin_pki = LabPki::new(81, LabClock::default().shared()).expect("origin pki");
    let acceptor = origin_pki
        .acceptor("192.0.2.10", Variant::Valid)
        .expect("acceptor");
    let client_config = teapot.client_config().expect("client config");
    let net = VirtualNet::new();
    net.peer(
        addr(TLS_ORIGIN),
        Peer::handler(move |_cx, conn| {
            let acceptor = acceptor.clone();
            async move {
                if let Ok(tls) = acceptor.accept(conn.stream).await {
                    origin(tls).await;
                }
            }
        }),
    );
    let mut store = Store::start();
    let opts = Opts {
        capture: store.handle(),
        lua: events(&host, scope(&["192.0.2.10"])),
        tls: Some((teapot, origin_pki)),
        sandbox: None,
    };
    let established = run(24, &net, opts, move |_cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"CONNECT 192.0.2.10:443 HTTP/1.1\r\nhost: 192.0.2.10:443\r\n\r\n")
            .await
            .expect("write connect");
        let established = read_exact(&mut c, ESTABLISHED.len()).await;
        let tls = TlsConnector::new(client_config)
            .connect("192.0.2.10", c)
            .await
            .expect("handshake with teapot's leaf");
        // The WebSocket hooks work inside the tunnel too.
        ws_conversation(tls, true).await;
        established
    });
    assert_eq!(established, ESTABLISHED);
    let seen = host.lua.access().store().get("tls", "seen").expect("ran");
    assert_eq!(seen["method"], "CONNECT");
    assert_eq!(seen["host"], "192.0.2.10");
    assert_eq!(seen["port"], 443);
    assert_eq!(seen["in_scope"], true);
    let tags = store.tags();
    assert!(tags.contains(&"tls-seen".to_owned()), "{tags:?}");
    assert!(
        tags.contains(&"script-ws-edited:upper".to_owned()),
        "{tags:?}"
    );
    let stats = host.lua.event_stats();
    assert_eq!(stats.tls_connect.calls, 1);
    assert_eq!(stats.tls_connect.failed, 0);
}

/// bn-23vf (review cr-1btk0z): a hook service whose calls never answer;
/// `entered` is set once one waits.
struct NeverAnswers(Arc<AtomicBool>);

impl HookService for NeverAnswers {
    fn call<'a>(&'a self, _cx: &'a Cx, _request: HookRequest) -> HookFuture<'a> {
        self.0.store(true, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}

/// bn-23vf (review cr-1btk0z): the browser's sandbox gate closes while the
/// intercepted `CONNECT`'s `tls_connect` hook is awaited. The wait ends at
/// once, and the `CONNECT` is recorded as the gate's cut after the client's
/// handshake, tagged; nothing is dialled and nothing reaches the browser.
#[test]
fn a_close_while_tls_connect_waits_records_the_gate_s_cut() {
    let host = ScriptHost::load(&[(
        "tls",
        "local t = require('teapot')\nt.on('tls_connect', function(flow)\n  flow:tag('tls-seen')\nend)\n",
    )]);
    let teapot = LabPki::new(82, LabClock::default().shared()).expect("teapot pki");
    let origin_pki = LabPki::new(83, LabClock::default().shared()).expect("origin pki");
    let client_config = teapot.client_config().expect("client config");
    let net = VirtualNet::new();
    let entered = Arc::new(AtomicBool::new(false));
    let gate = SandboxGate::new();
    gate.open();
    let mut store = Store::start();
    let opts = Opts {
        capture: store.handle(),
        lua: host
            .lua
            .events(scope(&["192.0.2.10"]))
            .with_service(Arc::new(NeverAnswers(Arc::clone(&entered)))),
        tls: Some((teapot, origin_pki)),
        sandbox: Some(gate.clone()),
    };
    let (established, got, took) = run(25, &net, opts, move |cx, net| async move {
        let mut c = client(&net);
        c.write_all(b"CONNECT 192.0.2.10:443 HTTP/1.1\r\nhost: 192.0.2.10:443\r\n\r\n")
            .await
            .expect("write connect");
        let established = read_exact(&mut c, ESTABLISHED.len()).await;
        let mut tls = TlsConnector::new(client_config)
            .connect("192.0.2.10", c)
            .await
            .expect("handshake with teapot's leaf");
        for _ in 0..1000 {
            if entered.load(Ordering::SeqCst) {
                break;
            }
            sleep(cx.now(), Duration::from_millis(1)).await;
        }
        assert!(entered.load(Ordering::SeqCst), "tls_connect never ran");
        let t0 = cx.now();
        gate.close_for(&CloseCause::Ended);
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got).await;
        let took = Duration::from_nanos(cx.now().duration_since(t0));
        (established, got, took)
    });
    assert_eq!(established, ESTABLISHED);
    assert_eq!(got, b"", "bytes reached the browser: {}", text(&got));
    assert!(took < Duration::from_secs(1), "the cut waited {took:?}");
    assert!(net.dials().is_empty(), "dialled: {:?}", net.dials());
    let endings = store.endings();
    assert_eq!(endings.len(), 1, "{endings:?}");
    let (state, error) = &endings[0];
    let error = error.as_deref().unwrap_or_default();
    assert_eq!(state, "error", "{error}");
    assert!(
        error.contains("after the client's TLS handshake for 192.0.2.10:443"),
        "{error}"
    );
    assert!(error.contains("the browser is ending"), "{error}");
    let tags = store.tags();
    assert_eq!(tags, ["browser-sandbox-unverified"], "{tags:?}");
}

// ---- flow_error ------------------------------------------------------------------------

#[test]
fn flow_error_fires_read_only_for_an_exchange_that_ended_in_error() {
    let host = ScriptHost::load(&[(
        "errors",
        "local t = require('teapot')\nt.on('flow_error', function(flow)\n  t.store.set('seen', { state = flow.state, error = flow.error, path = flow.request.path })\n  local ok = pcall(function() flow:tag('nope') end)\n  t.store.set('tagged', ok)\nend)\n",
    )]);
    let net = VirtualNet::new();
    net.peer(addr(ORIGIN), Peer::handler(|_cx, conn| origin(conn.stream)));
    let store = Store::start();
    let opts = Opts {
        capture: store.handle(),
        lua: events(&host, scope(&["192.0.2.10"])),
        tls: None,
        sandbox: None,
    };
    let head = run(25, &net, opts, |_cx, net| async move {
        let mut c = client(&net);
        let target = format!("http://{NOBODY}/gone");
        c.write_all(
            format!("GET {target} HTTP/1.1\r\nhost: {NOBODY}\r\nconnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .expect("write");
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got).await;
        got
    });
    assert!(text(&head).starts_with("HTTP/1.1 5"), "{}", text(&head));
    let s = host.lua.access().store();
    let seen = s.get("errors", "seen").expect("flow_error ran");
    assert_eq!(seen["state"], "error");
    assert_eq!(seen["path"], "/gone");
    assert!(
        seen["error"].as_str().is_some_and(|e| !e.is_empty()),
        "{seen}"
    );
    assert_eq!(
        s.get("errors", "tagged"),
        Some(serde_json::json!(false)),
        "read-only"
    );
    let stats = host.lua.event_stats();
    assert_eq!(stats.flow_error.calls, 1);
}

// ---- start and stop --------------------------------------------------------------------

/// Counts its own `start` and `stop` calls per role in its store.
fn life(revision: u32) -> String {
    format!(
        "local t = require('teapot')\n-- revision {revision}\nlocal function bump(key)\n  t.store.set(key, (t.store.get(key) or 0) + 1)\nend\nt.on('start', function(info) bump('start:' .. info.role) end)\nt.on('stop', function(info) bump('stop:' .. info.role) end)\n"
    )
}

struct Dir {
    _tmp: tempfile::TempDir,
    user: PathBuf,
}

impl Dir {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user = tmp.path().join("scripts");
        std::fs::create_dir_all(&user).expect("dir");
        Self { _tmp: tmp, user }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.user.join(format!("{name}.lua")), text).expect("write");
    }

    fn dirs(&self) -> ScriptDirs {
        ScriptDirs {
            user: Some(self.user.clone()),
            project: None,
        }
    }
}

fn counts(lua: &Lua, script: &str) -> [i64; 4] {
    let s = lua.access().store();
    ["start:hook", "start:check", "stop:hook", "stop:check"]
        .map(|k| s.get(script, k).and_then(|v| v.as_i64()).unwrap_or(0))
}

#[test]
fn start_and_stop_run_once_per_revision_in_both_states_on_reload_and_at_engine_stop() {
    let dir = Dir::new();
    dir.write("life", &life(1));
    dir.write("other", &life(1));
    let lua = Lua::start(&LuaConfig {
        hook_deadline: HANG_GUARD,
        ..LuaConfig::default()
    });
    on_runtime(async |cx| {
        let set = lua.load_scripts(cx, dir.dirs(), None).await.expect("load");
        assert_eq!(
            set.entry("life").expect("life").status,
            ScriptStatus::Loaded
        );
    });
    assert_eq!(counts(&lua, "life"), [1, 1, 0, 0], "started in both states");
    // Every reload loads a new revision of each script it finds (its top
    // level runs again): the old one stops, the new one starts.
    on_runtime(async |cx| lua.reload_scripts(cx, None).await.expect("reload"));
    assert_eq!(counts(&lua, "life"), [2, 2, 1, 1]);
    dir.write("life", &life(2));
    on_runtime(async |cx| lua.reload_scripts(cx, None).await.expect("reload"));
    assert_eq!(counts(&lua, "life"), [3, 3, 2, 2]);
    assert_eq!(counts(&lua, "other"), [3, 3, 2, 2]);
    // A script a reload drops stops, and does not start again.
    std::fs::remove_file(dir.user.join("other.lua")).expect("remove");
    on_runtime(async |cx| lua.reload_scripts(cx, None).await.expect("reload"));
    assert_eq!(counts(&lua, "other"), [3, 3, 3, 3]);
    assert_eq!(counts(&lua, "life"), [4, 4, 3, 3]);
    // Engine stop: the running revision stops, once.
    lua.stop();
    assert_eq!(counts(&lua, "life"), [4, 4, 4, 4]);
    assert_eq!(counts(&lua, "other"), [3, 3, 3, 3], "not stopped twice");
    lua.stop();
    assert_eq!(counts(&lua, "life"), [4, 4, 4, 4]);
    let stats = lua.event_stats();
    assert_eq!(stats.start.calls, 14, "{stats:?}");
    assert_eq!(stats.stop.calls, 14, "{stats:?}");
    assert_eq!(stats.stop_cut, 0);
}

#[test]
fn a_failing_start_hook_is_counted_and_the_script_stays_loaded() {
    let dir = Dir::new();
    dir.write(
        "bad",
        "local t = require('teapot')\nt.on('start', function() error('no') end)\nt.on('request', function(flow) end)\n",
    );
    let lua = Lua::start(&LuaConfig {
        hook_deadline: HANG_GUARD,
        ..LuaConfig::default()
    });
    on_runtime(async |cx| {
        let set = lua.load_scripts(cx, dir.dirs(), None).await.expect("load");
        assert_eq!(set.entry("bad").expect("bad").status, ScriptStatus::Loaded);
    });
    let stats = lua.event_stats();
    assert_eq!((stats.start.calls, stats.start.failed), (2, 2), "{stats:?}");
    lua.stop();
}

/// A `stop` hook that never ends cannot hold shutdown: past
/// [`STOP_HOOKS_BOUND`] the states are stopped anyway.
#[test]
fn engine_stop_bounds_the_stop_hooks_of_a_script_that_never_returns() {
    let dir = Dir::new();
    dir.write(
        "stuck",
        "local t = require('teapot')\nt.on('stop', function(info)\n  t.store.set('entered:' .. info.role, true)\n  while true do end\nend)\n",
    );
    // So many instructions that only the stop ends the loop.
    let lua = Arc::new(Lua::start(&LuaConfig {
        hook_deadline: HANG_GUARD,
        hook_instructions: 1 << 50,
        check_instructions: 1 << 50,
        ..LuaConfig::default()
    }));
    on_runtime(async |cx| {
        lua.load_scripts(cx, dir.dirs(), None).await.expect("load");
    });
    let (done, wait) = mpsc::channel();
    let stopping = Arc::clone(&lua);
    std::thread::spawn(move || {
        stopping.stop();
        let _ = done.send(());
    });
    wait.recv_timeout(HANG_GUARD)
        .expect("engine stop was held by a stop hook");
    let s = lua.access().store();
    assert_eq!(
        s.get("stuck", "entered:hook"),
        Some(serde_json::json!(true))
    );
    assert_eq!(
        s.get("stuck", "entered:check"),
        Some(serde_json::json!(true))
    );
    let stats = lua.event_stats();
    assert_eq!(stats.stop_cut, 1, "{stats:?}");
    assert!(STOP_HOOKS_BOUND <= Duration::from_secs(1));
}
