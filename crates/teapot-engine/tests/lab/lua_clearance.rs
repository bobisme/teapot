//! bn-gg6g: no request a Lua hook sees carries the identity a clearance
//! supplied.
//!
//! The job listener of `session_stage::bound_lua_clearance` applies a
//! clearance for `app.example.test` in its finalizer: the request sent
//! upstream carries the record's cookie, `User-Agent`, `Sec-CH-UA` and
//! `Sec-CH-UA-Platform`. The response hooks, `flow_error` and
//! `websocket_message` are handed that request as sent; each hook here
//! writes the request headers it sees to its `t.store`. For the cleared
//! host none of `Cookie`, `User-Agent`, `Sec-CH-UA` or any `Sec-CH-UA-*`
//! may reach the script; for `other.example.net`, which has no clearance,
//! the client's own `User-Agent` and client hints reach it unchanged.
//!
//! Outcomes: an HTTP 200 (`response_headers` and `response`), an upstream
//! that closes once it has read the request (`flow_error`), and a 101 with
//! one message each way (`websocket_message`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use asupersync::net::websocket::compute_accept_key;
use asupersync::tls::{TlsAcceptor, TlsConnector};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{Destination, Scheme};
use teapot_core::session::{EgressIdentity, Secret};
use teapot_engine::clearance::{CapturedClearance, Clearances, FixedEgress, TransportGeneration};
use teapot_engine::clock::SystemClock;
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_lab::peer::Peer;
use teapot_lab::vnet::VirtualNet;
use teapot_lua::access::ScriptStore;
use teapot_testbed::endpoints::websocket::parse_frame;

use crate::script_host::{Blocking, ScriptHost};
use crate::session_stage::{bound_lua_clearance, every_host};

const APP: &str = "app.example.test";
const OTHER: &str = "other.example.net";

/// The record's values: none may reach a script.
const COOKIE: &str = "gg6g-clearance-cookie";
const AGENT: &str = "GG6G-Clearance-Agent/1";
const HINT: &str = "\"GG6G Clearance\";v=\"1\"";
const PLATFORM: &str = "\"GG6G-Clearance-OS\"";

/// The client's own identity, sent to both hosts.
const PLAIN_AGENT: &str = "Plain-Agent/1";
const PLAIN_HINT: &str = "\"Plain\";v=\"1\"";
const PLAIN_PLATFORM: &str = "\"Plain-OS\"";

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

/// Each hook writes what it saw of the request under `<event>:<host>`.
const SCRIPT: &str = r"local t = require('teapot')

local function seen(event, flow)
  local h = flow.request.headers
  local names = {}
  for _, name in ipairs(h:names()) do names[#names + 1] = string.lower(name) end
  t.store.set(event .. ':' .. flow.request.host, {
    cookie = h:get('cookie'),
    agent = h:get('user-agent'),
    hint = h:get('sec-ch-ua'),
    platform = h:get('sec-ch-ua-platform'),
    names = table.concat(names, ','),
  })
end

t.on('response_headers', function(flow) seen('response_headers', flow) end)
t.on('response', function(flow) seen('response', flow) end)
t.on('flow_error', function(flow) seen('flow_error', flow) end)
t.on('websocket_message', function(flow) seen('websocket_message', flow) end)
";

fn clearances() -> Clearances {
    let clearances = Clearances::memory(SystemClock::shared());
    let generation = TransportGeneration::parse(&format!("{:032x}", 1)).expect("generation");
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(EgressIdentity::direct(
        generation,
        UpstreamBackend::Native,
    ))));
    let captured = CapturedClearance {
        cookies: BTreeMap::from([("cf_clearance".to_owned(), Secret::new(COOKIE))]),
        user_agent: Secret::new(AGENT),
        client_hints: BTreeMap::from([
            ("Sec-CH-UA".to_owned(), Secret::new(HINT)),
            ("Sec-CH-UA-Platform".to_owned(), Secret::new(PLATFORM)),
        ]),
        earned_at: time::OffsetDateTime::from_unix_timestamp(10).expect("earned"),
        expires_at: None,
        alpn: teapot_engine::clearance::AlpnOffer::Http1,
    };
    let app = Destination {
        scheme: Scheme::Https,
        host: APP.to_owned(),
        port: 443,
    };
    clearances.record(&app, captured).expect("record");
    clearances
}

/// The request head the client sends to `host`.
fn request(host: &str, websocket: bool) -> String {
    let upgrade = if websocket {
        format!(
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n"
        )
    } else {
        "Connection: close\r\n".to_owned()
    };
    format!(
        "GET /seen HTTP/1.1\r\nHost: {host}\r\nCookie: browser=1\r\nUser-Agent: {PLAIN_AGENT}\r\nSec-CH-UA: {PLAIN_HINT}\r\nSec-CH-UA-Platform: {PLAIN_PLATFORM}\r\nAccept: text/plain\r\n{upgrade}\r\n"
    )
}

/// A masked client frame (`opcode`, final).
fn masked(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let len = u8::try_from(payload.len()).expect("short payload");
    let mut frame = vec![0x80 | opcode, 0x80 | len];
    frame.extend_from_slice(&MASK);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
    frame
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

/// One exchange with `host` through the listener at `listener`: CONNECT,
/// TLS, the request; for a WebSocket the 101, one message out and its echo
/// back, then a close. What the client read.
async fn exchange(
    net: &VirtualNet,
    listener: SocketAddr,
    host: &str,
    tls: rustls::ClientConfig,
    websocket: bool,
) -> Vec<u8> {
    let mut stream = net.client(listener).expect("client");
    let connect = format!(
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nConnection: keep-alive\r\n\r\n"
    );
    stream.write_all(connect.as_bytes()).await.expect("CONNECT");
    let (head, _) = read_head(&mut stream).await.expect("CONNECT reply");
    assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
    let mut tls = TlsConnector::new(tls)
        .connect(host, stream)
        .await
        .expect("intercept TLS");
    tls.write_all(request(host, websocket).as_bytes())
        .await
        .expect("request");
    let mut got = Vec::new();
    if websocket {
        let Some((head, mut rest)) = read_head(&mut tls).await else {
            return got;
        };
        got.extend_from_slice(&head);
        tls.write_all(&masked(1, b"hello")).await.expect("message");
        let mut buf = [0_u8; 4096];
        while !matches!(parse_frame(&rest), Ok(Some(_))) {
            match tls.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => rest.extend_from_slice(&buf[..n]),
            }
        }
        got.extend_from_slice(&rest);
        let _ = tls.write_all(&masked(8, b"")).await;
    }
    let _ = tls.read_to_end(&mut got).await;
    got
}

/// An app that reads the request head and closes before any response.
fn closes(acceptor: TlsAcceptor) -> Peer {
    Peer::handler(move |_cx, conn| {
        let acceptor = acceptor.clone();
        async move {
            if let Ok(mut tls) = acceptor.accept(conn.stream).await {
                let _ = read_head(&mut tls).await;
                let _ = tls.shutdown().await;
            }
        }
    })
}

/// An app that answers the upgrade with a 101 and echoes every frame until
/// a close.
fn echoes(acceptor: TlsAcceptor) -> Peer {
    Peer::handler(move |_cx, conn| {
        let acceptor = acceptor.clone();
        async move {
            if let Ok(tls) = acceptor.accept(conn.stream).await {
                echo(tls).await;
            }
        }
    })
}

async fn echo<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let Some((head, mut buf)) = read_head(&mut stream).await else {
        return;
    };
    let key = String::from_utf8_lossy(&head)
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("sec-websocket-key")
                .then(|| value.trim().to_owned())
        })
        .unwrap_or_default();
    let switching = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        compute_accept_key(&key)
    );
    if stream.write_all(switching.as_bytes()).await.is_err() {
        return;
    }
    let mut chunk = [0_u8; 4096];
    loop {
        while let Ok(Some((frame, used))) = parse_frame(&buf) {
            buf.drain(..used);
            let reply = teapot_testbed::endpoints::websocket::encode_frame(
                true,
                frame.opcode,
                &frame.payload,
            );
            if stream.write_all(&reply).await.is_err() || frame.opcode == 8 {
                let _ = stream.shutdown().await;
                return;
            }
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Runs both hosts through the bound listener with `peer` for their HTTPS
/// peers (`None`: the lab's 200), and returns what each `events` hook saw
/// per host: `(event, host) -> fields`.
fn run(
    seed: u64,
    peer: Option<fn(TlsAcceptor) -> Peer>,
    websocket: bool,
    events: &[&str],
) -> BTreeMap<(String, String), serde_json::Value> {
    let host = ScriptHost::load(&[("seen", SCRIPT)]);
    let scope = ScopeSnapshot::new(every_host());
    let stage = host.blocking_stage(scope.clone());
    let lua_events = host
        .lua
        .events(scope)
        .with_service(Arc::new(Blocking(Arc::clone(&host.lua))));
    let replies = bound_lua_clearance(
        seed,
        clearances(),
        (stage, lua_events),
        &move |name, acceptor| {
            (name == APP || name == OTHER)
                .then_some(peer)
                .flatten()
                .map(|make| make(acceptor))
        },
        move |listener, net, tls| async move {
            let mut out = Vec::new();
            for name in [APP, OTHER] {
                out.push(exchange(&net, listener, name, tls.clone(), websocket).await);
            }
            out
        },
    );
    let store = host.lua.access().store();
    let mut hooks = BTreeMap::new();
    for event in events {
        for name in [APP, OTHER] {
            let value = store
                .get("seen", &format!("{event}:{name}"))
                .unwrap_or_else(|| {
                    panic!(
                        "{event} never ran for {name}; replies: {:?}",
                        replies
                            .iter()
                            .map(|r| String::from_utf8_lossy(r).into_owned())
                            .collect::<Vec<_>>()
                    )
                });
            hooks.insert(((*event).to_owned(), name.to_owned()), value);
        }
    }
    hooks
}

/// What a hook saw for the cleared host: no clearance-supplied field at all;
/// for the other host the client's own `User-Agent` and client hints, as
/// sent. (Its `Cookie` is not checked: alice's bound session owns that
/// field and sends no cookie of the browser's to a host outside her
/// origins, before any hook.) The failures, if any.
fn check(seen: &BTreeMap<(String, String), serde_json::Value>) -> Vec<String> {
    let mut failed = Vec::new();
    for ((event, name), fields) in seen {
        let field = |key: &str| fields.get(key).and_then(serde_json::Value::as_str);
        let names = field("names").unwrap_or_default();
        if name == APP {
            for key in ["cookie", "agent", "hint", "platform"] {
                if let Some(value) = field(key) {
                    failed.push(format!("{event} for {name} saw {key} {value:?}: {fields}"));
                }
            }
            if names
                .split(',')
                .any(|n| n == "cookie" || n == "user-agent" || n.starts_with("sec-ch-ua"))
            {
                failed.push(format!("{event} for {name} saw the field names {names}"));
            }
            if !names.split(',').any(|n| n == "accept") {
                failed.push(format!("{event} for {name} saw no request: {fields}"));
            }
        } else {
            for (key, want) in [
                ("agent", PLAIN_AGENT),
                ("hint", PLAIN_HINT),
                ("platform", PLAIN_PLATFORM),
            ] {
                if field(key) != Some(want) {
                    failed.push(format!(
                        "{event} for {name}: {key} is not {want:?}: {fields}"
                    ));
                }
            }
        }
    }
    failed
}

#[test]
fn response_hooks_never_see_the_clearance_identity_of_a_200() {
    let seen = run(91, None, false, &["response_headers", "response"]);
    let failed = check(&seen);
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn flow_error_never_sees_the_clearance_identity_after_the_upstream_closes() {
    let seen = run(92, Some(closes), false, &["flow_error"]);
    let failed = check(&seen);
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn websocket_message_never_sees_the_clearance_identity_after_a_101() {
    let seen = run(93, Some(echoes), true, &["websocket_message"]);
    let failed = check(&seen);
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
