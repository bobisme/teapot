//! Long-lived connections end when the pass no longer allows them (bn-2iq),
//! through the whole engine, with `pass_gate`'s harness (this is its child
//! module).
//!
//! Five relays, each opened inside the window and carrying one echoed
//! message before the trigger:
//!
//! - a raw tunnel (`CONNECT app.example.test:22`, not TLS, not HTTP);
//! - an ignored-host pass-through tunnel (`api.example.test` in
//!   `[ignore-hosts]`, TLS end to end with the origin, its server name
//!   screened by the gate);
//! - a WebSocket relay (plain HTTP upgrade to `app.example.test:80`);
//! - a wss relay through interception (`CONNECT app.example.test:443`, TLS
//!   with teapot's leaf, then the upgrade inside);
//! - a streamed response body (`text/event-stream` from
//!   `app.example.test:8080`, one chunk per second).
//!
//! Each meets every trigger: the window's end by the clock (no edit), a
//! revocation and a replaced pass (latched stops), a narrowing that removes
//! the destination and one that removes the name the connection carried.
//! Then a widening edit and an unrelated narrowing, which must not disturb
//! the connection.
//!
//! Asserted where the bytes land: the peer receives nothing after the
//! trigger (its byte count is the same as after the first echo); the
//! engine's end of the upstream connection is dropped at the exact virtual
//! time of `valid_until`, or at the first recheck after the edit; the
//! client's connection ends then too; the flow carries the reason tag and
//! the gate counts it; the lab is quiescent (`run_lab` asserts it).

use super::*;

use asupersync::io::AsyncWrite;
use asupersync::net::websocket::compute_accept_key;
use asupersync::time::sleep_until;
use asupersync::types::Time;
use teapot_lab::vnet::ConnInfo;

/// Ports of the `app` destination the relays use.
const RAW_PORT: u16 = 22;
const WS_PORT: u16 = 80;
const WSS_PORT: u16 = 443;
const STREAM_PORT: u16 = 8080;
const IGNORED_PORT: u16 = 8443;
/// A third listed name, so that removing one never empties the list.
const SPARE: &str = "spare.example.test";
/// When an edit is written: after the first echo, before the window's end.
const EDIT_AT: Duration = Duration::from_millis(20_500);
/// `UNTIL_SOON` in virtual time: the lab clock's base date plus 30 s.
const WINDOW_END: Duration = Duration::from_secs(30);
/// When the client tries again: past every trigger.
const AGAIN_AT: Duration = Duration::from_secs(40);

// ---- the pass ---------------------------------------------------------------------------

/// The pass of these cases: `app` lists names and every relay port.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches of one pass text, each read in one place"
)]
struct LeaseSpec {
    id: &'static str,
    until: &'static str,
    revoked: bool,
    app: bool,
    app_ports: Vec<u16>,
    app_names: Vec<&'static str>,
    /// An extra destination: the unlisted address, for a widening edit.
    unlisted: bool,
    /// The `open` destination (192.0.2.20:22), for an unrelated narrowing.
    open: bool,
}

impl Default for LeaseSpec {
    fn default() -> Self {
        Self {
            id: "pass-gate-lab",
            until: UNTIL,
            revoked: false,
            app: true,
            app_ports: vec![RAW_PORT, WS_PORT, WSS_PORT, STREAM_PORT, IGNORED_PORT],
            app_names: vec![APP, API, SPARE],
            unlisted: false,
            open: true,
        }
    }
}

impl LeaseSpec {
    fn text(&self) -> String {
        let mut out = format!(
            r#"format = 1
id = "{id}"
name = "lease lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "{FROM}"
valid_until = "{until}"
revoked = {revoked}
"#,
            id = self.id,
            until = self.until,
            revoked = self.revoked,
        );
        if self.app {
            let ports: Vec<String> = self.app_ports.iter().map(u16::to_string).collect();
            let _ = write!(
                out,
                r#"
[[destination]]
label = "app"
address = "{SHARED_IP}"
protocol = "tcp"
ports = [{ports}]
names = [{names}]
"#,
                ports = ports.join(", "),
                names = quoted(&self.app_names),
            );
        }
        if self.open {
            let _ = write!(
                out,
                r#"
[[destination]]
label = "open"
address = "{OPEN_IP}"
protocol = "tcp"
ports = 22
"#
            );
        }
        if self.unlisted {
            let _ = write!(
                out,
                r#"
[[destination]]
label = "third"
address = "{UNLISTED_IP}"
protocol = "tcp"
ports = 80
"#
            );
        }
        out
    }
}

// ---- the relays ---------------------------------------------------------------------------

/// The long-lived connection under test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relay {
    Raw,
    Ignored,
    WebSocket,
    Wss,
    Stream,
}

impl Relay {
    const ALL: [Self; 5] = [
        Self::Raw,
        Self::Ignored,
        Self::WebSocket,
        Self::Wss,
        Self::Stream,
    ];

    const fn port(self) -> u16 {
        match self {
            Self::Raw => RAW_PORT,
            Self::Ignored => IGNORED_PORT,
            Self::WebSocket => WS_PORT,
            Self::Wss => WSS_PORT,
            Self::Stream => STREAM_PORT,
        }
    }

    /// The name the connection carries.
    const fn name(self) -> &'static str {
        match self {
            Self::Ignored => API,
            _ => APP,
        }
    }

    fn peer(self) -> SocketAddr {
        sock(SHARED_IP, self.port())
    }

    /// What one client message is, on the wire.
    fn message(self, text: &[u8]) -> Vec<u8> {
        match self {
            Self::WebSocket | Self::Wss => masked_frame(text),
            _ => text.to_vec(),
        }
    }
}

/// A masked binary WebSocket frame (client to server) carrying `payload`.
fn masked_frame(payload: &[u8]) -> Vec<u8> {
    let mask = [0x11_u8, 0x22, 0x33, 0x44];
    let len = u8::try_from(payload.len()).expect("short payload");
    let mut out = vec![0x82, 0x80 | len];
    out.extend_from_slice(&mask);
    out.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
    out
}

/// What moves a trigger, and what it should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trigger {
    /// The window ends by the clock (`valid_until` 30 s in), no edit.
    WindowEnd,
    /// `revoked = true`.
    Revoke,
    /// Another `id`: another approval.
    Replace,
    /// The `app` destination removed.
    DropDestination,
    /// The connection's name removed from `app`'s list.
    DropName,
    /// A name and a destination added: ignored until restart.
    Widen,
    /// A name the connection does not carry and another destination removed.
    Unrelated,
}

impl Trigger {
    const ENDING: [Self; 5] = [
        Self::WindowEnd,
        Self::Revoke,
        Self::Replace,
        Self::DropDestination,
        Self::DropName,
    ];

    /// The pass at start.
    fn start(self) -> LeaseSpec {
        match self {
            Self::WindowEnd => LeaseSpec {
                until: UNTIL_SOON,
                ..LeaseSpec::default()
            },
            _ => LeaseSpec::default(),
        }
    }

    /// The edit written at [`EDIT_AT`], if any.
    fn edit(self, relay: Relay) -> Option<LeaseSpec> {
        let base = LeaseSpec::default();
        let spec = match self {
            Self::WindowEnd => return None,
            Self::Revoke => LeaseSpec {
                revoked: true,
                ..base
            },
            Self::Replace => LeaseSpec {
                id: "another-approval",
                ..base
            },
            Self::DropDestination => LeaseSpec { app: false, ..base },
            Self::DropName => LeaseSpec {
                app_names: base
                    .app_names
                    .iter()
                    .copied()
                    .filter(|n| *n != relay.name())
                    .collect(),
                ..base
            },
            Self::Widen => LeaseSpec {
                app_names: vec![APP, API, SPARE, TENANT],
                unlisted: true,
                ..base
            },
            Self::Unrelated => LeaseSpec {
                app_names: base
                    .app_names
                    .iter()
                    .copied()
                    .filter(|n| *n != SPARE)
                    .collect(),
                open: false,
                ..base
            },
        };
        Some(spec)
    }

    /// The reason tag, when the trigger ends the connection.
    const fn tag(self) -> Option<&'static str> {
        match self {
            Self::WindowEnd => Some("pass-window-ended"),
            Self::Revoke | Self::Replace => Some("pass-stopped"),
            Self::DropDestination | Self::DropName => Some("pass-narrowed"),
            Self::Widen | Self::Unrelated => None,
        }
    }
}

// ---- the world ------------------------------------------------------------------------------

/// Reads until `\r\n\r\n`; returns the head and whatever came after it.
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

fn header_of(head: &[u8], name: &str) -> String {
    String::from_utf8_lossy(head)
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
        .unwrap_or_default()
}

/// Echoes bytes until the other side closes.
async fn echo_stream<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, first: Vec<u8>) {
    if !first.is_empty() && s.write_all(&first).await.is_err() {
        return;
    }
    let mut buf = vec![0_u8; 1024];
    while let Ok(n) = s.read(&mut buf).await {
        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = s.shutdown().await;
}

/// A WebSocket origin: a valid `101`, then a byte echo.
async fn ws_origin<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) {
    let Some((head, rest)) = read_head(&mut s).await else {
        return;
    };
    let accept = compute_accept_key(&header_of(&head, "sec-websocket-key"));
    let switching = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if s.write_all(switching.as_bytes()).await.is_err() {
        return;
    }
    echo_stream(s, rest).await;
}

/// One chunk of the stream.
const TICK: &[u8] = b"6\r\ntick!\n\r\n";

/// A `text/event-stream` origin: the head, then [`TICK`] at 0.5 s and every
/// second after, for a minute, until a write fails.
async fn stream_origin(cx: Cx, mut s: NetStream) {
    if read_head(&mut s).await.is_none() {
        return;
    }
    let head =
        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
    if s.write_all(head).await.is_err() {
        return;
    }
    sleep(cx.now(), Duration::from_millis(500)).await;
    for _ in 0..60 {
        if s.write_all(TICK).await.is_err() {
            return;
        }
        sleep(cx.now(), Duration::from_secs(1)).await;
    }
    let _ = s.write_all(b"0\r\n\r\n").await;
}

/// Peers for every relay, and the names resolving to the shared address.
fn lease_world(seed: u64) -> World {
    let pki = Pki::new(seed);
    let net = VirtualNet::new();
    let acceptor = |name: &str| pki.origin.acceptor(name, Variant::Valid).expect("acceptor");
    net.peer(sock(SHARED_IP, RAW_PORT), echo());
    net.peer(
        sock(SHARED_IP, WS_PORT),
        Peer::handler(|_cx, conn| ws_origin(conn.stream)),
    );
    let tls = acceptor(APP);
    net.peer(
        sock(SHARED_IP, WSS_PORT),
        Peer::handler(move |_cx, conn| {
            let tls = tls.clone();
            async move {
                if let Ok(s) = tls.accept(conn.stream).await {
                    ws_origin(s).await;
                }
            }
        }),
    );
    net.peer(
        sock(SHARED_IP, STREAM_PORT),
        Peer::handler(|cx, conn| stream_origin(cx, conn.stream)),
    );
    let tls = acceptor(API);
    net.peer(
        sock(SHARED_IP, IGNORED_PORT),
        Peer::handler(move |_cx, conn| {
            let tls = tls.clone();
            async move {
                if let Ok(s) = tls.accept(conn.stream).await {
                    echo_stream(s, Vec::new()).await;
                }
            }
        }),
    );
    net.peer(sock(OPEN_IP, 22), echo());
    net.peer(sock(UNLISTED_IP, 22), echo());
    let shared = ip(SHARED_IP);
    let resolver = ScriptedResolver::new()
        .script(THIRD, [Step::answer([ip(UNLISTED_IP)])])
        .script(APP, [Step::answer([shared])])
        .script(API, [Step::answer([shared])])
        .script(SPARE, [Step::answer([shared])]);
    World {
        net,
        resolver,
        pki: Some(pki),
    }
}

// ---- one case ----------------------------------------------------------------------------------

/// Anything a client relay runs over.
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// What the client saw.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// The first echo (or, for the stream, the first chunk).
    first: Vec<u8>,
    /// Bytes the peer had received once the first echo was back.
    peer_before: u64,
    /// The echo after the trigger (empty: none came).
    again: Vec<u8>,
    /// For the stream: the virtual time of every chunk read after the first.
    ticks: Vec<Time>,
}

/// `CONNECT authority` on a new client connection; the stream once
/// established.
async fn connected(ctl: &Ctl, authority: &str) -> NetStream {
    let mut c = ctl.client();
    c.write_all(&connect(authority)).await.expect("write");
    let established = read_reply(&mut c, true).await.expect("established");
    assert_eq!(established.status, 200, "{established:?}");
    c
}

/// The upgrade request, in `target` form, for `host`.
fn upgrade(target: &str) -> Vec<u8> {
    format!(
        "GET {target} HTTP/1.1\r\nHost: {APP}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .into_bytes()
}

/// Sends an upgrade on `s` and reads the `101`.
async fn upgraded<S: Io>(mut s: S, target: &str) -> S {
    s.write_all(&upgrade(target)).await.expect("upgrade");
    let reply = read_reply(&mut s, true).await.expect("101");
    assert_eq!(reply.status, 101, "{reply:?}");
    s
}

/// Opens `relay`.
async fn open(ctl: &Ctl, origin_tls: rustls::ClientConfig, relay: Relay) -> Box<dyn Io> {
    let authority = format!("{}:{}", relay.name(), relay.port());
    match relay {
        Relay::Raw => Box::new(connected(ctl, &authority).await),
        Relay::Ignored => {
            let c = connected(ctl, &authority).await;
            let tls = TlsConnector::new(origin_tls)
                .connect(API, c)
                .await
                .expect("handshake with the origin");
            Box::new(tls)
        }
        Relay::WebSocket => Box::new(upgraded(ctl.client(), "http://app.example.test/ws").await),
        Relay::Wss => {
            let c = connected(ctl, &authority).await;
            let tls = ctl
                .connector()
                .connect(APP, c)
                .await
                .expect("teapot's leaf");
            Box::new(upgraded(tls, "/ws").await)
        }
        Relay::Stream => {
            let mut c = ctl.client();
            let get =
                format!("GET http://{authority}/events HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            c.write_all(get.as_bytes()).await.expect("write");
            let reply = read_reply(&mut c, true).await.expect("head");
            assert_eq!(reply.status, 200, "{reply:?}");
            Box::new(c)
        }
    }
}

/// Reads exactly `n` bytes within two seconds; empty when they do not come.
async fn read_n(cx: &Cx, s: &mut Box<dyn Io>, n: usize) -> Vec<u8> {
    let mut got = vec![0_u8; n];
    let read = asupersync::time::timeout(cx.now(), Duration::from_secs(2), s.read_exact(&mut got));
    match read.await {
        Ok(Ok(())) => got,
        _ => Vec::new(),
    }
}

/// The client side of one case.
async fn drive(
    cx: Cx,
    ctl: Ctl,
    origin_tls: rustls::ClientConfig,
    relay: Relay,
    edit: Option<String>,
) -> Seen {
    let mut s = open(&ctl, origin_tls, relay).await;
    let peer = ctl.net.handle(relay.peer());
    let mut seen = Seen {
        first: Vec::new(),
        peer_before: 0,
        again: Vec::new(),
        ticks: Vec::new(),
    };
    if relay == Relay::Stream {
        seen.first = read_n(&cx, &mut s, TICK.len()).await;
        seen.peer_before = peer.bytes_received();
        if let Some(text) = &edit {
            sleep_until(Time::ZERO.saturating_add_nanos(nanos(EDIT_AT))).await;
            ctl.rewrite_pass(text);
        }
        // Every chunk until the stream ends or ten seconds past the trigger.
        let stop = Time::ZERO.saturating_add_nanos(nanos(AGAIN_AT));
        while cx.now() < stop {
            let tick = read_n(&cx, &mut s, TICK.len()).await;
            if tick.is_empty() {
                break;
            }
            seen.ticks.push(cx.now());
        }
        return seen;
    }
    let message = relay.message(b"inside");
    s.write_all(&message).await.expect("write");
    seen.first = read_n(&cx, &mut s, message.len()).await;
    seen.peer_before = peer.bytes_received();
    if let Some(text) = &edit {
        sleep_until(Time::ZERO.saturating_add_nanos(nanos(EDIT_AT))).await;
        ctl.rewrite_pass(text);
    }
    sleep_until(Time::ZERO.saturating_add_nanos(nanos(AGAIN_AT))).await;
    let message = relay.message(b"beyond");
    if s.write_all(&message).await.is_ok() {
        seen.again = read_n(&cx, &mut s, message.len()).await;
    }
    seen
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).expect("short")
}

fn at(d: Duration) -> Time {
    Time::ZERO.saturating_add_nanos(nanos(d))
}

/// The engine's end of the relay's upstream connection, and of the client's
/// connection to the proxy that carried it.
fn connections(net: &VirtualNet, relay: Relay) -> (ConnInfo, ConnInfo) {
    let upstream = net.handle(relay.peer()).connections();
    assert_eq!(upstream.len(), 1, "one upstream connection: {upstream:?}");
    let clients: Vec<ConnInfo> = net
        .connections()
        .into_iter()
        .filter(|c| c.addr == addr(PROXY))
        .collect();
    assert_eq!(clients.len(), 1, "one client connection: {clients:?}");
    (upstream[0].clone(), clients[0].clone())
}

/// What one case left.
struct Case {
    seen: Seen,
    ran: Ran<Seen>,
    upstream: ConnInfo,
    client: ConnInfo,
}

fn case(seed: u64, relay: Relay, trigger: Trigger) -> Case {
    let world = lease_world(seed);
    let origin_tls = world
        .pki
        .as_ref()
        .expect("pki")
        .origin
        .client_config()
        .expect("origin client config");
    let edit = trigger.edit(relay).map(|s| s.text());
    let setup = Setup {
        pass: PassFile::Text(trigger.start().text()),
        ignore: vec![API],
        ..Setup::default()
    };
    let ran = run_lab(seed, &world, setup, move |cx, ctl| {
        drive(cx, ctl, origin_tls, relay, edit)
    })
    .output;
    let (upstream, client) = connections(&world.net, relay);
    Case {
        seen: ran.out.clone(),
        ran,
        upstream,
        client,
    }
}

/// The checks for a trigger that ends the connection.
#[track_caller]
fn assert_ended(relay: Relay, trigger: Trigger, c: &Case) {
    let what = format!("{relay:?} / {trigger:?}");
    let tag = trigger.tag().expect("an ending trigger");
    // It worked inside the window.
    if relay == Relay::Stream {
        assert_eq!(c.seen.first, TICK, "{what}");
    } else {
        assert_eq!(c.seen.first, relay.message(b"inside"), "{what}");
    }
    // When it closed: exactly at `valid_until`, or at the first recheck
    // after the edit.
    let dropped = c
        .upstream
        .near
        .dropped_at
        .expect("upstream dropped in a task");
    if trigger == Trigger::WindowEnd {
        assert_eq!(dropped, at(WINDOW_END), "{what}: not closed at valid_until");
    } else {
        assert!(
            dropped > at(EDIT_AT) && dropped <= at(EDIT_AT + RECHECK_PERIOD),
            "{what}: closed at {dropped:?}, not within one recheck of the edit"
        );
    }
    // Both sides closed then.
    assert_eq!(
        c.client.far.dropped_at,
        Some(dropped),
        "{what}: client side"
    );
    // Nothing reached the peer after it, nothing came back.
    let peer_after = c.upstream.far.bytes_in;
    assert_eq!(
        peer_after, c.seen.peer_before,
        "{what}: bytes reached the peer after the trigger"
    );
    assert!(c.seen.again.is_empty(), "{what}: an echo after the trigger");
    assert!(
        c.seen.ticks.iter().all(|t| *t <= dropped),
        "{what}: a chunk after the close: {:?}",
        c.seen.ticks
    );
    // The flow says why; the gate counted it.
    let tagged = c
        .ran
        .flows
        .iter()
        .filter(|f| f.tags.iter().any(|t| t == tag))
        .count();
    assert_eq!(tagged, 1, "{what}: flows {:?}", c.ran.flows);
    assert_eq!(
        c.ran.gate.closed.get(tag),
        Some(&1),
        "{what}: {:?}",
        c.ran.gate
    );
    assert_eq!(
        c.ran.gate.closed.values().sum::<u64>(),
        1,
        "{what}: {:?}",
        c.ran.gate
    );
}

/// The checks for a trigger that must not disturb the connection.
#[track_caller]
fn assert_undisturbed(relay: Relay, trigger: Trigger, c: &Case) {
    let what = format!("{relay:?} / {trigger:?}");
    if relay == Relay::Stream {
        // Chunks kept coming past the edit.
        assert!(
            c.seen
                .ticks
                .iter()
                .any(|t| *t > at(EDIT_AT + RECHECK_PERIOD * 2)),
            "{what}: {:?}",
            c.seen.ticks
        );
    } else {
        assert_eq!(c.seen.again, relay.message(b"beyond"), "{what}");
        assert!(c.upstream.far.bytes_in > c.seen.peer_before, "{what}");
    }
    if let Some(dropped) = c.upstream.near.dropped_at {
        assert!(dropped >= at(AGAIN_AT), "{what}: dropped at {dropped:?}");
    }
    assert!(c.ran.gate.closed.is_empty(), "{what}: {:?}", c.ran.gate);
    assert!(c.ran.gate.stop.is_none(), "{what}: {:?}", c.ran.gate);
}

fn run_ending(relay: Relay, seed: u64) {
    for (i, trigger) in Trigger::ENDING.into_iter().enumerate() {
        let c = case(seed + i as u64, relay, trigger);
        assert_ended(relay, trigger, &c);
    }
}

#[test]
fn a_raw_tunnel_ends_at_the_window_end_a_stop_and_a_narrowing() {
    run_ending(Relay::Raw, 600);
}

#[test]
fn an_ignored_host_tunnel_ends_at_the_window_end_a_stop_and_a_narrowing() {
    run_ending(Relay::Ignored, 610);
}

#[test]
fn a_websocket_relay_ends_at_the_window_end_a_stop_and_a_narrowing() {
    run_ending(Relay::WebSocket, 620);
}

#[test]
fn a_wss_relay_through_interception_ends_at_the_window_end_a_stop_and_a_narrowing() {
    run_ending(Relay::Wss, 630);
}

#[test]
fn a_streamed_response_body_ends_at_the_window_end_a_stop_and_a_narrowing() {
    run_ending(Relay::Stream, 640);
}

#[test]
fn a_widening_or_an_unrelated_narrowing_disturbs_no_relay() {
    for (i, relay) in Relay::ALL.into_iter().enumerate() {
        for (j, trigger) in [Trigger::Widen, Trigger::Unrelated].into_iter().enumerate() {
            let c = case(650 + (i * 2 + j) as u64, relay, trigger);
            assert_undisturbed(relay, trigger, &c);
        }
    }
}

/// Relayed traffic follows `pass.relay` (plan 9.5, "Stop and resume"): under
/// `allow` a tunnel to an unlisted address went off-pass and is not ended by
/// the window's end, while one to a listed address is. The off-pass
/// tunnel's timer fires once at `valid_until` and is not armed again (the
/// lab's step limit would catch a spin).
#[test]
fn an_off_pass_tunnel_under_relay_allow_outlives_the_window_end() {
    let world = lease_world(670);
    let setup = Setup {
        pass: PassFile::Text(Trigger::WindowEnd.start().text()),
        relay: RelayPolicy::Allow,
        ..Setup::default()
    };
    let ran = run_lab(670, &world, setup, |cx, ctl| async move {
        let mut off = connected(&ctl, "third.example.net:22").await;
        let mut on = connected(&ctl, "app.example.test:22").await;
        let mut got = Vec::new();
        for s in [&mut off, &mut on] {
            s.write_all(b"inside").await.expect("write");
            let mut echo = vec![0_u8; 6];
            s.read_exact(&mut echo).await.expect("echo");
            got.push(echo);
        }
        sleep_until(at(AGAIN_AT)).await;
        for s in [&mut off, &mut on] {
            let mut echo = vec![0_u8; 6];
            let again = async {
                s.write_all(b"beyond").await.ok()?;
                s.read_exact(&mut echo).await.ok()
            };
            let ok = asupersync::time::timeout(cx.now(), Duration::from_secs(2), again).await;
            got.push(if matches!(ok, Ok(Some(()))) {
                echo
            } else {
                Vec::new()
            });
        }
        got
    })
    .output;
    assert_eq!(
        ran.out,
        [
            b"inside".to_vec(),
            b"inside".to_vec(),
            b"beyond".to_vec(),
            Vec::new()
        ]
    );
    let on = &world.net.handle(sock(SHARED_IP, RAW_PORT)).connections()[0];
    assert_eq!(on.near.dropped_at, Some(at(WINDOW_END)));
    assert_eq!(
        ran.gate.closed.get("pass-window-ended"),
        Some(&1),
        "{:?}",
        ran.gate
    );
}

// ---- the seed loop -------------------------------------------------------------------------------

/// The core case (a raw tunnel across the window's end, captured off): what
/// the client saw and when each side closed.
fn lease_core(seed: u64) -> LabRun<(Seen, Option<Time>, Option<Time>, u64)> {
    let world = lease_world(seed);
    let origin_tls = world
        .pki
        .as_ref()
        .expect("pki")
        .origin
        .client_config()
        .expect("origin client config");
    let setup = Setup {
        pass: PassFile::Text(Trigger::WindowEnd.start().text()),
        capture: false,
        ..Setup::default()
    };
    let LabRun { output, report } = run_lab(seed, &world, setup, move |cx, ctl| {
        drive(cx, ctl, origin_tls, Relay::Raw, None)
    });
    let (upstream, client) = connections(&world.net, Relay::Raw);
    LabRun {
        output: (
            output.out,
            upstream.near.dropped_at,
            client.far.dropped_at,
            upstream.far.bytes_in,
        ),
        report,
    }
}

#[test]
fn the_window_end_closing_a_tunnel_is_deterministic_over_the_seed_loop() {
    let run = lease_core(700);
    assert_eq!(run.output.1, Some(at(WINDOW_END)));
    assert_eq!(run.output.3, 6);
    let summary = SeedLoop::new(0..12).check(lease_core);
    assert!(summary.distinct_schedules >= 2, "{summary:?}");
}
