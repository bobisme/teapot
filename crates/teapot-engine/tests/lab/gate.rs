//! Gate cases on the lab (bn-3e1). The full suite is `pass_gate.rs` (bn-1fe).
//!
//! Every scenario runs the production `Connector` with the real [`Gate`] as
//! its `Admit`, on the lab runtime: names come from `ScriptedResolver`, the
//! network is `VirtualNet` (byte-counting HTTP peers, every dial in its
//! ledger), `now` is the lab clock (base date plus virtual time), and the
//! pass is a real file in a temporary directory, mode 0600, read with
//! `hallpass::load`. A refused case asserts on the peer's side: no dial was
//! attempted and no peer counted a byte.

use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::time::sleep;
use hallpass::time::OffsetDateTime;
use hallpass::{Decision, HostName, Pass, RefusalCode as HallpassCode, Target as PassTarget};
use teapot_core::flow::connection::{Destination, Scheme, ServerTls, TlsFacts, Verification};
use teapot_core::flow::{
    ConnectionFacts, Headers, HttpVersion, Provenance, Request, RequestLine, Timing, WireBytes,
};
use teapot_core::names::canonical::canonicalize_authority;
use teapot_core::names::extract::extract_names;
use teapot_engine::gate::decide::decide;
use teapot_engine::gate::status::GateState;
use teapot_engine::gate::watch::{self, RECHECK_PERIOD, Recheck};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::gate::{GateQuery, GateVerdict, RequestGate};
use teapot_engine::pipeline::provenance::{FlowProvenance, ListenerRole};
use teapot_engine::tls::verify::InsecurePolicy;
use teapot_engine::upstream::connector::{Connector, ConnectorParts, ConnectorSettings, Target};
use teapot_engine::upstream::gate_hook::Admit;
use teapot_engine::upstream::resolve::{PinTable, PinnedFirst};
use teapot_lab::clock::{LabClock, ManualClock};
use teapot_lab::driver::Lab;
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::vnet::VirtualNet;
use time::macros::datetime;

/// The named destination: only `app.example.test` and `api.example.test`.
pub const APP: &str = "192.0.2.10";
/// An unrestricted destination.
pub const OPEN: &str = "192.0.2.20";
/// In no destination.
pub const STRANGER: &str = "198.51.100.9";

const OK: &[u8] = b"ok";

pub fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse().expect("ip"), port)
}

/// A pass valid from a day before the lab's base date (2030-01-01T00:00Z)
/// until one hour after it.
pub fn pass_text(id: &str, owner: &str, names: &[&str]) -> String {
    let names = names
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"format = 1
id = "{id}"
name = "gate lab"

[approval]
owner = "{owner}"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "{APP}"
protocol = "tcp"
ports = "80"
names = [{names}]

[[destination]]
label = "open"
address = "{OPEN}"
protocol = "tcp"
ports = "80"
"#
    )
}

pub fn default_pass() -> String {
    pass_text("lab-1", "Owner", &["app.example.test", "api.example.test"])
}

fn resolver() -> ScriptedResolver {
    let app = APP.parse().expect("ip");
    let open = OPEN.parse().expect("ip");
    let stranger = STRANGER.parse().expect("ip");
    ScriptedResolver::new()
        .script("app.example.test", [Step::answer([app])])
        .script("api.example.test", [Step::answer([app])])
        .script("other.example.test", [Step::answer([app])])
        .script("new.example.test", [Step::answer([app])])
        .script("open.example.test", [Step::answer([open])])
        .script("stranger.example.test", [Step::answer([stranger])])
        .script(
            "nat64.example.test",
            [Step::answer(["64:ff9b::c000:20a".parse().expect("ip")])],
        )
        .script(
            "6to4.example.test",
            [Step::answer(["2002:c000:20a::1".parse().expect("ip")])],
        )
        .script(
            "mapped.example.test",
            [Step::answer(["::ffff:192.0.2.20".parse().expect("ip")])],
        )
        .script(
            "rebind.example.test",
            [Step::answer([open]), Step::answer([stranger])],
        )
}

pub type LabConnector = Connector<PinnedFirst<ScriptedResolver>, VirtualNet>;

pub struct World {
    _dir: tempfile::TempDir,
    pub path: PathBuf,
    pub gate: Gate,
    pub connector: LabConnector,
    counters: Arc<Counters>,
}

impl World {
    fn new(net: &VirtualNet, pass: Option<&str>, settings: GateSettings) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("engagement.pass.toml");
        let clock = LabClock::default();
        let gate = pass.map_or_else(
            || Gate::unbound(settings, clock.shared()),
            |text| {
                write_pass(&path, text);
                Gate::bound(
                    hallpass::load(&path).expect("load"),
                    settings,
                    clock.shared(),
                )
            },
        );
        let counters = Counters::shared();
        gate.attach_counters(Arc::clone(&counters));
        let admit: Arc<dyn Admit> = Arc::new(gate.clone());
        let connector = Connector::new(ConnectorParts {
            resolver: Arc::new(PinnedFirst::new(PinTable::new(), resolver())),
            dialer: Arc::new(net.clone()),
            admit,
            tls: None,
            insecure: InsecurePolicy::strict(),
            clock: clock.shared(),
            settings: ConnectorSettings::default(),
        });
        Self {
            _dir: dir,
            path,
            gate,
            connector,
            counters,
        }
    }

    /// Rewrites the pass in place (the mode stays 0600).
    pub fn edit(&self, text: &str) {
        fs::write(&self.path, text).expect("edit pass");
    }
}

fn write_pass(path: &std::path::Path, text: &str) {
    fs::write(path, text).expect("write pass");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// A request, the facts of the connection it came on, and its bytes.
pub struct Req {
    request: Request,
    facts: ConnectionFacts,
    raw: Vec<u8>,
}

fn request(method: &str, target: &str, hosts: &[&str]) -> Req {
    let mut headers = Headers::default();
    let mut raw = format!("{method} {target} HTTP/1.1\r\n");
    for host in hosts {
        headers.push("Host", *host);
        raw.push_str("Host: ");
        raw.push_str(host);
        raw.push_str("\r\n");
    }
    raw.push_str("\r\n");
    Req {
        request: Request {
            line: Some(RequestLine {
                method: WireBytes::from(method),
                target: WireBytes::from(target),
                version: HttpVersion::from_bytes(b"HTTP/1.1"),
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::from(raw.as_str()),
            anomalies: Vec::new(),
            timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
        },
        facts: ConnectionFacts::default(),
        raw: raw.into_bytes(),
    }
}

pub fn get(hosts: &[&str]) -> Req {
    request("GET", "/", hosts)
}

pub fn target(host: &str, port: u16) -> Target {
    Target::new(
        Scheme::Http,
        canonicalize_authority(host.as_bytes()).expect("host"),
        port,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The peer answered.
    Reached {
        addr: SocketAddr,
        destination: Option<String>,
        reused: bool,
    },
    /// Refused, with the code (request level) or every address's code.
    Refused(String),
}

pub fn refused(code: &str) -> Outcome {
    Outcome::Refused(code.to_owned())
}

/// The request-level check, then `connect_for`, then one exchange; the
/// connection goes back to the pool.
pub async fn send(cx: &Cx, w: &World, req: &Req, to: &Target, provenance: Provenance) -> Outcome {
    let extraction = extract_names(&req.request, &req.facts);
    let permit = match w.gate.check_request(&extraction, provenance) {
        Ok(permit) => permit,
        Err(refusal) => return Outcome::Refused(refusal.code().to_owned()),
    };
    match w.connector.connect_for(cx, to, &permit).await {
        Err(error) => {
            let codes: Vec<String> = error
                .record
                .refused()
                .map(|(_, c, _)| c.to_owned())
                .collect();
            if codes.is_empty() {
                Outcome::Refused(format!("error: {error}"))
            } else {
                Outcome::Refused(codes.join(","))
            }
        }
        Ok(mut conn) => {
            conn.stream.write_all(&req.raw).await.expect("write");
            let mut got = Vec::new();
            let mut buf = [0_u8; 256];
            while !got.ends_with(OK) {
                match conn.stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            assert!(got.ends_with(OK), "no answer: {got:?}");
            let outcome = Outcome::Reached {
                addr: conn.addr(),
                destination: conn.record.destination.clone(),
                reused: conn.record.reused,
            };
            w.connector.release(conn);
            outcome
        }
    }
}

pub const ORIGINATED: Provenance = Provenance::Originated;
const RELAYED: Provenance = Provenance::Relayed;

/// Runs `body` with a fresh world on a net with peers at APP:80, APP:8080,
/// OPEN:80 and STRANGER:80; returns its output, the net and the gate.
pub fn lab<T, F, Fut>(
    name: &str,
    seed: u64,
    pass: Option<String>,
    settings: GateSettings,
    body: F,
) -> (T, VirtualNet, Gate)
where
    F: FnOnce(Cx, Arc<World>) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let run = Lab::new(name).run(seed, move |cx| async move {
        let net = VirtualNet::new();
        for (ip, port) in [(APP, 80), (APP, 8080), (OPEN, 80), (STRANGER, 80)] {
            net.peer(sock(ip, port), Peer::http(HttpPeer::new()));
        }
        let peers = net.start(&cx).expect("peers");
        let world = Arc::new(World::new(&net, pass.as_deref(), settings));
        let out = body(cx.clone(), Arc::clone(&world)).await;
        let gate = world.gate.clone();
        // Close pooled connections so the peers' connection tasks end.
        drop(world);
        peers.stop(&cx).await;
        (out, net, gate)
    });
    run.output
}

pub fn bound<T, F, Fut>(name: &str, body: F) -> (T, VirtualNet, Gate)
where
    F: FnOnce(Cx, Arc<World>) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    lab(name, 1, Some(default_pass()), GateSettings::default(), body)
}

/// Asserts the refused request reached nothing at all.
#[track_caller]
pub fn assert_nothing_reached(net: &VirtualNet) {
    net.assert_no_peer_reached();
}

// ---- allowed --------------------------------------------------------------

#[test]
fn a_listed_name_at_a_listed_address_reaches_the_peer() {
    let (out, net, gate) = bound("allowed", |cx, w| async move {
        send(
            &cx,
            &w,
            &get(&["app.example.test"]),
            &target("app.example.test", 80),
            ORIGINATED,
        )
        .await
    });
    assert_eq!(
        out,
        Outcome::Reached {
            addr: sock(APP, 80),
            destination: Some("app".to_owned()),
            reused: false,
        }
    );
    let peer = net.handle(sock(APP, 80));
    let requests = peer.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].host.as_deref(), Some("app.example.test"));
    assert_eq!(
        peer.bytes_received(),
        u64::try_from(get(&["app.example.test"]).raw.len()).expect("len")
    );
    assert_eq!(gate.status().state, GateState::Bound);
    assert_eq!(gate.status().refusals_total, 0);
}

#[test]
fn an_ipv4_mapped_answer_is_asked_and_dialled_as_ipv4() {
    let (out, _net, _gate) = bound("mapped", |cx, w| async move {
        send(
            &cx,
            &w,
            &get(&["mapped.example.test"]),
            &target("mapped.example.test", 80),
            ORIGINATED,
        )
        .await
    });
    assert_eq!(
        out,
        Outcome::Reached {
            addr: sock(OPEN, 80),
            destination: Some("open".to_owned()),
            reused: false,
        }
    );
}

// ---- refused, reaching nothing ----------------------------------------------

/// One refused request: its outcome, then the net must be untouched.
fn refused_case(name: &str, req: fn() -> Req, to: (&'static str, u16), want: &str) {
    let (out, net, gate) = bound(name, move |cx, w| async move {
        send(&cx, &w, &req(), &target(to.0, to.1), ORIGINATED).await
    });
    assert_eq!(out, refused(want), "{name}");
    assert_nothing_reached(&net);
    let status = gate.status();
    assert!(
        status.refusals.get(want).is_some_and(|n| *n >= 1),
        "{name}: {status:?}"
    );
    assert!(status.refusals_total >= 1);
}

#[test]
fn an_unlisted_address_is_refused() {
    refused_case(
        "unlisted address",
        || get(&["stranger.example.test"]),
        ("stranger.example.test", 80),
        "address-not-listed",
    );
}

#[test]
fn an_unlisted_name_on_a_named_destination_is_refused() {
    refused_case(
        "unlisted name",
        || get(&["other.example.test"]),
        ("other.example.test", 80),
        "name-not-listed",
    );
}

#[test]
fn an_ip_literal_on_a_named_destination_is_refused() {
    refused_case(
        "ip literal",
        || request("GET", "http://192.0.2.10/", &["192.0.2.10"]),
        (APP, 80),
        "name-required",
    );
}

#[test]
fn an_ip_literal_target_with_a_listed_host_still_asks_with_no_name() {
    refused_case(
        "ip literal with host",
        || get(&["app.example.test"]),
        (APP, 80),
        "name-required",
    );
}

#[test]
fn two_host_headers_naming_different_tenants_on_a_shared_address_reach_no_peer() {
    // Both names are listed on the shared address; the request still never
    // leaves (lead decision: conflicting Host headers are never forwarded).
    refused_case(
        "two hosts",
        || get(&["app.example.test", "api.example.test"]),
        ("app.example.test", 80),
        "host-headers-disagree",
    );
}

#[test]
fn an_unreadable_host_is_refused() {
    refused_case(
        "unreadable host",
        || get(&["app.example.test%2e"]),
        ("app.example.test", 80),
        "name-unreadable",
    );
}

#[test]
fn nat64_and_6to4_forms_are_refused() {
    refused_case(
        "nat64",
        || get(&["nat64.example.test"]),
        ("nat64.example.test", 80),
        "embedded-ipv4",
    );
    refused_case(
        "6to4",
        || get(&["6to4.example.test"]),
        ("6to4.example.test", 80),
        "embedded-ipv4",
    );
}

#[test]
fn the_wrong_port_is_refused() {
    refused_case(
        "wrong port",
        || get(&["app.example.test:8080"]),
        ("app.example.test", 8080),
        "port-not-listed",
    );
}

#[test]
fn a_refusal_names_address_rule_and_fix() {
    let (out, _net, _gate) = bound("refusal text", |cx, w| async move {
        let req = get(&["other.example.test"]);
        let extraction = extract_names(&req.request, &req.facts);
        let permit = w
            .gate
            .check_request(&extraction, ORIGINATED)
            .expect("permit");
        let err = w
            .connector
            .connect_for(&cx, &target("other.example.test", 80), &permit)
            .await
            .expect_err("refused");
        err.record
            .refused()
            .map(|(_, _, m)| m.to_owned())
            .collect::<Vec<_>>()
    });
    assert_eq!(out.len(), 1);
    let line = &out[0];
    assert!(
        line.starts_with("192.0.2.10:80 for other.example.test refused (name-not-listed): "),
        "{line}"
    );
    assert!(
        line.contains("not approved for the name other.example.test"),
        "{line}"
    );
    assert!(line.contains("; fix: "), "{line}");
}

// ---- rebinding and the window --------------------------------------------

#[test]
fn a_rebound_name_is_refused_on_the_next_connection() {
    let (out, net, _gate) = bound("rebinding", |cx, w| async move {
        let req = get(&["rebind.example.test"]);
        let to = target("rebind.example.test", 80);
        let first = send(&cx, &w, &req, &to, ORIGINATED).await;
        let second = send(&cx, &w, &req, &to, ORIGINATED).await;
        (first, second)
    });
    assert_eq!(
        out.0,
        Outcome::Reached {
            addr: sock(OPEN, 80),
            destination: Some("open".to_owned()),
            reused: false,
        }
    );
    assert_eq!(out.1, refused("address-not-listed"));
    net.assert_untouched(sock(STRANGER, 80));
}

#[test]
fn the_end_of_the_window_refuses_and_latches_a_stop() {
    let (out, net, gate) = bound("window", |cx, w| async move {
        let req = get(&["app.example.test"]);
        let to = target("app.example.test", 80);
        let before = send(&cx, &w, &req, &to, ORIGINATED).await;
        sleep(cx.now(), Duration::from_secs(3601)).await;
        let after = send(&cx, &w, &req, &to, ORIGINATED).await;
        let resume = w.gate.resume().map_err(|r| r.code().to_owned());
        (before, after, resume)
    });
    assert!(matches!(out.0, Outcome::Reached { .. }), "{:?}", out.0);
    assert_eq!(out.1, refused("expired"));
    assert_eq!(
        out.2,
        Err("expired".to_owned()),
        "a window stop is not resumable"
    );
    assert_eq!(
        net.dials_to(sock(APP, 80)).len(),
        1,
        "nothing dialled after the end"
    );
    let status = gate.status();
    assert_eq!(status.state, GateState::Stopped);
    let stop = status.stop.expect("stop");
    assert_eq!(stop.refusal.code(), "expired");
    assert!(!stop.resumable);
    assert_eq!(stop.at, "2030-01-01T01:00:01Z");
}

// ---- edits while running ---------------------------------------------------

#[test]
fn a_narrowing_edit_refuses_the_next_request_and_drops_the_pooled_connection() {
    let (out, net, gate) = bound("narrowed", |cx, w| async move {
        let req = get(&["app.example.test"]);
        let to = target("app.example.test", 80);
        let first = send(&cx, &w, &req, &to, ORIGINATED).await;
        let pooled = w.connector.pool().len();
        w.edit(&pass_text("lab-1", "Owner", &["api.example.test"]));
        let recheck = w.gate.recheck();
        let flushed = w.gate.flush_disallowed(w.connector.pool());
        let after = send(&cx, &w, &req, &to, ORIGINATED).await;
        // The name still listed keeps working.
        let api = send(
            &cx,
            &w,
            &get(&["api.example.test"]),
            &target("api.example.test", 80),
            ORIGINATED,
        )
        .await;
        (first, pooled, recheck, flushed, after, api)
    });
    let (first, pooled, recheck, flushed, after, api) = out;
    assert!(matches!(first, Outcome::Reached { .. }));
    assert_eq!(pooled, 1);
    let Recheck::Applied { diff, .. } = recheck else {
        panic!("not applied: {recheck:?}");
    };
    assert!(
        diff.widens.is_empty() && !diff.narrows.is_empty(),
        "{diff:?}"
    );
    assert_eq!(
        flushed, 1,
        "the pooled connection for the removed name is closed"
    );
    assert_eq!(after, refused("name-not-listed"));
    assert!(
        matches!(api, Outcome::Reached { reused: false, .. }),
        "{api:?}"
    );
    assert_eq!(net.dials_to(sock(APP, 80)).len(), 2);
    let status = gate.status();
    assert_eq!(status.state, GateState::Bound);
    let pass = status.pass.expect("pass");
    assert_ne!(pass.digest, pass.current_digest);
    assert!(status.newer_pass_waiting.is_none());
}

#[test]
fn a_widening_edit_is_ignored_until_restart_and_reported_as_waiting() {
    let (out, net, gate) = bound("widened", |cx, w| async move {
        w.edit(&pass_text(
            "lab-1",
            "Owner",
            &["app.example.test", "api.example.test", "new.example.test"],
        ));
        let recheck = w.gate.recheck();
        let again = w.gate.recheck();
        let new = send(
            &cx,
            &w,
            &get(&["new.example.test"]),
            &target("new.example.test", 80),
            ORIGINATED,
        )
        .await;
        (recheck, again, new)
    });
    assert!(
        matches!(&out.0, Recheck::Applied { diff, .. } if !diff.widens.is_empty()),
        "{:?}",
        out.0
    );
    assert_eq!(out.1, Recheck::Unchanged, "same digest: nothing to do");
    assert_eq!(out.2, refused("name-not-listed"));
    assert_nothing_reached(&net);
    let waiting = gate.status().newer_pass_waiting.expect("waiting");
    assert!(
        waiting.changes.iter().any(|c| c.contains("app")),
        "{waiting:?}"
    );
}

#[test]
fn a_changed_id_latches_a_stop() {
    let (out, net, gate) = bound("changed id", |cx, w| async move {
        w.edit(&pass_text("lab-2", "Owner", &["app.example.test"]));
        let recheck = w.gate.recheck();
        let after = send(
            &cx,
            &w,
            &get(&["app.example.test"]),
            &target("app.example.test", 80),
            ORIGINATED,
        )
        .await;
        // Restoring the file does not lift the stop by itself.
        w.edit(&default_pass());
        let restored = w.gate.recheck();
        let still = send(
            &cx,
            &w,
            &get(&["app.example.test"]),
            &target("app.example.test", 80),
            ORIGINATED,
        )
        .await;
        let resume = w.gate.resume();
        let resumed = send(
            &cx,
            &w,
            &get(&["app.example.test"]),
            &target("app.example.test", 80),
            ORIGINATED,
        )
        .await;
        (recheck, after, restored, still, resume, resumed)
    });
    let (recheck, after, restored, still, resume, resumed) = out;
    assert!(
        matches!(&recheck, Recheck::Stopped(s) if s.refusal.code() == "pass-replaced"),
        "{recheck:?}"
    );
    assert_eq!(after, refused("pass-replaced"));
    assert_eq!(restored, Recheck::Unchanged);
    assert_eq!(still, refused("pass-replaced"));
    assert_eq!(resume, Ok(()));
    assert!(matches!(resumed, Outcome::Reached { .. }), "{resumed:?}");
    assert_eq!(net.dials_to(sock(APP, 80)).len(), 1);
    assert_eq!(gate.status().state, GateState::Bound);
}

#[test]
fn a_deleted_pass_fails_closed() {
    let (out, net, gate) = bound("deleted", |cx, w| async move {
        fs::remove_file(&w.path).expect("delete");
        let recheck = w.gate.recheck();
        let after = send(
            &cx,
            &w,
            &get(&["app.example.test"]),
            &target("app.example.test", 80),
            ORIGINATED,
        )
        .await;
        let resume = w.gate.resume().map_err(|r| r.code().to_owned());
        (recheck, after, resume)
    });
    assert!(
        matches!(&out.0, Recheck::Stopped(s) if s.refusal.code() == "pass-unreadable"),
        "{:?}",
        out.0
    );
    assert_eq!(out.1, refused("pass-unreadable"));
    assert_eq!(out.2, Err("pass-unreadable".to_owned()));
    assert_nothing_reached(&net);
    assert_eq!(gate.status().state, GateState::Stopped);
}

#[test]
fn a_revoking_edit_is_seen_by_the_one_second_timer() {
    let (out, _net, gate) = bound("timer", |cx, w| async move {
        w.edit(&default_pass().replace("revoked = false", "revoked = true"));
        let start = cx.now();
        let mut seen = Vec::new();
        watch::run(&cx, &w.gate, RECHECK_PERIOD, |r| {
            seen.push(r.clone());
            ControlFlow::Break(())
        })
        .await;
        let waited = cx.now().as_nanos() - start.as_nanos();
        (seen, waited)
    });
    let (seen, waited) = out;
    assert_eq!(waited, 1_000_000_000, "one virtual second");
    assert!(
        matches!(&seen[..], [Recheck::Stopped(s)] if s.refusal.code() == "revoked"),
        "{seen:?}"
    );
    assert!(gate.status().stop.is_some_and(|s| s.resumable));
}

// ---- relay, unbound, names asked -------------------------------------------

#[test]
fn relayed_traffic_to_an_unlisted_address_goes_off_pass_unless_blocked() {
    let req = || get(&["stranger.example.test"]);
    let (out, net, gate) = bound("off-pass", move |cx, w| async move {
        send(
            &cx,
            &w,
            &req(),
            &target("stranger.example.test", 80),
            RELAYED,
        )
        .await
    });
    assert_eq!(
        out,
        Outcome::Reached {
            addr: sock(STRANGER, 80),
            destination: None,
            reused: false,
        }
    );
    assert_eq!(net.handle(sock(STRANGER, 80)).requests().len(), 1);
    assert_eq!(gate.status().off_pass, 1);

    let block = GateSettings {
        relay: RelayPolicy::Block,
        required: false,
    };
    let (out, net, _gate) = lab(
        "blocked",
        1,
        Some(default_pass()),
        block,
        move |cx, w| async move {
            send(
                &cx,
                &w,
                &req(),
                &target("stranger.example.test", 80),
                RELAYED,
            )
            .await
        },
    );
    assert_eq!(out, refused("address-not-listed"));
    assert_nothing_reached(&net);
}

#[test]
fn relayed_traffic_to_a_listed_address_is_held_to_its_names() {
    let (out, net, _gate) = bound("relayed names", |cx, w| async move {
        send(
            &cx,
            &w,
            &get(&["other.example.test"]),
            &target("other.example.test", 80),
            RELAYED,
        )
        .await
    });
    assert_eq!(out, refused("name-not-listed"));
    assert_nothing_reached(&net);
}

#[test]
fn unbound_admits_and_required_refuses() {
    let (out, _net, gate) = lab(
        "unbound",
        1,
        None,
        GateSettings::default(),
        |cx, w| async move {
            send(
                &cx,
                &w,
                &get(&["stranger.example.test"]),
                &target("stranger.example.test", 80),
                ORIGINATED,
            )
            .await
        },
    );
    assert!(
        matches!(
            out,
            Outcome::Reached {
                destination: None,
                ..
            }
        ),
        "{out:?}"
    );
    assert_eq!(gate.status().state, GateState::Unbound);

    let required = GateSettings {
        relay: RelayPolicy::Allow,
        required: true,
    };
    let (out, net, _gate) = lab("required", 1, None, required, |cx, w| async move {
        send(
            &cx,
            &w,
            &get(&["stranger.example.test"]),
            &target("stranger.example.test", 80),
            RELAYED,
        )
        .await
    });
    assert_eq!(out, refused("pass-required"));
    assert_nothing_reached(&net);
}

#[test]
fn a_tunnel_with_three_spellings_of_one_name_asks_once_and_two_names_ask_twice() {
    let (out, _net, gate) = bound("questions", |cx, w| async move {
        // An ignore-hosts tunnel: CONNECT authority, client server name and
        // Host spell one name three ways (ASCII case only: another spelling
        // is `name-not-canonical` on this named destination, bn-nto).
        let mut tunnel = request("CONNECT", "App.Example.Test:80", &["APP.example.test"]);
        tunnel.facts.connect_authority = Some(WireBytes::from("App.Example.Test:80"));
        tunnel.facts.client_tls = Some(tls("app.EXAMPLE.test"));
        let extraction = extract_names(&tunnel.request, &tunnel.facts);
        let permit = w.gate.check_request(&extraction, RELAYED).expect("permit");
        let before = w.gate.status().questions;
        let conn = w
            .connector
            .connect_for(&cx, &target("app.example.test", 80), &permit)
            .await
            .expect("tunnel admitted");
        let once = w.gate.status().questions - before;
        drop(conn);

        // Host and the upstream server name differ (extraction does not
        // compare those two): two questions, both must allow.
        let mut two = get(&["open.example.test"]);
        two.facts.server_tls = Some(ServerTls {
            facts: tls("other.example.test"),
            chain: Vec::new(),
            verification: Verification::Verified,
        });
        let extraction = extract_names(&two.request, &two.facts);
        let permit = w
            .gate
            .check_request(&extraction, ORIGINATED)
            .expect("permit");
        let before = w.gate.status().questions;
        let conn = w
            .connector
            .connect_for(&cx, &target("open.example.test", 80), &permit)
            .await
            .expect("open destination allows any name");
        let twice = w.gate.status().questions - before;
        drop(conn);
        (once, twice)
    });
    assert_eq!(out, (1, 2));
    assert_eq!(gate.status().refusals_total, 0);
}

/// bn-nto: a client server name written other than in canonical form (a
/// trailing dot: SNI is ASCII by protocol, so that is what a client can
/// still get wrong) is held to the same rule as `Host` on a named
/// destination, and changes nothing on a destination without names.
#[test]
fn a_noncanonical_server_name_is_refused_only_where_names_are_listed() {
    let (out, _net, _gate) = bound("sni-spelling", |cx, w| async move {
        let mut named = get(&["app.example.test"]);
        named.facts.client_tls = Some(tls("app.example.test."));
        let named = send(&cx, &w, &named, &target("app.example.test", 80), RELAYED).await;
        let mut upper = get(&["app.example.test"]);
        upper.facts.client_tls = Some(tls("APP.example.test"));
        let upper = send(&cx, &w, &upper, &target("app.example.test", 80), RELAYED).await;
        let mut open = get(&["open.example.test"]);
        open.facts.client_tls = Some(tls("open.example.test."));
        let open = send(&cx, &w, &open, &target("open.example.test", 80), RELAYED).await;
        (named, upper, open)
    });
    let (named, upper, open) = out;
    assert_eq!(named, refused("name-not-canonical"));
    assert!(
        matches!(&upper, Outcome::Reached { addr, .. } if *addr == sock(APP, 80)),
        "{upper:?}"
    );
    assert!(
        matches!(&open, Outcome::Reached { addr, .. } if *addr == sock(OPEN, 80)),
        "{open:?}"
    );
}

fn tls(sni: &str) -> TlsFacts {
    TlsFacts {
        version: "TLSv1_3".to_owned(),
        cipher: "TLS13_AES_128_GCM_SHA256".to_owned(),
        sni: Some(sni.to_owned()),
        alpn: None,
    }
}

#[test]
fn refusals_reach_the_engine_counters() {
    let (counted, _net, _gate) = bound("counters", |cx, w| async move {
        let _ = send(&cx, &w, &get(&["a", "b"]), &target("a", 80), ORIGINATED).await;
        let _ = send(
            &cx,
            &w,
            &get(&["stranger.example.test"]),
            &target("stranger.example.test", 80),
            ORIGINATED,
        )
        .await;
        w.counters.snapshot().gate_refusals
    });
    assert_eq!(counted, 2);
}

// ---- determinism ------------------------------------------------------------

#[test]
fn the_core_scenario_is_deterministic_under_seed_loop() {
    let summary = SeedLoop::new(0..8).check(|seed| {
        let run = Lab::new("gate core").workers(2).run(seed, |cx| async move {
            let net = VirtualNet::new();
            for (ip, port) in [(APP, 80), (STRANGER, 80)] {
                net.peer(sock(ip, port), Peer::http(HttpPeer::new()));
            }
            let peers = net.start(&cx).expect("peers");
            let w = World::new(&net, Some(&default_pass()), GateSettings::default());
            let allowed = send(
                &cx,
                &w,
                &get(&["app.example.test"]),
                &target("app.example.test", 80),
                ORIGINATED,
            )
            .await;
            let unlisted = send(
                &cx,
                &w,
                &get(&["stranger.example.test"]),
                &target("stranger.example.test", 80),
                ORIGINATED,
            )
            .await;
            let name = send(
                &cx,
                &w,
                &get(&["other.example.test"]),
                &target("other.example.test", 80),
                ORIGINATED,
            )
            .await;
            drop(w);
            peers.stop(&cx).await;
            let bytes = net.handle(sock(APP, 80)).bytes_received();
            let stranger = net.dials_to(sock(STRANGER, 80)).len();
            (allowed, unlisted, name, bytes, stranger)
        });
        let (allowed, unlisted, name, bytes, stranger) = &run.output;
        assert!(matches!(allowed, Outcome::Reached { .. }));
        assert_eq!(*unlisted, refused("address-not-listed"));
        assert_eq!(*name, refused("name-not-listed"));
        assert!(*bytes > 0);
        assert_eq!(*stranger, 0);
        run
    });
    assert_eq!(summary.distinct_traces, 1);
}

// ---- plain tests -------------------------------------------------------------

#[test]
fn the_decision_asks_the_start_pass_and_the_current_pass() {
    let wide = Pass::parse(&default_pass()).expect("pass");
    let narrow = Pass::parse(&pass_text("lab-1", "Owner", &["app.example.test"])).expect("pass");
    let now = datetime!(2030-01-01 00:30 UTC);
    let app = PassTarget {
        ip: APP.parse().expect("ip"),
        port: 80,
        protocol: hallpass::Protocol::Tcp,
    };
    let api: HostName = "api.example.test".parse().expect("name");
    let code = |d: Decision| match d {
        Decision::Refused(r) => Some(r.code),
        Decision::Allowed { .. } => None,
    };
    // Same pass twice (M1): as hallpass says.
    assert_eq!(code(decide(&wide, &wide, &app, Some(&api), now)), None);
    // Narrowed while running: refused.
    assert_eq!(
        code(decide(&wide, &narrow, &app, Some(&api), now)),
        Some(HallpassCode::NameNotListed)
    );
    // Widened while running: still refused by the start pass.
    assert_eq!(
        code(decide(&narrow, &wide, &app, Some(&api), now)),
        Some(HallpassCode::NameNotListed)
    );
    assert!(matches!(
        decide(&wide, &narrow, &app, Some(&"app.example.test".parse().expect("n")), now),
        Decision::Allowed { label } if label == "app"
    ));
}

#[test]
fn the_pipeline_request_gate_checks_names_and_keeps_the_scope_rule() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("p.pass.toml");
    write_pass(&path, &default_pass());
    let clock = ManualClock::new(datetime!(2030-01-01 00:10 UTC));
    let gate = Gate::bound(
        hallpass::load(&path).expect("load"),
        GateSettings::default(),
        clock.shared(),
    );
    let relayed = FlowProvenance::from_listener(ListenerRole::Main);
    let job = FlowProvenance::from_listener(ListenerRole::Unknown);
    let dest = |host: &str| Destination {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port: 80,
    };
    let verdict = |req: &Req, d: &Destination, p: &FlowProvenance| {
        gate.check(&GateQuery {
            request: &req.request,
            destination: d,
            provenance: p,
            facts: &req.facts,
        })
    };
    let code = |v: GateVerdict| match v {
        GateVerdict::Refuse(r) => r.code,
        GateVerdict::Allow { .. } => "allow".to_owned(),
    };
    let app = dest("app.example.test");
    assert_eq!(
        code(verdict(&get(&["app.example.test"]), &app, &relayed)),
        "allow"
    );
    assert_eq!(
        code(verdict(
            &get(&["app.example.test", "api.example.test"]),
            &app,
            &relayed
        )),
        "host-headers-disagree"
    );
    assert_eq!(
        code(verdict(&get(&["api.example.test"]), &app, &relayed)),
        "destination-disagrees"
    );
    // Originated traffic still needs scope, which is empty here (bn-1xl).
    assert_eq!(
        code(verdict(&get(&["app.example.test"]), &app, &job)),
        "out-of-scope"
    );
    // A window that ended refuses first.
    clock.set(datetime!(2030-01-01 02:00 UTC));
    assert_eq!(
        code(verdict(&get(&["app.example.test"]), &app, &job)),
        "expired"
    );
    assert_eq!(gate.status().state, GateState::Stopped);
}

#[test]
fn a_pass_that_cannot_be_loaded_at_start_permits_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("p.pass.toml");
    write_pass(&path, &default_pass());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("chmod");
    let location = teapot_engine::gate::load::PassLocation {
        path,
        source: teapot_engine::gate::load::PassSource::Flag,
    };
    let clock = ManualClock::new(datetime!(2030-01-01 00:10 UTC));
    let gate =
        teapot_engine::gate::load::open(Some(&location), GateSettings::default(), clock.shared());
    assert_eq!(gate.status().state, GateState::Invalid);
    let req = get(&["stranger.example.test"]);
    let refusal = gate
        .check_request(&extract_names(&req.request, &req.facts), RELAYED)
        .expect_err("permits nothing");
    assert_eq!(refusal.code(), "pass-unreadable");
    assert!(refusal.message.contains("chmod"), "{}", refusal.message);
    let addr = gate
        .check_address(sock(STRANGER, 80), None, None)
        .expect_err("permits nothing");
    assert_eq!(addr.address, Some(sock(STRANGER, 80)));
}
