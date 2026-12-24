//! bn-2qgic: the containment suite of the impersonate backend for what it
//! gained in M7: request bodies, HTTP/2 and requests that wait for a turn.
//! It extends `m6_clearance_containment` (bodyless GETs over HTTP/1) and uses
//! its required pass, counting resolver and loopback peers.
//!
//! - A POST with a body, over HTTP/1 and bound for HTTP/2, reaches no peer
//!   when its host is out of scope (and is not looked up), its address is not
//!   in the pass, or its name is not the destination's.
//! - A request that waits for its host's one turn is not sent once the pass
//!   is revoked, narrowed or over.
//!
//! Elsewhere: a host that leaves the scope while a request waits
//! (`m7_impersonate_scope_change`), a stop while queued (`m7_impersonate_concurrency`), events that
//! end several requests at once (`m7_impersonate_cut_together`,
//! `m7_impersonate_shutdown`, `m7_impersonate_listener_close`).

#![cfg(feature = "impersonate")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use teapot_core::flow::{Origin, Scheme, WireBytes};
use teapot_engine::gate::watch::Recheck;
use teapot_engine::replay::{Message, Send as Replay, SendError};
use teapot_lab::clock::{DEFAULT_BASE, LabClock, ManualClock};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_test_support::pair;

use super::m6_clearance_containment::{
    HOST, OTHER_NAME, PASS_FILE, assert_expired, assert_untouched, gate_at, pass_text,
    replay_client_with, request,
};
use super::m6_impersonate::on_runtime;
use super::m7_impersonate_concurrency::{HANG_GUARD, LONG_TIME, h1_lab, h2_lab, lock, wait_for};
use super::m7_impersonate_cut_together::{on_workers, one_turn, seen_once_the_turn_is_free};

const BODY: &[u8] = br#"{"order":"m7-contained-body"}"#;

/// A replayed POST of [`BODY`] over `scheme`.
fn post(address: SocketAddr, scheme: Scheme) -> Replay {
    let mut send = request(address, Origin::Replay);
    send.destination.scheme = scheme;
    if let Message::Request { request, body } = &mut send.message {
        request.line.as_mut().expect("request line").method = WireBytes::from("POST");
        *body = Some(BODY.to_vec());
    }
    send
}

/// Sends one POST that must be refused; returns how often its host was
/// looked up.
fn refused(
    address: SocketAddr,
    scheme: Scheme,
    name: &str,
    in_scope: bool,
    answer: IpAddr,
) -> usize {
    let clock = LabClock::default().shared();
    let (_pass, gate) = gate_at(clock.clone(), address, name, in_scope);
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([answer])]));
    let (backend, _) = one_turn();
    let replay = replay_client_with(clock, &gate, &resolver, backend, LONG_TIME);
    let send = post(address, scheme);
    let error = on_runtime(async move |cx| replay.send(&cx, &send).await)
        .expect_err("the gate refuses the body-bearing request");
    assert!(
        matches!(error, SendError::Gate(_) | SendError::AddressRefused { .. }),
        "{error:?}"
    );
    resolver.queries_for(HOST).len()
}

#[test]
fn a_post_off_scope_off_pass_or_under_another_name_reaches_no_peer() {
    for scheme in [Scheme::Http, Scheme::Https] {
        let (unlisted, listed) = pair::tcp_beside(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let address = listed.local_addr().expect("listed address");
        let other = unlisted.local_addr().expect("unlisted address").ip();
        let own = address.ip();
        assert_eq!(refused(address, scheme, HOST, false, own), 0, "no DNS");
        assert_eq!(refused(address, scheme, HOST, true, other), 1);
        assert_eq!(refused(address, scheme, OTHER_NAME, true, own), 1);
        assert_untouched(&listed, "listed peer");
        assert_untouched(&unlisted, "unlisted peer");
    }
}

/// What ends a waiting request's permission.
#[derive(Clone, Copy, Debug)]
enum Ends {
    /// The pass file says revoked.
    Revoked,
    /// The pass's window is over.
    Expired,
    /// An edit gives the destination to another name.
    Narrowed,
}

/// One GET holds its host's one turn and a POST waits for it when `ends`
/// comes. The host must see the GET only.
fn a_waiting_post_is_not_sent(ends: Ends, scheme: Scheme) {
    let (address, lab) = match scheme {
        Scheme::Http => h1_lab(usize::MAX),
        _ => h2_lab(usize::MAX),
    };
    let clock = ManualClock::new(DEFAULT_BASE);
    let (pass, gate) = gate_at(clock.shared(), address, HOST, true);
    let resolver = Arc::new(ScriptedResolver::new().script(HOST, [Step::answer([address.ip()])]));
    let (backend, unsent_cut) = one_turn();
    let replay = Arc::new(replay_client_with(
        clock.shared(),
        &gate,
        &resolver,
        Arc::clone(&backend),
        LONG_TIME,
    ));
    let mut holder = request(address, Origin::Replay);
    holder.destination.scheme = scheme;
    let send = |request: Replay| {
        let replay = Arc::clone(&replay);
        thread::spawn(move || on_runtime(async move |cx| replay.send(&cx, &request).await))
    };
    let first = send(holder);
    wait_for(&lab, "the holder", |counts| counts.seen == 1);
    let second = send(post(address, scheme));
    assert!(backend.wait_until_waiting_for_turn(1, HANG_GUARD));

    let path = pass.path().join(PASS_FILE);
    match ends {
        Ends::Revoked => {
            let text = pass_text(address, HOST).replace("revoked = false", "revoked = true");
            std::fs::write(path, text).expect("revoke");
        }
        Ends::Narrowed => {
            std::fs::write(path, pass_text(address, OTHER_NAME)).expect("narrow");
        }
        Ends::Expired => {
            clock.advance(Duration::from_hours(2));
            assert_expired(&gate);
        }
    }
    if !matches!(ends, Ends::Expired) {
        assert!(!matches!(gate.recheck(), Recheck::Unchanged), "{ends:?}");
    }
    let seen =
        on_workers(async |cx| seen_once_the_turn_is_free(&cx, &backend, &lab, &unsent_cut).await);
    let _ = first.join().expect("holder");
    match second.join().expect("waiter") {
        Err(SendError::Gate(_)) => {}
        Ok(ended) => {
            let hop = ended.hops.first().expect("one hop");
            assert!(hop.sent_bytes_known && hop.sent_bytes == 0, "{hop:?}");
        }
        Err(other) => panic!("{ends:?}: {other:?}"),
    }
    assert_eq!(
        seen, 1,
        "{ends:?} over {scheme:?}: the waiting POST was sent"
    );
    assert_eq!(
        resolver.queries_for(HOST).len(),
        2,
        "one checked look-up each"
    );
    assert_eq!(lock(&lab).connections, 1, "{ends:?} over {scheme:?}");
}

#[test]
fn a_revoked_pass_never_sends_a_waiting_post() {
    a_waiting_post_is_not_sent(Ends::Revoked, Scheme::Http);
    a_waiting_post_is_not_sent(Ends::Revoked, Scheme::Https);
}

#[test]
fn an_expired_pass_never_sends_a_waiting_post() {
    a_waiting_post_is_not_sent(Ends::Expired, Scheme::Http);
    a_waiting_post_is_not_sent(Ends::Expired, Scheme::Https);
}

#[test]
fn a_narrowed_pass_never_sends_a_waiting_post() {
    a_waiting_post_is_not_sent(Ends::Narrowed, Scheme::Http);
    a_waiting_post_is_not_sent(Ends::Narrowed, Scheme::Https);
}
