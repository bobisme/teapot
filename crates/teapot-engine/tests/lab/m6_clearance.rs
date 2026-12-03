//! Clearance application at the real replay and listener boundaries.
//!
//! Storage's restart, malformed-row, GC and atomic-replacement cases live
//! beside the store implementation. These scenarios prove the engine seam:
//! a durable exact-host record is eligible only for HTTPS with matching
//! explicit egress; plaintext, mismatch and absence refuse before a dial.
//! The unbound relay listener remains byte-identical, while the bound job's
//! plaintext path refuses without putting clearance identity on the wire.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::runtime::yield_now;
use asupersync::time::sleep;
use teapot_api::registry::CommandError;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{Destination, Provenance, Scheme};
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_core::session::{EgressIdentity, Secret, SessionRef};
use teapot_engine::allocator::{Allocator, Draw};
use teapot_engine::clearance::{
    CapturedClearance as ClearanceCapture, Clearances, ConfiguredEgress, EgressProvider,
    FixedEgress, TransportGeneration,
};
use teapot_engine::clock::SystemClock;
use teapot_engine::replay::hold::Rendezvous;
use teapot_engine::sessions::{SessionRequest, Sessions};
use teapot_lab::clock::ManualClock;

use super::session_stage::{
    bound_https_clearance, bound_wss_clearance, every_host, get, header, relay_with_clearance, run,
};

const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const COOKIE: &str = "m6-clearance-cookie-marker";

struct PauseEgress {
    identity: EgressIdentity,
    pause_at: usize,
    calls: AtomicUsize,
    entered: SyncSender<()>,
    release: Mutex<Receiver<()>>,
}

impl EgressProvider for PauseEgress {
    fn for_host(&self, _host: &str) -> Option<EgressIdentity> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.pause_at {
            self.entered.send(()).expect("announce emission validation");
            self.release
                .lock()
                .expect("release lock")
                .recv()
                .expect("release emission validation");
        }
        Some(self.identity.clone())
    }
}

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn captured_with(cookie: &str) -> ClearanceCapture {
    ClearanceCapture {
        cookies: BTreeMap::from([("cf_clearance".to_owned(), Secret::new(cookie))]),
        user_agent: Secret::new("M6-Agent/1"),
        client_hints: BTreeMap::from([(
            "Sec-CH-UA".to_owned(),
            Secret::new("\"M6 Browser\";v=\"1\""),
        )]),
        earned_at: time::OffsetDateTime::from_unix_timestamp(10).expect("earned"),
        expires_at: None,
        alpn: teapot_engine::clearance::AlpnOffer::Http1,
    }
}

fn captured_until(cookie: &str, expires_at: time::OffsetDateTime) -> ClearanceCapture {
    ClearanceCapture {
        expires_at: Some(expires_at),
        ..captured_with(cookie)
    }
}

fn captured() -> ClearanceCapture {
    captured_with(COOKIE)
}

fn generation(marker: u8) -> TransportGeneration {
    TransportGeneration::parse(&format!("{marker:032x}")).expect("generation")
}

fn identity(backend: UpstreamBackend) -> EgressIdentity {
    EgressIdentity::direct(generation(1), backend)
}

fn https(host: &str) -> Destination {
    Destination {
        scheme: Scheme::Https,
        host: host.to_owned(),
        port: 443,
    }
}

fn get_https(host: &str) -> teapot_engine::replay::Send {
    let mut send = get(host);
    send.destination = https(host);
    send
}

#[test]
fn real_originated_capture_persists_clearance_provenance_on_both_request_forms() {
    let ran = run(
        60,
        every_host(),
        |clock| Sessions::new(clock.clone()),
        |cx, ctl| async move {
            let clearances = Clearances::memory(ctl.clock.clone());
            clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
                UpstreamBackend::Native,
            ))));
            clearances
                .record(&https(APP), captured())
                .expect("record clearance");
            ctl.sender
                .with_clearances(clearances)
                .send(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect("originated send")
        },
    );
    assert_eq!(ran.out.replayed.hops.len(), 1);
    let flow = ran.recorded.flows.first().expect("captured flow");
    assert_eq!(flow.provenance, Provenance::Clearance);
    for request in [Some(&flow.request), flow.request_sent.as_ref()] {
        let request = request.expect("both request forms are captured");
        assert_eq!(request.headers.get(b"user-agent"), Some(&b"M6-Agent/1"[..]));
        assert_eq!(
            request.headers.get(b"sec-ch-ua"),
            Some(&b"\"M6 Browser\";v=\"1\""[..])
        );
        assert_eq!(
            request.headers.get(b"cookie"),
            Some(format!("sid=parent; theirs=1; cf_clearance={COOKIE}").as_bytes())
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one durable record is exercised through matched and every changed dispatch state"
)]
fn durable_manager_dispatches_match_and_real_sends_refuse_changed_provenance() {
    let ran = run(
        61,
        every_host(),
        |clock| Sessions::new(clock.clone()),
        |cx, ctl| async move {
            let clearances = teapot_engine::clearance::start(
                &ctl.project,
                ctl.capture.clone(),
                ctl.clock.clone(),
            );
            clearances.bind_configured_egress(ConfiguredEgress::new(
                generation(1),
                None,
                Arc::clone(&ctl.backends),
            ));
            let recorded = clearances
                .record(&https(APP), captured())
                .expect("stored from the dispatch provider");
            let sender = ctl.sender.clone().with_clearances(clearances.clone());
            let matched = sender
                .send(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect("matching durable clearance reaches the real peer");
            let plaintext = sender
                .send(&cx, SessionRequest::new(get(APP), None))
                .await
                .expect_err("plaintext refusal");

            let conn = teapot_store::open::open_read(&ctl.project).expect("restart reader");
            let stored = teapot_store::clearances::load(&conn, APP)
                .expect("load")
                .expect("stored row");
            drop(conn);

            let prepared_rotation = sender
                .prepare(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect("prepare row A for HTTP/1");
            let rotated = clearances
                .record(&https(APP), captured_with("same-egress-row-b"))
                .expect("replace with row B under the same egress");
            let stale_same_egress = sender
                .send_prepared(&cx, prepared_rotation)
                .await
                .expect_err("row A bytes cannot be authorized by row B");
            let fresh_same_egress = sender
                .send(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect("fresh row B reaches the HTTP/1 peer");

            let mut h2 = get_https(APP);
            h2.http2 = true;
            let prepared_h2 = sender
                .prepare(&cx, SessionRequest::new(h2.clone(), None))
                .await
                .expect("prepare row B for HTTP/2");
            clearances.bind_configured_egress(ConfiguredEgress::new(
                generation(2),
                None,
                Arc::clone(&ctl.backends),
            ));
            let regenerated = clearances
                .record(&https(APP), captured_with("generation-row-c"))
                .expect("replace with row C under a new transport generation");
            let stale_h2 = sender
                .send_prepared(&cx, prepared_h2)
                .await
                .expect_err("row B bytes cannot use row C's HTTP/2 stream");
            let fresh_h2 = sender
                .send(&cx, SessionRequest::new(h2, None))
                .await
                .expect("fresh row C reaches the peer after the HTTP/2-prepared refusal");

            let checked_race = sender
                .check_held(SessionRequest::new(get_https(APP), None))
                .expect("prepare row C through the held/race path");
            let units = Allocator::off()
                .reserve(&cx, Draw::one())
                .await
                .expect("race unit");
            let rendezvous = Rendezvous::new(1, ctl.clock.clone());
            let prepared_race = checked_race.into_prepared(units, rendezvous.slot());
            let race_rotated = clearances
                .record(&https(APP), captured_with("race-row-d"))
                .expect("replace row before held dispatch");
            let stale_race = sender
                .send_prepared(&cx, prepared_race)
                .await
                .expect_err("held row C bytes cannot be authorized by row D");
            let fresh_race_replacement = sender
                .send(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect("fresh row D reaches the peer");

            let prepared_backend = sender
                .prepare(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect("prepare under matching backend");
            ctl.backends.set_override(
                canonicalize_server_name(APP.as_bytes()).expect("host"),
                Some(UpstreamBackend::Impersonate),
            );
            let backend_mismatch = sender
                .send_prepared(&cx, prepared_backend)
                .await
                .expect_err("prepared send revalidates changed backend");
            ctl.backends.set_override(
                canonicalize_server_name(APP.as_bytes()).expect("host"),
                None,
            );

            let prepared_generation = sender
                .prepare(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect("prepare under matching generation");
            clearances.bind_configured_egress(ConfiguredEgress::new(
                generation(3),
                None,
                Arc::clone(&ctl.backends),
            ));
            let network_generation = sender
                .send_prepared(&cx, prepared_generation)
                .await
                .expect_err("prepared send revalidates network generation");

            let restarted = teapot_engine::clearance::start(
                &ctl.project,
                ctl.capture.clone(),
                ctl.clock.clone(),
            );
            restarted.bind_configured_egress(ConfiguredEgress::new(
                generation(4),
                None,
                Arc::clone(&ctl.backends),
            ));
            let restarted_sender = ctl.sender.clone().with_clearances(restarted);
            let restart = restarted_sender
                .send(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect_err("restart generation refuses durable record");

            clearances.unbind_egress_provider();
            let absent = sender
                .send(
                    &cx,
                    SessionRequest::new(
                        get_https(APP),
                        Some(SessionRef::parse("anon").expect("anon")),
                    ),
                )
                .await
                .expect_err("absence refusal");
            (
                recorded,
                matched,
                plaintext,
                stored,
                rotated,
                regenerated,
                race_rotated,
                stale_same_egress,
                stale_h2,
                stale_race,
                fresh_same_egress,
                fresh_h2,
                fresh_race_replacement,
                backend_mismatch,
                network_generation,
                restart,
                absent,
            )
        },
    );
    let (
        recorded,
        matched,
        plaintext,
        stored,
        rotated,
        regenerated,
        race_rotated,
        stale_same_egress,
        stale_h2,
        stale_race,
        fresh_same_egress,
        fresh_h2,
        fresh_race_replacement,
        backend_mismatch,
        network_generation,
        restart,
        absent,
    ) = ran.out;
    assert_eq!(
        recorded.egress(),
        &EgressIdentity::direct(generation(1), UpstreamBackend::Native)
            .with_alpn(teapot_engine::clearance::AlpnOffer::Http1)
    );
    assert_eq!(&stored.egress, recorded.egress());
    assert_ne!(stored.record_id, rotated.record_id());
    assert_ne!(rotated.record_id(), regenerated.record_id());
    assert_ne!(regenerated.record_id(), race_rotated.record_id());
    assert_eq!(matched.replayed.hops.len(), 1);
    assert_eq!(fresh_same_egress.replayed.hops.len(), 1);
    assert_eq!(fresh_h2.replayed.hops.len(), 1);
    assert_eq!(fresh_race_replacement.replayed.hops.len(), 1);
    let peer = ran.net.handle(sock(APP_IP, 443));
    let requests = peer.requests();
    assert_eq!(
        requests.len(),
        4,
        "every changed backend/instance/generation path refuses before peer accept or write"
    );
    assert_eq!(peer.attempts(), 4, "only fresh exact records dial");
    assert_eq!(peer.accepted(), 4, "only fresh exact records are accepted");
    assert_eq!(
        header(&requests[0], "cookie"),
        vec![format!("sid=parent; theirs=1; cf_clearance={COOKIE}")]
    );
    assert_eq!(header(&requests[0], "user-agent"), vec!["M6-Agent/1"]);
    assert_eq!(
        header(&requests[0], "sec-ch-ua"),
        vec!["\"M6 Browser\";v=\"1\""]
    );
    assert_eq!(
        requests
            .iter()
            .flat_map(|request| header(request, "cookie"))
            .collect::<Vec<_>>(),
        [
            format!("sid=parent; theirs=1; cf_clearance={COOKIE}"),
            "sid=parent; theirs=1; cf_clearance=same-egress-row-b".to_owned(),
            "sid=parent; theirs=1; cf_clearance=generation-row-c".to_owned(),
            "sid=parent; theirs=1; cf_clearance=race-row-d".to_owned(),
        ]
    );
    assert!(
        ran.net.handle(sock(APP_IP, 80)).requests().is_empty(),
        "every refused path stops before dial"
    );

    let plaintext = CommandError::from(&plaintext);
    assert_eq!(plaintext.reason(), "clearance-insecure-transport");
    for stale in [&stale_same_egress, &stale_h2, &stale_race] {
        assert_eq!(
            CommandError::from(stale).reason(),
            "clearance-no-longer-active"
        );
    }
    let backend_mismatch = CommandError::from(&backend_mismatch);
    assert_eq!(backend_mismatch.reason(), "clearance-egress-mismatch");
    let network_generation = CommandError::from(&network_generation);
    assert_eq!(network_generation.reason(), "clearance-egress-mismatch");
    let restart = CommandError::from(&restart);
    assert_eq!(restart.reason(), "clearance-egress-mismatch");
    let absent = CommandError::from(&absent);
    assert_eq!(absent.reason(), "clearance-egress-unavailable");
    let shown = format!(
        "{plaintext:?} {plaintext} {backend_mismatch:?} {backend_mismatch} \
         {network_generation:?} {network_generation} {restart:?} {restart} {absent:?} {absent} \
         {stale_same_egress:?} {stale_same_egress} {stale_h2:?} {stale_h2} \
         {stale_race:?} {stale_race}"
    );
    assert!(!shown.contains(COOKIE), "{shown}");
    assert!(!shown.contains("egress-v"), "{shown}");
}

#[test]
fn durable_h1_emission_lease_orders_concurrent_same_egress_rotation() {
    let ran = run(
        68,
        every_host(),
        |clock| Sessions::new(clock.clone()),
        |cx, ctl| async move {
            let clearances = teapot_engine::clearance::start(
                &ctl.project,
                ctl.capture.clone(),
                ctl.clock.clone(),
            );
            let (entered_tx, entered_rx) = sync_channel(0);
            let (release_tx, release_rx) = sync_channel(0);
            clearances.bind_egress_provider(Arc::new(PauseEgress {
                identity: identity(UpstreamBackend::Native),
                pause_at: 4,
                calls: AtomicUsize::new(0),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            }));
            let row_a = clearances
                .record(&https(APP), captured_with("wire-row-a"))
                .expect("durable A");
            let sender = ctl.sender.clone().with_clearances(clearances.clone());
            let prepared_a = sender
                .prepare(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect("prepare A");

            let rotate = clearances.clone();
            let observer = clearances.clone();
            let coordinator = std::thread::spawn(move || {
                entered_rx.recv().expect("wire owner reached provider");
                let writer = std::thread::spawn(move || {
                    rotate
                        .record(&https(APP), captured_with("wire-row-b"))
                        .expect("durable B")
                });
                while !observer.emission_writer_waiting_for_test() {
                    std::thread::yield_now();
                }
                assert!(
                    !writer.is_finished(),
                    "B cannot commit inside A's emission boundary"
                );
                release_tx.send(()).expect("release A validation");
                writer.join().expect("B writer")
            });

            let sent_a = sender
                .send_prepared(&cx, prepared_a)
                .await
                .expect("A fully emits before B commits");
            let row_b = coordinator.join().expect("rotation coordinator");
            let sent_b = sender
                .send(&cx, SessionRequest::new(get_https(APP), None))
                .await
                .expect("fresh B succeeds");
            (row_a, row_b, sent_a, sent_b)
        },
    );
    let (row_a, row_b, sent_a, sent_b) = ran.out;
    assert_ne!(row_a.record_id(), row_b.record_id());
    assert_eq!(sent_a.replayed.hops.len(), 1);
    assert_eq!(sent_b.replayed.hops.len(), 1);
    let peer = ran.net.handle(sock(APP_IP, 443));
    assert_eq!(peer.accepted(), 2);
    assert_eq!(
        peer.requests()
            .iter()
            .flat_map(|request| header(request, "cookie"))
            .collect::<Vec<_>>(),
        [
            "sid=parent; theirs=1; cf_clearance=wire-row-a".to_owned(),
            "sid=parent; theirs=1; cf_clearance=wire-row-b".to_owned(),
        ]
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "the expired and non-expired held groups share one durable manager and real peer"
)]
fn held_group_rechecks_expiry_atomically_at_release_and_cleans_up_every_lease() {
    let ran = run(
        69,
        every_host(),
        |clock| Sessions::new(clock.clone()),
        |cx, ctl| async move {
            let clearances = teapot_engine::clearance::start(
                &ctl.project,
                ctl.capture.clone(),
                ctl.clock.clone(),
            );
            clearances.bind_configured_egress(ConfiguredEgress::new(
                generation(1),
                None,
                Arc::clone(&ctl.backends),
            ));
            let expires_a = ctl.clock.now_utc() + time::Duration::seconds(10);
            clearances
                .record(&https(APP), captured_until("held-expired-a", expires_a))
                .expect("durable expiring A");
            let sender = ctl.sender.clone().with_clearances(clearances.clone());

            let rendezvous_a = Rendezvous::new(2, ctl.clock.clone());
            let release_a = rendezvous_a.hold_release_for_test();
            let checked_a1 = sender
                .check_held(SessionRequest::new(get_https(APP), None))
                .expect("check first A");
            let checked_a2 = sender
                .check_held(SessionRequest::new(get_https(APP), None))
                .expect("check second A");
            let units_a1 = Allocator::off()
                .reserve(&cx, Draw::one())
                .await
                .expect("first A unit");
            let units_a2 = Allocator::off()
                .reserve(&cx, Draw::one())
                .await
                .expect("second A unit");
            let prepared_a1 = checked_a1.into_prepared(units_a1, rendezvous_a.slot());
            let prepared_a2 = checked_a2.into_prepared(units_a2, rendezvous_a.slot());
            let sender_a1 = sender.clone();
            let sender_a2 = sender.clone();
            let mut first_a = cx
                .spawn(move |tcx| async move { sender_a1.send_prepared(&tcx, prepared_a1).await })
                .expect("spawn first A");
            let mut second_a = cx
                .spawn(move |tcx| async move { sender_a2.send_prepared(&tcx, prepared_a2).await })
                .expect("spawn second A");
            while rendezvous_a.staged_for_test() != 2 {
                yield_now().await;
            }
            assert!(
                ctl.clock.now_utc() < expires_a,
                "A validates and stages before its deadline"
            );
            sleep(cx.now(), Duration::from_secs(11)).await;
            drop(release_a);
            let expired_a1 = first_a
                .join(&cx)
                .await
                .expect("first A task")
                .expect_err("first A withheld");
            let expired_a2 = second_a
                .join(&cx)
                .await
                .expect("second A task")
                .expect_err("second A withheld");

            let expires_b = ctl.clock.now_utc() + time::Duration::seconds(60);
            let row_b = clearances
                .record(&https(APP), captured_until("held-fresh-b", expires_b))
                .expect("all A leases were released before durable B");
            let rendezvous_b = Rendezvous::new(2, ctl.clock.clone());
            let release_b = rendezvous_b.hold_release_for_test();
            let checked_b1 = sender
                .check_held(SessionRequest::new(get_https(APP), None))
                .expect("check first B");
            let checked_b2 = sender
                .check_held(SessionRequest::new(get_https(APP), None))
                .expect("check second B");
            let units_b1 = Allocator::off()
                .reserve(&cx, Draw::one())
                .await
                .expect("first B unit");
            let units_b2 = Allocator::off()
                .reserve(&cx, Draw::one())
                .await
                .expect("second B unit");
            let prepared_b1 = checked_b1.into_prepared(units_b1, rendezvous_b.slot());
            let prepared_b2 = checked_b2.into_prepared(units_b2, rendezvous_b.slot());
            let sender_b1 = sender.clone();
            let sender_b2 = sender.clone();
            let mut first_b = cx
                .spawn(move |tcx| async move { sender_b1.send_prepared(&tcx, prepared_b1).await })
                .expect("spawn first B");
            let mut second_b = cx
                .spawn(move |tcx| async move { sender_b2.send_prepared(&tcx, prepared_b2).await })
                .expect("spawn second B");
            while rendezvous_b.staged_for_test() != 2 {
                yield_now().await;
            }
            drop(release_b);
            let sent_b1 = first_b
                .join(&cx)
                .await
                .expect("first B task")
                .expect("first B sent");
            let sent_b2 = second_b
                .join(&cx)
                .await
                .expect("second B task")
                .expect("second B sent");
            (
                expired_a1,
                expired_a2,
                row_b,
                sent_b1,
                sent_b2,
                rendezvous_b,
            )
        },
    );
    let (expired_a1, expired_a2, row_b, sent_b1, sent_b2, rendezvous_b) = ran.out;
    for expired in [&expired_a1, &expired_a2] {
        let command = CommandError::from(expired);
        assert_eq!(command.reason(), "race-aborted", "{expired}");
        assert!(
            matches!(
                expired,
                teapot_engine::sessions::SessionSendError::Send(
                    teapot_engine::replay::SendError::RaceAborted { written, .. }
                ) if *written > 0
            ),
            "the staged prefix is accounted without claiming a completed request: {expired:?}"
        );
        assert!(
            expired
                .to_string()
                .contains("clearance expired before the race release"),
            "{expired}"
        );
    }
    assert_eq!(row_b.host(), APP);
    assert_eq!(sent_b1.replayed.hops.len(), 1);
    assert_eq!(sent_b2.replayed.hops.len(), 1);
    assert_eq!(
        rendezvous_b.phase(),
        teapot_engine::replay::hold::Phase::Released
    );
    let peer = ran.net.handle(sock(APP_IP, 443));
    assert_eq!(
        peer.accepted(),
        4,
        "two expired A and two fresh B connections"
    );
    assert!(
        peer.bytes_received() > 0,
        "the real peer received staged prefixes"
    );
    assert_eq!(
        peer.requests().len(),
        2,
        "expired A tails never complete a peer request; both fresh B requests do"
    );
    assert_eq!(
        peer.requests()
            .iter()
            .flat_map(|request| header(request, "cookie"))
            .collect::<Vec<_>>(),
        [
            "sid=parent; theirs=1; cf_clearance=held-fresh-b".to_owned(),
            "sid=parent; theirs=1; cf_clearance=held-fresh-b".to_owned(),
        ]
    );
}

#[test]
fn clearance_never_reaches_unbound_relay_or_plaintext_bound_job() {
    let clearances = Clearances::memory(SystemClock::shared());
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
        UpstreamBackend::Native,
    ))));
    clearances.record(&https(APP), captured()).expect("record");
    let (seen, statuses) = relay_with_clearance(62, clearances);
    assert_eq!(statuses, vec![200, 403]);
    assert_eq!(
        seen.len(),
        1,
        "the bound plaintext job never dials upstream"
    );

    // Main listener: byte-for-byte client identity, despite stored state.
    assert_eq!(header(&seen[0], "cookie"), vec!["mine=1"]);
    assert_eq!(header(&seen[0], "user-agent"), Vec::<String>::new());
    assert_eq!(header(&seen[0], "sec-ch-ua"), Vec::<String>::new());

    // The bound job listener is plaintext in this lab, so clearance
    // application refuses before its session or clearance identity reaches
    // the upstream peer.
}

#[test]
fn bound_listener_applies_only_after_final_route_and_map_remote_writes_zero_peer_bytes() {
    let clearances = Clearances::memory(SystemClock::shared());
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
        UpstreamBackend::Native,
    ))));
    clearances.record(&https(APP), captured()).expect("record");

    let positive = bound_https_clearance(63, clearances.clone(), false);
    assert_eq!(positive.status, 200);
    assert_eq!(
        positive.app.len(),
        1,
        "matched finalized route reaches the peer"
    );
    assert_eq!(positive.app_accepted, 1);
    assert!(positive.app_bytes > 0);
    assert_eq!(positive.other.as_slice(), &[]);
    assert_eq!(
        header(&positive.app[0], "cookie"),
        vec![format!("sid=jar1; cf_clearance={COOKIE}")]
    );
    assert_eq!(header(&positive.app[0], "user-agent"), vec!["M6-Agent/1"]);

    let negative = bound_https_clearance(64, clearances, true);
    assert_eq!(
        negative.status, 403,
        "retargeted eligible request fails closed"
    );
    assert_eq!(negative.app.as_slice(), &[]);
    assert_eq!(negative.app_accepted, 0, "original peer accepted nothing");
    assert_eq!(negative.app_bytes, 0, "original peer received zero bytes");
    assert_eq!(negative.other.as_slice(), &[]);
    assert_eq!(negative.other_accepted, 0, "retarget peer accepted nothing");
    assert_eq!(negative.other_bytes, 0, "retarget peer received zero bytes");
}

#[test]
fn bound_h1_and_wss_use_only_the_current_same_egress_record_and_drop_expired_identity() {
    let start = time::OffsetDateTime::from_unix_timestamp(1_900_000_000).expect("time");
    let clock = ManualClock::new(start);
    let clearances = Clearances::memory(clock.shared());
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity(
        UpstreamBackend::Native,
    ))));

    let mut row_a = captured_with("bound-row-a");
    row_a.earned_at = start;
    row_a.expires_at = Some(start + Duration::from_secs(60));
    let a = clearances.record(&https(APP), row_a).expect("record A");
    let h1 = bound_https_clearance(65, clearances.clone(), false);
    assert_eq!(h1.status, 200);
    assert_eq!(h1.app.len(), 1);
    assert_eq!(
        header(&h1.app[0], "cookie"),
        vec!["sid=jar1; cf_clearance=bound-row-a"]
    );

    let mut row_b = captured_with("bound-row-b");
    row_b.earned_at = start;
    row_b.expires_at = Some(start + Duration::from_secs(60));
    let b = clearances
        .record(&https(APP), row_b)
        .expect("same-egress rotate to B");
    assert_ne!(a.record_id(), b.record_id());
    let wss = bound_wss_clearance(66, clearances.clone());
    assert_eq!(wss.status, 200);
    assert_eq!(wss.app.len(), 1);
    assert_eq!(
        header(&wss.app[0], "cookie"),
        vec!["sid=jar1; cf_clearance=bound-row-b"]
    );
    assert_eq!(header(&wss.app[0], "upgrade"), vec!["websocket"]);

    clock.advance(Duration::from_secs(61));
    let expired = bound_https_clearance(67, clearances, false);
    assert_eq!(expired.status, 200);
    assert_eq!(expired.app.len(), 1);
    assert_eq!(
        header(&expired.app[0], "cookie"),
        vec!["sid=jar1"],
        "expired B credentials are not serialized"
    );
    assert_eq!(header(&expired.app[0], "user-agent"), Vec::<String>::new());
}
