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
use std::sync::Arc;

use teapot_api::registry::CommandError;
use teapot_core::flow::{Destination, Headers, Provenance, Request, Response, Scheme};
use teapot_core::session::{Clearance, Secret, SessionRef};
use teapot_engine::clearance::{Clearances, FixedEgress};
use teapot_engine::clock::SystemClock;
use teapot_engine::replay::{HookRefusal, HopEdits, HopSession, SessionHook};
use teapot_engine::sessions::{SessionRequest, Sessions};

use super::session_stage::{every_host, get, header, relay_with_clearance, run};

const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const EGRESS: &str = "203.0.113.10";
const OTHER_EGRESS: &str = "203.0.113.11";
const COOKIE: &str = "m6-clearance-cookie-marker";

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn record(egress: &str) -> Clearance {
    Clearance {
        host: APP.to_owned(),
        cookies: BTreeMap::from([("cf_clearance".to_owned(), Secret::new(COOKIE))]),
        user_agent: Secret::new("M6-Agent/1"),
        client_hints: BTreeMap::from([(
            "Sec-CH-UA".to_owned(),
            Secret::new("\"M6 Browser\";v=\"1\""),
        )]),
        earned_at: time::OffsetDateTime::from_unix_timestamp(10).expect("earned"),
        expires_at: None,
        egress: egress.parse().expect("egress"),
    }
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

struct CapturedClearance;

impl CapturedClearance {
    fn apply(request: &mut Request) {
        request
            .headers
            .set(b"cookie", format!("cf_clearance={COOKIE}"));
        request.headers.set(b"user-agent", b"M6-Agent/1".to_vec());
        request
            .headers
            .set(b"sec-ch-ua", b"\"M6 Browser\";v=\"1\"".to_vec());
    }
}

impl HopSession for CapturedClearance {
    fn apply(&self, request: &mut Request, _: &Destination) -> Result<(), HookRefusal> {
        Self::apply(request);
        Ok(())
    }

    fn apply_hop(
        &self,
        request: &mut Request,
        _: &mut Option<Vec<u8>>,
        _: &Destination,
    ) -> Result<HopEdits, HookRefusal> {
        Self::apply(request);
        Ok(HopEdits {
            tags: Vec::new(),
            clearance: true,
        })
    }

    fn learn(&self, _: &Request, _: &Response, _: &Destination) {}

    fn name(&self) -> Option<&str> {
        None
    }
}

#[test]
fn real_originated_capture_persists_clearance_provenance_on_both_request_forms() {
    let ran = run(
        60,
        every_host(),
        |clock| Sessions::new(clock.clone()),
        |cx, ctl| async move {
            let mut send = get(APP);
            send.session = Some(SessionHook(Arc::new(CapturedClearance)));
            ctl.client.send(&cx, &send).await.expect("originated send")
        },
    );
    assert_eq!(ran.out.hops.len(), 1);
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
            Some(format!("cf_clearance={COOKIE}").as_bytes())
        );
    }
}

#[test]
fn durable_clearance_requires_https_and_egress_refuses_before_dial() {
    let ran = run(
        61,
        every_host(),
        |clock| Sessions::new(clock.clone()),
        |_cx, ctl| async move {
            let clearances = teapot_engine::clearance::start(
                &ctl.project,
                ctl.capture.clone(),
                ctl.clock.clone(),
            );
            clearances.replace(record(EGRESS)).expect("stored");
            clearances.bind_egress_provider(Arc::new(FixedEgress::new(
                EGRESS.parse().expect("matching egress"),
            )));
            let sender = ctl.sender.clone().with_clearances(clearances.clone());

            let mut https_headers = Headers::new();
            https_headers.push("Cookie", "sid=parent; theirs=1");
            let applied = clearances
                .apply(&https(APP), &mut https_headers)
                .expect("HTTPS is eligible")
                .expect("record applies");

            let plaintext = sender
                .check_held(SessionRequest::new(get(APP), None))
                .expect_err("plaintext refusal");

            let conn = teapot_store::open::open_read(&ctl.project).expect("restart reader");
            let stored = teapot_store::clearances::load(&conn, APP)
                .expect("load")
                .is_some();
            drop(conn);

            clearances.bind_egress_provider(Arc::new(FixedEgress::new(
                OTHER_EGRESS.parse().expect("other egress"),
            )));
            let mismatch = sender
                .check_held(SessionRequest::new(get_https(APP), None))
                .expect_err("mismatch refusal");
            clearances.unbind_egress_provider();
            let absent = sender
                .check_held(SessionRequest::new(
                    get_https(APP),
                    Some(SessionRef::parse("anon").expect("anon")),
                ))
                .expect_err("absence refusal");
            (applied, https_headers, plaintext, stored, mismatch, absent)
        },
    );
    let (applied, https_headers, plaintext, stored, mismatch, absent) = ran.out;
    assert!(stored);
    assert_eq!(applied.host(), "app.example.test");
    assert_eq!(
        https_headers.get(b"cookie"),
        Some(format!("sid=parent; theirs=1; cf_clearance={COOKIE}").as_bytes())
    );
    assert_eq!(https_headers.get(b"user-agent"), Some(&b"M6-Agent/1"[..]));
    assert_eq!(
        https_headers.get(b"sec-ch-ua"),
        Some(&b"\"M6 Browser\";v=\"1\""[..])
    );
    assert!(
        ran.net.handle(sock(APP_IP, 80)).requests().is_empty(),
        "every refused path stops before dial"
    );

    let plaintext = CommandError::from(&plaintext);
    assert_eq!(plaintext.reason(), "clearance-insecure-transport");
    let mismatch = CommandError::from(&mismatch);
    assert_eq!(mismatch.reason(), "clearance-egress-mismatch");
    let absent = CommandError::from(&absent);
    assert_eq!(absent.reason(), "clearance-egress-unavailable");
    let shown = format!("{plaintext:?} {plaintext} {mismatch:?} {mismatch} {absent:?} {absent}");
    assert!(!shown.contains(COOKIE), "{shown}");
    assert!(!shown.contains(EGRESS), "{shown}");
    assert!(!shown.contains(OTHER_EGRESS), "{shown}");
}

#[test]
fn clearance_never_reaches_unbound_relay_or_plaintext_bound_job() {
    let clearances = Clearances::memory(SystemClock::shared());
    clearances.replace(record(EGRESS)).expect("record");
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(EGRESS.parse().expect("egress"))));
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
