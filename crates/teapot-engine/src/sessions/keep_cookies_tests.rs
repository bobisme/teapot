//! bn-3bkdc: a cookie the caller means to send as it set it (`params
//! discover --class cookie`'s marker) is never replaced by a clearance
//! record that went live after the plan: the send is refused.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{Destination, Headers, Scheme};
use teapot_core::session::{EgressIdentity, Secret, TransportGeneration};

use super::*;
use crate::clearance::{AlpnOffer, CapturedClearance, FixedEgress};
use crate::clock::SystemClock;

const AT: time::OffsetDateTime = time::macros::datetime!(2026-12-14 10:00:00 UTC);
const HOST: &str = "app.example.test";

fn destination() -> Destination {
    Destination {
        scheme: Scheme::Https,
        host: HOST.to_owned(),
        port: 443,
    }
}

fn applied(clearances: &crate::clearance::Clearances, keep: &[&str]) -> Applied {
    Applied {
        sessions: Sessions::new(SystemClock::shared()),
        who: Who::None,
        name: None,
        clearances: Some(clearances.clone()),
        clearance_record: None,
        keep_cookies: keep
            .iter()
            .map(|n| (*n).to_owned())
            .collect::<BTreeSet<_>>(),
        clearance_used: Mutex::new(None),
        withheld: Mutex::default(),
        learned: Mutex::default(),
        csrf: csrf::PerSend::new(&teapot_core::session::csrf::CallerSet::default()),
        stamp: None,
        judged: Mutex::default(),
    }
}

fn request() -> Request {
    let mut headers = Headers::new();
    headers.push("Cookie", "a=b; cf_clearance=MARKER; z=1");
    Request {
        line: None,
        headers,
        body: None,
        trailers: None,
        raw_head: teapot_core::flow::WireBytes::default(),
        anomalies: Vec::new(),
        timing: teapot_core::flow::Timing::starting(AT),
    }
}

#[test]
fn a_clearance_that_goes_live_after_planning_never_replaces_a_kept_cookie() {
    let clearances = crate::clearance::Clearances::memory(SystemClock::shared());
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(EgressIdentity::direct(
        TransportGeneration::parse("00000000000000000000000000000001").expect("generation"),
        UpstreamBackend::Native,
    ))));
    let keeping = applied(&clearances, &["cf_clearance"]);
    let plain = applied(&clearances, &[]);

    // No record yet: the marker goes as it is.
    let mut before = request();
    keeping
        .apply_clearance(&mut before, &destination())
        .expect("no record, no refusal");
    assert_eq!(
        before.headers.get(b"cookie"),
        Some(&b"a=b; cf_clearance=MARKER; z=1"[..])
    );

    // Another job installs a live record of the same cookie name.
    clearances
        .record(
            &destination(),
            CapturedClearance {
                cookies: [("cf_clearance".to_owned(), Secret::new("SECRET".to_owned()))].into(),
                user_agent: Secret::new("Agent".to_owned()),
                client_hints: std::collections::BTreeMap::default(),
                earned_at: AT,
                expires_at: None,
                alpn: AlpnOffer::Http1,
            },
        )
        .expect("record");

    let mut after = request();
    let refused = keeping
        .apply_clearance(&mut after, &destination())
        .expect_err("the record would replace the marker");
    assert_eq!(refused.code, "clearance-owns-cookies");
    assert!(!refused.message.contains("SECRET"), "{}", refused.message);

    // A send that keeps no cookie is as it was: the record applies.
    let mut other = request();
    assert!(
        plain
            .apply_clearance(&mut other, &destination())
            .expect("applies")
            .is_some()
    );
    // A kept cookie of another name is left alone by the record.
    let other_name = applied(&clearances, &["a"]);
    let mut third = request();
    assert!(
        other_name
            .apply_clearance(&mut third, &destination())
            .expect("a is not the record's")
            .is_some()
    );
}
