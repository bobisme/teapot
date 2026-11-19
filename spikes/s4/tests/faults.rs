//! Pass mark 2: fault injection for reset, stall and partial writes, plus a byte-counting
//! peer. Each fault scenario is also checked for same-seed determinism over 20 seeds.

use std::time::{Duration, Instant};

use teapot_spike_s4::*;

const MS: u64 = 1_000_000;

fn deterministic(sc: &Scenario) {
    for seed in 0..20 {
        assert_eq!(
            run_scenario(seed, sc).trace,
            run_scenario(seed, sc).trace,
            "seed {seed}"
        );
    }
}

fn req(t: &Trace, c: usize, i: usize) -> Option<&ReqRecord> {
    t.requests.iter().find(|r| r.client == c && r.idx == i)
}

fn others_ok(t: &Trace, sc: &Scenario, faulty: usize) {
    for c in (0..sc.clients).filter(|c| *c != faulty) {
        for i in 0..sc.requests {
            let r = req(t, c, i).expect("request ran");
            assert_eq!((r.outcome.as_str(), r.status), ("ok", 200), "{r:?}");
        }
        assert_eq!(t.handlers[c].1, "Clean");
    }
}

// ---- (a) reset mid-response ----------------------------------------------------------

#[test]
fn reset_mid_response() {
    let sc = Scenario {
        special: vec![(0, 2, "/reset?after=300&len=2000".into())],
        ..Scenario::default()
    };
    let out = run_scenario(7, &sc);
    let t = &out.trace;
    eprintln!(
        "reset: client 0 = {:?}",
        t.requests
            .iter()
            .filter(|r| r.client == 0)
            .collect::<Vec<_>>()
    );
    eprintln!("reset: handler 0 = {:?}", t.handlers[0]);
    // Requests 0 and 1 fine, 2 fails at the client, 3 and 4 never sent.
    assert_eq!(req(t, 0, 1).unwrap().outcome, "ok");
    let r2 = req(t, 0, 2).unwrap();
    assert_ne!(r2.outcome, "ok");
    assert_eq!(
        r2.body_len, 0,
        "the handler buffers a response, so no partial body reaches the client"
    );
    assert!(req(t, 0, 3).is_none());
    // The handler saw the RST and ended with an error, without being cancelled.
    assert!(
        t.handlers[0].1.contains("injected reset"),
        "{:?}",
        t.handlers[0]
    );
    assert!(!t.handlers[0].2);
    others_ok(t, &sc, 0);
    deterministic(&sc);
}

#[test]
fn abrupt_close_mid_response() {
    // Origin closes without close_notify after part of the body (EOF rather than RST).
    let sc = Scenario {
        special: vec![(0, 2, "/close?after=300&len=2000".into())],
        ..Scenario::default()
    };
    let t = run_scenario(7, &sc).trace;
    eprintln!(
        "close: client 0 req 2 = {:?}; handler 0 = {:?}",
        req(&t, 0, 2),
        t.handlers[0]
    );
    assert_ne!(req(&t, 0, 2).unwrap().outcome, "ok");
    assert!(t.handlers[0].1.starts_with("Err("), "{:?}", t.handlers[0]);
    others_ok(&t, &sc, 0);
    deterministic(&sc);
}

// ---- (b) stalls ----------------------------------------------------------------------

#[test]
fn stall_before_response_head_two_virtual_seconds() {
    // The origin reads the request and never answers. The client gives up after 2 s of
    // virtual time and drops its connection; the handler is waiting for the response head
    // while watching the client (spike 1's watch_client), sees it go, and drops upstream.
    let sc = Scenario {
        special: vec![(0, 1, "/stall-head".into())],
        client_timeout: Some(Duration::from_secs(2)),
        ..Scenario::default()
    };
    let t0 = Instant::now();
    let t = run_scenario(3, &sc).trace;
    let wall = t0.elapsed();
    let r1 = req(&t, 0, 1).unwrap();
    eprintln!(
        "stall-head: {r1:?}; handler 0 = {:?}; wall {wall:?}",
        t.handlers[0]
    );
    assert_eq!(r1.outcome, "timeout");
    // Request 0 finished at 1 ms (think time); request 1 times out 2 s after it was sent.
    assert_eq!(r1.vtime_ns, 2_001 * MS);
    assert_eq!(t.handlers[0], (0, "ClientGoneMidUpstream".into(), false));
    assert!(
        wall < Duration::from_millis(500),
        "2 virtual seconds took {wall:?} of wall time"
    );
    others_ok(&t, &sc, 0);
    deterministic(&sc);
}

#[test]
fn stall_mid_body_needs_cancellation() {
    // The origin sends the head and 100 of 5000 body bytes, then stops sending (it keeps
    // reading). The client times out after 2 virtual seconds and leaves. Spike 1's handler
    // is in fill_to (reading the body) and does NOT watch the client there, so it stays
    // parked; the harness cancels it after a 5 s virtual grace with TaskHandle::abort.
    let sc = Scenario {
        special: vec![(0, 1, "/stall-body?after=100&len=5000".into())],
        client_timeout: Some(Duration::from_secs(2)),
        handler_grace: Duration::from_secs(5),
        ..Scenario::default()
    };
    let t0 = Instant::now();
    let t = run_scenario(3, &sc).trace;
    let wall = t0.elapsed();
    eprintln!(
        "stall-body: {:?}; handler 0 = {:?}; end vtime {} ms; wall {wall:?}",
        req(&t, 0, 1),
        t.handlers[0],
        t.end_vtime_ns / MS
    );
    assert_eq!(req(&t, 0, 1).unwrap().outcome, "timeout");
    let (_, result, cancelled) = &t.handlers[0];
    assert!(
        *cancelled,
        "handler should still be parked after the grace period"
    );
    assert!(
        result.contains("cancelled") || result.contains("Cancelled"),
        "{result}"
    );
    assert!(t.end_vtime_ns >= 7_000 * MS);
    assert!(wall < Duration::from_millis(500), "{wall:?}");
    others_ok(&t, &sc, 0);
    deterministic(&sc);
}

// ---- (c) partial writes / short reads ------------------------------------------------

#[test]
fn short_io_at_random_split_points_changes_nothing_at_http_level() {
    let clean = run_scenario(0, &Scenario::default()).trace.outcomes();
    for max in [1usize, 2, 3, 7, 64, 1000] {
        for seed in 0..10u64 {
            let sc = Scenario {
                chop: Some(max),
                ..Scenario::default()
            };
            let out = run_scenario(seed, &sc);
            assert_eq!(out.trace.outcomes(), clean, "chop={max} seed={seed}");
            assert!(out.trace.handlers.iter().all(|h| h.1 == "Clean"));
        }
    }
}

#[test]
fn connect_head_split_at_every_byte() {
    // The CONNECT head arrives in two pieces, split at every possible position.
    let connect_len =
        format!("CONNECT {ORIGIN_HOST}:443 HTTP/1.1\r\nHost: {ORIGIN_HOST}:443\r\n\r\n").len();
    for p in 1..connect_len {
        for chop in [None, Some(1)] {
            let sc = Scenario {
                clients: 1,
                requests: 2,
                connect_split: Some(p),
                chop,
                ..Scenario::default()
            };
            let t = run_scenario(p as u64, &sc).trace;
            assert!(
                t.requests.iter().all(|r| r.outcome == "ok"),
                "split {p} chop {chop:?}: {t:?}"
            );
        }
    }
}

// ---- byte-counting peer: "sent nothing" asserted at the origin -------------------------

#[test]
fn refused_request_reaches_no_peer() {
    // A chunked request is refused by spike 1 with 501 before it dials. The origin's own
    // counters must show that no connection was made and no byte arrived.
    let chunked =
        "RAW POST /x HTTP/1.1\r\nHost: origin.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let sc = Scenario {
        clients: 1,
        requests: 1,
        special: vec![(0, 0, chunked.into())],
        ..Scenario::default()
    };
    let out = run_scenario(1, &sc);
    assert_eq!(req(&out.trace, 0, 0).unwrap().status, 501);
    assert!(out.trace.upstreams.is_empty(), "{:?}", out.trace.upstreams);
    assert!(out.wire.is_empty());

    // Same refusal as the second request on a connection that already has an upstream:
    // the origin saw exactly one request, and exactly the bytes of that request.
    let first = format!("GET /r?c=0&i=0&len=10 HTTP/1.1\r\nHost: {ORIGIN_HOST}\r\n\r\n");
    let sc = Scenario {
        clients: 1,
        requests: 2,
        special: vec![(0, 0, "/r?c=0&i=0&len=10".into()), (0, 1, chunked.into())],
        ..Scenario::default()
    };
    let out = run_scenario(1, &sc);
    assert_eq!(req(&out.trace, 0, 1).unwrap().status, 501);
    let up = &out.trace.upstreams;
    assert_eq!(up.len(), 1);
    assert_eq!(
        (up[0].requests, up[0].request_bytes),
        (1, first.len() as u64)
    );
    eprintln!(
        "byte-counting peer: {up:?}; ciphertext at the origin end (in, out) = {:?}",
        (out.wire[0].2, out.wire[0].3)
    );
}

/// What the lab runtime does with a task that never ends: the run hits `max_steps` and
/// `run_async_under_lab_with_config` panics (and writes a crashpack under
/// target/test-artifacts). This is how a hang shows up in the M1 harness.
#[test]
fn parked_handler_without_cancellation_is_reported_as_a_hang() {
    let sc = Scenario {
        special: vec![(0, 1, "/stall-body?after=100&len=5000".into())],
        client_timeout: Some(Duration::from_secs(2)),
        cancel_parked: false,
        clients: 1,
        ..Scenario::default()
    };
    let t0 = Instant::now();
    let r = std::panic::catch_unwind(|| run_scenario(3, &sc));
    let wall = t0.elapsed();
    let msg = r.err().map(|e| {
        e.downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    });
    eprintln!(
        "parked: wall {wall:?}; panic = {:?}",
        msg.as_deref().map(|m| &m[..m.len().min(400)])
    );
    assert!(msg.is_some(), "expected the lab run to fail");
}
