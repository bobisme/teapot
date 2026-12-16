//! The coupon race, the jitter, the sleeper and the baseline record (bn-22hg),
//! over real loopback sockets and under the lab runtime's virtual time.
//!
//! The lab tests are the exact ones: they put requests at chosen virtual
//! instants, so how many redemptions succeed is a fact, not a probability.
//! The socket tests assert only what cannot depend on scheduling.
//!
//! The state is per process. Every test that reads the jitter index or the
//! record steps takes `serial()`; coupons are per id, and each test picks its
//! own, so they need nothing more.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::{VirtualTcpListener, VirtualTcpStream};
use serde_json::Value;
use teapot_core::baseline::{Baseline, RECOMMENDED_SAMPLES, Sample};
use teapot_core::flow::Headers;
use teapot_lab::driver::{Lab, name_task};
use teapot_test_support::sock::bounded_within;
use teapot_testbed::catalogue;
use teapot_testbed::endpoints::app::race::{self, Verdict};
use teapot_testbed::endpoints::app::state;
use teapot_testbed::server::{self, Recorder, Testbed};

/// Hang guard for reads; never a performance bound.
const TIMEOUT: Duration = Duration::from_secs(30);

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Real sockets
// ---------------------------------------------------------------------------

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("json body")
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then_some(v.trim())
        })
    }
}

fn call(addr: SocketAddr, method: &str, target: &str) -> Reply {
    let mut s = bounded_within(TcpStream::connect(addr).expect("connect"), TIMEOUT);
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    s.write_all(req.as_bytes()).expect("write");
    let mut got = Vec::new();
    s.read_to_end(&mut got).expect("read");
    let text = String::from_utf8_lossy(&got).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("head");
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    Reply {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

#[test]
fn every_race_row_answers_as_catalogued() {
    let _g = serial();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    for p in race::EXPECTED {
        let r = call(addr, p.method, p.path);
        assert_eq!(r.status, p.status, "{}", p.key);
        assert!(r.body.contains(p.present), "{}: {}", p.key, p.present);
    }
    for c in race::CLEAN {
        let r = call(addr, c.method, c.path);
        assert_eq!(r.status, c.status, "{}", c.key);
        assert!(r.body.contains(c.trap), "{}: {}", c.key, c.trap);
    }
    // The chain carries exactly this group's rows, in order, after the others.
    let chained: Vec<&str> = catalogue::expected().iter().map(|p| p.key).collect();
    let ours: Vec<&str> = race::EXPECTED.iter().map(|p| p.key).collect();
    assert!(chained.ends_with(&ours));
    let chained: Vec<&str> = catalogue::clean().iter().map(|c| c.key).collect();
    let ours: Vec<&str> = race::CLEAN.iter().map(|c| c.key).collect();
    assert!(chained.ends_with(&ours));
}

#[test]
fn a_coupon_asked_one_at_a_time_is_redeemed_once() {
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let url = "/app/race/coupon/wire-seq/redeem?window_ms=10";
    let first = call(addr, "POST", url);
    assert_eq!(first.status, 200);
    assert_eq!(first.json()["redeemed"], true);
    assert_eq!(first.json()["grant"], 1);
    for _ in 0..3 {
        let again = call(addr, "POST", url);
        assert_eq!(again.status, 409);
        assert_eq!(again.json()["redeemed"], false);
    }
    let status = call(addr, "GET", "/app/_race/coupon/wire-seq").json();
    assert_eq!(status["racy"]["granted"], 1);
    assert_eq!(status["racy"]["refused"], 3);
    assert_eq!(status["safe"], Value::Null);
}

/// Four callers at once on the real window (about 0.2 s). What is asserted
/// holds for any timing: at least one wins, every answer is 200 or 409, the
/// wins are the grants. The exact number is the lab test's.
#[test]
fn concurrent_redemptions_on_a_socket_are_counted_as_granted() {
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let statuses: Vec<u16> = (0..4)
        .map(|_| {
            std::thread::spawn(move || {
                call(addr, "POST", "/app/race/coupon/wire-par/redeem").status
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|t| t.join().expect("thread"))
        .collect();
    let wins = statuses.iter().filter(|s| **s == 200).count();
    assert!(wins >= 1, "{statuses:?}");
    assert!(
        statuses.iter().all(|s| *s == 200 || *s == 409),
        "{statuses:?}"
    );
    let status = call(addr, "GET", "/app/_race/coupon/wire-par").json();
    assert_eq!(status["racy"]["granted"], wins);
    assert_eq!(status["racy"]["checked"], 4);
    // Asked again after the window, it is used.
    assert_eq!(
        call(addr, "POST", "/app/race/coupon/wire-par/redeem").status,
        409
    );
}

#[test]
fn the_safe_coupon_is_redeemed_once_whatever_the_timing() {
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let statuses: Vec<u16> = (0..4)
        .map(|_| {
            std::thread::spawn(move || {
                call(
                    addr,
                    "POST",
                    "/app/race/safe-coupon/wire-safe/redeem?window_ms=20",
                )
                .status
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|t| t.join().expect("thread"))
        .collect();
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|s| **s == 409).count(),
        3,
        "{statuses:?}"
    );
    let status = call(addr, "GET", "/app/_race/coupon/wire-safe").json();
    assert_eq!(status["safe"]["granted"], 1);
    assert_eq!(status["racy"], Value::Null);
}

#[test]
fn bad_coupon_ids_and_methods_are_refused() {
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let r = call(addr, "POST", "/app/race/coupon/a%20b/redeem");
    assert_eq!(r.status, 400);
    let r = call(addr, "GET", "/app/race/coupon/x/redeem");
    assert_eq!(r.status, 405);
    assert_eq!(r.header("Allow"), Some("POST"));
    assert_eq!(call(addr, "GET", "/app/race/nothing").status, 404);
}

#[test]
fn the_jitter_status_shows_the_seed_and_the_next_delays() {
    let _g = serial();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    assert_eq!(call(addr, "POST", "/app/_reset").status, 200);
    let v = call(addr, "GET", "/app/_race/jitter?count=5").json();
    assert_eq!(v["seed"], race::jitter_seed());
    assert_eq!(v["next"], 0);
    assert_eq!(v["min_ms"], 100);
    assert_eq!(v["max_ms"], 400);
    let want: Vec<u64> = (0..5)
        .map(|i| race::jitter_ms(race::jitter_seed(), i))
        .collect();
    assert_eq!(v["upcoming_ms"], serde_json::json!(want));
    // One real request takes index 0; the status then shows the next one.
    let r = call(addr, "GET", "/app/race/jitter?q=1");
    assert_eq!(r.status, 200);
    let v = call(addr, "GET", "/app/_race/jitter?count=1").json();
    assert_eq!(v["next"], 1);
    assert_eq!(
        v["upcoming_ms"],
        serde_json::json!([race::jitter_ms(race::jitter_seed(), 1)])
    );
    // A reset puts the sequence back to its start.
    call(addr, "POST", "/app/_reset");
    assert_eq!(call(addr, "GET", "/app/_race/jitter").json()["next"], 0);
}

// ---------------------------------------------------------------------------
// The baseline record
// ---------------------------------------------------------------------------

/// The fields of a record that vary on their own (`ref` is `request_id` under
/// a name the baseline does not know as volatile).
const VARYING: [&str; 4] = ["fetched_at", "issued_epoch", "request_id", "ref"];

/// A body with the varying fields taken out: what a baseline compares.
fn stable(r: &Reply) -> (u16, Value) {
    let mut v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        for k in VARYING {
            o.remove(k);
        }
    }
    (r.status, v)
}

/// The request of a baseline case at one step.
fn at_step(addr: SocketAddr, target: &str, step: u64) -> Reply {
    call(addr, "GET", &format!("{target}&step={step}"))
}

/// The fixture varies as the notes say, judged by hand: the fields that vary
/// do, nothing else does, and the by-luck and rollover steps are really met.
#[test]
fn baseline_fixture_varies_in_the_fields_it_says() {
    let _g = serial();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    for case in race::BASELINE {
        let samples: Vec<Reply> = case
            .samples
            .iter()
            .map(|s| at_step(addr, case.first, *s))
            .collect();
        for pair in samples.windows(2) {
            let (a, b) = (pair[0].json(), pair[1].json());
            assert_ne!(a["fetched_at"], b["fetched_at"], "{}", case.key);
            assert_ne!(a["issued_epoch"], b["issued_epoch"], "{}", case.key);
            assert_eq!(stable(&pair[0]), stable(&pair[1]), "{}", case.key);
        }
        let second = at_step(addr, case.second, case.candidate);
        let read = if stable(&second) == stable(&samples[0]) {
            Verdict::Same
        } else {
            Verdict::Different
        };
        // A row with a note is where the comparer is known to read it
        // `different` although by hand it is `same`.
        let by_hand = if case.note.is_empty() {
            case.verdict
        } else {
            Verdict::Same
        };
        assert_eq!(read, by_hand, "{}: {}", case.key, case.why);
    }
    let sample_ids = |case: &race::BaselineCase| -> Vec<Value> {
        case.samples
            .iter()
            .map(|s| at_step(addr, case.first, *s).json()["ref"].clone())
            .collect()
    };
    let case = |key: &str| race::BASELINE.iter().find(|c| c.key == key).expect("case");
    // By luck: the id is one value in all three samples, another in the candidate.
    let luck = case("record-same-user");
    let ids = sample_ids(luck);
    assert!(ids.iter().all(|i| *i == ids[0]));
    assert_ne!(
        at_step(addr, luck.second, luck.candidate).json()["ref"],
        ids[0]
    );
    // Straddle: the samples have seen the id change.
    let ids = sample_ids(case("record-same-user-straddle"));
    assert!(ids.iter().any(|i| *i != ids[0]));
    // Rollover: the samples share a minute and the candidate is in the next.
    let roll = case("record-same-user-rollover");
    let minute = |r: &Reply| r.json()["fetched_at"].as_str().expect("str")[..16].to_owned();
    let minutes: Vec<String> = roll
        .samples
        .iter()
        .map(|s| minute(&at_step(addr, roll.first, *s)))
        .collect();
    assert!(minutes.iter().all(|m| *m == minutes[0]));
    assert_ne!(
        minute(&at_step(addr, roll.second, roll.candidate)),
        minutes[0]
    );
    // The IDOR variant really is another viewer's request answered with alice's record.
    let idor = call(addr, "GET", "/app/race/record-idor/alice?as=bob");
    assert_eq!(idor.status, 200);
    assert_eq!(idor.json()["owner"], "alice");
    assert_eq!(
        call(addr, "GET", "/app/race/record/alice?as=bob").status,
        403
    );
}

fn headers_of(r: &Reply) -> Headers {
    let mut h = Headers::new();
    for line in r.head.lines().skip(1) {
        if let Some((n, v)) = line.split_once(':') {
            h.push(n.trim(), v.trim());
        }
    }
    h
}

/// The same cases judged by `teapot_core::baseline` (bn-bwr2): a baseline of
/// `RECOMMENDED_SAMPLES` responses to the first request, then the candidate.
#[test]
fn baseline_cases_read_as_the_catalogue_says() {
    let _g = serial();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    for case in race::BASELINE {
        assert_eq!(case.samples.len(), RECOMMENDED_SAMPLES, "{}", case.key);
        let replies: Vec<Reply> = case
            .samples
            .iter()
            .map(|s| at_step(addr, case.first, *s))
            .collect();
        let heads: Vec<Headers> = replies.iter().map(headers_of).collect();
        let samples: Vec<Sample<'_>> = replies
            .iter()
            .zip(&heads)
            .map(|(r, h)| Sample::new(Some(r.status), h, r.body.as_bytes()))
            .collect();
        let baseline = Baseline::of(&samples).expect("baseline");
        let reply = at_step(addr, case.second, case.candidate);
        let head = headers_of(&reply);
        let verdict = baseline.differs(&Sample::new(
            Some(reply.status),
            &head,
            reply.body.as_bytes(),
        ));
        let regions: Vec<String> = verdict
            .changes()
            .iter()
            .map(|c| format!("{:?} {}", c.change, c.region))
            .collect();
        match case.verdict {
            Verdict::Same => assert!(
                verdict.is_same(),
                "{}: {} (the comparer named {regions:?}; note: {})",
                case.key,
                case.why,
                case.note
            ),
            Verdict::Different => assert!(
                verdict.is_different(),
                "{}: {} (note: {})",
                case.key,
                case.why,
                case.note
            ),
        }
    }
}

#[test]
fn a_step_forces_the_minute_rollover_and_the_request_id_run() {
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let at = |step: u64| call(addr, "GET", &format!("/app/race/record/bob?step={step}"));
    let (s0, s1, s2, s3) = (at(0), at(1), at(2), at(3));
    let minute = |r: &Reply| r.json()["fetched_at"].as_str().expect("str")[..16].to_owned();
    assert_eq!(minute(&s0), "2026-01-01T00:00");
    assert_eq!(minute(&s1), "2026-01-01T00:01");
    assert_eq!(minute(&s1), minute(&s2));
    // The id is the same for steps 0 to 2 and new at 3.
    assert_eq!(s0.json()["request_id"], s2.json()["request_id"]);
    assert_ne!(s2.json()["request_id"], s3.json()["request_id"]);
    // The Date header and the epoch field are the same instant.
    assert_eq!(s1.header("Date"), Some("Thu, 01 Jan 2026 00:01:00 GMT"));
    assert_eq!(s1.json()["issued_epoch"], race::T0 + race::TICK_SECS);
    // A forced step is the same every time and does not move the counter.
    assert_eq!(at(1).body, s1.body);
    // Unknown user.
    assert_eq!(call(addr, "GET", "/app/race/record/mallory").status, 404);
}

// ---------------------------------------------------------------------------
// The lab runtime: virtual time
// ---------------------------------------------------------------------------

const ORIGIN: &str = "127.0.0.1:80";

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

/// One request at a chosen virtual instant.
#[derive(Clone)]
struct Shot {
    at: Duration,
    method: &'static str,
    target: String,
}

fn shot(at_ms: u64, method: &'static str, target: &str) -> Shot {
    Shot {
        at: Duration::from_millis(at_ms),
        method,
        target: target.to_owned(),
    }
}

/// What a client saw: the status, the body and how long the request took in
/// virtual time.
#[derive(Clone, Debug)]
struct Got {
    status: u16,
    took: Duration,
}

/// Run every shot at its instant against one testbed on virtual TCP.
async fn lab_shots(cx: Cx, shots: Vec<Shot>) -> Vec<Got> {
    let listener = VirtualTcpListener::new(addr(ORIGIN));
    let inject = listener.injector();
    let recorder = Recorder::new();
    let mut server = cx
        .spawn(move |cx| async move {
            name_task(&cx, "testbed accept loop");
            server::serve(cx, listener, None, recorder).await;
        })
        .expect("spawn server");
    let results: std::sync::Arc<Mutex<BTreeMap<usize, Got>>> = std::sync::Arc::default();
    let mut clients = Vec::new();
    for (n, s) in shots.into_iter().enumerate() {
        let inject = inject.clone();
        let results = std::sync::Arc::clone(&results);
        let peer = SocketAddr::new(
            addr(ORIGIN).ip(),
            40_000 + u16::try_from(n).expect("few clients"),
        );
        clients.push(
            cx.spawn(move |cx| async move {
                name_task(&cx, format!("client {n} {} {}", s.method, s.target));
                asupersync::time::sleep(cx.now(), s.at).await;
                let began = cx.now().as_nanos();
                let (mut near, far) = VirtualTcpStream::pair(peer, addr(ORIGIN));
                inject.inject(far, peer);
                let req = format!(
                    "{} {} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    s.method, s.target
                );
                near.write_all(req.as_bytes()).await.expect("send");
                near.flush().await.expect("flush");
                let mut got = Vec::new();
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = near.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                let took = Duration::from_nanos(cx.now().as_nanos() - began);
                let text = String::from_utf8_lossy(&got).into_owned();
                let (head, _) = text.split_once("\r\n\r\n").expect("head");
                let status = head
                    .split(' ')
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .expect("status");
                results.lock().expect("results").insert(
                    n,
                    Got {
                        status,
                        took,
                    },
                );
            })
            .expect("spawn client"),
        );
    }
    for mut c in clients {
        c.join(&cx).await.expect("client");
    }
    server.abort();
    let _ = server.join(&cx).await;
    let map = std::mem::take(&mut *results.lock().expect("results"));
    map.into_values().collect()
}

fn lab(name: &str, shots: Vec<Shot>) -> Vec<Got> {
    let run = Lab::new(name)
        .max_steps(2_000_000)
        .run(1, move |cx| lab_shots(cx, shots));
    assert!(run.report.quiescent);
    run.output
}

fn statuses(got: &[Got]) -> Vec<u16> {
    got.iter().map(|g| g.status).collect()
}

#[test]
fn n_requests_inside_the_window_all_redeem_the_racy_coupon() {
    let _g = serial();
    let id = "lab-racy";
    let url = format!("/app/race/coupon/{id}/redeem");
    // Five at the same instant, one 150 ms in (still inside the 200 ms
    // window), one 250 ms in (after the first marks have landed).
    let mut shots: Vec<Shot> = (0..5).map(|_| shot(0, "POST", &url)).collect();
    shots.push(shot(150, "POST", &url));
    shots.push(shot(250, "POST", &url));
    let got = lab("racy coupon", shots);
    assert_eq!(statuses(&got), [200, 200, 200, 200, 200, 200, 409]);
    // Each winner waited exactly the window, on the virtual clock.
    for g in &got[..6] {
        assert_eq!(g.took, Duration::from_millis(race::WINDOW_MS), "{g:?}");
    }
    // The grants the origin counted are the ones the clients saw.
    let c = race::racy_coupon(id).expect("coupon");
    assert_eq!((c.checked, c.granted, c.refused), (7, 6, 1));
}

#[test]
fn one_request_at_a_time_redeems_the_racy_coupon_once() {
    let _g = serial();
    let url = "/app/race/coupon/lab-seq/redeem";
    // Each starts after the one before has finished (the window is 200 ms).
    let shots = (0..4).map(|i| shot(i * 300, "POST", url)).collect();
    let got = lab("one at a time", shots);
    assert_eq!(statuses(&got), [200, 409, 409, 409]);
    // A refusal does not wait: the window is only spent by a request that passed the check.
    assert_eq!(got[1].took, Duration::ZERO);
}

#[test]
fn the_safe_coupon_redeems_once_inside_the_window() {
    let _g = serial();
    let url = "/app/race/safe-coupon/lab-safe/redeem";
    let mut shots: Vec<Shot> = (0..5).map(|_| shot(0, "POST", url)).collect();
    shots.push(shot(150, "POST", url));
    shots.push(shot(250, "POST", url));
    let got = lab("safe coupon", shots);
    assert_eq!(statuses(&got).iter().filter(|s| **s == 200).count(), 1);
    assert_eq!(statuses(&got).iter().filter(|s| **s == 409).count(), 6);
    let c = race::safe_coupon("lab-safe").expect("coupon");
    assert_eq!((c.checked, c.granted, c.refused), (7, 1, 6));
}

#[test]
fn the_window_can_be_chosen_and_is_bounded() {
    let _g = serial();
    let got = lab(
        "window",
        vec![
            shot(0, "POST", "/app/race/coupon/lab-win-a/redeem?window_ms=50"),
            shot(
                0,
                "POST",
                "/app/race/coupon/lab-win-b/redeem?window_ms=999999",
            ),
        ],
    );
    assert_eq!(got[0].took, Duration::from_millis(50));
    assert_eq!(got[1].took, Duration::from_millis(race::MAX_WINDOW_MS));
}

#[test]
fn the_jitter_follows_its_seeded_sequence_on_virtual_time() {
    let _g = serial();
    state::reset();
    // Requests spaced far apart, so each takes the next index in order. The
    // `q` values (a `SLEEP(5)` among them) change nothing.
    let qs = ["a", "SLEEP(5)", "%27%20OR%201=1--", "", "x", "y"];
    let shots = qs
        .iter()
        .enumerate()
        .map(|(i, q)| shot(i as u64 * 1_000, "GET", &format!("/app/race/jitter?q={q}")))
        .collect();
    let got = lab("jitter", shots);
    let seed = race::jitter_seed();
    for (i, g) in got.iter().enumerate() {
        assert_eq!(g.status, 200);
        assert_eq!(
            g.took,
            Duration::from_millis(race::jitter_ms(seed, i as u64)),
            "request {i}"
        );
    }
    assert_eq!(race::jitter_next(), qs.len() as u64);
    // The same scenario after a reset gives the same delays.
    state::reset();
    let shots = (0..3)
        .map(|i| shot(i * 1_000, "GET", "/app/race/jitter"))
        .collect();
    let again = lab("jitter again", shots);
    let first: Vec<Duration> = got.iter().take(3).map(|g| g.took).collect();
    let second: Vec<Duration> = again.iter().map(|g| g.took).collect();
    assert_eq!(first, second);
}

#[test]
fn the_sleeper_sleeps_the_injected_time_and_is_capped() {
    let _g = serial();
    let target = |q: &str| format!("/app/race/sleep?q={q}");
    let got = lab(
        "sleeper",
        vec![
            shot(0, "GET", &target("x%27%20AND%20SLEEP(2)--%20")),
            shot(0, "GET", &target("x%27%20AND%20SLEEP(0.25)--%20")),
            shot(0, "GET", &target("plain")),
            shot(0, "GET", &target("SLEEP(100000)")),
            shot(0, "GET", "/app/race/sleep"),
        ],
    );
    let took: Vec<u128> = got.iter().map(|g| g.took.as_millis()).collect();
    assert_eq!(took, [2_000, 250, 0, 10_000, 0]);
    assert!(got.iter().all(|g| g.status == 200));
    assert_eq!(race::MAX_SLEEP, Duration::from_secs(10));
}
