//! The limiter's state machine without a runtime: grants, give-backs,
//! fairness, the table bound, and a property test over random
//! interleavings of admit, send, refuse, drop and stop.

#![allow(
    clippy::many_single_char_names,
    clippy::unchecked_time_subtraction,
    reason = "a state machine test: s, k, g, a, b read best short; times only grow"
)]

use proptest::prelude::*;

use super::*;

const LIMITS: LaneLimits = LaneLimits {
    rate: 10,
    concurrency: 4,
    max_concurrency: 32,
};
const FULL: JobLane = JobLane {
    rate: 10,
    concurrency: 4,
};
const MS: Duration = Duration::from_millis(1);

fn key(host: &str) -> HostKey {
    HostKey::new("http", host, 80)
}

fn wait(state: &mut State, job: u64, lane: JobLane, k: &HostKey) -> u64 {
    state.next_waiter += 1;
    let id = state.next_waiter;
    state.waiters.insert(
        id,
        Waiter {
            job: JobId(job),
            lane,
            key: k.clone(),
            queued: false,
            probe: None,
            weight: 1,
            deadline: None,
            tag: None,
            since: Duration::ZERO,
        },
    );
    id
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "every caller hands it the step just taken"
)]
fn granted(step: Step) -> Option<Grant> {
    match step {
        Step::Granted(g) => Some(g),
        Step::Wait(_) | Step::Lapsed(_) => None,
    }
}

/// bn-2umc: a probe of `hold` waiting on its host.
fn probe(state: &mut State, job: u64, k: &HostKey, hold: u64) -> u64 {
    let id = wait(state, job, FULL, k);
    if let Some(w) = state.waiters.get_mut(&id) {
        w.probe = Some(hold);
    }
    id
}

/// bn-2umc: a hold of `k` asked for, `span` long.
fn ask_hold(state: &mut State, k: &HostKey, span: Duration) -> u64 {
    state.next_waiter += 1;
    let id = state.next_waiter;
    state.holds.insert(
        id,
        Hold {
            key: k.clone(),
            span: span.min(MAX_HOLD),
            queued: false,
            until: None,
            drain_from: None,
            lapsed: None,
            relayed: 0,
        },
    );
    id
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "every caller hands it the step just taken"
)]
fn hold_granted(step: HoldStep) -> bool {
    matches!(step, HoldStep::Granted(_))
}

/// bn-30ze: a drain that does not end within `MAX_DRAIN` of the hold holding
/// its host lapses: the waiters go, and the hold says why.
#[test]
fn a_drain_past_its_bound_lapses_and_opens_the_host() {
    let mut s = State::default();
    let k = key("app.example");
    let mut now = Duration::ZERO;
    let stuck = wait(&mut s, 2, FULL, &k);
    let _g = granted(s.try_take(stuck, LIMITS, now)).expect("in flight");
    let h = ask_hold(&mut s, &k, Duration::from_secs(10));
    now += 5 * MS;
    // Draining: it looks again at its bound at the latest.
    assert_eq!(s.try_hold(h, now), HoldStep::Wait(Some(MAX_DRAIN)));
    let next = wait(&mut s, 3, FULL, &k);
    now += MAX_DRAIN - MS;
    match s.try_take(next, LIMITS, now) {
        Step::Wait(Some(d)) => assert_eq!(d, MS, "held until the drain's bound"),
        step => panic!("held while it drains: {step:?}"),
    }
    now += MS;
    assert!(
        granted(s.try_take(next, LIMITS, now)).is_some(),
        "the host opens at the bound"
    );
    match s.try_hold(h, now) {
        HoldStep::Lapsed(l) => assert_eq!(l.reason, LANE_DRAIN_EXPIRED),
        step => panic!("lapsed: {step:?}"),
    }
}

#[test]
fn a_hold_drains_the_host_holds_every_other_job_and_takes_one_probe_at_a_time() {
    let mut s = State::default();
    let k = key("app.example");
    let mut now = Duration::ZERO;
    // Job 2 has a request in flight when job 1 asks for the lane.
    let before = wait(&mut s, 2, FULL, &k);
    let g = granted(s.try_take(before, LIMITS, now)).expect("before");
    let h = ask_hold(&mut s, &k, Duration::from_secs(10));
    assert!(!hold_granted(s.try_hold(h, now)), "it drains first");
    // While it drains, nothing new goes: not job 2, not job 1 itself.
    now += 200 * MS;
    let other = wait(&mut s, 2, FULL, &k);
    let own = wait(&mut s, 1, FULL, &k);
    assert!(granted(s.try_take(other, LIMITS, now)).is_none());
    assert!(granted(s.try_take(own, LIMITS, now)).is_none());
    s.release(&k, JobId(2), g, true, now);
    assert!(hold_granted(s.try_hold(h, now)), "granted once drained");
    // Held: the others still wait, until the hold's end at the latest.
    match s.try_take(other, LIMITS, now) {
        Step::Wait(Some(d)) => assert_eq!(d, Duration::from_secs(10)),
        step => panic!("held until the end: {step:?}"),
    }
    // Probes go one at a time.
    let p1 = probe(&mut s, 1, &k, h);
    let p2 = probe(&mut s, 1, &k, h);
    let g1 = granted(s.try_take(p1, LIMITS, now)).expect("first probe");
    now += 200 * MS;
    assert!(
        granted(s.try_take(p2, LIMITS, now)).is_none(),
        "one at a time"
    );
    s.release(&k, JobId(1), g1, true, now);
    let g2 = granted(s.try_take(p2, LIMITS, now)).expect("second probe");
    s.release(&k, JobId(1), g2, true, now);
    // Let go: the others go, and a probe after it is refused.
    s.end_hold(h, None);
    // (the host's rate still spaces it after the last probe)
    now += 100 * MS;
    assert!(granted(s.try_take(other, LIMITS, now)).is_some());
    let late = probe(&mut s, 1, &k, h);
    assert!(matches!(s.try_take(late, LIMITS, now), Step::Lapsed(l) if l.reason == LANE_STOPPED));
    assert!(
        !s.waiters.contains_key(&late),
        "a lapsed probe leaves the queue"
    );
}

/// bn-3h1n: a probe still in flight when its hold ends (let go, lapsed by a
/// stop, or at its time) keeps the host closed to every other request, the
/// holder's own job included, until the probe is settled. The probe's slot
/// frees only after its connection is closed (`replay::send` drops the
/// stream before the hop returns), so no byte of another request reaches
/// the host while a timed connection to it is open.
#[test]
fn a_probe_in_flight_keeps_its_host_closed_after_its_hold_ends_until_it_settles() {
    for end in ["let go", "lapsed", "its time"] {
        let mut s = State::default();
        let k = key("app.example");
        let mut now = Duration::ZERO;
        let h = ask_hold(&mut s, &k, Duration::from_secs(10));
        assert!(hold_granted(s.try_hold(h, now)), "{end}");
        let p = probe(&mut s, 1, &k, h);
        let g = granted(s.try_take(p, LIMITS, now)).expect("the probe");
        let other = wait(&mut s, 2, FULL, &k);
        let own = wait(&mut s, 1, FULL, &k);
        // Both queue while the host is held.
        assert!(granted(s.try_take(other, LIMITS, now)).is_none(), "{end}");
        assert!(granted(s.try_take(own, LIMITS, now)).is_none(), "{end}");
        match end {
            "let go" => s.end_hold(h, None),
            "lapsed" => s.end_hold(h, Some(LaneLapsed::stopped(&k, "jobs stop"))),
            _ => now += Duration::from_secs(10),
        }
        // Past the host's rate: only the probe in flight holds them.
        now += SECOND_FOR_RATE;
        assert!(
            matches!(s.try_take(other, LIMITS, now), Step::Wait(None)),
            "{end}: another job's request waits for the probe in flight"
        );
        assert!(
            matches!(s.try_take(own, LIMITS, now), Step::Wait(None)),
            "{end}: so does the holder's own"
        );
        // A new hold waits for it too (the drain).
        let next = ask_hold(&mut s, &k, Duration::from_secs(10));
        assert!(!hold_granted(s.try_hold(next, now)), "{end}");
        s.release(&k, JobId(1), g, true, now);
        // The waiters that waited through the hold go first, then the hold.
        let a = granted(s.try_take(other, LIMITS, now)).expect("the host opens");
        s.release(&k, JobId(2), a, true, now);
        now += SECOND_FOR_RATE;
        let b = granted(s.try_take(own, LIMITS, now)).expect("the holder's own");
        s.release(&k, JobId(1), b, true, now);
        assert!(hold_granted(s.try_hold(next, now)), "{end}");
        s.end_hold(next, None);
        if end != "let go" {
            s.end_hold(h, None);
        }
        assert_eq!(s.in_flight, 0, "{end}");
        assert!(s.holds.is_empty(), "{end}");
    }
}

/// More than one turn of the lab's rate (10 a second).
const SECOND_FOR_RATE: Duration = Duration::from_millis(150);

#[test]
fn a_hold_ends_by_its_time_and_never_lasts_past_the_bound() {
    let mut s = State::default();
    let k = key("app.example");
    let mut now = Duration::ZERO;
    let h = ask_hold(&mut s, &k, Duration::from_secs(3_600));
    assert_eq!(
        s.holds[&h].span, MAX_HOLD,
        "asked for an hour, gets the bound"
    );
    assert_eq!(s.try_hold(h, now), HoldStep::Granted(MAX_HOLD));
    let other = wait(&mut s, 2, FULL, &k);
    assert!(granted(s.try_take(other, LIMITS, now)).is_none());
    now = MAX_HOLD;
    assert!(
        granted(s.try_take(other, LIMITS, now)).is_some(),
        "the host opens at the end"
    );
    let p = probe(&mut s, 1, &k, h);
    assert!(matches!(s.try_take(p, LIMITS, now), Step::Lapsed(l) if l.reason == LANE_EXPIRED));
    assert!(s.holds[&h].lapsed.is_some(), "kept for the holder to read");
    s.end_hold(h, None);
    assert!(s.holds.is_empty());
}

#[test]
fn a_job_asking_for_the_lane_again_lets_every_waiting_request_go_first() {
    let mut s = State::default();
    let k = key("app.example");
    let mut now = Duration::ZERO;
    let first = ask_hold(&mut s, &k, Duration::from_secs(5));
    assert!(hold_granted(s.try_hold(first, now)));
    // Three requests of job 2 wait through the hold; job 1 asks again, and
    // job 3 asks for the lane after it.
    let waiting: Vec<u64> = (0..3).map(|_| wait(&mut s, 2, FULL, &k)).collect();
    for w in &waiting {
        assert!(granted(s.try_take(*w, LIMITS, now)).is_none());
    }
    let again = ask_hold(&mut s, &k, Duration::from_secs(5));
    let third = ask_hold(&mut s, &k, Duration::from_secs(5));
    assert!(!hold_granted(s.try_hold(again, now)));
    assert!(!hold_granted(s.try_hold(third, now)));
    now += Duration::from_secs(1);
    s.end_hold(first, None);
    // The next hold waits until all three were served (at the host's rate).
    let mut grants = Vec::new();
    for w in &waiting {
        assert!(
            !hold_granted(s.try_hold(again, now)),
            "a waiting request goes first"
        );
        let g = loop {
            match s.try_take(*w, LIMITS, now) {
                Step::Granted(g) => break g,
                Step::Wait(Some(d)) => now += d,
                step => panic!("{step:?}"),
            }
        };
        grants.push(g);
    }
    // Now it drains them, then job 1's second hold; job 3's comes after.
    for g in grants {
        assert!(!hold_granted(s.try_hold(again, now)));
        s.release(&k, JobId(2), g, true, now);
    }
    assert!(hold_granted(s.try_hold(again, now)));
    assert!(
        !hold_granted(s.try_hold(third, now)),
        "first come first served"
    );
    s.end_hold(again, None);
    assert!(hold_granted(s.try_hold(third, now)));
}

#[test]
fn relayed_requests_are_counted_only_on_a_held_lane_of_their_host() {
    let mut s = State::default();
    let k = key("app.example");
    let now = Duration::ZERO;
    let h = ask_hold(&mut s, &k, Duration::from_secs(5));
    assert!(
        !s.relayed("app.example", now),
        "asked for, not held: not counted"
    );
    assert!(hold_granted(s.try_hold(h, now)));
    assert!(s.relayed("app.example", now));
    assert!(!s.relayed("other.example", now));
    // Any scheme and port of the host.
    assert!(s.relayed(&canonical_host("APP.example."), now));
    assert_eq!(s.holds[&h].relayed, 2);
    assert!(!s.relayed("app.example", Duration::from_secs(5)), "ended");
}

#[test]
fn hosts_are_keyed_by_their_canonical_name_and_ip_literals_by_address() {
    assert_eq!(key("App.Example.").host, "app.example");
    assert_eq!(key("APP.example"), key("app.example"));
    assert_eq!(key("[2001:DB8::1]").host, "2001:db8::1");
    assert_eq!(key("192.0.2.1").host, "192.0.2.1");
    assert_ne!(
        key("app.example"),
        HostKey::new("http", "app.example", 8080)
    );
    assert_eq!(key("[2001:db8::1]").to_string(), "http://[2001:db8::1]:80");
    assert_eq!(key("app.example").to_string(), "http://app.example:80");
}

#[test]
fn a_job_may_ask_for_less_never_more() {
    let lanes = Lanes::new(LIMITS, teapot_lab_free_clock());
    assert_eq!(lanes.lane(None, None), Ok(FULL));
    assert_eq!(
        lanes.lane(Some(2), Some(1)),
        Ok(JobLane {
            rate: 2,
            concurrency: 1
        })
    );
    let e = lanes.lane(Some(11), None).expect_err("rate");
    assert_eq!(e.reason(), "rate-above-limit");
    assert!(
        e.fix().contains("teapot config set jobs.rate 11"),
        "{}",
        e.fix()
    );
    let e = lanes.lane(None, Some(5)).expect_err("concurrency");
    assert_eq!(e.reason(), "concurrency-above-limit");
    assert!(e.to_string().contains("[jobs] concurrency"), "{e}");
}

/// A clock for `Lanes::new` in tests that never wait.
fn teapot_lab_free_clock() -> SharedClock {
    #[derive(Debug)]
    struct Zero;
    impl crate::clock::Clock for Zero {
        fn now_utc(&self) -> time::OffsetDateTime {
            time::macros::datetime!(2030-01-01 00:00:00 UTC)
        }
        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }
    }
    Arc::new(Zero)
}

#[test]
fn turns_are_spaced_by_the_rate_and_an_unused_turn_is_given_back() {
    let mut s = State::default();
    let k = key("app.example");
    let a = wait(&mut s, 1, FULL, &k);
    let g = granted(s.try_take(a, LIMITS, Duration::ZERO)).expect("first");
    let b = wait(&mut s, 1, FULL, &k);
    match s.try_take(b, LIMITS, Duration::ZERO) {
        Step::Wait(Some(d)) => assert_eq!(d, 100 * MS),
        _ => panic!("the second waits 100 ms"),
    }
    // Refused after admit: the turn comes back at once.
    s.release(&k, JobId(1), g, false, Duration::ZERO);
    assert!(granted(s.try_take(b, LIMITS, Duration::ZERO)).is_some());
}

#[test]
fn a_possibly_delivered_group_keeps_its_turn_while_a_withheld_group_refunds_it() {
    let k = key("app.example");

    let mut ambiguous = State::default();
    let group = wait(&mut ambiguous, 1, FULL, &k);
    ambiguous.waiters.get_mut(&group).expect("group").weight = 3;
    let grant = granted(ambiguous.try_take(group, LIMITS, Duration::ZERO)).expect("group turn");
    let next = wait(&mut ambiguous, 1, FULL, &k);
    ambiguous.release(&k, JobId(1), grant, true, Duration::ZERO);
    match ambiguous.try_take(next, LIMITS, Duration::ZERO) {
        Step::Wait(Some(delay)) => assert_eq!(delay, 100 * MS),
        step => panic!("a possibly delivered group keeps the rate turn: {step:?}"),
    }
    assert!(
        granted(ambiguous.try_take(next, LIMITS, 99 * MS)).is_none(),
        "the next waiter cannot start one millisecond early"
    );
    assert!(
        granted(ambiguous.try_take(next, LIMITS, 100 * MS)).is_some(),
        "the next waiter starts when the used turn matures"
    );

    let mut withheld = State::default();
    let group = wait(&mut withheld, 1, FULL, &k);
    withheld.waiters.get_mut(&group).expect("group").weight = 3;
    let grant = granted(withheld.try_take(group, LIMITS, Duration::ZERO)).expect("group turn");
    let next = wait(&mut withheld, 1, FULL, &k);
    withheld.release(&k, JobId(1), grant, false, Duration::ZERO);
    assert!(
        granted(withheld.try_take(next, LIMITS, Duration::ZERO)).is_some(),
        "a definitely withheld group refunds the unused turn"
    );
}

#[test]
fn concurrency_per_host_and_in_all_hold_and_other_hosts_are_not_delayed() {
    let mut s = State::default();
    let limits = LaneLimits {
        rate: 1_000,
        concurrency: 2,
        max_concurrency: 3,
    };
    let lane = JobLane {
        rate: 1_000,
        concurrency: 2,
    };
    let (a, b) = (key("a.example"), key("b.example"));
    let mut now = Duration::ZERO;
    let mut held = Vec::new();
    for _ in 0..2 {
        let id = wait(&mut s, 1, lane, &a);
        held.push(granted(s.try_take(id, limits, now)).expect("a"));
        now += 10 * MS;
    }
    // `a` is at its cap: a third waits, and `b` is served past it.
    let third = wait(&mut s, 1, lane, &a);
    assert!(granted(s.try_take(third, limits, now)).is_none());
    let on_b = wait(&mut s, 2, lane, &b);
    let gb = granted(s.try_take(on_b, limits, now)).expect("b is not delayed");
    // The total cap (3) now holds `b` too.
    now += 10 * MS;
    let on_b2 = wait(&mut s, 2, lane, &b);
    assert!(granted(s.try_take(on_b2, limits, now)).is_none());
    assert_eq!(s.in_flight, 3);
    s.release(&b, JobId(2), gb, true, now);
    assert!(granted(s.try_take(on_b2, limits, now)).is_some());
    for g in held {
        s.release(&a, JobId(1), g, true, now);
    }
    assert!(granted(s.try_take(third, limits, now)).is_some());
}

#[test]
fn waiters_on_one_host_are_served_first_come_first_served_across_jobs() {
    let mut s = State::default();
    let k = key("app.example");
    let mut now = Duration::ZERO;
    let first = wait(&mut s, 1, FULL, &k);
    let g = granted(s.try_take(first, LIMITS, now)).expect("first");
    s.release(&k, JobId(1), g, true, now);
    // Job 2 then job 1 queue while the host's next turn is not due.
    let two = wait(&mut s, 2, FULL, &k);
    let one = wait(&mut s, 1, FULL, &k);
    assert!(granted(s.try_take(two, LIMITS, now)).is_none());
    assert!(granted(s.try_take(one, LIMITS, now)).is_none());
    now += 100 * MS;
    // Job 1 looks first, but job 2 came first.
    assert!(granted(s.try_take(one, LIMITS, now)).is_none());
    assert!(granted(s.try_take(two, LIMITS, now)).is_some());
}

#[test]
fn a_job_waiting_for_its_own_lower_rate_does_not_hold_up_another_job() {
    let mut s = State::default();
    let k = key("app.example");
    let slow = JobLane {
        rate: 2,
        concurrency: 4,
    };
    let mut now = Duration::ZERO;
    let a = wait(&mut s, 1, slow, &k);
    let g = granted(s.try_take(a, LIMITS, now)).expect("first");
    s.release(&k, JobId(1), g, true, now);
    now += 100 * MS;
    // Job 1 must wait 500 ms for its own rate; job 2 behind it goes now.
    let a2 = wait(&mut s, 1, slow, &k);
    let b = wait(&mut s, 2, FULL, &k);
    match s.try_take(a2, LIMITS, now) {
        Step::Wait(Some(d)) => assert_eq!(d, 400 * MS),
        _ => panic!("job 1 waits for its own rate"),
    }
    assert!(granted(s.try_take(b, LIMITS, now)).is_some());
}

#[test]
fn ten_thousand_hosts_never_grow_the_table_past_its_bound() {
    let mut s = State::default();
    let mut now = Duration::ZERO;
    let mut waited = 0;
    for i in 0..10_000 {
        let k = key(&format!("h{i}.example"));
        let id = wait(&mut s, 1, FULL, &k);
        let g = loop {
            match s.try_take(id, LIMITS, now) {
                Step::Granted(g) => break g,
                Step::Wait(Some(d)) => {
                    waited += 1;
                    now += d;
                }
                Step::Wait(None) | Step::Lapsed(_) => {
                    panic!("a lone waiter never waits for a slot here")
                }
            }
        };
        s.release(&k, JobId(1), g, true, now);
        assert!(s.hosts.len() <= MAX_HOSTS);
    }
    assert!(s.hosts.len() <= MAX_HOSTS);
    assert!(s.evicted >= 10_000 - MAX_HOSTS as u64, "{}", s.evicted);
    assert!(
        waited > 0,
        "a full table of busy hosts made a new host wait"
    );
    // Once every turn is due, nothing is kept.
    now += Duration::from_secs(1);
    s.sweep(now);
    assert!(s.hosts.is_empty());
    assert_eq!(s.in_flight, 0);
}

#[derive(Debug, Clone)]
enum Op {
    /// A job starts waiting on a host.
    Admit { job: u8, host: u8 },
    /// A waiter looks for its turn.
    Poll(u8),
    /// A granted turn is settled as sent.
    Sent(u8),
    /// A granted turn is refused after admit (given back).
    Refused(u8),
    /// A granted turn's admission is dropped unsettled, or a waiter's future
    /// is dropped (a stop).
    Drop(u8),
    /// A stop: every waiter and every turn of one job ends.
    Stop(u8),
    /// Virtual time moves on.
    Advance(u16),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0..3_u8, 0..4_u8).prop_map(|(job, host)| Op::Admit { job, host }),
        any::<u8>().prop_map(Op::Poll),
        any::<u8>().prop_map(Op::Sent),
        any::<u8>().prop_map(Op::Refused),
        any::<u8>().prop_map(Op::Drop),
        (0..3_u8).prop_map(Op::Stop),
        (0..300_u16).prop_map(Op::Advance),
    ]
}

fn check(s: &State, limits: LaneLimits, held: &[(HostKey, JobId, Grant)]) {
    assert_eq!(s.in_flight as usize, held.len(), "global in flight");
    assert!(s.in_flight <= limits.max_concurrency);
    for (k, host) in &s.hosts {
        let n = held.iter().filter(|(hk, ..)| hk == k).count();
        assert_eq!(host.in_flight as usize, n, "{k}");
        assert!(host.in_flight <= limits.concurrency, "{k}");
        for w in &host.queue {
            assert!(s.waiters.contains_key(w), "a queued waiter exists");
        }
    }
    for (k, ..) in held {
        assert!(s.hosts.contains_key(k), "a host with a slot is kept");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn no_slot_or_waiter_leaks_on_any_interleaving(ops in prop::collection::vec(op(), 1..200)) {
        let limits = LaneLimits { rate: 20, concurrency: 2, max_concurrency: 3 };
        let lanes = [
            JobLane { rate: 20, concurrency: 2 },
            JobLane { rate: 5, concurrency: 1 },
            JobLane { rate: 10, concurrency: 2 },
        ];
        let hosts: Vec<HostKey> = (0..4).map(|i| key(&format!("h{i}.example"))).collect();
        let mut s = State::default();
        let mut now = Duration::ZERO;
        let mut waiting: Vec<(u64, JobId)> = Vec::new();
        let mut held: Vec<(HostKey, JobId, Grant)> = Vec::new();
        // Per host, when each turn was granted (used or not yet settled).
        let mut turns: HashMap<HostKey, Vec<Duration>> = HashMap::new();
        for op in ops {
            match op {
                Op::Admit { job, host } => {
                    let id = wait(&mut s, u64::from(job), lanes[usize::from(job)], &hosts[usize::from(host)]);
                    waiting.push((id, JobId(u64::from(job))));
                }
                Op::Poll(i) if !waiting.is_empty() => {
                    let at = usize::from(i) % waiting.len();
                    let (id, job) = waiting[at];
                    let k = s.waiters.get(&id).map(|w| w.key.clone()).expect("waiter");
                    if let Step::Granted(g) = s.try_take(id, limits, now) {
                        waiting.remove(at);
                        turns.entry(k.clone()).or_default().push(now);
                        held.push((k, job, g));
                    }
                }
                Op::Sent(i) if !held.is_empty() => {
                    let (k, job, g) = held.remove(usize::from(i) % held.len());
                    s.release(&k, job, g, true, now);
                }
                Op::Refused(i) | Op::Drop(i) if !held.is_empty() && i % 2 == 0 => {
                    let (k, job, g) = held.remove(usize::from(i) % held.len());
                    // A turn given back (nothing granted since) is no send.
                    let back = s.hosts.get(&k).is_some_and(|h| h.next == g.host_set);
                    s.release(&k, job, g, false, now);
                    if back && let Some(list) = turns.get_mut(&k) {
                        list.retain(|t| *t != g.host_set - period(limits.rate));
                    }
                }
                Op::Drop(i) if !waiting.is_empty() => {
                    let (id, _) = waiting.remove(usize::from(i) % waiting.len());
                    s.cancel(id, now);
                }
                Op::Stop(job) => {
                    let job = JobId(u64::from(job));
                    for (id, _) in waiting.iter().filter(|(_, j)| *j == job) {
                        s.cancel(*id, now);
                    }
                    waiting.retain(|(_, j)| *j != job);
                    let (gone, kept): (Vec<_>, Vec<_>) = held.into_iter().partition(|(_, j, _)| *j == job);
                    held = kept;
                    for (k, j, g) in gone {
                        let back = s.hosts.get(&k).is_some_and(|h| h.next == g.host_set);
                        s.release(&k, j, g, false, now);
                        if back && let Some(list) = turns.get_mut(&k) {
                            list.retain(|t| *t != g.host_set - period(limits.rate));
                        }
                    }
                }
                Op::Advance(ms) => now += MS * u32::from(ms),
                _ => {}
            }
            check(&s, limits, &held);
        }
        // No host ever had two kept turns closer than its period: the sum of
        // every job stays within the host's rate.
        for (k, list) in &turns {
            for pair in list.windows(2) {
                prop_assert!(pair[1] - pair[0] >= period(limits.rate), "{k}: {list:?}");
            }
        }
        // Everything ends: no slot, no waiter, and once every turn is due
        // no host is kept.
        for (id, _) in std::mem::take(&mut waiting) {
            s.cancel(id, now);
        }
        for (k, job, g) in std::mem::take(&mut held) {
            s.release(&k, job, g, true, now);
        }
        prop_assert_eq!(s.in_flight, 0);
        prop_assert!(s.waiters.is_empty());
        now += Duration::from_secs(1);
        s.sweep(now);
        prop_assert!(s.hosts.is_empty(), "{:?}", s.hosts.keys().collect::<Vec<_>>());
    }
}

/// bn-2umc: the holds' operations.
#[derive(Debug, Clone)]
enum HoldOp {
    /// A request of a job starts waiting on a host.
    Admit {
        job: u8,
        host: u8,
    },
    /// A hold of a host is asked for.
    Ask {
        host: u8,
        secs: u8,
    },
    /// A hold looks for its grant.
    PollHold(u8),
    /// A granted hold's holder asks for a probe.
    Probe(u8),
    /// A waiter looks for its turn.
    Poll(u8),
    /// A granted turn is settled.
    Sent(u8),
    /// A hold is let go (drop, cancel, panic) or lapses (a stop).
    Release(u8),
    Lapse(u8),
    /// Virtual time moves on.
    Advance(u16),
}

fn hold_op() -> impl Strategy<Value = HoldOp> {
    prop_oneof![
        (0..3_u8, 0..2_u8).prop_map(|(job, host)| HoldOp::Admit { job, host }),
        (0..2_u8, 1..20_u8).prop_map(|(host, secs)| HoldOp::Ask { host, secs }),
        any::<u8>().prop_map(HoldOp::PollHold),
        any::<u8>().prop_map(HoldOp::Probe),
        any::<u8>().prop_map(HoldOp::Poll),
        any::<u8>().prop_map(HoldOp::Sent),
        any::<u8>().prop_map(HoldOp::Release),
        any::<u8>().prop_map(HoldOp::Lapse),
        (0..2_000_u16).prop_map(HoldOp::Advance),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// While a hold holds its host, the only request in flight there is at
    /// most one probe of that hold; and (bn-3h1n) whenever a probe is in
    /// flight on a host, held or not any more, it is the only request in
    /// flight there. Nothing leaks once everything ends.
    #[test]
    fn a_held_host_has_at_most_one_request_in_flight_and_it_is_the_holds_probe(
        ops in prop::collection::vec(hold_op(), 1..300)
    ) {
        let hosts: Vec<HostKey> = (0..2).map(|i| key(&format!("h{i}.example"))).collect();
        let mut s = State::default();
        let mut now = Duration::ZERO;
        // (waiter id, job, probe of)
        let mut waiting: Vec<(u64, JobId, Option<u64>)> = Vec::new();
        // (host, job, grant, probe of)
        let mut held: Vec<(HostKey, JobId, Grant, Option<u64>)> = Vec::new();
        let mut asked: Vec<u64> = Vec::new();
        let mut granted_holds: Vec<u64> = Vec::new();
        for op in ops {
            match op {
                HoldOp::Admit { job, host } => {
                    let id = wait(&mut s, u64::from(job), FULL, &hosts[usize::from(host)]);
                    waiting.push((id, JobId(u64::from(job)), None));
                }
                HoldOp::Ask { host, secs } => {
                    asked.push(ask_hold(&mut s, &hosts[usize::from(host)], Duration::from_secs(u64::from(secs))));
                }
                HoldOp::PollHold(i) if !asked.is_empty() => {
                    let at = usize::from(i) % asked.len();
                    if hold_granted(s.try_hold(asked[at], now)) {
                        granted_holds.push(asked.remove(at));
                    }
                }
                HoldOp::Probe(i) if !granted_holds.is_empty() => {
                    let h = granted_holds[usize::from(i) % granted_holds.len()];
                    let k = s.holds[&h].key.clone();
                    waiting.push((probe(&mut s, 9, &k, h), JobId(9), Some(h)));
                }
                HoldOp::Poll(i) if !waiting.is_empty() => {
                    let at = usize::from(i) % waiting.len();
                    let (id, job, of) = waiting[at];
                    let k = s.waiters.get(&id).map(|w| w.key.clone()).expect("waiter");
                    match s.try_take(id, LIMITS, now) {
                        Step::Granted(g) => {
                            waiting.remove(at);
                            held.push((k, job, g, of));
                        }
                        Step::Lapsed(_) => {
                            prop_assert!(of.is_some(), "only a probe lapses");
                            waiting.remove(at);
                        }
                        Step::Wait(_) => {}
                    }
                }
                HoldOp::Sent(i) if !held.is_empty() => {
                    let (k, job, g, _) = held.remove(usize::from(i) % held.len());
                    s.release(&k, job, g, true, now);
                }
                HoldOp::Release(i) if !granted_holds.is_empty() || !asked.is_empty() => {
                    let all = granted_holds.len() + asked.len();
                    let at = usize::from(i) % all;
                    let h = if at < granted_holds.len() { granted_holds.remove(at) } else { asked.remove(at - granted_holds.len()) };
                    s.end_hold(h, None);
                }
                HoldOp::Lapse(i) if !granted_holds.is_empty() => {
                    let h = granted_holds[usize::from(i) % granted_holds.len()];
                    let k = s.holds[&h].key.clone();
                    s.end_hold(h, Some(LaneLapsed::stopped(&k, "a stop")));
                }
                HoldOp::Advance(ms) => now += MS * u32::from(ms),
                _ => {}
            }
            for (k, host) in &s.hosts {
                let Some(h) = s.active_hold(host, now) else { continue };
                if s.probe_lapsed(k, h, now).is_some() {
                    continue;
                }
                let here: Vec<_> = held.iter().filter(|(hk, ..)| hk == k).collect();
                prop_assert!(here.len() <= 1, "{k}: {} in flight while held", here.len());
                for (.., of) in here {
                    prop_assert_eq!(*of, Some(h), "{}: only the hold's probe", k);
                }
            }
            // bn-3h1n: a probe in flight is alone on its host, whether its
            // hold still holds the host, was let go, lapsed or ran out.
            for k in &hosts {
                let here: Vec<_> = held.iter().filter(|(hk, ..)| hk == k).collect();
                if here.iter().any(|(.., of)| of.is_some()) {
                    prop_assert!(here.len() == 1, "{k}: a probe and {} more in flight", here.len() - 1);
                }
            }
        }
        for (id, ..) in std::mem::take(&mut waiting) {
            s.cancel(id, now);
        }
        for (k, job, g, _) in std::mem::take(&mut held) {
            s.release(&k, job, g, true, now);
        }
        for h in asked.into_iter().chain(granted_holds) {
            s.end_hold(h, None);
        }
        prop_assert_eq!(s.in_flight, 0);
        prop_assert!(s.waiters.is_empty());
        prop_assert!(s.holds.is_empty());
        now += Duration::from_secs(1);
        s.sweep(now);
        prop_assert!(s.hosts.is_empty(), "{:?}", s.hosts.keys().collect::<Vec<_>>());
    }
}
