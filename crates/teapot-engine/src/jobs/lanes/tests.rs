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
        },
    );
    id
}

fn granted(step: Step) -> Option<Grant> {
    match step {
        Step::Granted(g) => Some(g),
        Step::Wait(_) => None,
    }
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
                Step::Wait(None) => panic!("a lone waiter never waits for a slot here"),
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
