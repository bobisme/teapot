//! `ScriptedResolver`: per-name queue of answers, every query recorded with its
//! virtual time. Implements `teapot_engine::upstream::resolve::Resolve`.
//!
//! A test scripts what each name answers, call by call, so a name can answer
//! A the first time and B the second (the DNS-rebinding case the pass gate must
//! survive). A step can also stall for virtual time before it answers. The
//! resolver never touches the network, a thread or the system resolver.
//!
//! - Steps are consumed one per query, in order. The last step repeats, so
//!   `answer(A)` then `answer(B)` means "A once, then B for ever".
//! - A name with no script is [`ResolveError::NoSuchName`], like an unpinned
//!   name under playpen.
//! - Every query is recorded when it starts, with `Cx::now()`, so a test can
//!   assert how many times and when resolution happened. A cloned resolver
//!   shares its script and its record, so the test keeps one handle and gives
//!   the other to the code under test.
//!
//! Owner: bn-4nt.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use asupersync::types::Time;
use teapot_engine::upstream::resolve::{Resolve, ResolveError, Resolved, Source, normalize_name};

/// What one query does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Answer with these addresses, in this order.
    Answer(Vec<IpAddr>),
    /// Answer with no address ([`ResolveError::NoAddresses`]).
    Empty,
    /// The name does not exist ([`ResolveError::NoSuchName`]).
    NoSuchName,
    /// Fail with an `io::Error` of this kind and message.
    Fail(io::ErrorKind, String),
    /// Wait this long in virtual time, then do the inner step. A cancel during
    /// the wait ends it at once with [`ResolveError::Cancelled`].
    Stall(Duration, Box<Self>),
}

impl Step {
    /// Answer with `addrs`.
    #[must_use]
    pub fn answer(addrs: impl IntoIterator<Item = IpAddr>) -> Self {
        Self::Answer(addrs.into_iter().collect())
    }

    /// Wait `delay` of virtual time before `self`.
    #[must_use]
    pub fn after(self, delay: Duration) -> Self {
        Self::Stall(delay, Box::new(self))
    }
}

/// One recorded query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The name as asked (normalised: lower case, no trailing dot).
    pub name: String,
    /// Virtual time when the query started (`Cx::now()`).
    pub at: Time,
    /// How many queries for this name came before this one.
    pub index: usize,
}

#[derive(Debug, Default)]
struct State {
    scripts: BTreeMap<String, VecDeque<Step>>,
    queries: Vec<Query>,
}

/// A resolver whose answers a test scripts. Cloning shares the script and the
/// record.
#[derive(Debug, Clone, Default)]
pub struct ScriptedResolver {
    state: Arc<Mutex<State>>,
}

impl ScriptedResolver {
    /// A resolver that knows no name.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Append steps to `name`'s script. Steps already queued run first.
    #[must_use]
    pub fn script(self, name: &str, steps: impl IntoIterator<Item = Step>) -> Self {
        self.push(name, steps);
        self
    }

    /// Like [`Self::script`], on a resolver a test already shares.
    pub fn push(&self, name: &str, steps: impl IntoIterator<Item = Step>) {
        self.lock()
            .scripts
            .entry(normalize_name(name))
            .or_default()
            .extend(steps);
    }

    /// Every query so far, in the order they started.
    #[must_use]
    pub fn queries(&self) -> Vec<Query> {
        self.lock().queries.clone()
    }

    /// The queries for one name.
    #[must_use]
    pub fn queries_for(&self, name: &str) -> Vec<Query> {
        let name = normalize_name(name);
        self.lock()
            .queries
            .iter()
            .filter(|q| q.name == name)
            .cloned()
            .collect()
    }

    /// Record the query and take its step: the front of the name's script, or
    /// a copy of the last step when only one is left.
    fn begin(&self, name: &str, at: Time) -> Step {
        let name = normalize_name(name);
        let mut state = self.lock();
        let index = state.queries.iter().filter(|q| q.name == name).count();
        state.queries.push(Query {
            name: name.clone(),
            at,
            index,
        });
        match state.scripts.get_mut(&name) {
            Some(steps) if steps.len() > 1 => steps.pop_front().unwrap_or(Step::NoSuchName),
            Some(steps) => steps.front().cloned().unwrap_or(Step::NoSuchName),
            None => Step::NoSuchName,
        }
    }
}

/// Run `step` for `name`. Stalls nest, so this loops instead of recursing.
async fn play(cx: &Cx, name: &str, mut step: Step) -> Result<Resolved, ResolveError> {
    while let Step::Stall(delay, inner) = step {
        sleep(cx.now(), delay).await;
        if cx.is_cancel_requested() {
            return Err(ResolveError::Cancelled {
                name: name.to_owned(),
            });
        }
        step = *inner;
    }
    match step {
        Step::Answer(addrs) => Resolved::new(name, Source::System, addrs),
        Step::Empty => Err(ResolveError::NoAddresses {
            name: name.to_owned(),
        }),
        Step::Fail(kind, message) => Err(ResolveError::Failed {
            name: name.to_owned(),
            source: io::Error::new(kind, message),
        }),
        Step::NoSuchName | Step::Stall(..) => Err(ResolveError::NoSuchName {
            name: name.to_owned(),
        }),
    }
}

impl Resolve for ScriptedResolver {
    async fn resolve(&self, cx: &Cx, name: &str) -> Result<Resolved, ResolveError> {
        let step = self.begin(name, cx.now());
        play(cx, &normalize_name(name), step).await
    }
}

#[cfg(test)]
mod tests {
    use teapot_engine::upstream::resolve::{PinTable, PinnedFirst};

    use super::*;
    use crate::driver::Lab;
    use crate::seed_loop::SeedLoop;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test address")
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// The gate's view: what a name resolved to, per call.
    type Seen = Vec<Result<Vec<IpAddr>, String>>;

    async fn ask(r: &impl Resolve, cx: &Cx, name: &str) -> Result<Vec<IpAddr>, String> {
        r.resolve(cx, name)
            .await
            .map(|a| a.addrs)
            .map_err(|e| e.to_string())
    }

    #[test]
    fn the_answer_changes_between_calls_and_both_queries_are_recorded_with_virtual_time() {
        let resolver = ScriptedResolver::new().script(
            "rebind.test",
            [
                Step::answer([ip("192.0.2.10")]),
                Step::answer([ip("127.0.0.1"), ip("::1")]),
            ],
        );
        let shared = resolver.clone();
        let run = Lab::new("rebinding").run(1, move |cx| async move {
            let first = ask(&resolver, &cx, "rebind.test").await;
            sleep(cx.now(), ms(250)).await;
            let second = ask(&resolver, &cx, "Rebind.Test.").await;
            let third = ask(&resolver, &cx, "rebind.test").await;
            (first, second, third)
        });
        let (first, second, third) = run.output;
        assert_eq!(first, Ok(vec![ip("192.0.2.10")]));
        // Order is kept, and the last step repeats.
        assert_eq!(second, Ok(vec![ip("127.0.0.1"), ip("::1")]));
        assert_eq!(third, second);
        let q = shared.queries_for("rebind.test");
        assert_eq!(q.len(), 3);
        assert_eq!(q[0].at, Time::from_nanos(0));
        assert_eq!(q[1].at, Time::from_nanos(250_000_000));
        assert_eq!(q[2].at, Time::from_nanos(250_000_000));
        assert_eq!(q.iter().map(|q| q.index).collect::<Vec<_>>(), [0, 1, 2]);
        assert!(q.iter().all(|q| q.name == "rebind.test"));
    }

    #[test]
    fn answers_name_their_source_and_keep_order() {
        let resolver = ScriptedResolver::new().script(
            "multi.test",
            [Step::answer([
                ip("192.0.2.3"),
                ip("192.0.2.1"),
                ip("192.0.2.2"),
            ])],
        );
        let run = Lab::new("order").run(1, move |cx| async move {
            resolver.resolve(&cx, "multi.test").await.expect("answer")
        });
        assert_eq!(run.output.source, Source::System);
        assert_eq!(
            run.output.addrs,
            [ip("192.0.2.3"), ip("192.0.2.1"), ip("192.0.2.2")]
        );
    }

    #[test]
    fn unscripted_empty_and_failing_names_are_typed_errors() {
        let resolver = ScriptedResolver::new()
            .script("empty.test", [Step::Empty])
            .script(
                "down.test",
                [Step::Fail(
                    io::ErrorKind::TimedOut,
                    "resolver timed out".into(),
                )],
            )
            .script("gone.test", [Step::NoSuchName]);
        let shared = resolver.clone();
        let run = Lab::new("errors").run(1, move |cx| async move {
            let mut kinds = Vec::new();
            for name in ["nobody.test", "gone.test", "empty.test", "down.test"] {
                kinds.push(resolver.resolve(&cx, name).await.expect_err("fails"));
            }
            kinds
        });
        let [unscripted, gone, empty, down] = run.output.try_into().expect("four errors");
        assert!(unscripted.is_no_such_name(), "unscripted: {unscripted}");
        assert!(gone.is_no_such_name());
        assert!(matches!(empty, ResolveError::NoAddresses { .. }));
        assert!(
            matches!(&down, ResolveError::Failed { source, .. } if source.kind() == io::ErrorKind::TimedOut)
        );
        assert!(!down.is_no_such_name());
        assert_eq!(shared.queries().len(), 4, "failures are recorded too");
    }

    #[test]
    fn a_stall_waits_in_virtual_time_without_wall_time() {
        let resolver = ScriptedResolver::new().script(
            "slow.test",
            [Step::answer([ip("192.0.2.9")]).after(Duration::from_secs(30))],
        );
        let shared = resolver.clone();
        let wall = std::time::Instant::now();
        let run = Lab::new("stall").run(1, move |cx| async move {
            let got = ask(&resolver, &cx, "slow.test").await;
            (got, cx.now())
        });
        assert_eq!(run.output.0, Ok(vec![ip("192.0.2.9")]));
        assert_eq!(run.output.1, Time::from_nanos(30_000_000_000));
        assert_eq!(shared.queries()[0].at, Time::from_nanos(0));
        assert!(wall.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_stalled_lookup_can_be_timed_out_by_the_caller() {
        let resolver = ScriptedResolver::new().script(
            "slow.test",
            [Step::answer([ip("192.0.2.9")]).after(Duration::from_secs(60))],
        );
        let run = Lab::new("stall timeout").run(1, move |cx| async move {
            let lookup = Box::pin(resolver.resolve(&cx, "slow.test"));
            asupersync::time::timeout(cx.now(), Duration::from_secs(2), lookup)
                .await
                .is_err()
        });
        assert!(run.output, "the 2 s timeout fires before the 60 s stall");
        assert_eq!(run.report.now_nanos, 2_000_000_000);
    }

    #[test]
    fn two_tasks_stalling_on_different_names_finish_in_virtual_time_order() {
        let resolver = ScriptedResolver::new()
            .script("a.test", [Step::answer([ip("192.0.2.1")]).after(ms(300))])
            .script("b.test", [Step::answer([ip("192.0.2.2")]).after(ms(100))]);
        let shared = resolver.clone();
        let run = Lab::new("two stalls").run(3, move |cx| async move {
            let order = Arc::new(Mutex::new(Vec::new()));
            let mut handles = Vec::new();
            for name in ["a.test", "b.test"] {
                let r = resolver.clone();
                let order = Arc::clone(&order);
                handles.push(
                    cx.spawn(move |cx| async move {
                        let got = r.resolve(&cx, name).await.expect("answer");
                        order
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push((got.name, cx.now()));
                    })
                    .expect("spawn"),
                );
            }
            for mut handle in handles {
                handle.join(&cx).await.expect("join");
            }
            order.lock().unwrap_or_else(PoisonError::into_inner).clone()
        });
        assert_eq!(
            run.output,
            [
                ("b.test".to_owned(), Time::from_nanos(100_000_000)),
                ("a.test".to_owned(), Time::from_nanos(300_000_000)),
            ]
        );
        assert_eq!(shared.queries().len(), 2);
    }

    /// Two tasks race to resolve the same rebinding name. Which one gets the
    /// first answer depends on the schedule, so it depends on the seed, and
    /// never on anything else.
    fn racing_scenario(seed: u64) -> crate::driver::Run<Vec<(usize, Vec<IpAddr>)>> {
        let lab = Lab::new("racing resolvers").workers(2);
        lab.run(seed, |cx| async move {
            let resolver = ScriptedResolver::new().script(
                "race.test",
                [
                    Step::answer([ip("192.0.2.1")]),
                    Step::answer([ip("192.0.2.2")]),
                ],
            );
            let out = Arc::new(Mutex::new(Vec::new()));
            let mut handles = Vec::new();
            for id in 0..4usize {
                let r = resolver.clone();
                let out = Arc::clone(&out);
                handles.push(
                    cx.spawn(move |cx| async move {
                        asupersync::runtime::yield_now().await;
                        let got = r.resolve(&cx, "race.test").await.expect("answer");
                        out.lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push((id, got.addrs));
                    })
                    .expect("spawn"),
                );
            }
            for mut handle in handles {
                handle.join(&cx).await.expect("join");
            }
            out.lock().unwrap_or_else(PoisonError::into_inner).clone()
        })
    }

    #[test]
    fn who_gets_which_answer_is_deterministic_per_seed_and_varies_across_seeds() {
        let summary = SeedLoop::new(0..40).check(racing_scenario);
        assert!(summary.distinct_schedules >= 2);
        // Whatever the interleaving, exactly one task saw the first answer.
        for seed in 0..10 {
            let got = racing_scenario(seed).output;
            let firsts = got.iter().filter(|(_, a)| a[0] == ip("192.0.2.1")).count();
            assert_eq!(firsts, 1, "seed {seed}: {got:?}");
        }
    }

    #[test]
    fn rebinding_script_is_deterministic_across_seeds() {
        let summary = SeedLoop::new(0..20)
            .min_distinct_schedules(1)
            .check(|seed| {
                Lab::new("rebind loop").run(seed, |cx| async move {
                    let r = ScriptedResolver::new().script(
                        "x.test",
                        [
                            Step::answer([ip("192.0.2.1")]),
                            Step::answer([ip("10.0.0.1")]),
                        ],
                    );
                    let mut seen: Seen = Vec::new();
                    for _ in 0..3 {
                        seen.push(ask(&r, &cx, "x.test").await);
                        sleep(cx.now(), ms(10)).await;
                    }
                    (seen, r.queries())
                })
            });
        assert_eq!(summary.seeds, 20);
    }

    #[test]
    fn pinned_names_win_and_are_never_asked_of_the_fallback() {
        let mut pins = PinTable::new();
        pins.pin("Pinned.Test", vec![ip("192.0.2.77")]);
        let fallback = ScriptedResolver::new()
            .script("pinned.test", [Step::answer([ip("203.0.113.1")])])
            .script("other.test", [Step::answer([ip("203.0.113.2")])]);
        let shared = fallback.clone();
        let combined = PinnedFirst::new(pins, fallback);
        let run = Lab::new("pins").run(1, move |cx| async move {
            let pinned = combined.resolve(&cx, "pinned.test.").await.expect("pinned");
            let other = combined.resolve(&cx, "other.test").await.expect("system");
            let missing = combined
                .resolve(&cx, "missing.test")
                .await
                .expect_err("none");
            (pinned, other, missing)
        });
        let (pinned, other, missing) = run.output;
        assert_eq!(pinned.source, Source::Pinned);
        assert_eq!(pinned.addrs, [ip("192.0.2.77")]);
        assert_eq!(other.source, Source::System);
        assert_eq!(other.addrs, [ip("203.0.113.2")]);
        assert!(
            missing.is_no_such_name(),
            "the fallback's error passes through"
        );
        let asked: Vec<String> = shared.queries().into_iter().map(|q| q.name).collect();
        assert_eq!(
            asked,
            ["other.test", "missing.test"],
            "no query for the pin"
        );
    }
}
