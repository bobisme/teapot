//! The watchdog thread: finds a Lua state whose thread no longer makes
//! progress (bn-240q).
//!
//! The instruction hook cannot reach everything a script can run: a
//! `__close` handler or a native call runs with no hook (see "What a hook
//! alone cannot reach" in `limits.rs`). A state stuck there holds its
//! thread for ever. The watchdog sees that from outside, through each
//! state's [`Gauge`]: the same run (call, resume or top level) seen at every
//! tick for longer than its [`Rule`]'s bound is reported once, by its id,
//! to the engine's callback, which abandons the thread and starts a fresh
//! state (`engine/lua/watchdog.rs`). The watchdog itself only reports.
//!
//! One std thread for every state of an engine, named [`THREAD_NAME`]
//! (not `lua-*`: it holds no Lua state). It wakes every [`TICK`] and reads
//! a few atomics per watched state: nothing runs on the Lua threads, so it
//! adds no cost per call or per instruction. Time is counted in ticks of a
//! `recv_timeout` on its stop channel (no clock is read), so a run is
//! reported no sooner than its bound, and later when the machine is so
//! loaded that the thread wakes late.
//!
//! Owner: bn-240q.

use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::limits::Gauge;

/// How often the watchdog looks.
pub const TICK: Duration = Duration::from_millis(50);

/// The watchdog thread's name.
pub const THREAD_NAME: &str = "teapot-luawatch";

/// When a run counts as stuck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// How long the same run may be seen before it is reported, whatever
    /// it does (a resume of the check state is at most its instruction
    /// budget plus native calls, so a generous bound is safe).
    pub bound: Duration,
    /// A shorter bound counted only while the limiter has tripped (budget
    /// spent, stopping, halted): once tripped a run should end within
    /// microseconds. `None`: only [`Rule::bound`] counts.
    pub tripped_bound: Option<Duration>,
}

impl Rule {
    /// A rule with one bound.
    #[must_use]
    pub const fn after(bound: Duration) -> Self {
        Self {
            bound,
            tripped_bound: None,
        }
    }
}

/// A state the watchdog reports as stuck.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stuck {
    /// The slot it was watched under ([`Watchdog::watch`]).
    pub slot: usize,
    /// The id of the run that did not end ([`Gauge::running`]).
    pub run: u64,
    /// What the gauge's label said then ([`Gauge::label`]).
    pub label: Option<String>,
    /// The bound it passed: [`Rule::bound`], or [`Rule::tripped_bound`]
    /// when the run had tripped.
    pub bound: Duration,
    /// It passed the tripped bound.
    pub tripped: bool,
}

/// What the watchdog is told about stuck states. Called on its thread.
pub type Report = Box<dyn FnMut(Stuck) + Send>;

struct Watched {
    gauge: Gauge,
    rule: Rule,
    /// The run seen at the last tick, how long it has been seen, and how
    /// long it has been seen tripped (`None`: not tripped at the last tick).
    seen: Option<(u64, Duration, Option<Duration>)>,
    /// The run already reported (reported once).
    reported: Option<u64>,
}

type Slots = Arc<Mutex<Vec<Option<Watched>>>>;

/// The engine's handle on the watchdog thread.
pub struct Watchdog {
    slots: Slots,
    stop: Mutex<Option<Sender<()>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    #[cfg(feature = "test-watchdog")]
    manual: Mutex<Option<Manual>>,
}

#[cfg(feature = "test-watchdog")]
struct Manual {
    clock: Box<dyn Fn() -> Duration + Send>,
    last: Duration,
    report: Report,
}

impl std::fmt::Debug for Watchdog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watchdog").finish_non_exhaustive()
    }
}

impl Watchdog {
    /// Starts the thread with nothing watched; `report` hears every stuck
    /// run. A watchdog that could not start (the OS refused the thread)
    /// watches nothing and says so in the log.
    #[must_use]
    pub fn start(report: Report) -> Self {
        Self::start_ticking(TICK, report)
    }

    /// [`Watchdog::start`] with another tick (tests).
    #[must_use]
    pub fn start_ticking(tick: Duration, mut report: Report) -> Self {
        let slots: Slots = Arc::default();
        let (stop, stopped) = mpsc::channel::<()>();
        let watched = Arc::clone(&slots);
        let thread = std::thread::Builder::new()
            .name(THREAD_NAME.to_owned())
            .spawn(move || {
                // A message or a closed channel ends the loop.
                while stopped.recv_timeout(tick) == Err(RecvTimeoutError::Timeout) {
                    report_stuck(&watched, tick, &mut report);
                }
            });
        let thread = match thread {
            Ok(thread) => Some(thread),
            Err(e) => {
                tracing::error!(error = %e, "the Lua watchdog did not start: a stuck Lua state will not be replaced");
                None
            }
        };
        Self {
            slots,
            stop: Mutex::new(Some(stop)),
            thread: Mutex::new(thread),
            #[cfg(feature = "test-watchdog")]
            manual: Mutex::new(None),
        }
    }

    /// A watchdog whose caller advances the monotonic clock and samples it in tests.
    #[cfg(feature = "test-watchdog")]
    #[doc(hidden)]
    #[must_use]
    pub fn manual(clock: Box<dyn Fn() -> Duration + Send>, report: Report) -> Self {
        let last = clock();
        Self {
            slots: Arc::default(),
            stop: Mutex::new(None),
            thread: Mutex::new(None),
            manual: Mutex::new(Some(Manual {
                clock,
                last,
                report,
            })),
        }
    }

    /// Observe the watched states at the current manual time and report
    /// anything newly stuck. `None` means manual sampling is unavailable.
    #[cfg(feature = "test-watchdog")]
    #[doc(hidden)]
    #[must_use]
    pub fn sample(&self) -> Option<usize> {
        let mut guard = self.manual.lock().unwrap_or_else(PoisonError::into_inner);
        let manual = guard.as_mut()?;
        let now = (manual.clock)();
        let elapsed = now.saturating_sub(manual.last);
        manual.last = now;
        let reported = report_stuck(&self.slots, elapsed, &mut manual.report);
        drop(guard);
        Some(reported)
    }

    /// Watches `gauge` under `slot` with `rule`, replacing what that slot
    /// watched before (a fresh state after a replacement).
    pub fn watch(&self, slot: usize, gauge: Gauge, rule: Rule) {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if slots.len() <= slot {
            slots.resize_with(slot + 1, || None);
        }
        slots[slot] = Some(Watched {
            gauge,
            rule,
            seen: None,
            reported: None,
        });
    }

    /// Stops watching `slot`.
    pub fn unwatch(&self, slot: usize) {
        if let Some(s) = self
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(slot)
        {
            *s = None;
        }
    }

    /// Ends the thread and joins it (it ends within one tick: it never
    /// waits on a Lua thread). Safe to call more than once.
    pub fn stop(&self) {
        #[cfg(feature = "test-watchdog")]
        drop(
            self.manual
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        drop(
            self.stop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        let thread = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(thread) = thread
            && thread.join().is_err()
        {
            tracing::warn!("the Lua watchdog panicked");
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        // Never join here: a drop may run on an async worker. The closed
        // channel ends the thread within one tick.
        drop(
            self.stop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }
}

fn report_stuck(slots: &Slots, elapsed: Duration, report: &mut Report) -> usize {
    let stuck = look(slots, elapsed);
    let count = stuck.len();
    stuck.into_iter().for_each(report);
    count
}

/// One tick: what became stuck since the last.
fn look(slots: &Slots, tick: Duration) -> Vec<Stuck> {
    let mut out = Vec::new();
    let mut slots = slots.lock().unwrap_or_else(PoisonError::into_inner);
    for (slot, watched) in slots.iter_mut().enumerate() {
        let Some(w) = watched else { continue };
        let Some(run) = w.gauge.running() else {
            w.seen = None;
            continue;
        };
        let tripped = w.gauge.tripped();
        let (elapsed, before) = match w.seen {
            Some((seen, for_, tripped_for)) if seen == run => {
                (for_.saturating_add(tick), tripped_for)
            }
            _ => (Duration::ZERO, None),
        };
        // Counted from the first tick it is seen tripped, as a run is.
        let tripped_for =
            tripped.then(|| before.map_or(Duration::ZERO, |t| t.saturating_add(tick)));
        w.seen = Some((run, elapsed, tripped_for));
        if w.reported == Some(run) {
            continue;
        }
        let by_trip = w
            .rule
            .tripped_bound
            .filter(|b| tripped_for.is_some_and(|t| t >= *b));
        let passed = by_trip.or_else(|| (elapsed >= w.rule.bound).then_some(w.rule.bound));
        if let Some(bound) = passed {
            w.reported = Some(run);
            out.push(Stuck {
                slot,
                run,
                label: w.gauge.label(),
                bound,
                tripped: by_trip.is_some(),
            });
        }
    }
    drop(slots);
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use mlua::Lua;

    use super::*;
    use crate::limits::{Budget, Limiter, Raise, TopLevel};

    /// Hang guard only (WORKER rule 11).
    const HANG: Duration = Duration::from_secs(30);

    const NONE: [Stuck; 0] = [];

    const RAISE: Raise = Raise {
        limit: |_| mlua::Error::runtime("limit"),
        stop: || mlua::Error::runtime("stop"),
        top_level: |_| String::new(),
    };

    /// A limiter whose gauge the test drives by hand (no thread is stuck:
    /// a run is "running" from `fresh` until `settle`).
    fn state(limit: u64) -> (Lua, Limiter) {
        let lua = Lua::new();
        let limiter = Limiter::install(
            &lua,
            Budget::new(limit),
            Arc::new(AtomicBool::new(false)),
            RAISE,
        )
        .expect("install");
        (lua, limiter)
    }

    fn rule(ticks: u32, tripped_ticks: Option<u32>) -> Rule {
        Rule {
            bound: TICK * ticks,
            tripped_bound: tripped_ticks.map(|t| TICK * t),
        }
    }

    #[test]
    fn a_run_seen_past_its_bound_is_reported_once_and_a_new_run_is_not() {
        let (lua, limiter) = state(u64::MAX);
        let slots: Slots = Arc::default();
        let dog = Watchdog {
            slots: Arc::clone(&slots),
            stop: Mutex::new(None),
            thread: Mutex::new(None),
            #[cfg(feature = "test-watchdog")]
            manual: Mutex::new(None),
        };
        dog.watch(1, limiter.gauge().clone(), rule(3, None));
        // Idle: nothing, however long.
        for _ in 0..10 {
            assert_eq!(look(&slots, TICK), NONE);
        }
        limiter.fresh(&lua);
        let run = limiter.gauge().running().expect("running");
        // Seen at ticks 0, 1, 2: not yet; at tick 3 the bound is reached.
        for _ in 0..3 {
            assert_eq!(look(&slots, TICK), NONE);
        }
        let stuck = look(&slots, TICK);
        assert_eq!(
            stuck,
            [Stuck {
                slot: 1,
                run,
                label: None,
                bound: TICK * 3,
                tripped: false,
            }]
        );
        // Once only.
        for _ in 0..5 {
            assert_eq!(look(&slots, TICK), NONE);
        }
        // Runs that keep ending are progress: a new run starts the count
        // again.
        for _ in 0..10 {
            limiter.fresh(&lua);
            assert_eq!(look(&slots, TICK), NONE);
            limiter.settle(&lua);
        }
        dog.unwatch(1);
        limiter.fresh(&lua);
        for _ in 0..10 {
            assert_eq!(look(&slots, TICK), NONE, "unwatched");
        }
    }

    #[test]
    fn a_tripped_run_is_reported_at_the_short_bound_and_any_run_at_the_long_one() {
        let (lua, limiter) = state(u64::MAX);
        let slots: Slots = Arc::default();
        let dog = Watchdog {
            slots: Arc::clone(&slots),
            stop: Mutex::new(None),
            thread: Mutex::new(None),
            #[cfg(feature = "test-watchdog")]
            manual: Mutex::new(None),
        };
        dog.watch(0, limiter.gauge().clone(), rule(30, Some(2)));
        limiter.running(Some("crawl"));
        limiter.fresh(&lua);
        // A resume that runs long untripped (a long native call) is not
        // reported before the long bound.
        for _ in 0..20 {
            assert_eq!(look(&slots, TICK), NONE);
        }
        limiter
            .gauge()
            .halt_flag()
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(look(&slots, TICK), NONE);
        assert_eq!(look(&slots, TICK), NONE);
        let stuck = look(&slots, TICK);
        assert_eq!(stuck.len(), 1);
        assert_eq!(stuck[0].label.as_deref(), Some("crawl"));
        assert!(stuck[0].tripped);
        assert_eq!(stuck[0].bound, TICK * 2);
        // An untripped run is reported at the long bound.
        limiter
            .gauge()
            .halt_flag()
            .store(false, std::sync::atomic::Ordering::Relaxed);
        limiter.settle(&lua);
        limiter.fresh(&lua);
        for _ in 0..30 {
            assert_eq!(look(&slots, TICK), NONE);
        }
        let stuck = look(&slots, TICK);
        assert_eq!(stuck.len(), 1);
        assert!(!stuck[0].tripped);
        assert_eq!(stuck[0].bound, TICK * 30);
    }

    #[test]
    fn the_thread_reports_and_stops() {
        let (lua, limiter) = state(u64::MAX);
        let (tx, rx) = mpsc::channel();
        let dog = Watchdog::start_ticking(
            Duration::from_millis(1),
            Box::new(move |stuck| {
                let _ = tx.send(stuck);
            }),
        );
        dog.watch(
            0,
            limiter.gauge().clone(),
            Rule::after(Duration::from_millis(5)),
        );
        limiter.fresh(&lua);
        let stuck = rx.recv_timeout(HANG).expect("reported");
        assert_eq!(Some(stuck.run), limiter.gauge().running());
        dog.stop();
        dog.stop();
    }
}
