//! Lab clocks for the engine's [`Clock`] trait.
//!
//! [`LabClock`] is a fixed base date plus asupersync's virtual time. Virtual time
//! is the timer driver's time: it starts at 0 and moves only when the lab moves it
//! (a `sleep`, or the driver's auto advance). A test that sleeps for one virtual
//! hour therefore sees [`Clock::now_utc`] move by one hour, with no wall time spent.
//!
//! ## Reading virtual time from outside a task
//!
//! Virtual time lives in the runtime's timer driver, which is reachable only
//! through a task's `Cx` (the ambient `Cx::current()` while a task is being polled).
//! Code that rustls or a minter calls from inside a connection task has one. Code
//! outside any task (the scenario's closure before its first await, a helper thread,
//! the test body after the run) has none. So [`LabClock`] remembers the latest
//! virtual time it saw and returns that when no task is current. It never falls back
//! to the wall clock. To refresh the memory from a `Cx` you hold, call
//! [`LabClock::observe`].
//!
//! [`ManualClock`] is for plain unit tests without a runtime: set it or advance it.
//!
//! Owner: bn-2fs.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use teapot_engine::clock::{Clock, SharedClock};
use time::OffsetDateTime;
use time::macros::datetime;

/// The base date `LabClock::default` uses: far enough from any real date that a
/// stray wall-clock read shows up in a test.
pub const DEFAULT_BASE: OffsetDateTime = datetime!(2030-01-01 00:00:00 UTC);

/// A base date plus virtual time. Clones share the remembered time.
#[derive(Debug, Clone)]
pub struct LabClock {
    base: OffsetDateTime,
    last_seen_nanos: Arc<AtomicU64>,
}

impl LabClock {
    /// A clock that reads `base` at virtual time 0.
    #[must_use]
    pub fn new(base: OffsetDateTime) -> Self {
        Self {
            base,
            last_seen_nanos: Arc::new(AtomicU64::new(0)),
        }
    }

    /// This clock as a [`SharedClock`].
    #[must_use]
    pub fn shared(&self) -> SharedClock {
        Arc::new(self.clone())
    }

    /// The base date (the time at virtual time 0).
    #[must_use]
    pub const fn base(&self) -> OffsetDateTime {
        self.base
    }

    /// Virtual nanoseconds now: the current task's timer driver if there is one,
    /// otherwise the latest value seen. Never goes backwards.
    #[must_use]
    pub fn virtual_nanos(&self) -> u64 {
        let seen = Cx::current()
            .and_then(|cx| cx.timer_driver())
            .map(|driver| driver.now().as_nanos());
        seen.map_or_else(
            || self.last_seen_nanos.load(Ordering::SeqCst),
            |nanos| {
                self.last_seen_nanos
                    .fetch_max(nanos, Ordering::SeqCst)
                    .max(nanos)
            },
        )
    }

    /// Refresh the remembered virtual time from `cx`, for readers that run
    /// outside a task later (for example the test body after the run ends).
    pub fn observe(&self, cx: &Cx) {
        self.last_seen_nanos
            .fetch_max(cx.now().as_nanos(), Ordering::SeqCst);
    }
}

impl Default for LabClock {
    fn default() -> Self {
        Self::new(DEFAULT_BASE)
    }
}

impl Clock for LabClock {
    fn now_utc(&self) -> OffsetDateTime {
        // Saturating: u64 nanoseconds are about 584 years, far past any test.
        self.base + Duration::from_nanos(self.virtual_nanos())
    }

    fn monotonic(&self) -> Duration {
        Duration::from_nanos(self.virtual_nanos())
    }
}

/// A clock a unit test sets by hand. No runtime needed.
#[derive(Debug, Clone)]
pub struct ManualClock {
    state: Arc<Mutex<ManualState>>,
}

#[derive(Debug)]
struct ManualState {
    now: OffsetDateTime,
    mono: Duration,
}

impl ManualClock {
    /// A clock that reads `start` until told otherwise.
    #[must_use]
    pub fn new(start: OffsetDateTime) -> Self {
        Self {
            state: Arc::new(Mutex::new(ManualState {
                now: start,
                mono: Duration::ZERO,
            })),
        }
    }

    /// This clock as a [`SharedClock`].
    #[must_use]
    pub fn shared(&self) -> SharedClock {
        Arc::new(self.clone())
    }

    /// Move forward by `by`. Both readings advance.
    pub fn advance(&self, by: Duration) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.now += by;
        state.mono += by;
    }

    /// Set the date. The monotonic reading is unchanged: a jump of the calendar
    /// clock is not elapsed time.
    pub fn set(&self, now: OffsetDateTime) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .now = now;
    }
}

impl Clock for ManualClock {
    fn now_utc(&self) -> OffsetDateTime {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .now
    }

    fn monotonic(&self) -> Duration {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mono
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn manual_clock_sets_and_advances() {
        let clock = ManualClock::new(datetime!(2031-03-04 05:06:07 UTC));
        let shared = clock.shared();
        clock.advance(Duration::from_secs(3600));
        assert_eq!(shared.now_utc(), datetime!(2031-03-04 06:06:07 UTC));
        assert_eq!(shared.monotonic(), Duration::from_secs(3600));
        clock.set(datetime!(2040-01-01 00:00:00 UTC));
        assert_eq!(shared.now_utc(), datetime!(2040-01-01 00:00:00 UTC));
        assert_eq!(shared.monotonic(), Duration::from_secs(3600));
    }

    #[test]
    fn lab_clock_outside_a_task_returns_the_base_and_never_the_wall_clock() {
        let clock = LabClock::new(datetime!(2031-03-04 05:06:07 UTC));
        assert_eq!(clock.now_utc(), datetime!(2031-03-04 05:06:07 UTC));
        assert_eq!(clock.monotonic(), Duration::ZERO);
    }
}
