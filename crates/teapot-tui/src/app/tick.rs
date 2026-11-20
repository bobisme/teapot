//! The adaptive tick: 33 ms while flows arrive (a bridge Dirty) or within one
//! second of input, 250 ms otherwise.
//!
//! A 0.7.0 subscription message does not wake the loop, and every tick calls
//! `update(Tick)` and redraws (the runtime marks the model dirty on each
//! tick, whatever `update` returns, so a tick cannot be made free). The tick
//! period is therefore both the latency floor for engine events and the idle
//! CPU cost. The numbers are measured in `notes/m2-tick.md`.
//!
//! [`Tick`] is a pure state machine over a caller-supplied `Instant` and the
//! bridge's Dirty count, so its switching is tested with virtual time. The
//! app wraps every event in [`around`]: input records the time, and after the
//! event the machine says whether the period changes. A change is sent as
//! `Cmd::Tick` only when it differs from the current period, because the
//! runtime restarts its tick timer on every `Cmd::Tick`.
//!
//! Owner: bn-381.

use std::time::{Duration, Instant};

use super::{App, Msg};
use crate::render_backend::{Cmd, Event};

/// The period while flows arrive or the person is using the keyboard or mouse.
pub const ACTIVE: Duration = Duration::from_millis(33);

/// The period when nothing is happening.
pub const IDLE: Duration = Duration::from_millis(250);

/// How long after the last input the period stays [`ACTIVE`].
pub const INPUT_HOLD: Duration = Duration::from_secs(1);

/// The tick period state.
#[derive(Debug, Clone)]
pub struct Tick {
    period: Duration,
    last_input: Option<Instant>,
    seen_dirties: u64,
    /// A Dirty came since the last tick was evaluated.
    arrived: bool,
}

impl Default for Tick {
    fn default() -> Self {
        Self::new()
    }
}

impl Tick {
    /// Starts idle, as [`App`]'s `init` asks the runtime for.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            period: IDLE,
            last_input: None,
            seen_dirties: 0,
            arrived: false,
        }
    }

    /// The period the runtime has been asked for.
    #[must_use]
    pub const fn period(&self) -> Duration {
        self.period
    }

    /// A key, mouse or paste event happened at `now`.
    pub const fn input(&mut self, now: Instant) {
        self.last_input = Some(now);
    }

    /// Decides the period at `now`, given the bridge's Dirty count (flows
    /// arrive when it has moved) and whether this is a tick. Returns the new
    /// period when it changed.
    ///
    /// Any event can switch to [`ACTIVE`], so the first engine event does it
    /// at once. Only a tick switches back to [`IDLE`], and only when no Dirty
    /// came since the previous tick and the input hold is over.
    pub fn step(&mut self, now: Instant, dirties: u64, tick: bool) -> Option<Duration> {
        if dirties != self.seen_dirties {
            self.seen_dirties = dirties;
            self.arrived = true;
        }
        let typing = self
            .last_input
            .is_some_and(|at| now.saturating_duration_since(at) < INPUT_HOLD);
        let want = if self.arrived || typing { ACTIVE } else { IDLE };
        if tick {
            self.arrived = false;
        }
        if want == self.period || (want == IDLE && !tick) {
            return None;
        }
        self.period = want;
        Some(want)
    }
}

/// Runs `handle` on `event` with the tick bookkeeping around it: input starts
/// the hold, a chord that waited too long expires on a tick, and the period
/// is switched when the state machine says so.
pub(super) fn around(
    app: &mut App,
    event: Event,
    handle: impl FnOnce(&mut App, Event) -> Cmd<Msg>,
) -> Cmd<Msg> {
    let now = Instant::now();
    let input = matches!(event, Event::Key(_) | Event::Mouse(_) | Event::Paste(_));
    let tick = matches!(event, Event::Tick);
    if input {
        app.tick.input(now);
    }
    let mut cmds = Vec::new();
    if tick {
        // A chord times out on a tick, without the next key (bn-1vd).
        for dispatch in app.keymap.tick(now) {
            if let crate::render_backend::keys::Dispatch::Action(id) = dispatch {
                cmds.push(Cmd::Msg(Msg::Action(id)));
            }
        }
    }
    cmds.push(handle(app, event));
    // The handler ran first, so a Dirty it just counted is seen now.
    if let Some(period) = app.tick.step(now, app.bridge.dirties(), tick) {
        cmds.push(Cmd::Tick(period));
    }
    match cmds.len() {
        1 => cmds.pop().unwrap_or(Cmd::None),
        _ => Cmd::Batch(cmds),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(t0: Instant, ms: u64) -> Instant {
        t0 + Duration::from_millis(ms)
    }

    #[test]
    fn starts_idle_and_stays_idle() {
        let t0 = Instant::now();
        let mut t = Tick::new();
        assert_eq!(t.step(at(t0, 0), 0, true), None);
        assert_eq!(t.step(at(t0, 5000), 0, true), None);
        assert_eq!(t.period(), IDLE);
    }

    #[test]
    fn a_dirty_event_goes_active_before_any_tick() {
        let t0 = Instant::now();
        let mut t = Tick::new();
        assert_eq!(t.step(at(t0, 100), 1, false), Some(ACTIVE));
    }

    #[test]
    fn the_second_tick_without_a_dirty_goes_idle() {
        let t0 = Instant::now();
        let mut t = Tick::new();
        assert_eq!(t.step(at(t0, 100), 1, false), Some(ACTIVE));
        assert_eq!(
            t.step(at(t0, 133), 1, true),
            None,
            "the Dirty counts for this tick"
        );
        assert_eq!(t.step(at(t0, 166), 1, true), Some(IDLE));
    }

    #[test]
    fn a_dirty_before_each_tick_keeps_it_active() {
        let t0 = Instant::now();
        let mut t = Tick::new();
        for i in 1..50_u64 {
            t.step(at(t0, i * 33), i, false);
            t.step(at(t0, i * 33), i, true);
            assert_eq!(t.period(), ACTIVE);
        }
    }

    #[test]
    fn an_event_that_is_not_a_tick_never_goes_idle() {
        let t0 = Instant::now();
        let mut t = Tick::new();
        t.step(at(t0, 0), 1, true);
        assert_eq!(t.step(at(t0, 1), 1, true), Some(IDLE));
        t.input(at(t0, 3));
        assert_eq!(t.step(at(t0, 3), 1, false), Some(ACTIVE));
        assert_eq!(t.step(at(t0, 5000), 1, false), None, "waits for a tick");
        assert_eq!(t.step(at(t0, 5000), 1, true), Some(IDLE));
    }

    #[test]
    fn input_holds_active_for_one_second() {
        let t0 = Instant::now();
        let mut t = Tick::new();
        t.input(at(t0, 100));
        assert_eq!(t.step(at(t0, 100), 0, false), Some(ACTIVE));
        assert_eq!(t.step(at(t0, 1099), 0, true), None, "999 ms after the key");
        assert_eq!(
            t.step(at(t0, 1100), 0, true),
            Some(IDLE),
            "1000 ms after the key"
        );
    }

    #[test]
    fn later_input_extends_the_hold() {
        let t0 = Instant::now();
        let mut t = Tick::new();
        t.input(at(t0, 0));
        assert_eq!(t.step(at(t0, 0), 0, false), Some(ACTIVE));
        t.input(at(t0, 900));
        assert_eq!(t.step(at(t0, 1500), 0, true), None);
        assert_eq!(t.step(at(t0, 1900), 0, true), Some(IDLE));
    }

    #[test]
    fn arrival_keeps_active_past_the_input_hold() {
        let t0 = Instant::now();
        let mut t = Tick::new();
        t.input(at(t0, 0));
        assert_eq!(t.step(at(t0, 0), 0, false), Some(ACTIVE));
        assert_eq!(
            t.step(at(t0, 2000), 1, true),
            None,
            "flows arrived after input"
        );
        assert_eq!(t.period(), ACTIVE);
        assert_eq!(t.step(at(t0, 2033), 1, true), Some(IDLE));
    }
}
