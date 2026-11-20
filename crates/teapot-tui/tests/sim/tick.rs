//! The tick switching between 33 ms and 250 ms, in the simulator.
//!
//! The state machine's timing rules are unit-tested with virtual time in
//! `src/app/tick.rs`; these tests check the wiring through the real `App`:
//! the first period, input, Dirty, and the return to idle. The simulator does
//! not control `Instant`, so the one-second hold is crossed with a real
//! sleep. That is a wait, not a performance bound.
//!
//! Owner: bn-381.

use std::time::Duration;

use teapot_tui::app::tick::{ACTIVE, IDLE, INPUT_HOLD};
use teapot_tui::render_backend::{Event, Key};

use crate::support::app;

#[test]
fn starts_idle() {
    let sim = app();
    assert_eq!(sim.tick_period(), Some(IDLE));
    assert_eq!(IDLE, Duration::from_millis(250));
    assert_eq!(ACTIVE, Duration::from_millis(33));
}

#[test]
fn a_key_goes_active_and_idle_returns_after_the_hold() {
    let mut sim = app();
    sim.key(Key::char('j'));
    assert_eq!(sim.tick_period(), Some(ACTIVE));
    // A tick inside the hold keeps it active.
    sim.advance(ACTIVE);
    assert_eq!(sim.tick_period(), Some(ACTIVE));
    // Hang-free wait: the hold is measured on the real clock.
    std::thread::sleep(INPUT_HOLD + Duration::from_millis(100));
    sim.advance(ACTIVE);
    assert_eq!(sim.tick_period(), Some(IDLE));
}

#[test]
fn a_dirty_goes_active_on_the_first_event_and_idle_after_a_quiet_tick() {
    let mut sim = app();
    sim.event(&Event::Dirty);
    assert_eq!(sim.tick_period(), Some(ACTIVE));
    // The first tick still counts that Dirty; the next one has none.
    sim.advance(ACTIVE);
    assert_eq!(sim.tick_period(), Some(ACTIVE));
    sim.advance(ACTIVE);
    assert_eq!(sim.tick_period(), Some(IDLE));
}

#[test]
fn steady_dirties_keep_it_active() {
    let mut sim = app();
    for _ in 0..20 {
        sim.event(&Event::Dirty);
        sim.advance(ACTIVE);
        assert_eq!(sim.tick_period(), Some(ACTIVE));
    }
}

#[test]
fn idle_ticks_with_nothing_happening_stay_idle() {
    let mut sim = app();
    for _ in 0..10 {
        sim.advance(IDLE);
        assert_eq!(sim.tick_period(), Some(IDLE));
    }
}
