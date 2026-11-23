//! A command that waits never holds the rest of the TUI (bn-f6h6).
//!
//! The stand-in engine holds every call whose arguments say `wait: true`
//! until the test lets it go (or the TUI hangs up on it), and answers every
//! other call at once, recording all of them. The simulator runs on its own
//! thread; this thread is the watchdog: a TUI that blocks behind a waiting
//! call never reports back, and the watchdog lets the engine go and fails.
//!
//! - The stop key reaches the engine at once, before any tick, in every
//!   state a wait can be in (written first: on main the TUI's thread was
//!   stuck inside the waiting call, and the watchdog failed it).
//! - A second command is sent, and the views' reads go on, while a command
//!   waits.
//! - Esc on the note hangs up the waiting call (the engine sees its caller
//!   go), says what ending the wait means, and shows no answer; Enter keeps
//!   waiting in the background, and the answer opens when it comes.
//! - The client: a slow call in flight on one thread holds no other call.
//!
//! Owner: bn-f6h6.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use serde_json::json;
use teapot_api::registry::{CommandError, Envelope, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, Cancel, CommandClient, SharedClient};
use teapot_tui::overlays::result::waiting;
use teapot_tui::render_backend::{Key, KeyCode, LogBuffer, Simulator};

use super::support::{LARGE, SMALL, assert_snapshot, done, noise_count_reply};

/// A hang guard, not a performance bound.
const GUARD: Duration = Duration::from_secs(20);

#[derive(Debug, Default)]
struct State {
    calls: Vec<Call>,
    /// Waiting calls in the engine now.
    waiting: usize,
    /// Every waiting call is let go.
    released: bool,
    /// Waiting calls whose caller hung up, by command.
    hung_up: Vec<String>,
    /// Calls named here are held as a waiting call is (a slow command).
    slow: Vec<String>,
}

/// The stand-in engine. Cloning gives another handle to the same engine.
#[derive(Debug, Clone, Default)]
struct Engine(Arc<(Mutex<State>, Condvar)>);

impl Engine {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until `ready` holds, up to [`GUARD`]. False when it never did.
    fn until(&self, ready: impl Fn(&State) -> bool) -> bool {
        let (state, _) = self
            .0
            .1
            .wait_timeout_while(self.state(), GUARD, |s| !ready(s))
            .unwrap_or_else(PoisonError::into_inner);
        ready(&state)
    }

    fn release(&self) {
        self.state().released = true;
        self.0.1.notify_all();
    }

    fn sent(&self, command: &str) -> usize {
        self.state()
            .calls
            .iter()
            .filter(|c| c.command == command)
            .count()
    }

    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }
}

impl Engine {
    /// One call: answered at once, or held until let go or hung up on.
    fn serve(&self, call: &Call, gone: &Arc<AtomicBool>) -> Result<Envelope, CommandError> {
        let mut state = self.state();
        state.calls.push(call.clone());
        self.0.1.notify_all();
        if let Some(count) = noise_count_reply(call) {
            return Ok(count);
        }
        if call.args["wait"] != json!(true) && !state.slow.contains(&call.command) {
            return Ok(done());
        }
        state.waiting += 1;
        self.0.1.notify_all();
        while !state.released && !gone.load(Ordering::SeqCst) {
            state = self.0.1.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        state.waiting -= 1;
        let hung_up = gone.load(Ordering::SeqCst);
        if hung_up {
            state.hung_up.push(call.command.clone());
        }
        drop(state);
        self.0.1.notify_all();
        if hung_up {
            return Err(CommandError::system(
                "connection-lost",
                "the connection to the engine was lost",
            ));
        }
        Ok(done())
    }
}

impl CommandClient for Engine {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.serve(call, &Arc::new(AtomicBool::new(false)))
    }

    /// As the attached client: a connection per call.
    fn independent(&self) -> Option<Box<dyn CommandClient>> {
        Some(Box::new(self.clone()))
    }

    /// As the attached client: the cancel hangs the call's connection up.
    fn call_cancellable(&mut self, call: &Call, cancel: &Cancel) -> Result<Envelope, CommandError> {
        let gone = Arc::new(AtomicBool::new(false));
        let engine = self.clone();
        let flag = Arc::clone(&gone);
        cancel.on_cancel(move || {
            flag.store(true, Ordering::SeqCst);
            // Under the lock, so a call about to wait sees it.
            let _state = engine.state();
            engine.0.1.notify_all();
        });
        self.serve(call, &gone)
    }
}

const fn enter() -> Key {
    Key::new(KeyCode::Enter)
}

fn run_line(sim: &mut Simulator<App>, line: &str) {
    sim.key(Key::char(':'));
    sim.type_text(line);
    sim.key(enter());
}

/// Runs `script` on the simulator's own thread with `engine` as the TUI's
/// engine; fails with `what` when that thread does not finish (it is stuck
/// behind a waiting call).
fn watched(engine: &Engine, what: &str, script: impl FnOnce(&Engine) + Send + 'static) {
    let (tx, rx) = mpsc::channel();
    let inside = engine.clone();
    let tui = thread::spawn(move || {
        script(&inside);
        let _ = tx.send(());
    });
    let finished = rx.recv_timeout(GUARD).is_ok();
    // Let every waiting call go, so a stuck thread can end.
    engine.release();
    let outcome = tui.join();
    assert!(finished, "the TUI's thread was stuck: {what}");
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

/// Presses the stop key and checks the engine has the stop before any tick.
fn stop_reaches_the_engine(sim: &mut Simulator<App>, engine: &Engine, state: &str) {
    let before = engine.sent("stop");
    sim.key(Key::ctrl('x'));
    assert!(
        engine.until(|s| s.calls.iter().filter(|c| c.command == "stop").count() > before),
        "the stop key did not reach the engine ({state})"
    );
}

fn app(engine: &Engine) -> Simulator<App> {
    Simulator::new(App::new(LogBuffer::default()).with_client(engine.handle()))
}

/// One tick of the app's own period.
fn tick(sim: &mut Simulator<App>) {
    let period = sim.tick_period().expect("the app ticks");
    sim.advance(period);
}

/// Lets every waiting call go and takes the answers in.
fn finish(sim: &mut Simulator<App>, engine: &Engine) {
    engine.release();
    assert!(sim.model().waits().settle(GUARD), "the waits ended");
    tick(sim);
}

#[test]
fn the_stop_key_reaches_the_engine_at_once_while_a_command_waits() {
    let engine = Engine::default();
    watched(
        &engine,
        "the stop key did not reach the engine while a command waited",
        |engine| {
            let mut sim = app(engine);
            // A capture that waits, its note on top.
            run_line(&mut sim, "sessions capture alice --wait");
            assert!(engine.until(|s| s.waiting == 1), "the capture is waiting");
            assert_eq!(sim.model().overlays().top(), Some(waiting::NAME));
            stop_reaches_the_engine(&mut sim, engine, "a capture waits, its note on top");
            assert_eq!(
                sim.model().overlays().top(),
                Some(waiting::NAME),
                "the stop key leaves the note open"
            );

            // The note sent to the background, the `:` line open over the view.
            sim.key(enter());
            assert_eq!(sim.model().overlays().top(), None);
            sim.key(Key::char(':'));
            sim.type_text("scope li");
            assert_eq!(sim.model().overlays().top(), Some("command"));
            stop_reaches_the_engine(
                &mut sim,
                engine,
                "a wait in the background, the : line open",
            );
            sim.key(Key::new(KeyCode::Esc));
            sim.key(Key::new(KeyCode::Esc));

            // A second wait: a scan started with --wait, its note on top.
            run_line(&mut sim, "scan start --wait");
            assert!(engine.until(|s| s.waiting == 2), "two commands wait");
            stop_reaches_the_engine(&mut sim, engine, "two waits, a job's note on top");

            // A result open over the view while both still wait.
            sim.key(enter());
            run_line(&mut sim, "scope list");
            assert_eq!(sim.model().overlays().top(), Some("result"));
            stop_reaches_the_engine(&mut sim, engine, "two waits, a result on top");
            assert_eq!(sim.model().waits().in_flight(), 2, "nothing ended a wait");
            finish(&mut sim, engine);
        },
    );
}

#[test]
fn a_second_command_is_sent_and_the_views_read_while_a_command_waits() {
    let engine = Engine::default();
    watched(
        &engine,
        "a command or a read was held behind a waiting command",
        |engine| {
            let mut sim = app(engine);
            run_line(&mut sim, "sessions capture alice --wait");
            assert!(engine.until(|s| s.waiting == 1), "the capture is waiting");
            // The views' reads go on under the note: the first tick reads
            // the engine's status.
            assert_eq!(engine.sent("proxy.status"), 0);
            tick(&mut sim);
            assert!(engine.sent("proxy.status") >= 1, "the status was read");
            assert_eq!(sim.model().overlays().top(), Some(waiting::NAME));
            // Enter: wait in the background; a second command is sent and
            // answered while the first still waits.
            sim.key(enter());
            let before = engine.sent("scope.list");
            run_line(&mut sim, "scope list");
            assert_eq!(
                engine.sent("scope.list"),
                before + 1,
                "the second command was sent"
            );
            assert_eq!(sim.model().overlays().top(), Some("result"));
            assert_eq!(engine.state().waiting, 1, "the capture still waits");
            sim.key(Key::new(KeyCode::Esc));
            // The capture's answer opens when it comes.
            finish(&mut sim, engine);
            assert_eq!(sim.model().overlays().top(), Some("result"));
            let text = sim.screen(LARGE.0, LARGE.1).text();
            assert!(text.contains("sessions capture"), "{text}");
        },
    );
}

#[test]
fn esc_on_the_note_hangs_up_says_what_it_means_and_shows_no_answer() {
    let engine = Engine::default();
    watched(&engine, "Esc did not end the wait", |engine| {
        let mut sim = app(engine);
        run_line(&mut sim, "sessions capture alice --wait --timeout 90");
        assert!(engine.until(|s| s.waiting == 1), "the capture is waiting");
        assert_snapshot("waiting_capture_80x24", &sim.screen(SMALL.0, SMALL.1));
        assert_snapshot("waiting_capture_160x48", &sim.screen(LARGE.0, LARGE.1));
        // Other keys do nothing; Esc hangs up.
        sim.key(Key::char('x'));
        assert_eq!(sim.model().overlays().top(), Some(waiting::NAME));
        sim.key(Key::new(KeyCode::Esc));
        assert_eq!(sim.model().overlays().top(), None);
        assert!(
            engine.until(|s| s.hung_up == ["sessions.capture"]),
            "the engine saw its caller go"
        );
        assert!(sim.model().waits().settle(GUARD), "the wait ended");
        assert_eq!(engine.state().waiting, 0);
        tick(&mut sim);
        assert_eq!(sim.model().overlays().top(), None, "no answer is shown");
        let text = sim.screen(LARGE.0, LARGE.1).text();
        assert!(
            text.contains("stopped waiting for a login as alice: no session was stored"),
            "{text}"
        );

        // A job started with --wait: the note says the job goes on and how
        // to stop it; Esc ends only the waiting.
        run_line(&mut sim, "scan start --wait");
        assert!(
            engine.until(|s| s.waiting == 1),
            "the scan start is waiting"
        );
        assert_snapshot("waiting_scan_80x24", &sim.screen(SMALL.0, SMALL.1));
        sim.key(Key::new(KeyCode::Esc));
        assert!(
            engine.until(|s| s.hung_up.len() == 2),
            "the engine saw its caller go"
        );
        assert!(sim.model().waits().settle(GUARD), "the wait ended");
        tick(&mut sim);
        let text = sim.screen(LARGE.0, LARGE.1).text();
        assert!(text.contains("stopped waiting; the scan goes on"), "{text}");
        assert_eq!(engine.sent("scan.stop"), 0, "nothing stopped the scan");
        assert_eq!(engine.sent("stop"), 0);
    });
}

#[test]
fn each_waiting_command_says_what_ending_its_wait_means() {
    let note = |command: &str, args: serde_json::Value| {
        waiting::describe(&Call::new(command, args)).map(|w| w.esc().to_owned())
    };
    let capture = note("sessions.capture", json!({"name": "a", "wait": true}));
    assert!(capture.expect("a note").contains("no session is stored"));
    let paused = note("intercept.queue.list", json!({"wait": true}));
    assert!(paused.expect("a note").contains("nothing changes"));
    for (command, noun) in [
        ("scan.start", "scan"),
        ("crawl.start", "crawl"),
        ("fuzz.start", "fuzz run"),
    ] {
        let esc = note(command, json!({"wait": true})).expect("a note");
        assert!(esc.contains(&format!("the {noun} goes on")), "{esc}");
        assert!(esc.contains("Ctrl+x"), "{esc}");
    }
    // These run inside the wait in the engine: they end with it, and say so.
    let fuzz_macro = note("fuzz.start", json!({"wait": true, "macro": "login"})).expect("a note");
    assert!(fuzz_macro.contains("end the fuzz run"), "{fuzz_macro}");
    let compare = note("authz.compare", json!({"wait": true})).expect("a note");
    assert!(compare.contains("end the comparison"), "{compare}");
    // bn-3li3: a read that waits for the lead rules changes nothing.
    let leads = note("leads.list", json!({"wait": true})).expect("a note");
    assert!(leads.contains("nothing changes"), "{leads}");
    let what = waiting::describe(&Call::new(
        "leads.list",
        json!({"wait": true, "wait_timeout": 5}),
    ))
    .expect("a note");
    assert!(what.what().contains("lead rules"), "{}", what.what());
    assert!(note("leads.list", json!({})).is_none());
    // Without --wait nothing waits.
    assert!(note("scan.start", json!({})).is_none());
    assert!(note("sessions.list", json!({"wait": true})).is_none());
}

/// The client itself, on real threads as the program runs its tasks: a slow
/// call in flight (a replay to a slow host) holds neither the stop nor a
/// read.
#[test]
fn a_slow_call_in_flight_holds_no_other_call() {
    let engine = Engine::default();
    engine.state().slow.push("flows.replay".to_owned());
    let client = engine.handle();
    let slow = {
        let client = client.clone();
        thread::spawn(move || client.call(&Call::new("flows.replay", json!({"flow": 1}))))
    };
    assert!(engine.until(|s| s.waiting == 1), "the replay is in flight");
    let (tx, rx) = mpsc::channel();
    let other = {
        thread::spawn(move || {
            let stop = client.call(&Call::new("stop", json!({})));
            let read = client.call(&Call::new("proxy.status", json!({})));
            let _ = tx.send(stop.is_ok() && read.is_ok());
        })
    };
    let answered = rx.recv_timeout(GUARD);
    engine.release();
    other.join().expect("the stop's thread");
    slow.join()
        .expect("the replay's thread")
        .expect("the replay");
    assert_eq!(
        answered,
        Ok(true),
        "the stop and the read waited for the replay"
    );
}

/// Quitting ends every wait in flight: none outlives the TUI (with the
/// engine left running in this process, a capture would still take the next
/// login).
#[test]
fn quitting_hangs_up_every_wait() {
    let engine = Engine::default();
    watched(&engine, "quitting did not end the waits", |engine| {
        let mut sim = app(engine);
        run_line(&mut sim, "sessions capture alice --wait");
        sim.key(enter());
        run_line(&mut sim, "intercept queue list --wait");
        sim.key(enter());
        assert!(engine.until(|s| s.waiting == 2), "two commands wait");
        sim.key(Key::char('q'));
        assert!(!sim.is_running(), "the TUI quit");
        assert!(
            engine.until(|s| s.hung_up.len() == 2),
            "the engine saw both callers go"
        );
    });
}
