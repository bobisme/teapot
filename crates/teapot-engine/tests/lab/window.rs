//! Lab tests of the window checks and the self-stop before `valid_until`
//! (bn-33l, `gate::window`), on the lab clock (virtual time) with the gate
//! loaded from a real pass file and the virtual network.
//!
//! The sender stands in for bn-2gv's replay client and makes the calls it
//! will make: [`Window::admit`] with the request's `needed` time before
//! anything is dialled, then the stop path's ticket around every write and
//! wait. What reached a peer is read at the peer (`VirtualNet`).
//!
//! Owner: bn-33l.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::types::Time;
use teapot_api::registry::{CommandError, Exit, Failure};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::watch::{self, RECHECK_PERIOD};
use teapot_engine::gate::window::{Refused, RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::stop::{Interruption, StopController, StopReason, Ticket, Work, WorkKind};
use teapot_engine::upstream::dial::Dial;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::Peer;
use teapot_lab::vnet::{NetStream, VirtualNet};

/// A silent sink: it reads and never answers.
const SINK: &str = "192.0.2.20:81";

const FROM: &str = "2029-12-31T00:00:00Z";
/// One minute after the lab clock's base date (2030-01-01T00:00:00Z).
const UNTIL_60: &str = "2030-01-01T00:01:00Z";
/// Thirty seconds after the base date: an edit that narrows the window.
const UNTIL_30: &str = "2030-01-01T00:00:30Z";
/// Ninety seconds after the base date: an edit that would widen it.
const UNTIL_90: &str = "2030-01-01T00:01:30Z";
/// An hour after the base date.
const UNTIL_LATER: &str = "2030-01-01T01:00:00Z";

const SEC: u64 = 1_000_000_000;
const CHUNK: usize = 100;
const MAX_STEPS: u64 = 2_000_000;

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn pass_text(until: &str) -> String {
    format!(
        r#"format = 1
id = "window-lab"
name = "window lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "{FROM}"
valid_until = "{until}"
revoked = false

[[destination]]
label = "open"
address = "192.0.2.20"
protocol = "tcp"
ports = [81]
"#
    )
}

fn write_pass(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write pass");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// The gate over a pass file in `dir`, its stop path and its window.
struct World {
    net: VirtualNet,
    gate: Gate,
    stop: StopController,
    window: Window,
    pass: PathBuf,
}

fn world(dir: &Path, until: &str) -> World {
    let net = VirtualNet::new();
    net.peer(addr(SINK), Peer::silent());
    let clock = LabClock::default().shared();
    let pass = dir.join("engagement.pass.toml");
    write_pass(&pass, &pass_text(until));
    let gate = load::open(
        Some(&PassLocation {
            path: pass.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    let stop = StopController::new(gate.clone(), clock.clone());
    let window = Window::new(gate.clone(), stop.clone(), clock, RequestTime::default());
    World {
        net,
        gate,
        stop,
        window,
        pass,
    }
}

/// How a send ended.
#[derive(Debug)]
struct Sent {
    /// The interruption, or `None` when it finished.
    interrupted: Option<Interruption>,
    /// Virtual time when it ended.
    ended: Time,
}

/// Originated work under `ticket`: the address check, one chunk written,
/// then a wait for an answer the silent sink never gives (only a stop ends
/// it).
async fn send(cx: &Cx, net: &VirtualNet, gate: &Gate, ticket: &Ticket) -> Sent {
    let out = async {
        gate.check_address(addr(SINK), None, None)
            .expect("the pass lists it");
        let mut stream: NetStream = ticket
            .cut(cx, net.dial(cx, addr(SINK), Duration::from_secs(5)))
            .await?
            .expect("dial");
        ticket.check()?;
        ticket
            .cut(cx, stream.write_all(&[b'x'; CHUNK]))
            .await?
            .expect("write");
        ticket.sent(CHUNK as u64);
        let mut buf = [0_u8; 16];
        let _ = ticket.cut(cx, stream.read(&mut buf)).await?;
        Ok::<(), Interruption>(())
    }
    .await;
    Sent {
        interrupted: out.err(),
        ended: cx.now(),
    }
}

/// The sender as bn-2gv writes it: [`Window::admit`] with `needed`, then
/// [`send`] on its own task. A refusal returns before anything is dialled.
fn replay(
    cx: &Cx,
    w: &World,
    needed: Duration,
) -> Result<asupersync::runtime::TaskHandle<Sent>, Refused> {
    let ticket = w
        .window
        .admit(Work::new(WorkKind::Replay, "replay of flow 1"), needed)?;
    let (net, gate) = (w.net.clone(), w.gate.clone());
    Ok(cx
        .spawn(move |scx| async move {
            name_task(&scx, "replay");
            send(&scx, &net, &gate, &ticket).await
        })
        .expect("spawn sender"))
}

/// Sleeps until `at` seconds of virtual time from `start`.
async fn until_secs(cx: &Cx, start: Time, at: u64) {
    let now = cx.now().duration_since(start);
    if at * SEC > now {
        sleep(cx.now(), Duration::from_nanos(at * SEC - now)).await;
    }
}

/// The pass watch as the engine runs it, until `stop` is asked.
fn spawn_watch(
    cx: &Cx,
    gate: &Gate,
    stop: &ShutdownController,
) -> asupersync::runtime::TaskHandle<()> {
    let gate = gate.clone();
    let mut rx = stop.subscribe();
    cx.spawn(move |wcx| async move {
        name_task(&wcx, "pass watch");
        let mut watch = pin!(watch::run(&wcx, &gate, RECHECK_PERIOD, |_| {
            ControlFlow::Continue(())
        }));
        let mut stopped = pin!(async move { rx.wait().await });
        poll_fn(|task| {
            if watch.as_mut().poll(task).is_ready() {
                return Poll::Ready(());
            }
            stopped.as_mut().poll(task)
        })
        .await;
    })
    .expect("spawn watch")
}

/// The self-stop task, as the engine starts it. `enforced`: under playpen,
/// where the engine also shuts down; here that shutdown is a controller the
/// test reads, asked the way `window::shut_down_before_playpen` asks it.
fn spawn_self_stop(
    cx: &Cx,
    window: &Window,
    enforced: Option<Arc<ShutdownController>>,
    stop: &ShutdownController,
) -> asupersync::runtime::TaskHandle<Option<String>> {
    let window = window.clone();
    let rx = stop.subscribe();
    cx.spawn(move |scx| async move {
        name_task(&scx, "self-stop");
        let then = move |until: time::OffsetDateTime| {
            enforced.map(|engine| {
                engine.shutdown();
                format!("the window ends at {}", teapot_engine::text::stamp(until))
            })
        };
        window.self_stop(&scx, then, rx).await
    })
    .expect("spawn self-stop")
}

// ---- needed time: a replay the window would not cover reaches no peer ------------------------

#[derive(Debug)]
struct NeededRun {
    crossing: Refused,
    into_the_lead: Refused,
    many: Refused,
    bytes_after_refusals: u64,
    dials_after_refusals: usize,
    covered_bytes: u64,
    in_flight_after_refusals: usize,
}

#[test]
fn a_replay_whose_timeout_would_cross_valid_until_is_refused_and_reaches_no_peer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("window needed")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(5, move |cx| async move {
            let w = world(&path, UNTIL_60);
            let peers = w.net.start(&cx).expect("peers");
            let start = cx.now();
            until_secs(&cx, start, 40).await;
            // 40 s + 30 s crosses `valid_until` at 60 s: hallpass's refusal.
            let crossing = replay(&cx, &w, Duration::from_secs(30)).expect_err("crosses");
            // 40 s + 19 s ends before `valid_until` but after the self-stop
            // at 58 s, which would cut it: refused too.
            let into_the_lead = replay(&cx, &w, Duration::from_secs(19)).expect_err("lead");
            // `flows replay --times 3` of 10 s each: checked once first.
            let many = w
                .window
                .check_many(Duration::from_secs(10), 3)
                .map_err(Refused::from)
                .expect_err("three");
            let bytes_after_refusals = w.net.handle(addr(SINK)).bytes_received();
            let dials_after_refusals = w.net.dials_to(addr(SINK)).len();
            let in_flight_after_refusals = w.stop.in_flight().len();
            // 40 s + 15 s ends before the self-stop: sent.
            w.window
                .check_many(Duration::from_secs(5), 3)
                .expect("three of 5 s fit");
            let mut covered = replay(&cx, &w, Duration::from_secs(15)).expect("covered");
            sleep(cx.now(), Duration::from_millis(100)).await;
            let covered_bytes = w.net.handle(addr(SINK)).bytes_received();
            w.stop.stop(StopReason::Operator, "end of the test");
            let _ = covered.join(&cx).await;
            peers.stop(&cx).await;
            NeededRun {
                crossing,
                into_the_lead,
                many,
                bytes_after_refusals,
                dials_after_refusals,
                covered_bytes,
                in_flight_after_refusals,
            }
        });
    drop(dir);
    let r = run.output;
    for refused in [&r.crossing, &r.into_the_lead, &r.many] {
        assert_eq!(refused.reason(), "window-too-short", "{refused}");
        assert_eq!(CommandError::from(refused.clone()).exit(), Exit::Refused);
    }
    let Refused::Window(crossing) = &r.crossing else {
        panic!("{:?}", r.crossing);
    };
    let line = crossing.refusal.line();
    // hallpass's own refusal: the work, the time left and the window end.
    assert!(
        line.contains("up to 30 s")
            && line.contains("20 s remain")
            && line.contains("valid until 2030-01-01T00:01:00Z"),
        "names the needed time, the time left and the window end: {line}"
    );
    let lead = r.into_the_lead.to_string();
    assert!(
        lead.contains("2030-01-01T00:00:58Z")
            && lead.contains("2030-01-01T00:01:00Z")
            && lead.contains("only 18 s remain"),
        "names the self-stop, the window end and the time left: {lead}"
    );
    // Nothing of the refused replays reached the peer or stayed registered.
    assert_eq!(r.bytes_after_refusals, 0);
    assert_eq!(r.dials_after_refusals, 0);
    assert_eq!(r.in_flight_after_refusals, 0);
    // The covered one did.
    assert_eq!(r.covered_bytes, CHUNK as u64);
}

// ---- the self-stop 2 s before `valid_until`, with and without enforcement ----------------------

#[derive(Debug)]
struct SelfStopRun {
    start: Time,
    sent: Sent,
    returned: Option<String>,
    shutdown_requested: bool,
    history: Vec<(StopReason, u64)>,
    admit_after: Option<Refused>,
    bytes: u64,
}

fn self_stop_run(seed: u64, enforced: bool) -> SelfStopRun {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("window self-stop")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let w = world(&path, UNTIL_60);
            let peers = w.net.start(&cx).expect("peers");
            let start = cx.now();
            let engine = Arc::new(ShutdownController::new());
            let tasks = ShutdownController::new();
            let mut self_stop = spawn_self_stop(
                &cx,
                &w.window,
                enforced.then(|| Arc::clone(&engine)),
                &tasks,
            );
            // A send admitted early that only a stop ends.
            let mut sending = replay(&cx, &w, Duration::from_secs(1)).expect("admitted");
            let sent = sending.join(&cx).await.expect("sender");
            let returned = self_stop.join(&cx).await.expect("self-stop");
            let admit_after = replay(&cx, &w, Duration::ZERO).err();
            let bytes = w.net.handle(addr(SINK)).bytes_received();
            let history = w
                .stop
                .status()
                .history
                .iter()
                .map(|h| (h.reason, h.generation))
                .collect();
            tasks.shutdown();
            peers.stop(&cx).await;
            SelfStopRun {
                start,
                sent,
                returned,
                shutdown_requested: engine.is_shutting_down(),
                history,
                admit_after,
                bytes,
            }
        });
    drop(dir);
    run.output
}

#[test]
fn the_engine_stops_originated_traffic_2_s_before_valid_until_with_or_without_enforcement() {
    for (seed, enforced) in [(1, false), (2, true), (3, false), (4, true)] {
        let r = self_stop_run(seed, enforced);
        let cut = r.sent.interrupted.as_ref().expect("cut by the self-stop");
        assert_eq!(cut.reason, StopReason::WindowEnding, "{r:?}");
        assert_eq!(cut.reason.tag(), "window-ending");
        assert_eq!(cut.sent_before_stop, CHUNK as u64);
        // At 58 s of virtual time exactly: 2 s before `valid_until`.
        assert_eq!(r.sent.ended.duration_since(r.start), 58 * SEC, "{r:?}");
        assert_eq!(r.history, [(StopReason::WindowEnding, 1)]);
        assert_eq!(r.bytes, CHUNK as u64);
        // From then on nothing new is admitted, whatever its needed time.
        let refused = r.admit_after.as_ref().expect("refused after the self-stop");
        assert_eq!(refused.reason(), "window-ending", "{refused}");
        assert_eq!(CommandError::from(refused.clone()).exit(), Exit::Refused);
        // Under playpen the engine also shuts down (bn-wzw) and says why.
        assert_eq!(r.shutdown_requested, enforced, "{r:?}");
        if enforced {
            let why = r.returned.as_deref().expect("enforced: the reason");
            assert!(why.contains("2030-01-01T00:01:00Z"), "{why}");
        } else {
            assert_eq!(r.returned, None);
        }
    }
}

// ---- an edit that moves `valid_until` earlier moves the self-stop ---------------------------

fn edited_run(seed: u64, edit_to: &'static str) -> (u64, Option<String>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run =
        Lab::new("window edit")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let w = world(&path, UNTIL_60);
                let peers = w.net.start(&cx).expect("peers");
                let start = cx.now();
                let tasks = ShutdownController::new();
                let mut gate_watch = spawn_watch(&cx, &w.gate, &tasks);
                let mut self_stop = spawn_self_stop(&cx, &w.window, None, &tasks);
                let mut sending = replay(&cx, &w, Duration::from_secs(1)).expect("admitted");
                until_secs(&cx, start, 10).await;
                write_pass(&w.pass, &pass_text(edit_to));
                let sent = sending.join(&cx).await.expect("sender");
                let _ = self_stop.join(&cx).await;
                let self_stop_at = w.gate.status().window.map(|s| s.self_stop_at);
                tasks.shutdown();
                let _ = gate_watch.join(&cx).await;
                peers.stop(&cx).await;
                let cut = sent.interrupted.expect("cut");
                assert_eq!(cut.reason, StopReason::WindowEnding);
                (sent.ended.duration_since(start) / SEC, self_stop_at)
            });
    drop(dir);
    run.output
}

#[test]
fn an_edit_that_moves_valid_until_earlier_moves_the_self_stop_earlier() {
    for seed in [0, 9] {
        // `valid_until` 60 s -> 30 s at 10 s: the self-stop moves to 28 s.
        let (at, status) = edited_run(seed, UNTIL_30);
        assert_eq!(at, 28);
        assert_eq!(status.as_deref(), Some("2030-01-01T00:00:28Z"));
        // A later `valid_until` widens and is ignored: still 58 s.
        let (at, status) = edited_run(seed, UNTIL_90);
        assert_eq!(at, 58);
        assert_eq!(status.as_deref(), Some("2030-01-01T00:00:58Z"));
    }
}

// ---- after the window-end stop, resume exits 4 even with a later `valid_until` ------------------

#[test]
fn after_the_window_end_stop_resume_exits_4_even_if_valid_until_moved_later() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("window resume")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(11, move |cx| async move {
            let w = world(&path, UNTIL_60);
            let peers = w.net.start(&cx).expect("peers");
            let start = cx.now();
            let tasks = ShutdownController::new();
            let mut gate_watch = spawn_watch(&cx, &w.gate, &tasks);
            let mut self_stop = spawn_self_stop(&cx, &w.window, None, &tasks);
            let _ = self_stop.join(&cx).await;
            let stopped_at = cx.now().duration_since(start) / SEC;
            // The owner moves `valid_until` an hour later; the watch reads it.
            write_pass(&w.pass, &pass_text(UNTIL_LATER));
            until_secs(&cx, start, 59).await;
            let in_the_lead = w.stop.resume().expect_err("refused before the end");
            until_secs(&cx, start, 61).await;
            let after_the_end = w.stop.resume().expect_err("refused after the end");
            let latched = w.stop.latched().map(|l| (l.reason, l.resumable));
            let admit = w
                .window
                .admit(Work::new(WorkKind::Send, "x"), Duration::ZERO);
            tasks.shutdown();
            let _ = gate_watch.join(&cx).await;
            peers.stop(&cx).await;
            (stopped_at, in_the_lead, after_the_end, latched, admit.err())
        });
    drop(dir);
    let (stopped_at, in_the_lead, after_the_end, latched, admit) = run.output;
    assert_eq!(stopped_at, 58);
    assert_eq!(in_the_lead.reason, StopReason::WindowEnding);
    assert!(!in_the_lead.resumable);
    assert_eq!(CommandError::from(in_the_lead).exit(), Exit::Refused);
    assert_eq!(after_the_end.reason, StopReason::PassExpired);
    assert!(
        after_the_end.fix_text().contains("proxy start"),
        "a new start is the only way on: {}",
        after_the_end.fix_text()
    );
    assert_eq!(CommandError::from(after_the_end).exit(), Exit::Refused);
    assert_eq!(latched, Some((StopReason::PassExpired, false)));
    assert_eq!(admit.map(|a| a.reason()), Some("pass-expired"));
}
