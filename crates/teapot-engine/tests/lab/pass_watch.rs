//! Lab tests of the pass watch on virtual time (bn-5kc): revocation within
//! 1 s, the edits that stop, the edits that narrow, the edits that widen,
//! the unreadable pass and what `proxy status` shows.
//!
//! M1 built the watch (`gate::watch`, `gate::lease`); this is the audit of
//! its acceptance criteria. The gate cases here run the production
//! `Connector` with the real `Gate` as in `gate.rs`, whose helpers they
//! share. Every "refused" case asserts at the peer: no dial, no byte.
//!
//! Owner: bn-5kc.

use std::fs;
use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use hallpass::StateDir;
use teapot_api::registry::MemorySink;
use teapot_engine::allocator::{Allocator, Draw, SpendOn, StateDirSpender};
use teapot_engine::gate::status::GateState;
use teapot_engine::gate::watch::{self, RECHECK_PERIOD, Recheck};
use teapot_engine::gate::{Gate, GateSettings};
use teapot_engine::stop::{StopController, StopReason, Work, WorkKind};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};

use super::gate::{
    APP, OPEN, ORIGINATED, Outcome, bound, default_pass, get, lab, pass_text, refused, send, sock,
    target,
};

fn is_stopped_with(recheck: &Recheck, code: &str) -> bool {
    matches!(recheck, Recheck::Stopped(s) if s.refusal.code() == code)
}

// ---- revocation: the watch and the stop path, on virtual time ---------------

/// `revoked = true` written while the engine runs: the watch (1 s period)
/// latches the stop within one period of the write whatever the phase, and
/// the stop watch records `pass-revoked` and cuts originated work.
#[test]
fn a_revoking_edit_stops_originated_traffic_within_one_second_and_records_pass_revoked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("engagement.pass.toml");
    let sink = Arc::new(MemorySink::new());
    let audit = Arc::clone(&sink);
    let phases = [0_u64, 130, 499, 999];
    let run = Lab::new("revoke within 1 s").run(5, move |cx| async move {
        let clock = LabClock::default().shared();
        let write = |text: &str| {
            fs::write(&path, text).expect("write");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        };
        write(&default_pass());
        let gate = Gate::bound(
            hallpass::load(&path).expect("load"),
            GateSettings::default(),
            clock.clone(),
        );
        let controller = StopController::new(gate.clone(), clock);
        controller.attach_audit(audit);
        let shutdown = Arc::new(ShutdownController::new());
        let gate_watch = {
            let (gate, stop) = (gate.clone(), shutdown.subscribe());
            cx.spawn(move |wcx| async move {
                name_task(&wcx, "pass-watch");
                let mut stop = stop;
                let mut stopped = std::pin::pin!(async move { stop.wait().await });
                let mut run = std::pin::pin!(watch::run(&wcx, &gate, RECHECK_PERIOD, |_| {
                    ControlFlow::Continue(())
                }));
                std::future::poll_fn(|task| {
                    if run.as_mut().poll(task).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                    stopped.as_mut().poll(task)
                })
                .await;
            })
            .expect("watch")
        };
        let stop_watch = {
            let (controller, rx) = (controller.clone(), shutdown.subscribe());
            cx.spawn(move |wcx| async move {
                teapot_engine::stop::watch(&wcx, &controller, rx).await;
            })
            .expect("stop watch")
        };
        let mut found = Vec::new();
        for phase in phases {
            // Each phase starts clean: the owner lifts the revocation, the
            // stop is resumed, then the edit lands `phase` ms into a period.
            write(&default_pass());
            sleep(cx.now(), Duration::from_millis(2_100)).await;
            controller.resume().ok();
            sleep(cx.now(), Duration::from_millis(phase)).await;
            let ticket = controller
                .admit(Work::new(WorkKind::Send, "originated"))
                .expect("admitted before the edit");
            write(&default_pass().replace("revoked = false", "revoked = true"));
            let written = cx.now();
            let mut seen_at = None;
            for _ in 0..40 {
                sleep(cx.now(), Duration::from_millis(50)).await;
                if gate.status().stop.is_some() {
                    seen_at = Some(cx.now());
                    break;
                }
            }
            let seen_at = seen_at.expect("the watch latched the stop");
            found.push(seen_at.duration_since(written));
            // The stop watch acts on it within its own period.
            sleep(cx.now(), Duration::from_millis(1_050)).await;
            assert!(ticket.check().is_err(), "originated work is cut");
            drop(ticket);
            assert!(
                controller
                    .admit(Work::new(WorkKind::Send, "after"))
                    .is_err_and(|e| e.reason == StopReason::PassRevoked)
            );
        }
        shutdown.shutdown();
        let mut gate_watch = gate_watch;
        let mut stop_watch = stop_watch;
        gate_watch.join(&cx).await.expect("watch joined");
        stop_watch.join(&cx).await.expect("stop watch joined");
        found
    });
    for found in &run.output {
        // 50 ms is the polling step of this test.
        assert!(
            *found <= 1_000_000_000 + 50_000_000,
            "found after {found} ns"
        );
    }
    let reasons: Vec<Option<String>> = sink.records().iter().map(|r| r.reason.clone()).collect();
    assert!(
        reasons
            .iter()
            .filter(|r| r.as_deref() == Some("pass-revoked"))
            .count()
            >= phases.len(),
        "every revocation is audited: {reasons:?}"
    );
    drop(dir);
}

// ---- edits that stop ----------------------------------------------------------

#[test]
fn a_changed_owner_stops_as_pass_replaced_and_sends_nothing() {
    let (out, net, gate) = bound("owner", |cx, w| async move {
        w.edit(&pass_text(
            "lab-1",
            "Somebody Else",
            &["app.example.test", "api.example.test"],
        ));
        let recheck = w.gate.recheck();
        let after = send(
            &cx,
            &w,
            &get(&["app.example.test"]),
            &target("app.example.test", 80),
            ORIGINATED,
        )
        .await;
        (recheck, after)
    });
    assert!(is_stopped_with(&out.0, "pass-replaced"), "{:?}", out.0);
    assert_eq!(out.1, refused("pass-replaced"));
    net.assert_no_peer_reached();
    let status = gate.status();
    assert_eq!(status.state, GateState::Stopped);
    assert_eq!(status.stop_reason, Some("pass-changed"));
}

/// An unreadable pass stops with its code; the three ways to make one.
#[test]
fn an_unreadable_pass_stops_with_the_hallpass_code() {
    for how in ["mode 0666", "deleted", "replaced by a symlink", "invalid"] {
        let (out, net, gate) = bound("unreadable", move |cx, w| async move {
            match how {
                "mode 0666" => {
                    fs::set_permissions(&w.path, fs::Permissions::from_mode(0o666)).expect("chmod");
                }
                "deleted" => fs::remove_file(&w.path).expect("rm"),
                "replaced by a symlink" => {
                    let real = w.path.with_extension("real");
                    fs::write(&real, default_pass()).expect("write");
                    fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).expect("chmod");
                    fs::remove_file(&w.path).expect("rm");
                    std::os::unix::fs::symlink(&real, &w.path).expect("symlink");
                }
                _ => w.edit("format = 1\nid = \"lab-1\"\n"),
            }
            let recheck = w.gate.recheck();
            let after = send(
                &cx,
                &w,
                &get(&["app.example.test"]),
                &target("app.example.test", 80),
                ORIGINATED,
            )
            .await;
            (recheck, after)
        });
        let code = if how == "invalid" {
            "pass-invalid"
        } else {
            "pass-unreadable"
        };
        assert!(is_stopped_with(&out.0, code), "{how}: {:?}", out.0);
        assert_eq!(out.1, refused(code), "{how}");
        net.assert_no_peer_reached();
        assert_eq!(gate.status().state, GateState::Stopped, "{how}");
    }
}

// ---- edits that narrow: refused, no stop ----------------------------------------

#[test]
fn a_removed_destination_and_a_changed_address_refuse_the_old_address_and_stop_nothing() {
    for how in ["removed", "address changed"] {
        let (out, net, gate) = bound("narrow", move |cx, w| async move {
            let open = get(&["open.example.test"]);
            let to = target("open.example.test", 80);
            let first = send(&cx, &w, &open, &to, ORIGINATED).await;
            let text = default_pass();
            let (head, open_block) = text
                .split_once("[[destination]]\nlabel = \"open\"")
                .expect("open");
            let edited = if how == "removed" {
                head.to_owned()
            } else {
                format!(
                    "{head}[[destination]]\nlabel = \"open\"{}",
                    open_block.replace(OPEN, "192.0.2.21")
                )
            };
            w.edit(&edited);
            let recheck = w.gate.recheck();
            let flushed = w.gate.flush_disallowed(w.connector.pool());
            let after = send(&cx, &w, &open, &to, ORIGINATED).await;
            // The destination that stays still works.
            let app = send(
                &cx,
                &w,
                &get(&["app.example.test"]),
                &target("app.example.test", 80),
                ORIGINATED,
            )
            .await;
            (first, recheck, flushed, after, app)
        });
        let (first, recheck, flushed, after, app) = out;
        assert!(matches!(first, Outcome::Reached { .. }), "{how}");
        assert!(
            matches!(&recheck, Recheck::Applied { diff, .. } if !diff.narrows.is_empty()),
            "{how}: {recheck:?}"
        );
        assert_eq!(
            flushed, 1,
            "{how}: the pooled connection to the old address"
        );
        assert!(matches!(after, Outcome::Refused(_)), "{how}: {after:?}");
        assert!(matches!(app, Outcome::Reached { .. }), "{how}: {app:?}");
        assert_eq!(net.dials_to(sock(OPEN, 80)).len(), 1, "{how}: no new dial");
        let status = gate.status();
        assert_eq!(status.state, GateState::Bound, "{how}: no stop");
        assert!(
            status.stop.is_none() && status.stop_reason.is_none(),
            "{how}"
        );
    }
}

// ---- edits that change nothing the engine allows ----------------------------------

/// Adding a name, adding a destination, raising a ceiling and moving
/// `valid_until` later: the engine allows what it allowed, and the gate says
/// a newer pass waits and lists the changes.
#[test]
fn widening_edits_change_nothing_allowed_and_are_listed_as_waiting() {
    let (out, net, gate) = lab(
        "widen",
        1,
        Some(format!("{}\n[ceilings]\nrequests = 10\n", default_pass())),
        GateSettings::default(),
        |cx, w| async move {
            let widened = format!(
                "{}\n[[destination]]\nlabel = \"extra\"\naddress = \"198.51.100.9\"\nprotocol = \"tcp\"\nports = \"80\"\n\n[ceilings]\nrequests = 99\n",
                default_pass()
                    .replace(
                        "names = [\"app.example.test\", \"api.example.test\"]",
                        "names = [\"app.example.test\", \"api.example.test\", \"new.example.test\"]"
                    )
                    .replace("2030-01-01T01:00:00Z", "2030-01-01T05:00:00Z")
            );
            w.edit(&widened);
            let recheck = w.gate.recheck();
            let new_name = send(
                &cx,
                &w,
                &get(&["new.example.test"]),
                &target("new.example.test", 80),
                ORIGINATED,
            )
            .await;
            let stranger = send(
                &cx,
                &w,
                &get(&["stranger.example.test"]),
                &target("stranger.example.test", 80),
                ORIGINATED,
            )
            .await;
            // The window still ends at the time loaded at start.
            sleep(cx.now(), Duration::from_secs(3601)).await;
            let late = send(
                &cx,
                &w,
                &get(&["app.example.test"]),
                &target("app.example.test", 80),
                ORIGINATED,
            )
            .await;
            (recheck, new_name, stranger, late)
        },
    );
    let (recheck, new_name, stranger, late) = out;
    assert!(
        matches!(&recheck, Recheck::Applied { diff, .. } if diff.narrows.is_empty() && diff.widens.len() >= 4),
        "{recheck:?}"
    );
    assert_eq!(new_name, refused("name-not-listed"));
    assert!(matches!(stranger, Outcome::Refused(_)), "{stranger:?}");
    assert_eq!(
        late,
        refused("expired"),
        "a later valid_until does not extend"
    );
    net.assert_untouched(sock(super::gate::STRANGER, 80));
    let waiting = gate.status().newer_pass_waiting.expect("waiting");
    for want in [
        "valid_until later",
        "new.example.test",
        "extra",
        "ceiling requests raised",
    ] {
        // Names are part of the destination text; the extra destination by
        // its address.
        let found = waiting
            .changes
            .iter()
            .any(|c| c.contains(want) || (want == "extra" && c.contains("198.51.100.9")));
        assert!(found, "{want} not in {:?}", waiting.changes);
    }
    assert_eq!(
        gate.status().state,
        GateState::Stopped,
        "the old window ended"
    );
}

// ---- comment-only edits and the status report ---------------------------------------

#[test]
fn a_comment_only_edit_is_reported_once_and_nothing_stops() {
    let (out, _net, gate) = bound("comment", |cx, w| async move {
        let before = w.gate.status().watch.expect("watch");
        w.edit(&format!("# a note from the owner\n{}", default_pass()));
        let first = w.gate.recheck();
        let second = w.gate.recheck();
        sleep(cx.now(), RECHECK_PERIOD).await;
        let third = w.gate.recheck();
        let after = send(
            &cx,
            &w,
            &get(&["app.example.test"]),
            &target("app.example.test", 80),
            ORIGINATED,
        )
        .await;
        (before, first, second, third, after)
    });
    let (before, first, second, third, after) = out;
    assert_eq!(before.checks, 0);
    assert!(before.last_edit.is_none());
    assert!(
        matches!(&first, Recheck::Applied { diff, .. } if diff.is_empty()),
        "{first:?}"
    );
    assert_eq!((second, third), (Recheck::Unchanged, Recheck::Unchanged));
    assert!(matches!(after, Outcome::Reached { .. }), "{after:?}");
    let status = gate.status();
    assert_eq!(status.state, GateState::Bound);
    assert!(status.newer_pass_waiting.is_none());
    let watch = status.watch.expect("watch");
    assert_eq!(watch.checks, 3);
    assert_eq!(watch.period_ms, 1_000);
    let edit = watch.last_edit.expect("reported");
    assert_eq!(edit.outcome, "comment-only");
    assert_eq!(edit.changes, Vec::<String>::new());
}

#[test]
fn the_status_names_the_last_edit_a_stop_and_the_checks_made() {
    let seen: Arc<Mutex<Vec<(String, u64)>>> = Arc::default();
    let log = Arc::clone(&seen);
    let (_out, _net, gate) = bound("report", move |cx, w| async move {
        let note = |gate: &Gate| {
            let watch = gate.status().watch.expect("watch");
            let outcome = watch
                .last_edit
                .map_or_else(String::new, |e| e.outcome.to_owned());
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((outcome, watch.checks));
        };
        let _ = w.gate.recheck();
        note(&w.gate);
        w.edit(&pass_text("lab-1", "Owner", &["api.example.test"]));
        let _ = w.gate.recheck();
        note(&w.gate);
        w.edit(&pass_text("lab-9", "Owner", &["api.example.test"]));
        let _ = w.gate.recheck();
        note(&w.gate);
        drop(cx);
    });
    let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert_eq!(
        seen,
        [
            (String::new(), 1),
            ("applied".to_owned(), 2),
            ("stopped".to_owned(), 3)
        ]
    );
    let edit = gate.status().watch.expect("watch").last_edit.expect("edit");
    assert_eq!(edit.outcome, "stopped");
    assert!(
        edit.changes.iter().any(|c| c.contains("pass-replaced")),
        "{edit:?}"
    );
    let json = serde_json::to_value(gate.status().watch).expect("json");
    assert_eq!(json["last_edit"]["outcome"], "stopped");
    assert_eq!(json["period_ms"], 1_000);
}

/// The one-second timer, not a direct call, finds a name removed from the
/// list: the engine's watch task and the lab's virtual time, one period.
#[test]
fn the_timer_applies_a_narrowing_within_one_period_without_a_stop() {
    let (out, _net, gate) = bound("timer narrows", |cx, w| async move {
        w.edit(&pass_text("lab-1", "Owner", &["api.example.test"]));
        let start = cx.now();
        let mut seen = Vec::new();
        watch::run(&cx, &w.gate, RECHECK_PERIOD, |r| {
            seen.push(r.clone());
            ControlFlow::Break(())
        })
        .await;
        (seen, cx.now().duration_since(start))
    });
    assert_eq!(out.1, 1_000_000_000);
    assert!(
        matches!(&out.0[..], [Recheck::Applied { diff, .. }] if !diff.narrows.is_empty()),
        "{:?}",
        out.0
    );
    assert_eq!(gate.status().state, GateState::Bound);
    let _ = APP;
}

// ---- an edit first seen by a block spend (bn-1pcz) ---------------------------------

/// A narrowing edit the watch has not looked at is first seen by the request
/// allocator's block spend (`pass-changed`). The allocator's "judge now"
/// runs the same flush the watch's timer runs, so the pooled connection to
/// the removed name is gone before the reservation returns, with no tick in
/// between.
#[test]
fn a_narrowing_edit_first_seen_by_a_block_spend_flushes_the_pool_before_the_spend_returns() {
    let state = tempfile::tempdir().expect("state dir");
    let state_path = state.path().join("hallpass");
    let (out, net, gate) = lab(
        "spend sees the edit",
        1,
        Some(format!("{}\n[ceilings]\nrequests = 1000\n", default_pass())),
        GateSettings::default(),
        move |cx, w| async move {
            let open = get(&["open.example.test"]);
            let to = target("open.example.test", 80);
            let first = send(&cx, &w, &open, &to, ORIGINATED).await;
            let pooled = w.connector.pool().len();
            let clock = LabClock::default().shared();
            let stop = StopController::new(w.gate.clone(), clock.clone());
            let allocator = Allocator::with(
                &w.gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(StateDir::new(state_path))),
                SpendOn::Caller,
            );
            // What the engine registers: the timer's flush, by the weak
            // handle (the world owns the pool and the gate).
            let weak = Arc::downgrade(&w);
            allocator.on_pass_change(move |_| {
                if let Some(w) = weak.upgrade() {
                    w.gate.flush_disallowed(w.connector.pool());
                }
            });
            let text = default_pass();
            let (head, _) = text
                .split_once("[[destination]]\nlabel = \"open\"")
                .expect("open");
            w.edit(&format!("{head}\n[ceilings]\nrequests = 1000\n"));
            // No recheck and no flush by the test: only the spend.
            let units = allocator
                .reserve(&cx, Draw::units(1))
                .await
                .expect("the narrowing edit does not stop spending");
            let left = w.connector.pool().len();
            drop(units);
            let app_pooled = w.connector.pool().len();
            (first, pooled, left, app_pooled)
        },
    );
    let (first, pooled, left, _) = out;
    assert!(matches!(first, Outcome::Reached { .. }));
    assert_eq!(pooled, 1, "a connection to the open name is pooled");
    assert_eq!(left, 0, "flushed before the allocator returned");
    assert_eq!(gate.status().state, GateState::Bound, "no stop");
    drop(net);
}
