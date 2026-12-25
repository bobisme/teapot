//! bn-qf6gq: a key that changes what a view reads never starts a second read
//! beside the one in flight. When that one returns, one more asks with the
//! filter chosen last, and its answer is the one shown.
//!
//! The stand-in engine numbers its answers (each an error, which every view
//! shows), so the screen says which answer it has.

use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value;
use teapot_api::registry::{CommandError, Envelope, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::render_backend::{Key, LogBuffer, Simulator};

use super::support::{Held, noise_count_reply};

/// More than a person presses while a read runs, and odd, so that a filter
/// with two or four values does not end where it began.
const PRESSES: usize = 41;

#[derive(Debug, Clone, Default)]
struct Numbered(Arc<Mutex<Vec<Call>>>);

impl Numbered {
    /// The arguments of the calls of `command`, in order.
    fn args(&self, command: &str) -> Vec<Value> {
        let calls = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        (calls.iter().filter(|c| c.command == command))
            .map(|c| c.args.clone())
            .collect()
    }

    fn sim(&self) -> Simulator<App> {
        Simulator::new(App::new(LogBuffer::default()).with_client(SharedClient::new(self.clone())))
    }
}

impl CommandClient for Numbered {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        if let Some(count) = noise_count_reply(call) {
            return Ok(count);
        }
        let mut calls = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        calls.push(call.clone());
        let nth = calls.iter().filter(|c| c.command == call.command).count();
        drop(calls);
        Err(CommandError::system("numbered", format!("<answer {nth}>")))
    }
}

/// Opens a view with `open`, presses `key` [`PRESSES`] times while its reads
/// of `command` (`reads` at once, one for each part of the view) wait.
fn pressed(open: char, key: char, command: &str, reads: usize) {
    let engine = Numbered::default();
    let mut sim = engine.sim();
    let mut held = Held::new(&mut sim);
    held.key(Key::char(open));
    let first = held.in_flight();
    assert!(first >= reads, "{command}: the view reads");
    for _ in 0..PRESSES {
        held.key(Key::char(key));
        assert_eq!(held.in_flight(), first, "{command}: a read beside a read");
    }
    held.answer();
    assert_eq!(engine.args(command).len(), reads, "{command}");
    assert_eq!(held.in_flight(), reads, "{command}: one more read each");
    held.answer();
    assert_eq!(held.in_flight(), 0, "{command}: and no third");

    // The filter is the one the same keys choose with nothing held.
    let args = engine.args(command);
    assert_eq!(args.len(), 2 * reads, "{command}");
    let at_once = Numbered::default();
    let mut other = at_once.sim();
    other.key(Key::char(open));
    for _ in 0..PRESSES {
        other.key(Key::char(key));
    }
    let wanted = at_once.args(command);
    assert_eq!(args[reads..], wanted[wanted.len() - reads..], "{command}");
    assert_ne!(
        args[..reads],
        args[reads..],
        "{command}: the filter changed"
    );

    let screen = sim.screen(200, 48).text();
    // Findings says one problem for its five parts.
    let shown = |n: usize| screen.contains(&format!("<answer {n}>"));
    assert!((reads + 1..=2 * reads).any(shown), "{command}: {screen}");
    for old in 1..=reads {
        assert!(!shown(old), "{command}: {screen}");
    }
}

#[test]
fn findings_ask_once_more_with_the_last_filter() {
    // One read for each of the five severities.
    pressed('5', 's', "findings.list", 5);
    pressed('5', 'u', "findings.list", 5);
}

#[test]
fn leads_ask_once_more_with_the_last_filter() {
    pressed('6', 's', "leads.list", 1);
    pressed('6', 't', "leads.list", 1);
}

#[test]
fn jobs_ask_once_more_with_the_last_filter() {
    pressed('7', 'f', "jobs.list", 1);
}

#[test]
fn the_session_matrix_asks_once_more_with_the_last_filter() {
    pressed('4', 's', "authz.matrix", 1);
}

/// The scope list has no filter: it is asked for once and opens once.
#[test]
fn the_scope_list_is_asked_for_once_while_it_waits() {
    let engine = Numbered::default();
    let mut sim = engine.sim();
    let mut held = Held::new(&mut sim);
    held.key(Key::char('s'));
    let first = held.in_flight();
    for _ in 0..PRESSES {
        held.key(Key::char('s'));
    }
    assert_eq!(held.in_flight(), first);
    held.answer();
    // The suggestions' own read of the scope, and the list's.
    let asked = engine.args("scope.list").len();
    // It failed, so the key asks again.
    held.key(Key::char('s'));
    held.answer();
    assert!(engine.args("scope.list").len() > asked);
}
