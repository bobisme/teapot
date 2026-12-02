//! Commands that wait, and the note shown while one waits.
//!
//! bn-29ty: `sessions capture NAME --wait` answers only when a login is seen
//! or its timeout passes, so the note says what it waits for and what to do.
//!
//! bn-f6h6: a command that waits never holds the rest of the TUI, and the
//! person can end the wait. The commands the `:` line (and the palette) can
//! send with `--wait` are [`describe`]d here: `sessions capture`, `intercept
//! queue list`, `scan start`, `crawl start`, `fuzz start`, `authz
//! compare` and `leads list` (bn-3li3). Such a call is not a `Cmd::task`: it runs on its own thread
//! ([`start`]) through an independent client (its own connection), with a
//! [`Cancel`], and its answer waits in [`Waits`] until the next tick hands it
//! to the app ([`on_tick`]). So the stop key, the views' reads and any other
//! command go on being sent while it waits.
//!
//! The note's keys:
//!
//! | Key | Does |
//! |---|---|
//! | Esc | ends the wait: the call's connection is shut down, and the engine drops a command whose caller has gone. What that means is on the note ([`Wait::esc`]) |
//! | Enter | keeps waiting in the background; the answer opens when it comes |
//! | Ctrl+x | the stop key, as everywhere |
//!
//! Quitting ends every wait in flight ([`Waits::end_all`]).
//!
//! What ending a wait means, from the engine's code (bn-f6h6 design note):
//! a capture stores nothing (the session is written only when a login is
//! captured); `intercept queue list` changes nothing; a scan, crawl or fuzz
//! run ends as `caller-gone` when its waiter goes away. A macro fuzz run
//! always waits. An `authz compare` job continues in the engine if its
//! waiter leaves. Ending `leads list --wait` leaves the rules running.
//!
//! Owner: bn-29ty, bn-f6h6.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use teapot_api::commands::intercept::WAIT_DEFAULT_SECS as PAUSE_WAIT_DEFAULT_SECS;
use teapot_api::commands::leads::WAIT_DEFAULT_SECS as LEADS_WAIT_DEFAULT_SECS;
use teapot_api::commands::sessions_capture::WAIT_DEFAULT_SECS;
use teapot_api::registry::CommandError;

use crate::app::actions::{self, CommandDone};
use crate::app::client::{Call, Cancel};
use crate::app::{App, Msg};
use crate::overlays::command_line::RUN;
use crate::render_backend::grid::fit;
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Line, Modal, Rect, Role, Span, Style, Surface, Wrap,
};
use crate::shell::toasts::Level;

/// The note's name on the modal stack.
pub const NAME: &str = "waiting";

/// Longest session name shown.
const NAME_CHARS: usize = 64;

/// What a waiting command waits for, and what ending the wait means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wait {
    title: &'static str,
    what: String,
    how: String,
    esc: String,
    ended: String,
}

impl Wait {
    /// The note's first line: what is waited for.
    #[must_use]
    pub fn what(&self) -> &str {
        &self.what
    }

    /// What Esc does, as the note says it.
    #[must_use]
    pub fn esc(&self) -> &str {
        &self.esc
    }

    /// What the toast says once the wait is ended.
    #[must_use]
    pub fn ended(&self) -> &str {
        &self.ended
    }
}

/// The wait of `call`, for explicit `--wait` and implicit macro fuzz waits.
#[must_use]
pub fn describe(call: &Call) -> Option<Wait> {
    let macro_fuzz = call.command == "fuzz.start" && call.args["macro"].is_string();
    if call.args["dry_run"].as_bool() == Some(true)
        || (call.args["wait"].as_bool() != Some(true) && !macro_fuzz)
    {
        return None;
    }
    let timeout = call.args["timeout"].as_u64();
    match call.command.as_str() {
        "sessions.capture" => {
            let name = call.args["name"].as_str().unwrap_or("the session");
            let name = fit(name, NAME_CHARS, None).trim_end().to_owned();
            let seconds = timeout.unwrap_or(WAIT_DEFAULT_SECS);
            Some(Wait {
                title: "Waiting for a login",
                what: format!("waiting for a login as {name}"),
                how: format!(
                    "Log in through the proxy now: the first login seen is captured. \
                     The wait ends after {seconds} s."
                ),
                esc: "Esc: stop waiting; no session is stored.".to_owned(),
                ended: format!("stopped waiting for a login as {name}: no session was stored"),
            })
        }
        "intercept.queue.list" => {
            let seconds = timeout.unwrap_or(PAUSE_WAIT_DEFAULT_SECS);
            Some(Wait {
                title: "Waiting for a pause",
                what: "waiting for a flow to pause".to_owned(),
                how: format!("The wait ends after {seconds} s."),
                esc: "Esc: stop waiting; nothing changes.".to_owned(),
                ended: "stopped waiting for a paused flow".to_owned(),
            })
        }
        "scan.start" => Some(inline_wait("scan")),
        "crawl.start" => Some(inline_wait("crawl")),
        "fuzz.start" => Some(inline_wait("fuzz run")),
        "authz.compare" => Some(Wait {
            title: "Waiting for a job",
            what: "waiting for the comparison to end".to_owned(),
            how: "The comparison runs in the engine; its result opens when it ends.".to_owned(),
            esc: "Esc: stop waiting; the comparison keeps running.".to_owned(),
            ended: "stopped waiting; the comparison keeps running (the Jobs view shows it)"
                .to_owned(),
        }),
        "leads.list" => {
            let seconds = call.args["wait_timeout"]
                .as_u64()
                .unwrap_or(LEADS_WAIT_DEFAULT_SECS);
            Some(Wait {
                title: "Waiting for the lead rules",
                what: "waiting for the lead rules to run on every stored flow".to_owned(),
                how: format!(
                    "The leads open once the rules have run on what was stored. \
                     The wait ends after {seconds} s."
                ),
                esc: "Esc: stop waiting; nothing changes, and the rules go on.".to_owned(),
                ended: "stopped waiting for the lead rules".to_owned(),
            })
        }
        _ => None,
    }
}

/// A job owned by the wait: it ends when the caller goes away.
fn inline_wait(noun: &str) -> Wait {
    Wait {
        title: "Waiting for a job",
        what: format!("waiting for the {noun} to end"),
        how: format!("The {noun} runs while this wait is open; its result opens when it ends."),
        esc: format!("Esc: stop waiting and end the {noun}."),
        ended: format!("stopped waiting; the {noun} was ended with it"),
    }
}

// ---- the waits in flight ---------------------------------------------------------

/// The app's waits: those in flight and the answers not yet taken in.
/// Cloning gives another handle to the same waits.
#[derive(Debug, Clone, Default)]
pub struct Waits(Arc<(Mutex<State>, Condvar)>);

#[derive(Debug, Default)]
struct State {
    next: u64,
    /// The waits in flight: their ids and how to end them.
    running: Vec<(u64, Cancel)>,
    finished: Vec<Finished>,
    /// The wait whose note is open.
    shown: Option<u64>,
}

#[derive(Debug)]
struct Finished {
    id: u64,
    done: CommandDone,
    /// Ended by the person (Esc): the answer is not shown.
    ended: Option<String>,
}

impl Waits {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits in flight.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.lock().running.len()
    }

    /// Answers waiting for the next tick.
    #[must_use]
    pub fn answered(&self) -> usize {
        self.lock().finished.len()
    }

    /// Blocks until no wait is in flight, up to `guard`. True when none is.
    /// For tests: the answers are taken in on the next tick.
    #[must_use]
    pub fn settle(&self, guard: Duration) -> bool {
        let (state, _) = self
            .0
            .1
            .wait_timeout_while(self.lock(), guard, |s| !s.running.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        state.running.is_empty()
    }

    /// Ends every wait in flight: the TUI is quitting, and a wait must not
    /// outlive it (with the engine left running in this process, a capture
    /// would still take the next login).
    pub fn end_all(&self) {
        let cancels: Vec<Cancel> = self.lock().running.iter().map(|(_, c)| c.clone()).collect();
        for cancel in cancels {
            cancel.cancel();
        }
    }

    fn begin(&self, cancel: Cancel) -> u64 {
        let mut state = self.lock();
        state.next += 1;
        let id = state.next;
        state.running.push((id, cancel));
        state.shown = Some(id);
        id
    }

    fn finish(&self, finished: Finished) {
        let mut state = self.lock();
        state.running.retain(|(r, _)| *r != finished.id);
        state.finished.push(finished);
        drop(state);
        self.0.1.notify_all();
    }

    fn hide(&self, id: u64) {
        let mut state = self.lock();
        if state.shown == Some(id) {
            state.shown = None;
        }
    }
}

impl App {
    /// The commands waiting now (bn-f6h6).
    #[must_use]
    pub const fn waits(&self) -> &Waits {
        &self.waits
    }
}

/// Sends `call`, a command that waits, on its own thread (see the module
/// docs), with its note on top. A call that does not wait goes through
/// [`actions::run_call`] as before.
pub fn start(app: &mut App, call: Call) -> Cmd<Msg> {
    let (Some(wait), Some(client)) = (describe(&call), app.client.clone()) else {
        return actions::run_call(app, RUN, call);
    };
    let cancel = Cancel::new();
    let waits = app.waits.clone();
    let id = waits.begin(cancel.clone());
    app.open(Note {
        id,
        wait: wait.clone(),
        cancel: cancel.clone(),
        waits: waits.clone(),
    });
    let sent = call.clone();
    let frozen = crate::overlays::scope::freeze(app, &call.command, &call.args);
    let spawned = thread::Builder::new()
        .name("teapot-tui-wait".to_owned())
        .spawn({
            let waits = waits.clone();
            let frozen = frozen.clone();
            move || {
                // bn-e3up: the frozen ids go out, not `@sel` read again.
                let wire = crate::app::actions::with_args(&sent, frozen.as_ref());
                let result = client.call_cancellable(&wire, &cancel);
                let ended = cancel.is_cancelled().then(|| wait.ended.clone());
                waits.finish(Finished {
                    id,
                    done: CommandDone {
                        action: RUN,
                        call: sent,
                        frozen,
                        result,
                    },
                    ended,
                });
            }
        });
    if let Err(e) = spawned {
        waits.finish(Finished {
            id,
            done: CommandDone {
                action: RUN,
                call,
                frozen,
                result: Err(CommandError::system("thread-failed", e.to_string())),
            },
            ended: None,
        });
    }
    Cmd::None
}

/// The tick: takes in the answers of waits that ended. An answer closes its
/// note and opens the result, as any `:` line's answer; a wait the person
/// ended says so in a toast and shows nothing more.
pub(crate) fn on_tick(app: &mut App) -> Cmd<Msg> {
    let (finished, shown) = {
        let mut state = app.waits.lock();
        let finished = std::mem::take(&mut state.finished);
        let shown = state.shown;
        if finished.iter().any(|f| Some(f.id) == shown) {
            state.shown = None;
        }
        drop(state);
        (finished, shown)
    };
    let mut cmds = Vec::new();
    for f in finished {
        if Some(f.id) == shown {
            app.close_overlay(NAME);
        }
        match f.ended {
            Some(text) => app.toast(Level::Info, &text),
            None => cmds.push(Cmd::Msg(Msg::CommandDone(Box::new(f.done)))),
        }
    }
    Cmd::Batch(cmds)
}

// ---- the note ---------------------------------------------------------------------

/// The note of one wait. See the module docs.
#[derive(Debug)]
pub struct Note {
    id: u64,
    wait: Wait,
    cancel: Cancel,
    waits: Waits,
}

impl Modal<Msg> for Note {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) if key.code == KeyCode::Esc => {
                self.waits.hide(self.id);
                self.cancel.cancel();
                Handled::Close
            }
            Event::Key(key) if key.code == KeyCode::Enter => {
                self.waits.hide(self.id);
                Handled::Close
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = screen.width.saturating_sub(4).clamp(24, 72);
        let area = screen.centered(width, 10);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, self.wait.title, Style::new());
        let text_area = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        let lines = [
            Line::from_spans([Span::role(self.wait.what.as_str(), Role::Text)]),
            Line::from_spans([Span::role(self.wait.how.as_str(), Role::Muted)]),
            Line::from_spans([Span::role(self.wait.esc.as_str(), Role::Muted)]),
            Line::from_spans([Span::role(
                "Enter: keep waiting in the background; the answer opens when it comes.",
                Role::Muted,
            )]),
        ];
        surface.text(text_area, &lines, Wrap::Word);
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![("Enter".to_owned(), "hide"), ("Esc".to_owned(), "cancel")]
    }
}
