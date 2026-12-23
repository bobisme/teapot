//! The frame every view sits in (plan 10.1): header, pass line, tabs, view,
//! filter line, status line and footer, with toasts over the view's corner.
//!
//! ```text
//! row 0        header        project, proxy, intercept, session, findings, alerts
//! row 1        pass line     bn-1i1 (no row until a pass is attached)
//! next         tabs
//! next ..      body          the focused view's area (`Areas::body`)
//! 3rd last     filter line   bn-13v draws the filter and counts here
//! 2nd last     status line   the last command's outcome
//! last         footer        the keys that work now
//! ```
//!
//! [`Areas::of`] cuts the screen; views draw only inside the rect they are
//! given. [`Shell`] holds what the frame itself remembers: the focused view
//! and its keymap context, the header's data, the toasts, the status line, and
//! the timer that asks the engine for `proxy status` every
//! [`STATUS_EVERY`] (through the command client, so an attached TUI works the
//! same).
//!
//! # What each bone calls
//!
//! - A view draws in `Areas::body` and is told its focus with
//!   `App::set_context` (which also moves the footer).
//! - A toast: `App::toast(Level::Error, "text")`; text is escaped.
//! - Intercept state for the header: `App::set_intercept`.
//! - The stop key's report and every refused command already become toasts
//!   (`Shell::on_done`).
//! - bn-zir9: each new pass-through finding in the polled status (a host
//!   switched to pass-through, or kept intercepted with the `ignore-hosts`
//!   command) becomes a toast and the status line (`passthrough_notice`).
//!
//! Owner: bn-2kd.

pub mod findings_count;
pub mod footer;
pub mod header;
pub mod pass_line;
// bn-zir9: pinned clients' pass-through switches and suggestions.
pub mod passthrough_notice;
// bn-11e7 (M3, notes/m3-layout.md): the scope offer.
pub mod scope_offer;
// bn-oy72: the session offer, on the scope offer's row.
pub mod session_offer;
// bn-31vi: the default session for the header and the editor's selector.
pub mod session_state;
pub mod toasts;

use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::stop::Stopped;
use teapot_api::registry::{CommandError, Envelope, reason};

use self::header::Header;
use self::pass_line::PassLine;
use self::passthrough_notice::PassthroughNotices;
use self::toasts::{Level, Toasts, escape};
use crate::app::actions::{self, CommandDone};
use crate::app::attach::{ENGINE_STOPPED, is_gone};
use crate::app::client::Call;
use crate::app::keymap::FooterKey;
use crate::render_backend::{Constraint, Line, Rect, Role, Span, Surface, chrome, layout};
use crate::views::View;

/// How often the shell asks the engine for `proxy status`.
pub const STATUS_EVERY: Duration = Duration::from_secs(2);

/// The tag a status poll's reply carries (`CommandDone::action`).
pub const STATUS_ACTION: actions::ActionId = "shell.status";

/// The widest a toast gets.
pub const TOAST_WIDTH: u16 = 100;

/// The most rows the toasts take together (a toast may take two or more).
pub const TOAST_ROWS: u16 = 6;

/// The hit target of a tab (the index is its place in [`View::ALL`]).
pub const TAB: &str = "shell.tab";

/// The screen cut into the frame's parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Areas {
    /// The header line.
    pub header: Rect,
    /// The pass line (bn-1i1); empty until a pass is attached.
    pub pass: Rect,
    /// The tabs bar.
    pub tabs: Rect,
    /// What the focused view draws in.
    pub body: Rect,
    /// The filter line (bn-13v).
    pub filter: Rect,
    /// The status line.
    pub status: Rect,
    /// The footer.
    pub footer: Rect,
}

impl Areas {
    /// Cuts `screen`. `pass` is whether the pass line has a row. On a screen
    /// too short for the frame the body shrinks first, then the lines at the
    /// bottom are lost, never the header or the footer.
    #[must_use]
    pub fn of(screen: Rect, pass: bool) -> Self {
        let pass_rows = u16::from(pass);
        let parts = layout::rows(
            screen,
            &[
                Constraint::Fixed(1),
                Constraint::Fixed(pass_rows),
                Constraint::Fixed(1),
                Constraint::Fill,
                Constraint::Fixed(1),
                Constraint::Fixed(1),
                Constraint::Fixed(1),
            ],
        );
        let at = |i: usize| parts.get(i).copied().unwrap_or_default();
        Self {
            header: at(0),
            pass: at(1),
            tabs: at(2),
            body: at(3),
            filter: at(4),
            status: at(5),
            footer: at(6),
        }
    }
}

/// What the frame remembers.
#[derive(Debug, Clone)]
pub struct Shell {
    view: View,
    context: String,
    header: Header,
    pass: PassLine,
    toasts: Toasts,
    status: Option<(Role, String)>,
    /// bn-2e30: set while the status text is a command's result: the time it
    /// has left (the toast lifetime). It goes with the next change of view.
    result_life: Option<Duration>,
    since_poll: Duration,
    polling: bool,
    /// The engine cannot be reached any more (bn-dqg3).
    gone: bool,
    /// Why it ended itself, when it said so (bn-2025i).
    ended: Option<String>,
    /// bn-zir9: the pass-through findings already told.
    passthrough: PassthroughNotices,
}

impl Default for Shell {
    fn default() -> Self {
        let view = View::default();
        Self {
            view,
            context: view.context().to_owned(),
            header: Header::default(),
            pass: PassLine::default(),
            toasts: Toasts::default(),
            status: None,
            result_life: None,
            // The first tick asks at once.
            since_poll: STATUS_EVERY,
            polling: false,
            gone: false,
            ended: None,
            passthrough: PassthroughNotices::default(),
        }
    }
}

impl Shell {
    /// Whether the engine was found gone (stopped from elsewhere): quitting
    /// then asks nothing (bn-dqg3).
    #[must_use]
    pub const fn engine_gone(&self) -> bool {
        self.gone
    }

    /// The engine could not be reached: say so once, in a sentence. The views
    /// keep what they loaded; commands fail with the same sentence.
    ///
    /// Every poll that finds the engine gone says it again (bn-3t691): what
    /// else was put on the status line since (a view's own result, a note
    /// about a count that failed first) must not hide the one sentence that
    /// tells a person to quit.
    fn note_gone(&mut self) {
        self.gone = true;
        self.result_life = None;
        let text = self.ended.as_ref().map_or_else(
            || format!("{ENGINE_STOPPED}; q quits"),
            |why| format!("{}; q quits", escape(why)),
        );
        self.status = Some((Role::Error, text));
    }

    /// The engine said why it ended itself: that is what the screen says.
    pub fn engine_ended(&mut self, why: &str) {
        if self.ended.is_none() {
            self.ended = Some(why.to_owned());
            self.note_gone();
        }
    }

    /// The view with the focus.
    #[must_use]
    pub const fn view(&self) -> View {
        self.view
    }

    /// Focuses `view`; returns its keymap context.
    pub fn focus(&mut self, view: View) -> &str {
        if view != self.view && self.result_life.take().is_some() {
            // bn-2e30: a command's result does not follow a person to
            // another view.
            self.status = None;
        }
        self.view = view;
        view.context().clone_into(&mut self.context);
        &self.context
    }

    /// The keymap context the footer shows keys for.
    #[must_use]
    pub fn context(&self) -> &str {
        &self.context
    }

    /// Records that focus moved to `context` (`App::set_context` calls it).
    pub fn set_context(&mut self, context: &str) {
        context.clone_into(&mut self.context);
    }

    /// The header's data.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// The header's data, to set intercept, session and findings.
    pub const fn header_mut(&mut self) -> &mut Header {
        &mut self.header
    }

    /// The pass line's data (bn-1i1).
    #[must_use]
    pub const fn pass(&self) -> &PassLine {
        &self.pass
    }

    /// The toasts.
    #[must_use]
    pub const fn toasts(&self) -> &Toasts {
        &self.toasts
    }

    pub(crate) fn pause_notices(&mut self, clear: bool, messages: &[String]) {
        self.toasts.pause_notices(clear, messages);
    }

    /// Shows a toast.
    pub fn toast(&mut self, level: Level, text: &str) {
        self.toasts.push(level, text);
    }

    /// Shows a toast about a file: `text` first, whole, then `path`, which
    /// is the part cut (in the middle) when the toast does not fit.
    pub fn toast_with_path(&mut self, level: Level, text: &str, path: Option<&str>) {
        self.toasts.push_with_path(level, text, path);
    }

    /// The status line's text.
    #[must_use]
    pub fn status(&self) -> Option<&str> {
        self.status.as_ref().map(|(_, text)| text.as_str())
    }

    /// Puts `text` on the status line (escaped), until the next thing that
    /// sets it (bn-2w4y: a failed noise count).
    /// An error already there (a refused command, "the engine has stopped")
    /// stays: it says more than a note about a count.
    pub fn set_status(&mut self, role: Role, text: &str) {
        // With the engine gone the status line keeps the sentence that says so.
        if self.gone {
            return;
        }
        if matches!(&self.status, Some((Role::Error, old)) if !old.starts_with("noise count failed"))
        {
            return;
        }
        self.result_life = None;
        self.status = Some((role, escape(text)));
    }

    /// bn-1upj: a command's result or refusal that a view ran itself, on the
    /// status line (escaped) in place of whatever is there, as the shell's
    /// own command results are: a refusal stays until the next result, any
    /// other result for as long as a command's result does.
    pub fn show_result(&mut self, role: Role, text: &str) {
        self.result_life = (role != Role::Error).then_some(toasts::INFO_FOR);
        self.status = Some((role, escape(text)));
    }

    /// Ages the toasts, the status poll timer and a command's result on the
    /// status line by `dt`.
    pub fn age(&mut self, dt: Duration) {
        self.toasts.tick(dt);
        if let Some(left) = self.result_life {
            self.result_life = left.checked_sub(dt).filter(|l| !l.is_zero());
            if self.result_life.is_none() {
                self.status = None;
            }
        }
        self.since_poll = self.since_poll.saturating_add(dt);
    }

    /// [`Shell::age`], then true when the engine's status is due: the caller
    /// sends [`status_call`].
    pub fn tick(&mut self, dt: Duration) -> bool {
        self.age(dt);
        if self.polling || self.since_poll < STATUS_EVERY {
            return false;
        }
        self.polling = true;
        true
    }

    /// Asks for the status on the next tick instead of waiting.
    pub const fn poll_soon(&mut self) {
        self.since_poll = STATUS_EVERY;
    }

    /// A command finished. Returns true when the reply was the shell's own
    /// status poll (nobody else needs it).
    pub fn on_done(&mut self, done: &CommandDone) -> bool {
        if done.action == STATUS_ACTION {
            self.polling = false;
            self.since_poll = Duration::ZERO;
            if let Ok(envelope) = &done.result {
                self.header.apply_status(&envelope.value);
                // bn-1i1: the pass line reads the same status.
                self.pass.apply_status(&envelope.value);
                // bn-zir9: a host passed through (or kept intercepted) for a
                // pinning client is told once, with the command.
                // The status line stays in the warning role, so a later
                // notice replaces an earlier one.
                for (level, text) in self.passthrough.new_in(&envelope.value) {
                    self.toasts.push(level, &text);
                    self.set_status(Role::Warning, &text);
                }
                self.gone = false;
            } else {
                self.header.offline();
                self.pass.clear();
                if let Err(e) = &done.result {
                    if is_gone(e) {
                        self.note_gone();
                    } else if matches!(
                        e.reason(),
                        teapot_api::socket::client::remote_reason::MASTER_GONE
                            | teapot_api::socket::client::remote_reason::SESSION_REFUSED
                    ) {
                        // bn-1j78: the attach's one ssh login has ended, and
                        // teapot never logs in again by itself. bn-1kh7c: or
                        // sshd refused a session, and the TUI opens no more.
                        // The sentence (teapot's own words) stays until quit.
                        self.result_life = None;
                        self.status =
                            Some((Role::Error, escape(&format!("{}; q quits", e.message()))));
                    }
                }
            }
            self.header.set_unbound(self.pass.unbound());
            return true;
        }
        match &done.result {
            // A dialog asks first; the answer comes back as another reply.
            Err(e)
                if e.reason() == reason::CONFIRMATION_REQUIRED
                    && done.call.confirmation == teapot_api::registry::Confirmation::None => {}
            Err(e) => self.refused(&done.call.command, e),
            Ok(envelope) => self.succeeded(done, envelope),
        }
        false
    }

    fn refused(&mut self, command: &str, error: &CommandError) {
        if is_gone(error) {
            // Never the socket's own text: a sentence, and the quit key.
            self.gone = false;
            self.note_gone();
            self.toasts
                .push(Level::Error, &format!("{command}: {ENGINE_STOPPED}"));
            return;
        }
        let mut text = format!("{command}: {}", error.message());
        if let Some(fix) = error.fix() {
            text = format!("{text} - run: {fix}");
        }
        self.toasts.push(Level::Error, &text);
        self.result_life = None;
        self.status = Some((Role::Error, escape(&text)));
        // A refused stop still changes what the header should say.
        self.poll_soon();
    }

    fn succeeded(&mut self, done: &CommandDone, envelope: &Envelope) {
        if done.action == actions::STOP {
            self.stop_report(&envelope.value);
        } else if done.call.command == "scripts.reload" {
            self.show_result(Role::Success, "scripts reloaded");
        } else if self.result_life.take().is_some() {
            // The scope list and other views show their own results.
            self.status = None;
        }
        self.poll_soon();
    }

    /// What the stop key cancelled: a toast, the status line and the header.
    fn stop_report(&mut self, value: &Value) {
        let Ok(stopped) = teapot_api::registry::from_wire::<Stopped>(value.clone()) else {
            self.toasts.push(Level::Info, "stop sent");
            return;
        };
        let text = if stopped.cancelled.is_empty() {
            "stop: nothing was running".to_owned()
        } else {
            let labels: Vec<&str> = stopped.cancelled.iter().map(|c| c.label.as_str()).collect();
            format!("stopped {}: {}", stopped.cancelled.len(), labels.join(", "))
        };
        self.toasts.push(Level::Info, &text);
        self.result_life = None;
        self.status = Some((Role::Warning, escape(&text)));
        if !stopped.cancelled.is_empty() {
            self.header.stopped_now(stopped.cancelled.len());
        }
        if let Some(latched) = stopped.latched {
            self.toasts.push(
                Level::Error,
                &format!("pass stop holds ({}); {}", latched.reason, latched.fix),
            );
        }
    }

    /// A click at a recorded tab. True when it was one.
    pub fn on_tab(&mut self, index: usize) -> bool {
        match View::ALL.get(index) {
            Some(&view) => {
                self.focus(view);
                true
            }
            None => false,
        }
    }

    /// Draws the frame; the caller draws the view in `areas.body` before this
    /// (toasts go on top) or after the tabs, as `App::view` does.
    pub fn draw_frame(&self, surface: &mut Surface<'_, '_>, areas: &Areas, keys: &[FooterKey]) {
        self.header.draw(surface, areas.header);
        self.pass.draw(surface, areas.pass);
        let titles: Vec<&str> = View::ALL.iter().map(|v| v.title()).collect();
        let selected = View::ALL.iter().position(|v| *v == self.view).unwrap_or(0);
        chrome::tabs(surface, areas.tabs, &titles, selected, TAB);
        if let Some((role, text)) = &self.status {
            surface.line(
                areas.status,
                &Line::from_spans([Span::raw(" "), Span::role(text.as_str(), *role)]),
            );
        }
        // M3 (notes/m3-layout.md): one call per bone, under its own slot.
        // bn-2dne: "N hidden (noise)" is drawn by `App::view` right of this line
        // (`views::flows::noise::draw`), since the count belongs to the app.
        // bn-11e7: the scope offer line (`scope_offer`).
        footer::draw(surface, areas.footer, keys);
    }

    /// Draws the toasts over the bottom right of `body`.
    pub fn draw_toasts(&self, surface: &mut Surface<'_, '_>, body: Rect) {
        // bn-1zi2: the body's last row is where a view puts its hint line, so
        // a toast stops above it (a body too short for that keeps the row).
        let floor = body.bottom() - u16::from(body.height > TOAST_ROWS);
        let height = body.height.min(TOAST_ROWS).min(floor - body.y);
        let area = Rect::new(body.x, floor - height, body.width, height);
        // Two columns of padding; the lines are wrapped to what is left.
        let inner = usize::from(TOAST_WIDTH.min(area.width)).saturating_sub(2);
        let items: Vec<(Role, Vec<String>)> = self
            .toasts
            .items()
            .iter()
            .map(|t| {
                (
                    t.level.role(),
                    toasts::layout(&t.text, t.path.as_deref(), inner),
                )
            })
            .collect();
        chrome::toast_stack(surface, area, &items, TOAST_WIDTH);
    }
}

/// The command a status poll sends.
#[must_use]
pub fn status_call() -> Call {
    Call::new("proxy.status", json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::actions::CommandDone;
    use teapot_api::socket::protocol::reason;

    fn poll_failed() -> CommandDone {
        CommandDone {
            action: STATUS_ACTION,
            call: status_call(),
            frozen: None,
            result: Err(teapot_api::registry::CommandError::system(
                reason::ENGINE_UNREACHABLE,
                ENGINE_STOPPED,
            )),
        }
    }

    /// bn-3t691: a note about a failed count that arrives before the poll
    /// finds the engine gone, or a result put over the sentence after it, must
    /// not leave the status line without "q quits".
    #[test]
    fn the_gone_sentence_wins_over_what_else_reaches_the_status_line() {
        let sentence = format!("{ENGINE_STOPPED}; q quits");
        let mut shell = Shell::default();
        shell.set_status(Role::Error, "noise count failed: the engine has stopped");
        assert!(shell.on_done(&poll_failed()));
        assert_eq!(shell.status(), Some(sentence.as_str()));
        assert!(shell.engine_gone());

        // Something puts its own text over it; the next poll says it again.
        shell.show_result(Role::Error, "some result");
        assert_eq!(shell.status(), Some("some result"));
        assert!(shell.on_done(&poll_failed()));
        assert_eq!(shell.status(), Some(sentence.as_str()));

        // A count that fails after that does not replace it.
        shell.set_status(Role::Error, "noise count failed: the engine has stopped");
        assert_eq!(shell.status(), Some(sentence.as_str()));
    }
}
