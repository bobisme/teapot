//! The reason prompt `d`, `f` and `o` open: why this finding is dismissed,
//! marked fixed, or opened again.
//!
//! One line of text (at most [`MAX_CHARS`] characters, so well under the
//! 4 KiB the commands take), Enter sends, Esc cancels. An empty reason, and
//! one over [`MAX_BYTES`], is refused here, as the command would refuse it,
//! and nothing is sent. The finding's title and place come from a check and
//! a target: drawn escaped and cut.

use std::sync::{Arc, Mutex};

use super::load::Inbox;
use super::{DISMISS_CHOSEN, FIX_CHOSEN, REOPEN_CHOSEN};
use crate::app::Msg;
use crate::app::actions::ActionId;
use crate::render_backend::grid::fit;
use crate::render_backend::input::TextInput;
use crate::render_backend::{
    Event, Handled, KeyCode, Line, Modal, Rect, Role, Span, Style, Surface,
};

/// The dialog's name on the modal stack for a dismissal.
pub const NAME: &str = "findings.dismiss";
/// The dialog's name for marking a finding fixed.
pub const FIX_NAME: &str = "findings.fix";
/// The dialog's name for opening a finding again.
pub const REOPEN_NAME: &str = "findings.reopen";

/// Most bytes of a reason `findings fix` and `findings reopen` take.
pub const MAX_BYTES: usize = teapot_api::commands::findings::MAX_STATE_REASON;

/// What the prompt asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Dismiss,
    Fix,
    Reopen,
}

impl Purpose {
    const fn name(self) -> &'static str {
        match self {
            Self::Dismiss => NAME,
            Self::Fix => FIX_NAME,
            Self::Reopen => REOPEN_NAME,
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Dismiss => "Dismiss finding",
            Self::Fix => "Mark finding fixed",
            Self::Reopen => "Open finding again",
        }
    }

    const fn placeholder(self) -> &'static str {
        match self {
            Self::Dismiss => "why it is not a problem",
            Self::Fix => "what was fixed",
            Self::Reopen => "why it is open again",
        }
    }

    const fn action(self) -> ActionId {
        match self {
            Self::Dismiss => DISMISS_CHOSEN,
            Self::Fix => FIX_CHOSEN,
            Self::Reopen => REOPEN_CHOSEN,
        }
    }

    const fn missing(self) -> &'static str {
        match self {
            Self::Dismiss => "a reason is required (it is kept with the dismissal)",
            Self::Fix => "a reason is required (say what was fixed; it is kept with the finding)",
            Self::Reopen => {
                "a reason is required (say why it is open again; it is kept with the finding)"
            }
        }
    }

    /// Why `reason` (trimmed) cannot be sent, if it cannot.
    fn refuse(self, reason: &str) -> Option<String> {
        if reason.is_empty() {
            Some(self.missing().to_owned())
        } else if reason.len() > MAX_BYTES {
            Some(format!(
                "the reason is {} bytes; at most {MAX_BYTES} are kept",
                reason.len()
            ))
        } else {
            None
        }
    }

    const fn hint(self) -> &'static str {
        match self {
            Self::Dismiss => "Enter: dismiss   Esc: cancel   (it stays dismissed when found again)",
            Self::Fix => "Enter: mark fixed   Esc: cancel   (a scan that finds it again opens it)",
            Self::Reopen => "Enter: open again   Esc: cancel",
        }
    }
}

/// Most characters of a reason (4 bytes each is still under 4 KiB).
pub const MAX_CHARS: usize = 1000;

/// The prompt. See the module docs.
#[derive(Debug)]
pub struct ReasonDialog {
    purpose: Purpose,
    id: i64,
    /// What is being dismissed, in words.
    what: String,
    /// What else the person should know (a group's other findings).
    note: Option<String>,
    input: TextInput,
    problem: Option<String>,
    inbox: Arc<Mutex<Inbox>>,
}

impl ReasonDialog {
    pub(super) fn new(
        purpose: Purpose,
        id: i64,
        what: String,
        note: Option<String>,
        inbox: Arc<Mutex<Inbox>>,
    ) -> Self {
        Self {
            purpose,
            id,
            what,
            note,
            input: TextInput::new(8, MAX_CHARS).with_placeholder(purpose.placeholder()),
            problem: None,
            inbox,
        }
    }

    fn go_on(&mut self) -> Handled<Msg> {
        let reason = self.input.value().trim().to_owned();
        if let Some(problem) = self.purpose.refuse(&reason) {
            self.problem = Some(problem);
            return Handled::Consumed;
        }
        super::lock(&self.inbox).reason = Some((self.id, reason));
        Handled::CloseWith(Msg::Action(self.purpose.action()))
    }
}

impl Modal<Msg> for ReasonDialog {
    fn name(&self) -> &'static str {
        self.purpose.name()
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) if key.code == KeyCode::Esc => Handled::Close,
            Event::Key(key) if key.code == KeyCode::Enter => self.go_on(),
            Event::Key(_) | Event::Paste(_) => {
                if self.input.handle(event) {
                    self.problem = None;
                }
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = screen.width.saturating_sub(4).clamp(24, 76);
        let area = screen.centered(width, 9);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, self.purpose.title(), Style::new());
        let w = usize::from(inner.width.saturating_sub(2));
        let x = inner.x + 1;
        let mut y = inner.y;
        let put = |surface: &mut Surface<'_, '_>, y: u16, text: &str, role: Role| {
            surface.line(
                Rect::new(x, y, inner.width.saturating_sub(2), 1),
                &Line::from_spans([Span::role(fit(text, w, None), role)]),
            );
        };
        put(surface, y, &self.what, Role::Text);
        y += 1;
        if let Some(note) = &self.note {
            put(surface, y, note, Role::Muted);
        }
        y += 1;
        put(surface, y, "Reason:", Role::Header);
        y += 1;
        self.input
            .draw(surface, Rect::new(x, y, inner.width.saturating_sub(2), 1));
        y += 1;
        if let Some(problem) = &self.problem {
            put(surface, y, problem, Role::Error);
        }
        y += 2;
        put(surface, y, self.purpose.hint(), Role::Muted);
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Enter".to_owned(), "confirm"),
            ("Esc".to_owned(), "cancel"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_is_refused_when_empty_or_over_the_commands_bound() {
        for purpose in [Purpose::Dismiss, Purpose::Fix, Purpose::Reopen] {
            assert!(purpose.refuse("").is_some());
            assert!(purpose.refuse("fine").is_none());
            assert!(purpose.refuse(&"a".repeat(MAX_BYTES)).is_none());
            let long = purpose.refuse(&"a".repeat(MAX_BYTES + 1)).expect("refused");
            assert!(long.contains("4001 bytes"), "{long}");
        }
        // The input's own cap of characters keeps even four-byte ones in bound.
        const { assert!(MAX_CHARS * 4 <= MAX_BYTES) };
    }
}
