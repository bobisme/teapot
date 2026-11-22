//! The reason prompt `d` opens: why this finding is dismissed.
//!
//! One line of text (at most [`MAX_CHARS`] characters, so well under the
//! 4 KiB `findings dismiss` takes), Enter dismisses, Esc cancels. An empty
//! reason is refused here, as the command would refuse it. The finding's
//! title and place come from a check and a target: drawn escaped and cut.

use std::sync::{Arc, Mutex};

use super::DISMISS_CHOSEN;
use super::load::Inbox;
use crate::app::Msg;
use crate::render_backend::grid::fit;
use crate::render_backend::input::TextInput;
use crate::render_backend::{
    Event, Handled, KeyCode, Line, Modal, Rect, Role, Span, Style, Surface,
};

/// The dialog's name on the modal stack.
pub const NAME: &str = "findings.dismiss";

/// Most characters of a reason (4 bytes each is still under 4 KiB).
pub const MAX_CHARS: usize = 1000;

/// The prompt. See the module docs.
#[derive(Debug)]
pub struct ReasonDialog {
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
        id: i64,
        what: String,
        note: Option<String>,
        inbox: Arc<Mutex<Inbox>>,
    ) -> Self {
        Self {
            id,
            what,
            note,
            input: TextInput::new(8, MAX_CHARS).with_placeholder("why it is not a problem"),
            problem: None,
            inbox,
        }
    }

    fn go_on(&mut self) -> Handled<Msg> {
        let reason = self.input.value().trim().to_owned();
        if reason.is_empty() {
            self.problem = Some("a reason is required (it is kept with the dismissal)".to_owned());
            return Handled::Consumed;
        }
        super::lock(&self.inbox).reason = Some((self.id, reason));
        Handled::CloseWith(Msg::Action(DISMISS_CHOSEN))
    }
}

impl Modal<Msg> for ReasonDialog {
    fn name(&self) -> &'static str {
        NAME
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
        surface.fill(area, Style::new());
        let inner = surface.panel(area, "Dismiss finding", Style::new());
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
        put(
            surface,
            y,
            "Enter: dismiss   Esc: cancel   (it stays dismissed when found again)",
            Role::Muted,
        );
    }
}
