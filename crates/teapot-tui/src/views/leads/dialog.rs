//! The prompt `d` opens: what to hide (this lead, the rule on this
//! endpoint, or the rule everywhere) and why.
//!
//! Tab and Back-Tab choose the scope, the text is an optional reason (at
//! most [`MAX_CHARS`] characters, well under the 4 KiB `leads dismiss`
//! takes), Enter dismisses, Esc cancels. The lead's rule and place come from
//! a rule and a target: drawn escaped and cut.

use std::sync::{Arc, Mutex};

use super::DISMISS_CHOSEN;
use super::load::{Dismissal, Inbox, Scope};
use crate::app::Msg;
use crate::render_backend::grid::fit;
use crate::render_backend::input::TextInput;
use crate::render_backend::{
    Event, Handled, KeyCode, Line, Modal, Rect, Role, Span, Style, Surface,
};

/// The dialog's name on the modal stack.
pub const NAME: &str = "leads.dismiss";

/// Most characters of a reason (4 bytes each is still under 4 KiB).
pub const MAX_CHARS: usize = 1000;

/// The prompt. See the module docs.
#[derive(Debug)]
pub struct DismissDialog {
    id: i64,
    /// What is being dismissed, in words.
    what: String,
    /// The rule and the endpoint, for the scope lines.
    rule: String,
    endpoint: String,
    scope: usize,
    input: TextInput,
    inbox: Arc<Mutex<Inbox>>,
}

impl DismissDialog {
    pub(super) fn new(
        id: i64,
        what: String,
        rule: String,
        endpoint: String,
        inbox: Arc<Mutex<Inbox>>,
    ) -> Self {
        Self {
            id,
            what,
            rule,
            endpoint,
            scope: 0,
            input: TextInput::new(8, MAX_CHARS).with_placeholder("why (optional)"),
            inbox,
        }
    }

    /// The scope chosen now.
    const fn chosen(&self) -> Scope {
        Scope::ALL[self.scope % Scope::ALL.len()]
    }

    fn go_on(&self) -> Handled<Msg> {
        super::lock(&self.inbox).dismissal = Some(Dismissal {
            id: self.id,
            scope: self.chosen(),
            reason: self.input.value().trim().to_owned(),
        });
        Handled::CloseWith(Msg::Action(DISMISS_CHOSEN))
    }

    fn scope_text(&self, scope: Scope) -> String {
        match scope {
            Scope::Lead => "this lead".to_owned(),
            Scope::Endpoint => format!("{} on {}", self.rule, self.endpoint),
            Scope::Rule => format!("{} everywhere", self.rule),
        }
    }
}

impl Modal<Msg> for DismissDialog {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) if key.code == KeyCode::Esc => Handled::Close,
            Event::Key(key) if key.code == KeyCode::Enter => self.go_on(),
            Event::Key(key) if key.code == KeyCode::Tab => {
                self.scope = (self.scope + 1) % Scope::ALL.len();
                Handled::Consumed
            }
            Event::Key(key) if key.code == KeyCode::BackTab => {
                self.scope = (self.scope + Scope::ALL.len() - 1) % Scope::ALL.len();
                Handled::Consumed
            }
            Event::Key(_) | Event::Paste(_) => {
                self.input.handle(event);
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = screen.width.saturating_sub(4).clamp(24, 76);
        let area = screen.centered(width, 12);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Dismiss lead", Style::new());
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
        y += 2;
        put(
            surface,
            y,
            "Hide (Tab: next, Back-Tab: previous):",
            Role::Header,
        );
        y += 1;
        for (i, scope) in Scope::ALL.into_iter().enumerate() {
            let mark = if i == self.scope % Scope::ALL.len() {
                '●'
            } else {
                '○'
            };
            let role = if i == self.scope % Scope::ALL.len() {
                Role::Accent
            } else {
                Role::Muted
            };
            put(
                surface,
                y,
                &format!("{mark} {}", self.scope_text(scope)),
                role,
            );
            y += 1;
        }
        put(surface, y, "Reason:", Role::Header);
        y += 1;
        self.input
            .draw(surface, Rect::new(x, y, inner.width.saturating_sub(2), 1));
        y += 2;
        put(
            surface,
            y,
            "Enter: dismiss   Esc: cancel   (it stays dismissed when raised again)",
            Role::Muted,
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Tab".to_owned(), "scope"),
            ("Enter".to_owned(), "dismiss"),
            ("Esc".to_owned(), "cancel"),
        ]
    }
}
