//! The small dialog `a` opens: which sessions `authz compare` sends as.
//!
//! One line per session the view read, then `anon` (no credentials); Space
//! (or a click) chooses or unchooses the selected line, `j`/`k` or the
//! arrows move, `r` chooses the reference session (bn-2g1x: each flow's own
//! session, then each stored session that is not paused, in turn), Enter
//! goes on to the dry run, Esc cancels. At most
//! [`MAX_SESSIONS`](teapot_api::commands::authz_compare::MAX_SESSIONS) can
//! be chosen. Names are target-free but still the person's own text: drawn
//! escaped and cut.

use std::sync::{Arc, Mutex};

use teapot_api::commands::authz_compare::MAX_SESSIONS;

use super::COMPARE_CHOSEN;
use super::load::Inbox;
use crate::app::Msg;
use crate::render_backend::grid::fit;
use crate::render_backend::{
    Event, Handled, KeyCode, Line, Modal, MouseButton, MouseKind, Rect, Role, Span, Style, Surface,
};

/// The dialog's name on the modal stack.
pub const NAME: &str = "sessions.compare";

/// Hit target of a line; the index is the line.
pub const CHOICE: &str = "sessions.compare.choice";

/// One session the comparison can send as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// The session (`anon` for no credentials).
    pub name: String,
    /// What to say beside it (`paused: its sends are skipped`).
    pub note: Option<String>,
    /// Chosen.
    pub on: bool,
}

/// The dialog. See the module docs.
#[derive(Debug)]
pub struct CompareDialog {
    choices: Vec<Choice>,
    /// bn-2g1x: the sessions that can be the reference, and the one chosen
    /// (`None`: each flow's own session).
    references: Vec<String>,
    reference: Option<usize>,
    selected: usize,
    filter: String,
    problem: Option<String>,
    /// bn-2g1x: why the last count was 0 and what to do, when the dialog
    /// was opened again for it.
    note: Option<String>,
    inbox: Arc<Mutex<Inbox>>,
}

impl CompareDialog {
    /// The dialog over `choices`; `filter` says which flows, in words.
    pub(super) const fn new(
        choices: Vec<Choice>,
        references: Vec<String>,
        filter: String,
        inbox: Arc<Mutex<Inbox>>,
    ) -> Self {
        Self {
            choices,
            references,
            reference: None,
            selected: 0,
            filter,
            problem: None,
            note: None,
            inbox,
        }
    }

    /// bn-2g1x: opened again after a count of 0: `note` says why, and
    /// `reference` starts chosen when it is one of the references.
    pub(super) fn again(mut self, note: String, reference: Option<&str>) -> Self {
        self.note = Some(note);
        self.reference = reference.and_then(|r| self.references.iter().position(|n| n == r));
        self
    }

    fn note_lines(&self, width: usize) -> Vec<String> {
        self.note.as_deref().map_or_else(Vec::new, |note| {
            crate::overlays::tour::items::wrap(note, width)
        })
    }

    fn chosen(&self) -> Vec<String> {
        self.choices
            .iter()
            .filter(|c| c.on)
            .map(|c| c.name.clone())
            .collect()
    }

    fn toggle(&mut self, i: usize) {
        let on = self.chosen().len();
        if let Some(choice) = self.choices.get_mut(i) {
            if !choice.on && on >= MAX_SESSIONS {
                self.problem = Some(format!("at most {MAX_SESSIONS} sessions in one comparison"));
                return;
            }
            choice.on = !choice.on;
            self.problem = None;
        }
    }

    /// `r`: the next reference: each flow's own session, then each stored
    /// session in turn.
    fn next_reference(&mut self) {
        if self.references.is_empty() {
            self.problem = Some(
                "no stored session to be the reference: :sessions capture NAME --from @sel \
                 stores one"
                    .to_owned(),
            );
            return;
        }
        self.reference = match self.reference {
            None => Some(0),
            Some(i) if i + 1 < self.references.len() => Some(i + 1),
            Some(_) => None,
        };
        self.problem = None;
    }

    fn reference_name(&self) -> Option<&str> {
        self.reference
            .and_then(|i| self.references.get(i))
            .map(String::as_str)
    }

    fn go_on(&mut self) -> Handled<Msg> {
        let chosen = self.chosen();
        if chosen.is_empty() {
            self.problem = Some("choose at least one session (Space)".to_owned());
            return Handled::Consumed;
        }
        let reference = self.reference_name().map(str::to_owned);
        super::lock(&self.inbox).chosen = Some((chosen, reference));
        Handled::CloseWith(Msg::Action(COMPARE_CHOSEN))
    }
}

impl Modal<Msg> for CompareDialog {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) => match (key.code, key.typed()) {
                (KeyCode::Esc, _) => Handled::Close,
                (KeyCode::Enter, _) => self.go_on(),
                (KeyCode::Down, _) | (_, Some('j')) => {
                    self.selected = (self.selected + 1).min(self.choices.len().saturating_sub(1));
                    Handled::Consumed
                }
                (KeyCode::Up, _) | (_, Some('k')) => {
                    self.selected = self.selected.saturating_sub(1);
                    Handled::Consumed
                }
                (_, Some(' ')) => {
                    self.toggle(self.selected);
                    Handled::Consumed
                }
                (_, Some('r')) => {
                    self.next_reference();
                    Handled::Consumed
                }
                _ => Handled::Consumed,
            },
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => {
                if let Some(hit) = m.hit.filter(|h| h.target == CHOICE) {
                    self.selected = hit.index;
                    self.toggle(hit.index);
                }
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = screen.width.saturating_sub(4).clamp(24, 76);
        let shown = u16::try_from(self.choices.len().min(12)).unwrap_or(12);
        let note = self.note_lines(usize::from(width.saturating_sub(4)));
        let note_rows = u16::try_from(note.len()).unwrap_or(0);
        let area = screen.centered(width, shown + 8 + note_rows);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Compare as which sessions?", Style::new());
        let w = usize::from(inner.width.saturating_sub(2));
        let x = inner.x + 1;
        let mut y = inner.y;
        let put = |surface: &mut Surface<'_, '_>, y: u16, text: &str, role: Role| {
            surface.line(
                Rect::new(x, y, inner.width.saturating_sub(2), 1),
                &Line::from_spans([Span::role(fit(text, w, None), role)]),
            );
        };
        put(surface, y, &format!("Flows: {}", self.filter), Role::Text);
        y += 1;
        let reference = self.reference_name().map_or_else(
            || "Reference: each flow's own session (r: choose one). GET and HEAD only.".to_owned(),
            |name| format!("Reference: {name} (r: the next). GET and HEAD only."),
        );
        put(surface, y, &reference, Role::Muted);
        y += 1;
        for line in &note {
            put(surface, y, line, Role::Warning);
            y += 1;
        }
        // The window of choices that holds the selection.
        let first = self
            .selected
            .saturating_sub(usize::from(shown).saturating_sub(1));
        for (i, choice) in self
            .choices
            .iter()
            .enumerate()
            .skip(first)
            .take(usize::from(shown))
        {
            let mut text = format!("[{}] {}", if choice.on { 'x' } else { ' ' }, choice.name);
            if let Some(note) = &choice.note {
                text.push_str(" (");
                text.push_str(note);
                text.push(')');
            }
            let line = fit(&text, w, None);
            let style = if i == self.selected {
                Role::Selected.style()
            } else {
                Style::new()
            };
            let rect = Rect::new(x, y, inner.width.saturating_sub(2), 1);
            // Within the dialog's own width (bn-1eo8): `print` runs to the
            // screen's edge and erased the right border and what is beside it.
            surface.line(rect, &Line::styled(line.as_str(), style));
            surface.record_hit(rect, CHOICE, i);
            y += 1;
        }
        y += 1;
        if let Some(problem) = &self.problem {
            put(surface, y, problem, Role::Error);
        }
        y += 1;
        put(
            surface,
            y,
            "Space: choose   r: reference   Enter: count the requests   Esc: cancel",
            Role::Muted,
        );
        y += 1;
        put(
            surface,
            y,
            "--methods all is not offered here: run it with teapot authz compare.",
            Role::Muted,
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Space".to_owned(), "toggle"),
            ("r".to_owned(), "reference"),
            ("Enter".to_owned(), "compare"),
            ("Esc".to_owned(), "cancel"),
        ]
    }
}

// bn-29ty: the session a macro run is sent as.

/// The macro dialog's name on the modal stack.
pub const MACRO_NAME: &str = "sessions.macro-as";

/// Hit target of a line of the macro dialog; the index is the line.
pub const MACRO_CHOICE: &str = "sessions.macro-as.choice";

/// The small dialog `r` opens in the Macros panel: which session the macro
/// is sent as. One line per stored session, then `anon` (no credentials) and
/// `none` (no session); Up and Down (or `j` and `k`) move, Enter goes on to
/// the engine's account of the run and then the confirm, Esc cancels. Nothing
/// is sent by this dialog.
#[derive(Debug)]
pub struct MacroAsDialog {
    macro_name: String,
    choices: Vec<Choice>,
    selected: usize,
    inbox: Arc<Mutex<Inbox>>,
}

impl MacroAsDialog {
    /// The dialog for `macro_name` over `choices`, with `selected` the line
    /// that starts chosen.
    pub(super) const fn new(
        macro_name: String,
        choices: Vec<Choice>,
        selected: usize,
        inbox: Arc<Mutex<Inbox>>,
    ) -> Self {
        Self {
            macro_name,
            choices,
            selected,
            inbox,
        }
    }

    fn go_on(&self) -> Handled<Msg> {
        let Some(choice) = self.choices.get(self.selected) else {
            return Handled::Consumed;
        };
        super::lock(&self.inbox).macro_as = Some(choice.name.clone());
        Handled::CloseWith(Msg::Action(super::MACRO_AS_CHOSEN))
    }
}

impl Modal<Msg> for MacroAsDialog {
    fn name(&self) -> &'static str {
        MACRO_NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) => match (key.code, key.typed()) {
                (KeyCode::Esc, _) => Handled::Close,
                (KeyCode::Enter, _) => self.go_on(),
                (KeyCode::Down, _) | (_, Some('j')) => {
                    self.selected = (self.selected + 1).min(self.choices.len().saturating_sub(1));
                    Handled::Consumed
                }
                (KeyCode::Up, _) | (_, Some('k')) => {
                    self.selected = self.selected.saturating_sub(1);
                    Handled::Consumed
                }
                _ => Handled::Consumed,
            },
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => {
                if let Some(hit) = m.hit.filter(|h| h.target == MACRO_CHOICE) {
                    self.selected = hit.index;
                }
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = screen.width.saturating_sub(4).clamp(24, 76);
        let shown = u16::try_from(self.choices.len().min(10)).unwrap_or(10);
        let area = screen.centered(width, shown + 7);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Run the macro as which session?", Style::new());
        let w = usize::from(inner.width.saturating_sub(2));
        let x = inner.x + 1;
        let mut y = inner.y;
        let put = |surface: &mut Surface<'_, '_>, y: u16, text: &str, role: Role| {
            surface.line(
                Rect::new(x, y, inner.width.saturating_sub(2), 1),
                &Line::from_spans([Span::role(fit(text, w, None), role)]),
            );
        };
        put(
            surface,
            y,
            &format!("Macro: {}", self.macro_name),
            Role::Text,
        );
        y += 1;
        put(
            surface,
            y,
            "Nothing is sent yet: the next dialog says what a run sends.",
            Role::Muted,
        );
        y += 1;
        let first = self
            .selected
            .saturating_sub(usize::from(shown).saturating_sub(1));
        for (i, choice) in self
            .choices
            .iter()
            .enumerate()
            .skip(first)
            .take(usize::from(shown))
        {
            let mut text = format!(
                "({}) {}",
                if i == self.selected { '*' } else { ' ' },
                choice.name
            );
            if let Some(note) = &choice.note {
                text.push_str(" (");
                text.push_str(note);
                text.push(')');
            }
            let style = if i == self.selected {
                Role::Selected.style()
            } else {
                Style::new()
            };
            let rect = Rect::new(x, y, inner.width.saturating_sub(2), 1);
            surface.line(rect, &Line::styled(fit(&text, w, None).as_str(), style));
            surface.record_hit(rect, MACRO_CHOICE, i);
            y += 1;
        }
        y += 1;
        put(
            surface,
            y,
            "Up/Down: choose   Enter: go on   Esc: cancel",
            Role::Muted,
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Up/Down".to_owned(), "choose"),
            ("Enter".to_owned(), "run"),
            ("Esc".to_owned(), "cancel"),
        ]
    }
}
