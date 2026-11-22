//! A command's result, with the envelope's `advice` as the next step.
//!
//! Opened for each reply to a `:` line (`command_line::RUN`). It shows what
//! the CLI's `--json` would print, readably: `ok` or the error (message,
//! exit code, reason and fix), the result value as indented JSON, then the
//! advice, each with the command it suggests. Enter (or `n`) opens the `:`
//! line with the default command typed ([`default_command`]: the `next`
//! when there is one, else the first suggested command; the error's fix
//! when no advice has one), so the next step is one key away; Escape or `q`
//! closes.
//! Up/Down, PageUp/PageDown, Home/End scroll.
//!
//! A reply that asks for a yes (`confirmation-required`) does not open it:
//! the person is asked with a dialog, and on yes the same call is sent again
//! with the confirmation (the dialog's yes carries it, [`Msg::Line`]), as for
//! a key's command.
//!
//! Owner: bn-fh0.

use std::cell::Cell;

use teapot_api::registry::{Advice, Confirmation, Exit, default_command, reason};

use super::command_line::Request;
use crate::app::actions::CommandDone;
use crate::app::{App, Msg};
use crate::render_backend::{
    Confirm, Event, Handled, Key, KeyCode, Line, Modal, Rect, Role, Span, Style, Surface, Wrap,
};

/// The overlay's name.
pub const NAME: &str = "result";

/// Most lines of the value shown; the rest is counted.
pub const MAX_LINES: usize = 2_000;

/// Widest the box gets.
const WIDTH: u16 = 100;

/// Handles a reply to the `:` line. True when it asked for a yes instead of
/// showing the result (the caller then does nothing more with it).
pub(crate) fn on_done(app: &mut App, done: &CommandDone) -> bool {
    if let Err(error) = &done.result
        && error.reason() == reason::CONFIRMATION_REQUIRED
        && done.call.confirmation == Confirmation::None
    {
        let again = Msg::Line(Request::Run(done.call.clone().confirmed()));
        let question = crate::app::actions::run_question(app, &done.call.command);
        app.confirm(Confirm::new("Confirm", question, again).labels("Run", "Cancel"));
        return true;
    }
    app.open(ResultView::of(done));
    false
}

fn words(command: &str) -> String {
    command.replace('.', " ")
}

/// The result of one command, on the overlay stack.
#[derive(Debug)]
pub struct ResultView {
    title: String,
    lines: Vec<(String, Role)>,
    next: Option<String>,
    scroll: usize,
    /// Rows the last frame had for the text.
    height: Cell<usize>,
}

impl ResultView {
    /// The view of `done`.
    #[must_use]
    pub fn of(done: &CommandDone) -> Self {
        let mut lines: Vec<(String, Role)> = Vec::new();
        let mut next = None;
        let advice: &[Advice] = match &done.result {
            Ok(envelope) => {
                let status = if envelope.exit == Exit::Success {
                    ("ok".to_owned(), Role::Success)
                } else {
                    (format!("exit {}", envelope.exit.code()), Role::Warning)
                };
                lines.push(status);
                let pretty = serde_json::to_string_pretty(&envelope.value)
                    .unwrap_or_else(|e| format!("(the result is not JSON: {e})"));
                let total = pretty.lines().count();
                lines.push((format!("{}:", envelope.key), Role::Header));
                lines.extend(
                    pretty
                        .lines()
                        .take(MAX_LINES)
                        .map(|l| (l.to_owned(), Role::Text)),
                );
                if total > MAX_LINES {
                    lines.push((
                        format!(
                            "... {} more lines (teapot {} --json prints them all)",
                            total - MAX_LINES,
                            words(&done.call.command)
                        ),
                        Role::Muted,
                    ));
                }
                &envelope.advice
            }
            Err(error) => {
                lines.push((
                    format!(
                        "failed: {} (exit {}, {})",
                        error.message(),
                        error.exit().code(),
                        error.reason()
                    ),
                    Role::Error,
                ));
                if let Some(fix) = error.fix() {
                    lines.push((format!("fix: {fix}"), Role::Text));
                    next = Some(fix.to_owned());
                }
                error.advice()
            }
        };
        if !advice.is_empty() {
            lines.push((String::new(), Role::Text));
            lines.push(("next:".to_owned(), Role::Header));
            for a in advice {
                lines.push((format!("  {}", a.message), Role::Text));
                if let Some(command) = &a.command {
                    lines.push((format!("    {command}"), Role::Accent));
                }
            }
            // bn-wg0a: the `next`, when there is one (the one rule).
            if let Some(command) = default_command(advice) {
                next = Some(command.to_owned());
            }
        }
        let next = next.map(|n| n.strip_prefix("teapot ").unwrap_or(&n).to_owned());
        Self {
            title: format!(" {} ", words(&done.call.command)),
            lines,
            next,
            scroll: 0,
            height: Cell::new(1),
        }
    }

    /// The command Enter puts on the `:` line, if there is one.
    #[must_use]
    pub fn next(&self) -> Option<&str> {
        self.next.as_deref()
    }

    /// The lines shown, as text.
    #[must_use]
    pub fn text(&self) -> Vec<&str> {
        self.lines.iter().map(|(l, _)| l.as_str()).collect()
    }

    fn scroll_by(&mut self, delta: isize) {
        let max = self.lines.len().saturating_sub(self.height.get());
        self.scroll = self.scroll.saturating_add_signed(delta).min(max);
    }

    fn page(&self) -> isize {
        isize::try_from(self.height.get().max(1)).unwrap_or(1)
    }

    fn on_key(&mut self, key: Key) -> Handled<Msg> {
        match (key.code, key.typed()) {
            (KeyCode::Esc, _) | (_, Some('q')) => Handled::Close,
            (KeyCode::Enter, _) | (_, Some('n')) => {
                self.next.as_ref().map_or(Handled::Close, |next| {
                    Handled::CloseWith(Msg::Line(Request::Open(next.clone())))
                })
            }
            (KeyCode::Down, _) | (_, Some('j')) => {
                self.scroll_by(1);
                Handled::Consumed
            }
            (KeyCode::Up, _) | (_, Some('k')) => {
                self.scroll_by(-1);
                Handled::Consumed
            }
            (KeyCode::PageDown, _) => {
                self.scroll_by(self.page());
                Handled::Consumed
            }
            (KeyCode::PageUp, _) => {
                self.scroll_by(-self.page());
                Handled::Consumed
            }
            (KeyCode::Home, _) => {
                self.scroll = 0;
                Handled::Consumed
            }
            (KeyCode::End, _) => {
                self.scroll_by(isize::MAX);
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }
}

impl Modal<Msg> for ResultView {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) => self.on_key(*key),
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = WIDTH.min(screen.width.saturating_sub(4)).max(20);
        // Rows the text takes once wrapped (border, margins and the key
        // line take the rest).
        let text_width = usize::from(width.saturating_sub(4)).max(1);
        let rows: usize = self
            .lines
            .iter()
            .skip(self.scroll)
            .map(|(l, _)| Span::raw(l.as_str()).width().div_ceil(text_width).max(1))
            .sum();
        let wanted = u16::try_from(rows + 3).unwrap_or(u16::MAX);
        let height = wanted.min(screen.height.saturating_sub(4)).max(5);
        let area = screen.centered(width, height);
        surface.fill(area, Style::new());
        let inner = surface.panel(area, &self.title, Style::new());
        let text_area = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height.saturating_sub(1),
        );
        self.height.set(usize::from(text_area.height));
        let shown: Vec<Line<'_>> = self
            .lines
            .iter()
            .skip(self.scroll)
            .take(usize::from(text_area.height))
            .map(|(l, role)| Line::from_spans([Span::role(l.as_str(), *role)]))
            .collect();
        surface.text(text_area, &shown, Wrap::Word);
        let keys = self.next.as_ref().map_or_else(
            || " Esc close  Up/Down scroll".to_owned(),
            |next| format!(" Enter :{next}  Esc close  Up/Down scroll"),
        );
        let row = inner.row(inner.height.saturating_sub(1));
        surface.line(row, &Line::from_spans([Span::role(keys, Role::Muted)]));
    }
}
