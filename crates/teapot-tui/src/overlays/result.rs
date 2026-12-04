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
//! bn-29ty: the result of `crawl start`, `crawl status` and `crawl stop` is
//! shown as one summary line first ([`crawl_line`]); Enter then shows the
//! whole result, and the next step is `n` (or Enter again once it is shown).
//! Comparisons that lack a reference for every selected flow also show
//! their explanation before the full result (bn-nqg1).
//! A command sent with `--wait` shows a [`waiting`] note until it answers
//! (bn-f6h6: the wait takes in its own answer and closes its note). An
//! advice whose message is its own command (a `next`) is printed once.
//!
//! bn-zt85: when the app has a [`TextRenderer`] (the `teapot` binary gives
//! it the CLI's own text output), the result opens as the text the CLI
//! prints for the command, `Next:` advice and all; `v` switches to the JSON
//! view above and back. Without one (a test's app) the JSON view is all
//! there is.
//!
//! Owner: bn-fh0.

pub mod waiting;

use std::cell::Cell;
use std::fmt;
use std::sync::Arc;

use teapot_api::commands::{authz_compare, crawl::CrawlReport};
use teapot_api::registry::{
    Advice, CommandError, Confirmation, Envelope, Exit, default_command, reason,
};

use super::command_line::Request;
use crate::app::actions::CommandDone;
use crate::app::{App, Msg};
use crate::render_backend::grid::fit;
use crate::render_backend::{
    Event, Handled, Key, KeyCode, Line, Modal, Rect, Role, Span, Style, Surface, Wrap,
};

/// The overlay's name.
pub const NAME: &str = "result";

/// Most lines of the value shown; the rest is counted.
pub const MAX_LINES: usize = 2_000;

/// Widest the box gets.
const WIDTH: u16 = 100;

/// bn-zt85: renders a command's reply (the command's dotted name and the
/// reply) as the CLI prints it in text; the `teapot` binary supplies it.
#[derive(Clone)]
pub struct TextRenderer(Arc<RenderFn>);

/// What renders a reply: the command's dotted name and the reply, to text.
type RenderFn = dyn Fn(&str, &Result<Envelope, CommandError>) -> String + Send + Sync;

impl TextRenderer {
    /// A renderer calling `render`.
    pub fn new(
        render: impl Fn(&str, &Result<Envelope, CommandError>) -> String + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(render))
    }

    /// The text of `result`, one entry per line.
    #[must_use]
    pub fn lines(&self, command: &str, result: &Result<Envelope, CommandError>) -> Vec<String> {
        (self.0)(command, result)
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

impl fmt::Debug for TextRenderer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TextRenderer")
    }
}

/// The role a line of the CLI's text output is drawn in: its advice and
/// error labels set it.
fn text_role(line: &str) -> Role {
    if line.starts_with("Next:") {
        Role::Accent
    } else if line.starts_with("Warn:") {
        Role::Warning
    } else if line.starts_with("Error:") {
        Role::Error
    } else if line.starts_with("Note:") {
        Role::Muted
    } else {
        Role::Text
    }
}

/// Handles a reply to the `:` line. True when it asked for a yes instead of
/// showing the result (the caller then does nothing more with it).
pub(crate) fn on_done(app: &mut App, done: &CommandDone) -> bool {
    if let Err(error) = &done.result
        && error.reason() == reason::CONFIRMATION_REQUIRED
        && done.call.confirmation == Confirmation::None
    {
        // bn-e3up: the yes confirms this very call, as the question named
        // it (`confirmable`), never `@sel` or `@last` read again.
        let confirmed = match crate::app::actions::confirmable(done, error) {
            Ok(call) => call,
            Err(why) => {
                app.show_result(crate::render_backend::Role::Error, &why);
                return true;
            }
        };
        let question = crate::app::actions::run_question(app, &done.call, error);
        app.confirm_then("Confirm", question, ("Run", "Cancel"), move |app| {
            crate::overlays::command_line::on_request(app, Request::Run(confirmed))
        });
        return true;
    }
    let view = ResultView::of(done);
    let view = match app.result_text() {
        Some(renderer) => view.with_text(renderer, done),
        None => view,
    };
    app.open(view);
    false
}

fn words(command: &str) -> String {
    command.replace('.', " ")
}

/// bn-29ty: the one-line summary of a crawl's report, for `crawl start`,
/// `crawl status` and `crawl stop`; `None` for any other command or a value
/// that is not a crawl report. Counts and the engine's own words only: no
/// seed, URL or other text of the target.
fn crawl_line(command: &str, value: &serde_json::Value) -> Option<String> {
    if !matches!(command, "crawl.start" | "crawl.status" | "crawl.stop") {
        return None;
    }
    let report = teapot_api::registry::reading_wire(|| CrawlReport::read(value.clone())).ok()?;
    let cut = |text: &str| fit(text, 48, None).trim_end().to_owned();
    let job = report
        .job
        .map_or_else(|| "(planned)".to_owned(), |j| format!("job {j}"));
    let reason = report
        .reason
        .as_deref()
        .map_or_else(String::new, |r| format!(" ({})", cut(r)));
    let mode = if report.browser.is_some() {
        "browser"
    } else {
        "http"
    };
    let session = report.session.name.as_deref().unwrap_or("no session");
    Some(format!(
        "crawl {job}: {}{reason}, {mode}, as {}, {} pages, {} failed, {} refused, {} units",
        cut(&report.state),
        cut(session),
        report.pages,
        report.failed,
        report.refused_total,
        report.units,
    ))
}

/// bn-nqg1: why a comparison sends nothing when no flow has a reference.
const MISSING_REFERENCE: &str = "No requests to send. The selected flows have no reference \
     session. Capture a matching request with a named session and retry.";

fn authz_missing_reference(command: &str, value: &serde_json::Value) -> bool {
    command == authz_compare::NAME
        && value["flows"]
            .as_u64()
            .is_some_and(|flows| flows > 0 && value["skipped_no_reference"].as_u64() == Some(flows))
}

fn proxy_line(command: &str, value: &serde_json::Value) -> Option<String> {
    if command != "proxy.status" {
        return None;
    }
    if !value["running"].as_bool()? {
        return Some("Proxy stopped".to_owned());
    }
    let listener = value.pointer("/engine/listener")?.as_str()?;
    let mode = value
        .pointer("/engine/mode")
        .and_then(serde_json::Value::as_str);
    Some(mode.map_or_else(
        || format!("Proxy running at {listener}"),
        |mode| format!("Proxy running at {listener} ({mode})"),
    ))
}

/// The result of one command, on the overlay stack.
#[derive(Debug)]
pub struct ResultView {
    title: String,
    lines: Vec<(String, Role)>,
    /// bn-29ty: the whole result, kept back behind a summary line until
    /// Enter, and the row it goes in at.
    held: Option<(usize, Vec<(String, Role)>)>,
    next: Option<String>,
    /// bn-zt85: the CLI's text output, and whether the JSON view is shown
    /// in its place (`v`).
    cli_text: Option<Vec<(String, Role)>>,
    json: bool,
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
        let mut held = None;
        let advice: &[Advice] = match &done.result {
            Ok(envelope) => {
                let status = if envelope.exit == Exit::Success {
                    ("ok".to_owned(), Role::Success)
                } else {
                    (format!("exit {}", envelope.exit.code()), Role::Warning)
                };
                lines.push(status);
                let mut body: Vec<(String, Role)> = Vec::new();
                let pretty = serde_json::to_string_pretty(&envelope.value)
                    .unwrap_or_else(|e| format!("(the result is not JSON: {e})"));
                let total = pretty.lines().count();
                body.push((format!("{}:", envelope.key), Role::Header));
                body.extend(
                    pretty
                        .lines()
                        .take(MAX_LINES)
                        .map(|l| (l.to_owned(), Role::Text)),
                );
                if total > MAX_LINES {
                    body.push((
                        format!(
                            "... {} more lines (teapot {} --json prints them all)",
                            total - MAX_LINES,
                            words(&done.call.command)
                        ),
                        Role::Muted,
                    ));
                }
                let summary = if authz_missing_reference(&done.call.command, &envelope.value) {
                    Some((MISSING_REFERENCE.to_owned(), Role::Warning))
                } else {
                    proxy_line(&done.call.command, &envelope.value)
                        .or_else(|| crawl_line(&done.call.command, &envelope.value))
                        .map(|line| (line, Role::Text))
                };
                if let Some(line) = summary {
                    lines.push(line);
                    held = Some((lines.len(), body));
                } else {
                    lines.extend(body);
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
                // bn-29ty: a `next` carries its command as its message too;
                // the command is printed once.
                if a.command.as_deref() != Some(a.message.as_str()) {
                    lines.push((format!("  {}", a.message), Role::Text));
                }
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
            held,
            next,
            cli_text: None,
            json: true,
            scroll: 0,
            height: Cell::new(1),
        }
    }

    /// bn-zt85: shows `done` as `renderer` writes it (the CLI's text), with
    /// the JSON view behind `v`.
    #[must_use]
    pub fn with_text(mut self, renderer: &TextRenderer, done: &CommandDone) -> Self {
        let mut lines: Vec<(String, Role)> = Vec::new();
        if let Ok(envelope) = &done.result
            && authz_missing_reference(&done.call.command, &envelope.value)
        {
            lines.push((MISSING_REFERENCE.to_owned(), Role::Warning));
        }
        lines.extend(
            renderer
                .lines(&done.call.command, &done.result)
                .into_iter()
                .map(|line| {
                    let role = text_role(&line);
                    (line, role)
                }),
        );
        if lines.is_empty() {
            lines.push(("ok".to_owned(), Role::Success));
        }
        self.cli_text = Some(lines);
        self.json = false;
        self
    }

    /// The lines drawn now: the CLI's text, or the JSON view.
    fn shown(&self) -> &[(String, Role)] {
        match &self.cli_text {
            Some(text) if !self.json => text,
            _ => &self.lines,
        }
    }

    /// Whether the JSON view is shown (`v` switches when there is text).
    #[must_use]
    pub const fn showing_json(&self) -> bool {
        self.json
    }

    /// The command Enter puts on the `:` line, if there is one.
    #[must_use]
    pub fn next(&self) -> Option<&str> {
        self.next.as_deref()
    }

    /// The lines shown, as text.
    #[must_use]
    pub fn text(&self) -> Vec<&str> {
        self.shown().iter().map(|(l, _)| l.as_str()).collect()
    }

    fn scroll_by(&mut self, delta: isize) {
        let max = self.shown().len().saturating_sub(self.height.get());
        self.scroll = self.scroll.saturating_add_signed(delta).min(max);
    }

    fn page(&self) -> isize {
        isize::try_from(self.height.get().max(1)).unwrap_or(1)
    }

    fn on_key(&mut self, key: Key) -> Handled<Msg> {
        match (key.code, key.typed()) {
            (KeyCode::Esc, _) | (_, Some('q')) => Handled::Close,
            // bn-zt85: the CLI's text or the JSON.
            (_, Some('v')) if self.cli_text.is_some() => {
                self.json = !self.json;
                self.scroll = 0;
                Handled::Consumed
            }
            // bn-29ty: the first Enter on a summary shows the whole result.
            (KeyCode::Enter, _) if self.json && self.held.is_some() => {
                if let Some((at, body)) = self.held.take() {
                    self.lines.splice(at..at, body);
                }
                Handled::Consumed
            }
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

    fn footer(&self) -> Vec<(String, &'static str)> {
        let mut keys = vec![("j/k".to_owned(), "scroll")];
        if self.cli_text.is_some() {
            keys.push(("v".to_owned(), "json"));
        }
        if self.next.is_some() {
            keys.push(("Enter".to_owned(), "next"));
        }
        keys.push(("Esc".to_owned(), "close"));
        keys
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = WIDTH.min(screen.width.saturating_sub(4)).max(20);
        // Rows the text takes once wrapped (border, margins and the key
        // line take the rest).
        let text_width = usize::from(width.saturating_sub(4)).max(1);
        let rows: usize = self
            .shown()
            .iter()
            .skip(self.scroll)
            .map(|(l, _)| Span::raw(l.as_str()).width().div_ceil(text_width).max(1))
            .sum();
        let wanted = u16::try_from(rows + 3).unwrap_or(u16::MAX);
        let height = wanted.min(screen.height.saturating_sub(4)).max(5);
        let area = screen.centered(width, height);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, &self.title, Style::new());
        let text_area = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height.saturating_sub(1),
        );
        self.height.set(usize::from(text_area.height));
        let shown: Vec<Line<'_>> = self
            .shown()
            .iter()
            .skip(self.scroll)
            .take(usize::from(text_area.height))
            .map(|(l, role)| Line::from_spans([Span::role(l.as_str(), *role)]))
            .collect();
        surface.text(text_area, &shown, Wrap::Word);
        let held = if self.json { &self.held } else { &None };
        let mut keys = match (held, &self.next) {
            (Some(_), Some(next)) => {
                format!(" Enter full result  n :{next}  Esc close  Up/Down scroll")
            }
            (Some(_), None) => " Enter full result  Esc close  Up/Down scroll".to_owned(),
            (None, Some(next)) => format!(" Enter :{next}  Esc close  Up/Down scroll"),
            (None, None) => " Esc close  Up/Down scroll".to_owned(),
        };
        if self.cli_text.is_some() {
            keys.push_str(if self.json { "  v text" } else { "  v JSON" });
        }
        let row = inner.row(inner.height.saturating_sub(1));
        surface.line(row, &Line::from_spans([Span::role(keys, Role::Muted)]));
    }
}
