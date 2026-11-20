//! The `:` command line: the CLI's noun-verb parser, completion from the
//! registry schemas, `@sel` supplied.
//!
//! `:` (`command.open`) opens a line at the bottom of the screen. It takes
//! what `teapot` takes after its name (`flows list host:api status:5xx`,
//! `flows replay @sel --set json:qty=-1`), parsed by [`parse`] with the same
//! rules over the same argument lists, so a line that works in a shell works
//! here. While it is open:
//!
//! | Key | Does |
//! |---|---|
//! | typing, paste | edits; the footer shows the usage of the command typed |
//! | Tab / Back-Tab | completes the selected candidate (opens the list when hidden) / selects the previous one |
//! | Up / Down | moves in the completion list, or recalls older / newer lines |
//! | Enter | runs the line; a line that does not parse stays, with the error under it |
//! | Escape | hides the list; a second Escape closes the line |
//!
//! **What Enter does.** `flows list` and `flows tail` with only filter words
//! filter the flow table (the filter bar applies the joined words, as the
//! engine joins them). Any other command is sent through the app's command
//! client (`actions::run_call`, so the policy lock and the audit log see it as
//! they see the CLI), and its reply opens the result overlay
//! (`overlays::result`), which shows the envelope and offers its `advice` as
//! the next line. A destructive command that wants a yes asks with a dialog
//! first. Streaming commands other than `flows tail` (`proxy start`,
//! `browser`) are refused: they never finish, so they belong in a shell.
//!
//! **Hand-over.** Overlays cannot reach the app, and the app has no slot for
//! this bone, so what the line sends waits in a per-thread outbox (the UI
//! thread's) until the [`RUN`] action the overlay emits takes it. The line
//! history lives there too, so it survives closing the line.
//!
//! Owner: bn-fh0.

pub mod parse;

use std::cell::RefCell;

use teapot_core::filter::Filter;

use self::parse::{Catalog, LineError, LineErrorKind, Parsed};
use super::completion::{Candidate, Completion, ITEM, Popover, SeenValues, ValueField};
use crate::app::actions::{self, ActionId};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::input::TextInput;
use crate::render_backend::{
    Cmd, Event, Handled, Key, KeyCode, Modal, MouseButton, MouseKind, Rect, Role, Surface,
};
use crate::shell::Areas;

/// The overlay's name and key context.
pub const NAME: &str = actions::COMMAND;

/// The action that opens the line (`:`).
pub const OPEN: ActionId = "command.open";

/// The action that sends what the line left in the outbox; also the tag of
/// its replies.
pub const RUN: ActionId = "command.run";

/// The action that drops a command a dialog asked about and was told no.
pub const CANCEL: ActionId = "command.cancel";

/// Lines kept in the history.
pub const HISTORY: usize = 64;

/// Longest line, in characters.
pub const MAX_LEN: usize = 4_096;

/// The prompt in front of the text.
const PROMPT: &str = ":";

/// What the line hands to the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing {
    /// Send this call.
    Run(Call),
    /// Filter the flow table with this text.
    Filter(String),
}

#[derive(Debug, Default)]
struct Shared {
    history: Vec<String>,
    outgoing: Option<Outgoing>,
    prefill: Option<String>,
}

thread_local! {
    /// The UI thread's outbox; see the module docs.
    static SHARED: RefCell<Shared> = RefCell::new(Shared::default());
}

fn with_shared<T>(f: impl FnOnce(&mut Shared) -> T) -> T {
    SHARED.with(|s| f(&mut s.borrow_mut()))
}

/// Leaves `out` for the next [`RUN`].
pub(crate) fn send(out: Outgoing) {
    with_shared(|s| s.outgoing = Some(out));
}

/// Makes the next [`OPEN`] start with `text` (the palette and the result
/// overlay use it).
pub(crate) fn prefill(text: &str) {
    with_shared(|s| s.prefill = Some(text.to_owned()));
}

/// The lines run so far, oldest first.
#[must_use]
pub fn history() -> Vec<String> {
    with_shared(|s| s.history.clone())
}

/// `:`: opens the line, empty or with what the palette or the result overlay
/// asked for.
pub fn open(app: &mut App) -> Cmd<Msg> {
    let text = with_shared(|s| s.prefill.take()).unwrap_or_default();
    let mut seen = SeenValues::default();
    for field in ValueField::ALL {
        for value in app.filter().seen(field) {
            seen.insert(field, &value);
        }
    }
    let line = CommandLine::new(&text, seen, app.shell().pass().has_row());
    app.open(line);
    Cmd::None
}

/// [`RUN`]: sends what the line left.
pub fn run(app: &mut App) -> Cmd<Msg> {
    match with_shared(|s| s.outgoing.take()) {
        Some(Outgoing::Run(call)) => actions::run_call(app, RUN, call),
        Some(Outgoing::Filter(text)) => crate::overlays::filter_bar::apply(app, &text)
            .unwrap_or_else(|e| {
                tracing::warn!("filter does not parse: {e}");
                Cmd::None
            }),
        None => Cmd::None,
    }
}

/// [`CANCEL`]: drops what is waiting.
pub fn cancel(_app: &mut App) -> Cmd<Msg> {
    with_shared(|s| s.outgoing = None);
    Cmd::None
}

/// What Enter on `parsed` hands to the app.
///
/// # Errors
///
/// A filter that does not parse, or a streaming command.
pub fn outgoing(parsed: &Parsed<'_>, line_len: usize) -> Result<Outgoing, LineError> {
    let name = parsed.info.name();
    let only_filter = parsed
        .args
        .as_object()
        .is_some_and(|m| m.keys().all(|k| k == "filter"));
    if matches!(name, "flows.list" | "flows.tail") && only_filter {
        let words: Vec<&str> = parsed
            .args
            .get("filter")
            .and_then(|f| f.as_array())
            .map_or_else(Vec::new, |a| a.iter().filter_map(|v| v.as_str()).collect());
        let text = words.join(" ");
        return match Filter::parse(&text) {
            Ok(_) => Ok(Outgoing::Filter(text)),
            Err(e) => {
                let report = e.report(&text);
                let mut error = LineError {
                    kind: LineErrorKind::BadValue {
                        name: "filter".to_owned(),
                        why: report.message,
                    },
                    span: line_len..line_len,
                    help: None,
                };
                error.help = report.suggestion.map(|s| format!("did you mean `{s}`?"));
                Err(error)
            }
        };
    }
    if parsed.info.is_streaming() {
        return Err(LineError {
            kind: LineErrorKind::NotHere(format!(
                "{} streams until stopped; run `teapot {}` in a shell",
                parsed.info.spec().words(),
                parsed.info.spec().words()
            )),
            span: 0..line_len,
            help: None,
        });
    }
    Ok(Outgoing::Run(Call::new(name, parsed.args.clone())))
}

/// The open line, on the overlay stack.
struct CommandLine {
    input: TextInput,
    seen: SeenValues,
    catalog: &'static Catalog,
    error: Option<LineError>,
    popover: bool,
    selected: usize,
    pass_row: bool,
}

impl CommandLine {
    fn new(text: &str, seen: SeenValues, pass_row: bool) -> Self {
        let mut input = TextInput::new(HISTORY, MAX_LEN)
            .with_placeholder("flows list status:5xx  (Tab completes, Ctrl-P lists commands)");
        for line in history() {
            input.set_value(&line);
            input.push_history();
        }
        input.set_value(text);
        let mut line = Self {
            input,
            seen,
            catalog: Catalog::registry(),
            error: None,
            popover: false,
            selected: 0,
            pass_row,
        };
        if !text.is_empty() {
            line.changed();
        }
        line
    }

    fn completion(&self, forced: bool) -> Option<Completion> {
        self.catalog.complete(
            self.input.value(),
            self.input.cursor_byte(),
            &self.seen,
            forced,
        )
    }

    fn items(&self) -> Vec<Candidate> {
        self.completion(false).map_or_else(Vec::new, |c| c.items)
    }

    fn changed(&mut self) {
        self.error = None;
        self.selected = 0;
        self.popover = self.completion(false).is_some_and(|c| !c.items.is_empty());
    }

    fn accept(&mut self, forced: bool) -> Handled<Msg> {
        let picked = self.completion(forced).and_then(|c| {
            let i = self.selected.min(c.items.len().saturating_sub(1));
            c.items
                .get(i)
                .map(|cand| c.apply(self.input.value(), cand).0)
        });
        if let Some(text) = picked {
            self.input.set_value(&text);
            self.changed();
        }
        Handled::Consumed
    }

    fn submit(&mut self) -> Handled<Msg> {
        let text = self.input.value().to_owned();
        if text.trim().is_empty() {
            return Handled::Close;
        }
        let result = self
            .catalog
            .parse(&text)
            .and_then(|parsed| outgoing(&parsed, text.len()));
        match result {
            Ok(out) => {
                self.input.push_history();
                let history = self.input.history();
                with_shared(|s| {
                    s.history = history;
                    s.outgoing = Some(out);
                });
                Handled::CloseWith(Msg::Action(RUN))
            }
            Err(e) => {
                self.error = Some(e);
                self.popover = false;
                Handled::Consumed
            }
        }
    }

    fn key(&mut self, key: Key, event: &Event) -> Handled<Msg> {
        let count = if self.popover { self.items().len() } else { 0 };
        match key.code {
            KeyCode::Esc if count > 0 => {
                self.popover = false;
                Handled::Consumed
            }
            KeyCode::Esc => Handled::Close,
            KeyCode::Enter => self.submit(),
            KeyCode::Tab if count > 0 => self.accept(false),
            KeyCode::Tab => {
                match self.completion(true).map_or(0, |c| c.items.len()) {
                    0 => {}
                    1 => return self.accept(true),
                    _ => {
                        self.popover = true;
                        self.selected = 0;
                    }
                }
                Handled::Consumed
            }
            KeyCode::BackTab | KeyCode::Up if count > 0 => {
                self.selected = (self.selected + count - 1) % count;
                Handled::Consumed
            }
            KeyCode::Down if count > 0 => {
                self.selected = (self.selected + 1) % count;
                Handled::Consumed
            }
            _ => {
                if self.input.handle(event) {
                    self.changed();
                    // History recall does not pop the list up.
                    if matches!(key.code, KeyCode::Up | KeyCode::Down) {
                        self.popover = false;
                    }
                }
                Handled::Consumed
            }
        }
    }

    /// The footer text: the usage of the command typed so far, or the keys.
    fn hint(&self) -> String {
        let words: Vec<String> = parse::split(self.input.value())
            .map_or_else(|_| Vec::new(), |w| w.into_iter().map(|w| w.text).collect());
        let mut name = String::new();
        let mut found = None;
        for w in &words {
            let next = if name.is_empty() {
                w.clone()
            } else {
                format!("{name}.{w}")
            };
            match self.catalog.get(&next) {
                Some(info) => {
                    found = Some(info);
                    name = next;
                }
                None if self
                    .catalog
                    .commands()
                    .iter()
                    .any(|c| c.name().starts_with(&format!("{next}."))) =>
                {
                    name = next;
                }
                None => break,
            }
        }
        found.map_or_else(
            || " Enter run  Esc cancel  Tab complete  Up/Down history  Ctrl-P commands".to_owned(),
            |info| format!(" {}", parse::usage(info)),
        )
    }
}

impl Modal<Msg> for CommandLine {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        match event {
            Event::Key(key) => self.key(*key, event),
            Event::Paste(_) => {
                if self.input.handle(event) {
                    self.changed();
                }
                Handled::Consumed
            }
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => match m.hit {
                Some(hit) if hit.target == ITEM => {
                    self.selected = hit.index;
                    self.accept(false)
                }
                _ => Handled::Consumed,
            },
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let areas = Areas::of(screen, self.pass_row);
        let line = areas.filter;
        surface.fill(line, Role::Text.style());
        surface.fill(areas.status, Role::Text.style());
        surface.fill(areas.footer, Role::Text.style());
        let prompt_w = u16::try_from(PROMPT.len()).unwrap_or(1);
        surface.print(line.x, line.y, PROMPT, Role::Accent.style());
        let input_area = Rect::new(
            line.x + prompt_w,
            line.y,
            line.width.saturating_sub(prompt_w),
            1,
        );
        self.input.draw(surface, input_area);

        if let Some(error) = &self.error {
            let text = self.input.value();
            let start = error.span.start.min(text.len());
            let end = error.span.end.clamp(start, text.len());
            let marked = text.get(start..end).unwrap_or("");
            let carets = TextInput::width_of(marked).max(1);
            let column = self.input.column_of(input_area, start).or_else(|| {
                // The end of the line: one past the last column used.
                (start == text.len()).then(|| {
                    let w = u16::try_from(TextInput::width_of(text)).unwrap_or(u16::MAX);
                    input_area
                        .x
                        .saturating_add(w)
                        .min(input_area.right().saturating_sub(1))
                })
            });
            if let Some(col) = column {
                surface.print(
                    col,
                    areas.status.y,
                    &"^".repeat(carets),
                    Role::Error.style(),
                );
            }
            let x = column.map_or(input_area.x, |col| {
                col.saturating_add(u16::try_from(carets).unwrap_or(0))
                    .saturating_add(1)
            });
            let message = error.to_string();
            surface.print(x, areas.status.y, &message, Role::Error.style());
            if let Some(help) = &error.help {
                let help = format!("   help: {help}");
                surface.print(areas.footer.x, areas.footer.y, &help, Role::Muted.style());
            }
        } else {
            surface.print(
                areas.footer.x,
                areas.footer.y,
                &self.hint(),
                Role::Muted.style(),
            );
        }

        if self.popover
            && let Some(c) = self.completion(false)
        {
            let mut popover = Popover::new(c.items.clone());
            popover.select(self.selected);
            let x = self
                .input
                .column_of(input_area, c.replace.start)
                .unwrap_or(input_area.x);
            popover.draw(surface, line, x.saturating_sub(1));
        }
    }
}
