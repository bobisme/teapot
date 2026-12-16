//! The `:` command line: the CLI's noun-verb parser, completion from the
//! registry schemas, `@sel` supplied.
//!
//! `:` (`command.open`) opens a line at the bottom of the screen. It takes
//! what `teapot` takes after its name (`flows list host:api status:5xx`,
//! `flows replay @sel --set json:qty=-1`), parsed by the CLI's own grammar
//! (`teapot_api::registry::argv`, bn-2c0y), so a line that works in a shell
//! works here. Of the global flags, the output ones and `--yes` do nothing
//! here (the TUI asks before a destructive command), the ones that fill a
//! command's argument fill it as in the CLI, and `--project` and `--client`
//! are refused ([`parse_line`]). While it is open:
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
//! **Hand-over.** What the line sends reaches the app as a message
//! ([`Msg::Line`] with a [`Request`]): a call to run, a filter, or (from the
//! palette and the result overlay) a line to open with text typed. The line
//! history is the app's ([`History`]), so it survives closing the line.
//!
//! Owner: bn-fh0.

pub mod complete;

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use teapot_api::registry::argv::{Catalog, LineError, LineErrorKind, Parsed};
use teapot_core::filter::Filter;

use super::completion::{Candidate, Completion, ITEM, Popover, SeenValues, ValueField};
use crate::app::actions::{self, ActionId};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::cols::display_cols;
use crate::render_backend::input::TextInput;
use crate::render_backend::{
    Cmd, Event, Handled, Key, KeyCode, Modal, MouseButton, MouseKind, Rect, Role, Surface,
};
use crate::shell::Areas;

/// The overlay's name and key context.
pub const NAME: &str = actions::COMMAND;

/// The action that opens the line (`:`).
pub const OPEN: ActionId = "command.open";

/// The tag of the replies to what the line sends.
pub const RUN: ActionId = "command.run";

/// Lines kept in the history.
pub const HISTORY: usize = 64;

/// Longest line, in characters.
pub const MAX_LEN: usize = 4_096;

/// The prompt in front of the text.
const PROMPT: &str = ":";

/// What the `:` line, the palette and the result overlay ask of the app
/// ([`Msg::Line`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Send this call.
    Run(Call),
    /// Filter the flow table with this text.
    Filter(String),
    /// Open the line with this text typed.
    Open(String),
}

/// The lines run so far, oldest first: the app's, shared with the open line.
/// Cloning gives another handle to the same list.
#[derive(Debug, Clone, Default)]
pub struct History(Arc<Mutex<Vec<String>>>);

impl History {
    /// The lines, oldest first.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, lines: Vec<String>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = lines;
    }
}

/// The registry's public commands (`teapot_api::commands::ALL`, what the CLI
/// lists), built once.
///
/// Commands that scripts register at run time (`t.command`) are not in
/// `ALL`: the app adds the ones its engine lists ([`catalog_with`], kept by
/// the Scripts view, bn-1904) and the line and the palette read that one
/// ([`App::catalog`]). This is the built-in part.
pub fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        teapot_api::commands::all()
            .map_err(|e| e.to_string())
            .and_then(|all| Catalog::new(all, Vec::new()).map_err(|e| e.to_string()))
            .unwrap_or_else(|e| {
                tracing::error!("a command declaration is invalid: {e}");
                Catalog::default()
            })
    })
}

/// The built-in commands plus `extra` (the script commands an engine lists,
/// described by `teapot_api::commands::script_commands::infos`).
///
/// # Errors
///
/// When a description breaks a catalog rule (a name listed twice).
pub fn catalog_with(
    extra: Vec<teapot_api::registry::CommandInfo>,
) -> Result<Catalog, teapot_api::registry::argv::CatalogError> {
    let mut all = teapot_api::commands::all().unwrap_or_default();
    all.extend(extra);
    Catalog::new(all, Vec::new())
}

/// `line` as the `:` line runs it: the shared grammar, then the TUI's
/// refusals, then the global flags applied.
///
/// # Errors
///
/// What the grammar rejects; `--project`, `--client` and `--remote`.
pub fn parse_line<'c>(catalog: &'c Catalog, line: &str) -> Result<Parsed<'c>, LineError> {
    let mut parsed = catalog.parse_line(line)?;
    let refusals = [
        (
            "project",
            "--project: the TUI works on the project it opened",
        ),
        (
            "client",
            "--client: on the : line, @sel is this TUI's selection",
        ),
        // bn-1n7m.
        (
            "remote",
            "--remote: the TUI works on the engine it attached to",
        ),
    ];
    for (id, why) in refusals {
        if let Some(span) = parsed.globals.span(id) {
            return Err(LineError::new(LineErrorKind::NotHere(why.to_owned()), span));
        }
    }
    parsed.apply_globals()?;
    Ok(parsed)
}

/// `:`: opens the line, empty.
pub fn open(app: &mut App) -> Cmd<Msg> {
    open_with(app, "")
}

/// Opens the line with `text` typed (what the palette or the result overlay
/// asked for).
pub fn open_with(app: &mut App, text: &str) -> Cmd<Msg> {
    let mut seen = SeenValues::default();
    for field in ValueField::ALL {
        for value in app.filter().seen(field) {
            seen.insert(field, &value);
        }
    }
    let history = app.command_history.clone();
    let mut line = CommandLine::new(
        text,
        seen,
        app.shell().pass().has_row(),
        history,
        app.catalog(),
    );
    line.remote = app.shell().header().remote().map(str::to_owned);
    app.open(line);
    Cmd::None
}

/// [`Msg::Line`]: does what the line, the palette or the result overlay
/// asked.
pub fn on_request(app: &mut App, request: Request) -> Cmd<Msg> {
    match request {
        // bn-29ty, bn-f6h6: a command that waits says so until it answers,
        // runs on its own thread and connection, and Esc ends it.
        Request::Run(call)
            if call.command == "intercept.rules.add"
                && call.confirmation == teapot_api::registry::Confirmation::None =>
        {
            let filter = call
                .args
                .get("filter")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-");
            let question = format!("Pause requests that match `{filter}`?");
            app.confirm(
                crate::render_backend::Confirm::new(
                    "Intercept rule",
                    question,
                    Msg::Line(Request::Run(call.confirmed())),
                )
                .labels("Add rule", "Cancel"),
            );
            Cmd::None
        }
        Request::Run(call) => super::result::waiting::start(app, call),
        Request::Filter(text) => {
            crate::overlays::filter_bar::apply(app, &text).unwrap_or_else(|e| {
                tracing::warn!("filter does not parse: {e}");
                Cmd::None
            })
        }
        Request::Open(text) => open_with(app, &text),
    }
}

/// What Enter on `parsed` hands to the app.
///
/// # Errors
///
/// A filter that does not parse, or a streaming command.
pub fn outgoing(parsed: &Parsed<'_>, line_len: usize) -> Result<Request, LineError> {
    outgoing_to(parsed, line_len, None)
}

/// [`outgoing`] for an engine on `remote` (`teapot --remote DEST`), when
/// given: a file argument names a file there, so a relative one is refused
/// instead of being made absolute here.
///
/// # Errors
///
/// As [`outgoing`]; a relative file argument under `remote`.
pub fn outgoing_to(
    parsed: &Parsed<'_>,
    line_len: usize,
    remote: Option<&str>,
) -> Result<Request, LineError> {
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
        validate_filter(&text, line_len)?;
        return Ok(Request::Filter(text));
    }
    if name == "intercept.rules.add"
        && let Some(filter) = parsed
            .args
            .get("filter")
            .and_then(serde_json::Value::as_str)
        && filter != "-"
    {
        validate_filter(filter, line_len)?;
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
    // bn-3mhv: the engine has another working directory than this process,
    // so a file argument is made absolute against this one, by the rule the
    // CLI uses (the registry's `ArgHint::path`).
    let mut args = parsed.args.clone();
    if let Some(dest) = remote {
        if let Some((name, _)) =
            teapot_api::registry::paths::first_relative(parsed.info.spec(), &args, &[])
        {
            return Err(LineError::new(
                LineErrorKind::NotHere(format!(
                    "{}: under --remote it names a file on {dest}, so it must be absolute",
                    name.replace('_', "-")
                )),
                0..line_len,
            ));
        }
    } else if let Ok(cwd) = std::env::current_dir() {
        teapot_api::registry::resolve_paths(parsed.info.spec(), &mut args, &cwd);
    }
    Ok(Request::Run(Call::new(name, args)))
}

fn validate_filter(text: &str, line_len: usize) -> Result<(), LineError> {
    Filter::parse(text).map(|_| ()).map_err(|error| {
        let report = error.report(text);
        LineError {
            kind: LineErrorKind::BadValue {
                name: "filter".to_owned(),
                why: report.message,
            },
            span: line_len..line_len,
            help: report.suggestion.map(|s| format!("did you mean `{s}`?")),
        }
    })
}

/// The open line, on the overlay stack.
struct CommandLine {
    input: TextInput,
    seen: SeenValues,
    catalog: Arc<Catalog>,
    error: Option<LineError>,
    popover: bool,
    selected: usize,
    pass_row: bool,
    history: History,
    /// bn-1n7m: the SSH destination of the engine, under `--remote`.
    remote: Option<String>,
}

impl CommandLine {
    fn new(
        text: &str,
        seen: SeenValues,
        pass_row: bool,
        history: History,
        catalog: Arc<Catalog>,
    ) -> Self {
        let mut input = TextInput::new(HISTORY, MAX_LEN)
            .with_placeholder("flows list status:5xx  (Tab completes, Ctrl-P lists commands)");
        for line in history.lines() {
            input.set_value(&line);
            input.push_history();
        }
        input.set_value(text);
        let mut line = Self {
            input,
            seen,
            catalog,
            error: None,
            popover: false,
            selected: 0,
            pass_row,
            history,
            remote: None,
        };
        if !text.is_empty() {
            line.changed();
        }
        line
    }

    fn completion(&self, forced: bool) -> Option<Completion> {
        complete::complete(
            &self.catalog,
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
        let result = parse_line(&self.catalog, &text)
            .and_then(|parsed| outgoing_to(&parsed, text.len(), self.remote.as_deref()));
        match result {
            Ok(out) => {
                self.input.push_history();
                self.history.set(self.input.history());
                Handled::CloseWith(Msg::Line(out))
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
        self.catalog.command_in(self.input.value()).map_or_else(
            || " Enter run  Esc cancel  Tab complete  Up/Down history  Ctrl-P commands".to_owned(),
            |info| format!(" {}", teapot_api::registry::argv::usage(info)),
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
        let prompt_w = u16::try_from(display_cols(PROMPT)).unwrap_or(1);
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

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Tab".to_owned(), "complete"),
            ("Enter".to_owned(), "run"),
            ("Esc".to_owned(), "cancel"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-1n7m th-3q7vr1: under `--remote` a relative `@FILE` the engine
    /// reads names a file on DEST, so the `:` line refuses it; an absolute
    /// one goes as it is.
    #[test]
    fn under_remote_a_relative_file_the_engine_reads_is_refused() {
        for line in [
            "flows replay 1 --body @rel.txt",
            "flows replay 1 --set json:a=@rel.txt",
            "intercept queue resume 1 --body @rel.txt",
            "intercept queue resume 1 --set json:a=@rel.txt",
            "requests send GET http://a.test/ --body @rel.txt",
        ] {
            let parsed = parse_line(catalog(), line).expect(line);
            let refused = outgoing_to(&parsed, line.len(), Some("me@h")).expect_err(line);
            assert!(matches!(refused.kind, LineErrorKind::NotHere(_)), "{line}");
        }
        let line = "flows replay 1 --body @/srv/body.bin";
        let parsed = parse_line(catalog(), line).expect(line);
        let Ok(Request::Run(call)) = outgoing_to(&parsed, line.len(), Some("me@h")) else {
            panic!("{line} is not sent");
        };
        assert_eq!(call.args["body"], "@/srv/body.bin");
    }
}
