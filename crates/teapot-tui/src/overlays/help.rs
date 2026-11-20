//! `Help::from_keymap` for the focused context, plus the matching CLI commands.
//!
//! `?` opens help for the view that has the focus. The page lists every
//! binding that works there (the keymap's, so a user's `keymap.toml` shows),
//! then one line per CLI command that does the same from a shell or an agent
//! (`teapot guide <topic>` has the walkthrough), then a note on terminals.
//! Only bindings that have a help label are listed.
//!
//! An overlay that has its own context (the request editor, the intercept
//! queue) calls [`open_for`] with that context from its own `?` handling, and
//! adds its CLI lines to [`CLI_LINES`].
//!
//! Owner: bn-pcp.

use std::cell::Cell;

use crate::app::keymap::Keymap;
use crate::app::{App, Msg, actions};
use crate::render_backend::help::{HelpRow, draw_rows};
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Line, Modal, MouseKind, Rect, Role, Span, Style, Surface,
};

/// The CLI commands that match a view's keys: `(context, lines)`.
///
/// A line is a command, two spaces, what it does. Every command named here
/// exists in `teapot`'s catalog (a test in `tests/sim/help.rs` checks the
/// names against the registry).
pub const CLI_LINES: &[(&str, &[&str])] = &[
    (
        actions::FLOWS,
        &[
            "teapot flows list         the same table; --filter, --limit",
            "teapot flows show <id>    one flow's request and response",
            "teapot flows tail         stream new flows as they finish",
            "teapot flows replay <id>  send a flow again",
            "teapot guide inspect      the walkthrough for reading traffic",
        ],
    ),
    (
        actions::EDITOR,
        &[
            "teapot flows replay <id> --request -   send an edited request",
            "teapot requests send <method> <url>   send a new request",
        ],
    ),
    (
        actions::INTERCEPT,
        &["teapot intercept queue list   held messages; queue resume and drop act on them"],
    ),
    (
        actions::GLOBAL,
        &[
            "teapot stop               halt every job and send",
            "teapot guide              all walkthroughs",
        ],
    ),
];

/// The terminal note every help page ends with.
pub const TERMINAL_NOTE: &str = "Under tmux, screen, zellij and the WezTerm mux synchronized output is off, so some tearing is expected.";

/// Most columns the page takes.
const WIDTH: u16 = 84;

/// Notes are wrapped here, so they fit the narrowest page (80 columns less
/// the border and margins).
const WRAP_AT: usize = 70;

/// `text` broken into lines of at most `width` characters at spaces.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match lines.last_mut() {
            Some(line) if line.chars().count() + 1 + word.chars().count() <= width => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.to_owned()),
        }
    }
    lines
}

/// The help page for some contexts: what to draw, and how far it is scrolled.
#[derive(Debug)]
pub struct Help {
    rows: Vec<HelpRow>,
    scroll: usize,
    /// The rows the last frame had room for.
    height: Cell<usize>,
}

impl Help {
    /// The page for `contexts` (the focused context, e.g. `["flows"]`):
    /// every labelled binding that works there, then the CLI lines.
    #[must_use]
    pub fn from_keymap(keymap: &Keymap, contexts: &[&str]) -> Self {
        let mut rows = vec![HelpRow::Title("Keys".into())];
        for key in keymap.help(contexts) {
            if key.help.is_empty() {
                continue;
            }
            rows.push(HelpRow::Key {
                chord: key.chord,
                help: key.help.to_owned(),
            });
        }
        rows.push(HelpRow::Blank);
        rows.push(HelpRow::Title("The same from a shell or an agent".into()));
        for (context, lines) in CLI_LINES {
            if *context == actions::GLOBAL || contexts.contains(context) {
                rows.extend(lines.iter().map(|l| HelpRow::Text((*l).to_owned())));
            }
        }
        rows.push(HelpRow::Blank);
        rows.push(HelpRow::Title("Terminals".into()));
        rows.extend(wrap(TERMINAL_NOTE, WRAP_AT).into_iter().map(HelpRow::Text));
        Self {
            rows,
            scroll: 0,
            height: Cell::new(0),
        }
    }

    /// The rows of the page.
    #[must_use]
    pub fn rows(&self) -> &[HelpRow] {
        &self.rows
    }

    fn max_scroll(&self) -> usize {
        self.rows.len().saturating_sub(self.height.get().max(1))
    }

    fn scroll_by(&mut self, down: bool, by: usize) {
        self.scroll = if down {
            self.scroll.saturating_add(by)
        } else {
            self.scroll.saturating_sub(by)
        }
        .min(self.max_scroll());
    }
}

impl Modal<Msg> for Help {
    fn name(&self) -> &'static str {
        actions::HELP
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        let page = self.height.get().max(2) - 1;
        match event {
            Event::Key(key) => match (key.code, key.typed()) {
                (KeyCode::Esc, _) | (_, Some('?' | 'q')) => Handled::Close,
                (KeyCode::Up, _) | (_, Some('k')) => {
                    self.scroll_by(false, 1);
                    Handled::Consumed
                }
                (KeyCode::Down, _) | (_, Some('j')) => {
                    self.scroll_by(true, 1);
                    Handled::Consumed
                }
                (KeyCode::PageUp, _) => {
                    self.scroll_by(false, page);
                    Handled::Consumed
                }
                (KeyCode::PageDown, _) | (_, Some(' ')) => {
                    self.scroll_by(true, page);
                    Handled::Consumed
                }
                (KeyCode::Home, _) => {
                    self.scroll = 0;
                    Handled::Consumed
                }
                (KeyCode::End, _) => {
                    self.scroll = self.max_scroll();
                    Handled::Consumed
                }
                // A key typed into a dialog must not act below.
                _ => Handled::Consumed,
            },
            Event::Mouse(m) => {
                match m.kind {
                    MouseKind::ScrollUp => self.scroll_by(false, 3),
                    MouseKind::ScrollDown => self.scroll_by(true, 3),
                    _ => {}
                }
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let width = WIDTH.min(screen.width.saturating_sub(2)).max(20);
        let wanted = u16::try_from(self.rows.len()).unwrap_or(u16::MAX);
        let height = wanted
            .saturating_add(4)
            .min(screen.height.saturating_sub(2))
            .max(5);
        let area = screen.centered(width, height);
        surface.fill(area, Style::new());
        let inner = surface.panel(area, "Help", Style::new());
        let body = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height.saturating_sub(1),
        );
        self.height.set(usize::from(body.height));
        draw_rows(surface, body, &self.rows, self.scroll);
        let more = if self.max_scroll() > 0 {
            "Up/Down scroll   Esc closes"
        } else {
            "Esc closes"
        };
        surface.line(
            Rect::new(body.x, body.bottom(), body.width, 1),
            &Line::from_spans([Span::role(more, Role::Muted)]),
        );
    }
}

/// Opens help for the focused view (`?`).
pub fn open(app: &mut App) -> Cmd<Msg> {
    let context = app.shell().context().to_owned();
    open_for(app, &[context.as_str()])
}

/// Opens help for `contexts`: for an overlay that has its own keys.
pub fn open_for(app: &mut App, contexts: &[&str]) -> Cmd<Msg> {
    let help = Help::from_keymap(app.keymap(), contexts);
    app.open(help);
    Cmd::None
}
