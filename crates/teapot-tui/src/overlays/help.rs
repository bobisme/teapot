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
            "teapot flows list         the same table; FILTER, --limit",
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
        &[
            "teapot intercept queue list   held messages; queue resume and drop act on them",
            "teapot intercept queue resume <id>   forward a paused flow unchanged",
            "teapot intercept queue drop <id>   drop a paused flow",
            "teapot intercept on           turn intercepting on (off turns it off)",
            "teapot intercept rules add <filter>   pause what the filter matches",
        ],
    ),
    (
        crate::overlays::intercept::EDIT,
        &[
            "teapot intercept queue show <id>   the paused message whole",
            "teapot intercept queue resume <id> --request - --dry-run   check first",
            "teapot intercept queue resume <id> --request -   send an edited request",
            "teapot intercept queue resume <id> --response -   an edited response",
        ],
    ),
    // bn-1upj: the Sessions view (panels Sessions, Matrix, Macros; Tab).
    (
        actions::SESSIONS,
        &[
            "teapot sessions list      the Sessions panel; sessions show NAME for one",
            "teapot sessions resume NAME   make a paused session active (R here)",
            "teapot authz matrix       the Matrix panel; --surprising, --after CURSOR",
            "teapot authz compare F --sessions a,anon   what `a` runs (GET and HEAD)",
            "teapot authz compare ... --methods all   state-changing too: CLI only",
            "teapot flows diff A B     a cell's reference and candidate (Enter here)",
            "teapot macros list        the Macros panel; macros show NAME for the steps",
            "teapot macros run NAME --dry-run   what a run sends (r here asks first)",
            "teapot guide authz        the walkthrough for comparing sessions",
        ],
    ),
    // bn-dok4: the Sitemap, Leads, Findings, Jobs and Scripts views.
    (
        actions::SITEMAP,
        &[
            "teapot sitemap show       the same tree; HOST and a filter narrow it",
            "teapot flows list shape:<key>   an endpoint's flows (f here)",
            "teapot guide sitemap      the walkthrough for the site map",
        ],
    ),
    (
        actions::LEADS,
        &[
            "teapot leads list         the same ranked list; --state, --untested",
            "teapot leads show <id>    one lead: why it ranks, its flows, what next",
            "teapot leads dismiss <id>   dismiss it (d here); reversible",
            "teapot leads promote <id>   make it a finding, with your note",
            "teapot guide leads        the walkthrough for leads",
        ],
    ),
    (
        actions::FINDINGS,
        &[
            "teapot findings list      the same list, duplicates grouped; --state",
            "teapot findings show <id>   one finding and its evidence flows",
            "teapot findings dismiss <id>   with a reason (d here; f fix, o reopen)",
            "teapot findings repro <id> --verify   send it once again (v here)",
            "teapot findings export    write the findings to a file (x here)",
            "teapot guide findings     the walkthrough for findings",
        ],
    ),
    (
        actions::JOBS,
        &[
            "teapot jobs list          the same list: running and ended jobs",
            "teapot jobs show <id>     what a finished job stored (a race's groups)",
            "teapot jobs stop <id>     stop one job (x here); teapot stop stops all",
        ],
    ),
    (
        actions::SCRIPTS,
        &[
            "teapot scripts list       the same list: where each is from, if it runs",
            "teapot scripts reload     find the scripts again (r here)",
            "teapot scripts trust <name>   approve a project script (t here shows it)",
            "teapot guide scripts      the walkthrough for scripts",
        ],
    ),
    (
        actions::GLOBAL,
        &[
            "teapot stop               halt every job and send",
            "teapot guide              all walkthroughs",
        ],
    ),
];

/// Contexts of overlays: they take every key, so global keys other than the
/// stop key do not work in them and help does not list those.
const OVERLAY_CONTEXTS: &[&str] = &[
    actions::EDITOR,
    actions::INTERCEPT,
    crate::overlays::intercept::EDIT,
];

/// The section title of a context.
fn context_title(context: &str) -> String {
    match context {
        actions::FLOWS => "Flow list".to_owned(),
        actions::EDITOR => "Request editor".to_owned(),
        actions::INTERCEPT => "Intercept queue".to_owned(),
        crate::overlays::intercept::EDIT => "Intercept editor".to_owned(),
        other => {
            let mut chars = other.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_uppercase().chain(chars).collect()
            })
        }
    }
}

/// Longest label on one row: the narrowest page less the chord column.
const LABEL_WIDTH: usize = 62;

/// The rows of one key: a long label continues on rows with no chord, so
/// nothing is clipped.
fn key_rows(key: &crate::app::keymap::HelpKey) -> Vec<HelpRow> {
    wrap(key.help, LABEL_WIDTH)
        .into_iter()
        .enumerate()
        .map(|(i, help)| HelpRow::Key {
            chord: if i == 0 {
                key.chord.clone()
            } else {
                String::new()
            },
            help,
        })
        .collect()
}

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
        let keys = keymap.help(contexts);
        // An overlay takes every key itself: of the global ones only the stop
        // key still works there (see `actions::stop_key`).
        let in_overlay = contexts.iter().any(|c| OVERLAY_CONTEXTS.contains(c));
        let mut rows = Vec::new();
        // The focused context's keys first, one section per context ...
        for context in contexts.iter().filter(|c| !c.is_empty()) {
            let own: Vec<_> = keys
                .iter()
                .filter(|k| !k.help.is_empty() && k.context.as_deref() == Some(*context))
                .collect();
            if own.is_empty() {
                continue;
            }
            rows.push(HelpRow::Title(context_title(context)));
            rows.extend(own.into_iter().flat_map(key_rows));
            rows.push(HelpRow::Blank);
        }
        // ... then the global ones.
        let global: Vec<_> = keys
            .iter()
            .filter(|k| !k.help.is_empty() && k.context.is_none())
            .filter(|k| !in_overlay || k.action == actions::STOP)
            .collect();
        if !global.is_empty() {
            let title = if in_overlay {
                "Also works here"
            } else {
                "Everywhere"
            };
            rows.push(HelpRow::Title(title.into()));
            rows.extend(global.into_iter().flat_map(key_rows));
            rows.push(HelpRow::Blank);
        }
        rows.push(HelpRow::Title("The same from a shell or an agent".into()));
        for (context, lines) in CLI_LINES {
            if *context == actions::GLOBAL || contexts.contains(context) {
                rows.extend(lines.iter().map(|l| HelpRow::Text((*l).to_owned())));
            }
        }
        rows.push(HelpRow::Blank);
        if contexts.contains(&actions::FLOWS) {
            rows.push(HelpRow::Title("Flow markers".into()));
            rows.push(HelpRow::Text(
                "* marked, ● in scope, ◇ suggested scope, ◆ open lead, ‖ paused".into(),
            ));
            rows.push(HelpRow::Blank);
            rows.push(HelpRow::Text("Ctrl+U clears the open flow filter.".into()));
            rows.push(HelpRow::Blank);
        }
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

    fn add_project(&mut self, path: &str, no_pass: bool) {
        let mut project = vec![HelpRow::Title("Active project".into())];
        project.extend(
            crate::render_backend::grid::wrap_escaped(path, WRAP_AT)
                .into_iter()
                .map(HelpRow::Text),
        );
        if no_pass {
            project.push(HelpRow::Text(
                "No pass attached. Check the project scope before sending.".into(),
            ));
        }
        project.push(HelpRow::Blank);
        self.rows.splice(..0, project);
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
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let inner = surface.panel(area, "Help", Style::new());
        let body = Rect::new(
            inner.x + 1,
            inner.y,
            inner.width.saturating_sub(2),
            inner.height.saturating_sub(1),
        );
        self.height.set(usize::from(body.height));
        let scroll = self.scroll.min(self.max_scroll());
        draw_rows(surface, body, &self.rows, scroll);
        let more = if self.max_scroll() == 0 {
            "Esc closes".to_owned()
        } else {
            let above = if scroll > 0 { "▲ more above  " } else { "" };
            let below = if scroll < self.max_scroll() {
                "▼ more below  "
            } else {
                ""
            };
            format!("{above}{below}j/k PgUp/PgDn scroll  Esc closes")
        };
        surface.line(
            Rect::new(body.x, body.bottom(), body.width, 1),
            &Line::from_spans([Span::role(more, Role::Muted)]),
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("j/k".to_owned(), "scroll"),
            ("PgUp/PgDn".to_owned(), "page"),
            ("Esc".to_owned(), "close"),
        ]
    }
}

/// Opens help for the focused view (`?`).
pub fn open(app: &mut App) -> Cmd<Msg> {
    let context = app.shell().context().to_owned();
    open_for(app, &[context.as_str()])
}

/// Opens help for `contexts`: for an overlay that has its own keys.
pub fn open_for(app: &mut App, contexts: &[&str]) -> Cmd<Msg> {
    let mut help = Help::from_keymap(app.keymap(), contexts);
    if let Some(path) = app.shell().header().project_path() {
        help.add_project(path, app.shell().pass().unbound());
    }
    app.open(help);
    Cmd::None
}
