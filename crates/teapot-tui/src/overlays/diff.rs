//! The diff view: two flows, side by side or unified, from `teapot_core::diff`;
//! a truncated body is labelled, never shown as equal.
//!
//! The Comparer of plan 3.2 in the TUI (plan 10.2). It is an overlay over the
//! Flows view, opened with `d` (or `D`) and closed with Esc.
//!
//! # Choosing the pair
//!
//! - `d` with two flows marked (Space): those two, the lower ID as A.
//! - `d` with one flow marked and another selected: the marked flow is A, the
//!   selected one B ("mark one, then `d` on another").
//! - `d` with none marked: the selected flow against the flow it was derived
//!   from (`parent`: a replay is compared with its original). `D` does this
//!   whatever is marked.
//! - Otherwise a toast says what to do.
//!
//! # Data
//!
//! The view never reads the store. [`open_pair`] sends `flows.diff <a> <b>`
//! through the command client on a [`Cmd::task`] worker ([`fetch`]) and lays
//! the structured reply out there ([`build::build`]); the worker leaves the
//! result where the overlay draws from and answers with the [`REFRESH`]
//! action, which only forces a redraw. Every captured string passes through
//! `body::escape_line` in [`build`].
//!
//! # Keys
//!
//! `u` switches the request form; `s` or Tab switch side by side and unified (a screen under 60 columns is
//! always unified), `j`/`k`/Up/Down scroll a line, PageUp/PageDown a page,
//! Home/End the ends, the wheel scrolls. Esc or `q` closes. The overlay reads
//! these keys itself; the user keymap does not rebind them. Only the rows on
//! screen are drawn, so a long report costs one screen per frame.
//!
//! **For the request editor (bn-14o):** [`open_pair`] opens the view for two
//! flow IDs from any action; [`fetch`] and [`build::build`] give the laid-out
//! [`build::Built`] for a caller that draws its own.
//!
//! Owner: bn-3lf.

pub mod build;

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};
use teapot_api::registry::CommandError;

use self::build::{Built, Row};
use crate::app::actions::{self, ActionId};
use crate::app::client::{Call, SharedClient};
use crate::app::{App, Msg};
use crate::render_backend::cols::display_cols;
use crate::render_backend::highlight::{self, Piece, Pieces};
use crate::render_backend::text_area::graphemes;
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Line, Modal, MouseKind, Rect, Role, Span, Style, Surface,
};
use crate::shell::toasts::Level;

/// The action a diff worker answers with: it only asks for a redraw.
pub const REFRESH: ActionId = "diff.refresh";

/// Unchanged lines the engine puts around a changed text hunk (not drawn:
/// the view shows the structured changes).
const CONTEXT: u32 = 3;

/// Rows the wheel scrolls.
const WHEEL: usize = 3;

/// Narrowest screen that gets two columns.
const MIN_SPLIT: u16 = 60;

/// Runs `flows.diff <a> <b>` and returns the reply's JSON. Blocks: call it
/// on a worker.
///
/// # Errors
///
/// The command's error (an unknown flow, no engine).
pub fn fetch(client: &SharedClient, a: u64, b: u64) -> Result<Value, CommandError> {
    fetch_form(client, a, b, false)
}

fn fetch_form(
    client: &SharedClient,
    a: u64,
    b: u64,
    original: bool,
) -> Result<Value, CommandError> {
    let call = Call::new(
        "flows.diff",
        json!({ "a": a.to_string(), "b": b.to_string(), "context": CONTEXT, "original": original }),
    );
    client.call(&call).map(|envelope| envelope.value)
}

/// How the two sides are laid out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    /// A on the left, B on the right.
    #[default]
    SideBySide,
    /// One column: `-` lines of A, then `+` lines of B.
    Unified,
}

impl Mode {
    /// The other layout.
    #[must_use]
    pub const fn toggled(self) -> Self {
        match self {
            Self::SideBySide => Self::Unified,
            Self::Unified => Self::SideBySide,
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::SideBySide => "side by side",
            Self::Unified => "unified",
        }
    }
}

/// A diff laid out for both modes.
#[derive(Debug)]
struct Ready {
    built: Built,
    form: &'static str,
    /// The unified lines, made once.
    unified: Vec<Pieces>,
}

impl Ready {
    fn new(built: Built, reply: &Value) -> Self {
        let mut unified = Vec::with_capacity(built.rows.len());
        for row in &built.rows {
            match row {
                Row::Full(p) => unified.push(p.clone()),
                Row::Split(l, r) => {
                    unified.extend(l.iter().chain(r).cloned());
                }
            }
        }
        let form = if reply["request_form"] == "original" {
            "client requests"
        } else {
            match (reply["a_edited"].as_bool(), reply["b_edited"].as_bool()) {
                (Some(true), Some(true)) => "sent requests",
                (Some(true), Some(false)) | (Some(false), Some(true)) => "mixed request forms",
                (Some(false), Some(false)) => "client requests",
                _ => "request forms",
            }
        };
        Self {
            built,
            form,
            unified,
        }
    }
}

#[derive(Debug)]
enum Load {
    Loading,
    Failed(String),
    Ready(Box<Ready>),
}

type Shared = Arc<Mutex<Load>>;

fn lock(m: &Mutex<Load>) -> std::sync::MutexGuard<'_, Load> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The overlay. See the module docs.
#[derive(Debug)]
pub struct DiffView {
    a: u64,
    b: u64,
    load: Shared,
    original_load: Shared,
    original: bool,
    mode: Mode,
    scroll: usize,
    /// Content rows at the last draw, and the largest scroll it allowed.
    page: Cell<usize>,
    max_scroll: Cell<usize>,
}

impl DiffView {
    fn new(a: u64, b: u64, load: Shared, original_load: Shared) -> Self {
        Self {
            a,
            b,
            load,
            original_load,
            original: false,
            mode: Mode::default(),
            scroll: 0,
            page: Cell::new(0),
            max_scroll: Cell::new(0),
        }
    }

    /// The layout shown.
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    fn scroll_by(&mut self, rows: isize) {
        let now = self.scroll.min(self.max_scroll.get());
        self.scroll = now.saturating_add_signed(rows).min(self.max_scroll.get());
    }
}

/// `pieces` as spans, cut to `width` columns with an ellipsis.
fn clipped(pieces: &[Piece], width: usize) -> Vec<Span<'_>> {
    let total: usize = pieces.iter().map(|p| highlight::width(&p.text)).sum();
    if total <= width {
        return pieces
            .iter()
            .map(|p| Span::styled(p.text.as_str(), p.class.style()))
            .collect();
    }
    let limit = width.saturating_sub(1);
    let mut used = 0;
    let mut out = Vec::new();
    'pieces: for piece in pieces {
        let mut keep = String::new();
        for g in graphemes(&piece.text) {
            let w = display_cols(g);
            if used + w > limit {
                if !keep.is_empty() {
                    out.push(Span::styled(keep, piece.class.style()));
                }
                break 'pieces;
            }
            keep.push_str(g);
            used += w;
        }
        out.push(Span::styled(keep, piece.class.style()));
    }
    if width > 0 {
        out.push(Span::styled("…", Role::Muted.style()));
    }
    out
}

fn side_line(left: Option<&Pieces>) -> Line<'_> {
    left.map_or_else(
        || Line::from_spans([]),
        |p| {
            Line::from_spans(
                p.iter()
                    .map(|x| Span::styled(x.text.as_str(), x.class.style())),
            )
        },
    )
}

impl DiffView {
    fn draw_ready(&self, surface: &mut Surface<'_, '_>, area: Rect, ready: &Ready) {
        let split = self.mode == Mode::SideBySide && area.width >= MIN_SPLIT;
        let mut y = area.y;
        let bottom = area.bottom();
        for line in &ready.built.summary {
            if y >= bottom {
                return;
            }
            let spans = clipped(line, usize::from(area.width));
            surface.line(
                Rect::new(area.x, y, area.width, 1),
                &Line::from_spans(spans),
            );
            y += 1;
        }
        let (left_w, right_w) = {
            let usable = area.width.saturating_sub(3);
            let left = usable / 2;
            (left, usable - left)
        };
        if split && y < bottom {
            let head = |t: String| Line::from_spans([Span::role(t, Role::Accent)]);
            surface.line(
                Rect::new(area.x, y, left_w, 1),
                &head(format!("A  #{}", ready.built.a)),
            );
            surface.line(
                Rect::new(area.x + left_w + 3, y, right_w, 1),
                &head(format!("B  #{}", ready.built.b)),
            );
            y += 1;
        }
        let content = Rect::new(area.x, y, area.width, bottom.saturating_sub(y));
        let height = usize::from(content.height);
        self.page.set(height);
        let total = if split {
            ready.built.rows.len()
        } else {
            ready.unified.len()
        };
        let max = total.saturating_sub(height);
        self.max_scroll.set(max);
        let from = self.scroll.min(max);
        for i in 0..height {
            let Some(row_y) = u16::try_from(i).ok().map(|i| content.y + i) else {
                break;
            };
            if split {
                let Some(row) = ready.built.rows.get(from + i) else {
                    break;
                };
                match row {
                    Row::Full(p) => surface.line(
                        Rect::new(content.x, row_y, content.width, 1),
                        &Line::from_spans(clipped(p, usize::from(content.width))),
                    ),
                    Row::Split(l, r) => {
                        let draw =
                            |surface: &mut Surface<'_, '_>, x: u16, w: u16, p: Option<&Pieces>| {
                                let line = p.map_or_else(
                                    || side_line(None),
                                    |p| Line::from_spans(clipped(p, usize::from(w))),
                                );
                                surface.line(Rect::new(x, row_y, w, 1), &line);
                            };
                        draw(surface, content.x, left_w, l.as_ref());
                        surface.line(
                            Rect::new(content.x + left_w, row_y, 3, 1),
                            &Line::from_spans([Span::role(" │ ", Role::Border)]),
                        );
                        draw(surface, content.x + left_w + 3, right_w, r.as_ref());
                    }
                }
            } else {
                let Some(p) = ready.unified.get(from + i) else {
                    break;
                };
                surface.line(
                    Rect::new(content.x, row_y, content.width, 1),
                    &Line::from_spans(clipped(p, usize::from(content.width))),
                );
            }
        }
    }
}

impl Modal<Msg> for DiffView {
    fn name(&self) -> &'static str {
        actions::DIFF
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        let page = self.page.get().max(2).cast_signed() - 1;
        match event {
            Event::Key(key) => match (key.code, key.typed()) {
                (KeyCode::Esc, _) | (_, Some('q')) => Handled::Close,
                (KeyCode::Tab, _) | (_, Some('s')) => {
                    self.mode = self.mode.toggled();
                    self.scroll = 0;
                    Handled::Consumed
                }
                (_, Some('u')) => {
                    self.original = !self.original;
                    self.scroll = 0;
                    Handled::Consumed
                }
                (KeyCode::Up, _) | (_, Some('k')) => {
                    self.scroll_by(-1);
                    Handled::Consumed
                }
                (KeyCode::Down, _) | (_, Some('j')) => {
                    self.scroll_by(1);
                    Handled::Consumed
                }
                (KeyCode::PageUp, _) => {
                    self.scroll_by(-page);
                    Handled::Consumed
                }
                (KeyCode::PageDown, _) => {
                    self.scroll_by(page);
                    Handled::Consumed
                }
                (KeyCode::Home, _) => {
                    self.scroll = 0;
                    Handled::Consumed
                }
                (KeyCode::End, _) => {
                    self.scroll = usize::MAX;
                    self.scroll_by(0);
                    Handled::Consumed
                }
                _ => Handled::Consumed,
            },
            Event::Mouse(m) => {
                match m.kind {
                    MouseKind::ScrollUp => self.scroll_by(-WHEEL.cast_signed()),
                    MouseKind::ScrollDown => self.scroll_by(WHEEL.cast_signed()),
                    _ => {}
                }
                Handled::Consumed
            }
            _ => Handled::Consumed,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let area = screen.inset(1);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let guard = lock(if self.original {
            &self.original_load
        } else {
            &self.load
        });
        let form = match &*guard {
            Load::Ready(ready) => ready.form,
            _ => "request forms",
        };
        let title = format!(
            "Diff #{} and #{} · {} · {form}",
            self.a,
            self.b,
            self.mode.title()
        );
        let inner = surface.panel(area, &title, Style::new());
        let body = Rect::new(
            inner.x.saturating_add(1),
            inner.y,
            inner.width.saturating_sub(2),
            inner.height.saturating_sub(1),
        );
        let range = match &*guard {
            Load::Loading => {
                surface.line(
                    body.row(0),
                    &Line::from_spans([Span::role("Comparing…", Role::Muted)]),
                );
                None
            }
            Load::Failed(why) => {
                let shown = crate::views::flows::body::escape_line(&[Piece::new(
                    format!("Not compared: {why}"),
                    highlight::Class::StatusServer,
                )]);
                surface.line(
                    body.row(0),
                    &Line::from_spans(clipped(&shown, usize::from(body.width))),
                );
                None
            }
            Load::Ready(ready) => {
                self.draw_ready(surface, body, ready);
                let from = self.scroll.min(self.max_scroll.get());
                Some((from, from + self.page.get()))
            }
        };
        drop(guard);
        let position = range.map_or_else(String::new, |(from, to)| {
            format!("   lines {}-{}", from + 1, to)
        });
        let help = format!("s layout  u request form  j/k scroll  PgUp/PgDn  Esc close{position}");
        surface.line(
            Rect::new(body.x, body.bottom(), body.width, 1),
            &Line::from_spans([Span::role(help, Role::Muted)]),
        );
    }
}

/// Opens the diff view for flows `a` (left) and `b` (right) and starts the
/// fetch. For any action that has two flow IDs.
pub fn open_pair(app: &mut App, a: u64, b: u64) -> Cmd<Msg> {
    let load: Shared = Arc::new(Mutex::new(Load::Loading));
    let original_load: Shared = Arc::new(Mutex::new(Load::Loading));
    let Some(client) = app.client.clone() else {
        *lock(&load) = Load::Failed("no engine is connected".to_owned());
        *lock(&original_load) = Load::Failed("no engine is connected".to_owned());
        app.open(DiffView::new(a, b, load, original_load));
        return Cmd::None;
    };
    app.open(DiffView::new(
        a,
        b,
        Arc::clone(&load),
        Arc::clone(&original_load),
    ));
    Cmd::task(move || {
        let result = fetch(&client, a, b)
            .map_err(|e| e.message().to_owned())
            .and_then(|reply| {
                // Layout code is ours; a bug there must cost this diff, not
                // the TUI.
                catch_unwind(AssertUnwindSafe(|| {
                    build::build(&reply).map(|built| Ready::new(built, &reply))
                }))
                .map_err(|_| "the diff could not be laid out".to_owned())?
            });
        *lock(&load) = match result {
            Ok(ready) => Load::Ready(Box::new(ready)),
            Err(why) => {
                tracing::warn!("flows.diff {a} {b}: {why}");
                Load::Failed(why)
            }
        };
        let original = fetch_form(&client, a, b, true)
            .map_err(|e| e.message().to_owned())
            .and_then(|reply| {
                catch_unwind(AssertUnwindSafe(|| {
                    build::build(&reply).map(|built| Ready::new(built, &reply))
                }))
                .map_err(|_| "the diff could not be laid out".to_owned())?
            });
        *lock(&original_load) = match original {
            Ok(ready) => Load::Ready(Box::new(ready)),
            Err(why) => Load::Failed(why),
        };
        Msg::Action(REFRESH)
    })
}

/// [`REFRESH`]: the worker finished; the frame that follows draws the result.
pub const fn refresh(_app: &mut App) -> Cmd<Msg> {
    Cmd::None
}

/// The pair `d` compares: see the module docs. `marked` is ascending.
///
/// # Errors
///
/// What to do, when there is no pair.
pub const fn choose(
    marked: &[u64],
    selected: Option<u64>,
    parent: Option<u64>,
) -> Result<(u64, u64), &'static str> {
    match (marked, selected) {
        ([a, b, ..], _) => Ok((*a, *b)),
        ([a], Some(s)) if *a != s => Ok((*a, s)),
        _ => match (parent, selected) {
            (Some(p), Some(s)) => Ok((p, s)),
            (_, None) => Err("select a flow first"),
            _ => Err("mark a flow with Space, then press d on another"),
        },
    }
}

fn parent_of(app: &App) -> Option<u64> {
    app.selected_row().and_then(|row| row.parent)
}

/// `d`: compare the marked flows, or the selected one with its parent.
pub fn open(app: &mut App) -> Cmd<Msg> {
    match choose(&app.marked_flows(), app.selected_flow(), parent_of(app)) {
        Ok((a, b)) => open_pair(app, a, b),
        Err(hint) => {
            app.toast(Level::Info, hint);
            Cmd::None
        }
    }
}

/// `D`: compare the selected flow with the flow it was derived from (a
/// replay with its original).
pub fn open_parent(app: &mut App) -> Cmd<Msg> {
    match (parent_of(app), app.selected_flow()) {
        (Some(parent), Some(selected)) => open_pair(app, parent, selected),
        (None, Some(_)) => {
            app.toast(Level::Info, "this flow has no parent to compare with");
            Cmd::None
        }
        _ => {
            app.toast(Level::Info, "select a flow first");
            Cmd::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pair_comes_from_the_marks_then_the_parent() {
        assert_eq!(choose(&[3, 5], Some(9), None), Ok((3, 5)));
        assert_eq!(choose(&[3], Some(9), Some(1)), Ok((3, 9)));
        assert_eq!(choose(&[], Some(9), Some(4)), Ok((4, 9)));
        assert_eq!(choose(&[9], Some(9), Some(4)), Ok((4, 9)));
        assert!(choose(&[9], Some(9), None).is_err());
        assert!(choose(&[], None, None).is_err());
    }

    #[test]
    fn clipping_cuts_by_columns_and_marks_it() {
        let line = vec![Piece::new("abcdef", highlight::Class::Plain)];
        let spans = clipped(&line, 4);
        let text: String = spans.iter().map(|s| s.text.to_string()).collect();
        assert_eq!(text, "abc…");
    }
}
