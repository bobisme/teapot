//! The request editor: edit a captured request, send it, see the response
//! under the editor and compare it with the original, without leaving the
//! TUI (the Repeater of plan 3.2 in the TUI).
//!
//! `e` on the Flows view opens the selected flow's request: its head (one
//! header per line, as received) and its body, decoded. The text is the
//! person's to change; it is sent as typed.
//!
//! # Sending
//!
//! `Ctrl+S` sends the text with `flows.replay <id>` and `request` set to the
//! text, through the command client on a [`Cmd::task`] worker, exactly what
//! `teapot flows replay <id> --request FILE` sends: the engine parses it,
//! corrects `Content-Length` and puts it through the stop, the window, scope,
//! the pass and the requests ceiling before anything is dialled. The editor
//! never reads the store or opens a connection. A send takes one unit of the
//! pass's `requests` ceiling (the footer says so before the key is pressed);
//! each send is a new flow whose parent is the edited one.
//!
//! The title also names where the send goes (bn-19hu, the engine's rule):
//! the flow's destination, unless the request line is edited to an
//! absolute-form target naming another (`POST http://other:8080/x`), which
//! moves it there. If Host still names the original destination, it is updated
//! to match the new target when sent; an explicitly edited Host is preserved.
//! An edited `Host` alone changes only the header.
//!
//! - **Out of scope** (an empty scope too): the refusal opens the dialog
//!   "Add <host> to scope and send?" ([`scope::offer_add_and_send`]). Yes
//!   runs `scope add <host>` and then sends the same text again; Escape adds
//!   nothing and sends nothing. A refusal whose fix is not one plain host
//!   (scope covers the host for another port) is shown inline with its fix.
//! - **Other refusals** (the pass, the window, the ceiling, a stop) and an
//!   unknown outcome (exit 2, `outcome-unknown`: the server may have acted,
//!   the flow is named in the message) are shown inline with the engine's
//!   message and fix. Nothing is retried.
//! - **Sent**: the new flow's summary (status, length, time, and the diff
//!   summary against the original) and its response, fetched with
//!   `flows.show` on a worker, appear in a split under the editor. `Ctrl+D`
//!   opens the diff view ([`diff::open_pair`]) of the original and the send
//!   shown.
//!
//! The stop key (`Ctrl+X`) works while the editor is open: the app handles
//! it before any overlay.
//!
//! # History
//!
//! Every send of this editor is remembered (at most [`MAX_HISTORY`]):
//! `Ctrl+P` and `Ctrl+N` step through them, putting the text that was sent
//! back in the editor and showing its response. `Ctrl+R` puts back the
//! original request.
//!
//! # Hostile bytes
//!
//! The editor's text starts as captured bytes, so the editor draws every
//! line itself through [`body::escape_line`] (a control character is shown
//! as `\x1b`, never written to the terminal); the response, the refusal
//! messages and the summary are escaped the same way.
//!
//! # Keys
//!
//! The editor's own keys are actions in the `editor` context
//! (`app/actions.rs`), so a user keymap rebinds them; the editor reads them
//! when it opens. Editing keys are the text area's
//! ([`render_backend::text_area`](crate::render_backend::text_area)):
//! arrows, Home/End, PageUp/PageDown, Shift to select, `Ctrl+Z` undo,
//! `Ctrl+Y` redo, `Ctrl+A` select all, `Ctrl+K` delete to the end of the
//! line. Esc closes the editor.
//!
//! # For the intercept editor (bn-317)
//!
//! [`RequestText`] is the editing widget on its own: [`RequestText::new`]
//! with any request text (start line, headers, a blank line, the body),
//! [`RequestText::handle`] for key and paste events,
//! [`RequestText::draw`] in any area (HTTP highlighting, escaping, the
//! cursor), and [`RequestText::text`] for the edited text, exactly as typed.
//! [`request_text`] turns a [`FlowDetail`] into that text, or says why the
//! flow cannot be edited as text.
//!
//! The intercept editor (`overlays/intercept.rs`) also uses [`escaped`]
//! and [`fix_host`]: its send path is `intercept.queue.resume`, not
//! [`send_call`].
//!
//! Not here: a raw toggle (bytes sent uncorrected), since the engine takes
//! raw bytes only from a file (`--raw-file`); and a new request
//! (`requests send`) from an empty editor.
//!
//! Owner: bn-14o.

use std::cell::{Cell, RefCell};
use std::fmt::Write as _;
use std::rc::{Rc, Weak};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::json;
use teapot_api::commands::flows::{FlowDetail, FlowRow, MAX_SHOW_BODY, RequestRepresentation};
use teapot_api::commands::flows_replay::FlowReplayed;
use teapot_api::registry::CommandError;
use teapot_core::flow::{Destination, Scheme};
use teapot_core::scope::OutOfScope;

use crate::app::actions::{self, ActionId};
use crate::app::client::{Call, SharedClient};
use crate::app::{App, Msg};
use crate::overlays::{diff, help, scope};
use crate::render_backend::cols::display_cols;
use crate::render_backend::highlight::{self, Class, Lang, Piece, Pieces};
use crate::render_backend::hit::wheel_over;
use crate::render_backend::keys::{Chord, Keys};
use crate::render_backend::text_area::{Pos, TextArea, graphemes};
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Line, Modal, Mouse, MouseButton, MouseKind, Rect, Role, Span,
    Style, Surface, Wrap,
};
use crate::shell::session_state::Brief;
use crate::shell::toasts::Level;
use crate::views::flows::body;
use crate::views::flows::message::{self, Prepared};
use crate::views::flows::tokenize;

/// The action a worker answers with: takes in what it left.
pub const REFRESH: ActionId = "editor.refresh";
/// The action the scope dialog delivers after a confirmed `scope add`:
/// sends the text that was refused.
pub const SEND_CONFIRMED: ActionId = "editor.send-confirmed";

/// Units of the pass's `requests` ceiling one send takes (a replay, or a
/// new request, is one; plan 6.5, decided 2026-11-19).
pub const UNITS_PER_SEND: u64 = 1;

/// Sends one editor remembers.
pub const MAX_HISTORY: usize = 50;

/// Body bytes fetched for editing: as much as `flows show` gives (a longer
/// body is not whole, so it is not edited here; `flows replay --request
/// FILE` takes up to four times that).
const FETCH_REQUEST: u64 = MAX_SHOW_BODY;

/// Head lines looked through for the blank line that ends the head.
const MAX_HEAD_LINES: usize = 1000;

// ---- the text of a request ---------------------------------------------------

/// Why a flow cannot be edited as text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotEditable {
    /// The flow has no request head (a failed connection).
    #[error("flow {0} has no request head to edit")]
    NoHead(u64),
    /// The body is binary.
    #[error(
        "flow {0}'s request body is binary, so it cannot be edited as text: use `teapot flows replay {0} --set ...` or `--raw-file`"
    )]
    Binary(u64),
    /// The body was not kept whole, or not at all: no replay sends it as
    /// stored either (bn-16iwi).
    #[error(
        "flow {id}'s request body was not kept whole ({why}), so editing it would send another request: give the whole body with `teapot flows replay {id} --body ...`, or send a new request with `teapot requests send`"
    )]
    NotKept {
        /// The flow.
        id: u64,
        /// What `flows show` said about it.
        why: String,
    },
    /// Only part of the kept body is included.
    #[error(
        "flow {id}'s request body is not whole ({why}), so editing it would send another request: use `teapot flows replay {id} --set ...`"
    )]
    Partial {
        /// The flow.
        id: u64,
        /// What `flows show` said about it.
        why: String,
    },
}

/// The text the editor starts with for `detail`.
///
/// The request line and the headers in received order and spelling, one
/// per line (`\n`), a blank line, and the body as text. When the body was decoded for showing
/// (`Content-Encoding: gzip`), the `Content-Encoding` header is left out: the
/// decoded text is what is sent.
///
/// # Errors
///
/// [`NotEditable`] when there is no head, or the body is binary or not
/// whole.
pub fn request_text(detail: &FlowDetail) -> Result<String, NotEditable> {
    let id = detail.id;
    // bn-2u5o: an edited flow starts from its captured sent form, each part
    // only where it differs. The representation is labelled separately.
    let sent = opens_as_sent(detail);
    let head = sent
        .then_some(detail.request_sent_head.as_deref())
        .flatten()
        .or(detail.request_head.as_deref())
        .ok_or(NotEditable::NoHead(id))?;
    let (body_text, body_info) = if sent && detail.request_sent_body_info.is_some() {
        (&detail.request_sent_body, &detail.request_sent_body_info)
    } else {
        (&detail.request_body, &detail.request_body_info)
    };
    let mut decoded = false;
    let body = match body_info {
        None => "",
        Some(info) if info.binary => return Err(NotEditable::Binary(id)),
        Some(info)
            if info.captured == 0
                && info.observed.unwrap_or(0) == 0
                && (info.whole || (info.kind == "none" && info.capture == "none")) =>
        {
            ""
        }
        Some(info) if !info.whole => {
            let why = format!("capture {}, {}", info.capture, info.decoding);
            return Err(if info.capture == "complete" {
                NotEditable::Partial { id, why }
            } else {
                NotEditable::NotKept { id, why }
            });
        }
        Some(info) => {
            decoded = info.decoding.starts_with("decoded:");
            body_text.as_deref().unwrap_or("")
        }
    };
    let mut lines: Vec<&str> = head
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return Err(NotEditable::NoHead(id));
    }
    if decoded {
        let first = lines.remove(0);
        lines.retain(|l| !header_is(l, "content-encoding"));
        lines.insert(0, first);
    }
    let mut text = lines.join("\n");
    text.push_str("\n\n");
    text.push_str(body);
    Ok(text)
}

/// Whether the editor opens `detail` as the captured sent request: the flow
/// was edited (a stage changed its content or destination) and the message
/// has a sent form.
#[must_use]
pub fn opens_as_sent(detail: &FlowDetail) -> bool {
    let edited = detail
        .tags
        .iter()
        .any(|t| t == "edited-content" || t == "edited-destination");
    edited && (detail.request_sent_head.is_some() || detail.request_sent_body_info.is_some())
}

/// Whether `line` is a header named `name` (any case).
fn header_is(line: &str, name: &str) -> bool {
    line.split_once(':')
        .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(name))
}

// ---- the editing widget ------------------------------------------------------

/// The hit target of the request editor's text (bn-dok4).
pub const TEXT: &str = "editor.text";
/// The hit target of the response pane under the request editor.
pub const RESPONSE: &str = "editor.response";

/// A request being edited: the text area with HTTP highlighting, drawn
/// escaped, scrolled to keep the cursor in view. See the module docs (for
/// bn-317).
///
/// Mouse (bn-dok4, [`RequestText::on_mouse`]): the text drawn is one hit
/// region; a click puts the cursor at the clicked character, the wheel
/// scrolls the text without moving the cursor. The next key brings the
/// cursor back into view.
#[derive(Debug, Default)]
pub struct RequestText {
    area: TextArea,
    /// The first line and the first column drawn at the last frame.
    top: Cell<usize>,
    left: Cell<usize>,
    /// Rows the last frame had for text (PageUp/PageDown move by it).
    page: Cell<usize>,
    /// The hit target the text is drawn as; `None`: [`TEXT`].
    target: Option<&'static str>,
    /// The wheel moved the view: it no longer follows the cursor until the
    /// next key or click.
    scrolled: bool,
}

impl RequestText {
    /// The widget holding `text`, the cursor at its start.
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self {
            area: TextArea::new(text),
            ..Self::default()
        }
    }

    /// The text, exactly as edited.
    #[must_use]
    pub fn text(&self) -> String {
        self.area.text()
    }

    /// The same widget drawn as the hit region `target` (an editor that is
    /// not the request editor names its own).
    #[must_use]
    pub const fn with_target(mut self, target: &'static str) -> Self {
        self.target = Some(target);
        self
    }

    /// The hit target the text is drawn as.
    #[must_use]
    pub fn target(&self) -> &'static str {
        self.target.unwrap_or(TEXT)
    }

    /// Replaces the text (the undo history starts again).
    pub fn set_text(&mut self, text: &str) {
        self.area.set_text(text);
        self.top.set(0);
        self.left.set(0);
        self.scrolled = false;
    }

    /// The cursor.
    #[must_use]
    pub fn cursor(&self) -> Pos {
        self.area.cursor()
    }

    /// Gives a key or paste event to the text. True when something changed.
    /// Escape, Tab and Back-Tab are the owner's.
    pub fn handle(&mut self, event: &Event) -> bool {
        let page = self.page.get().max(2) - 1;
        self.scrolled = false;
        self.area.handle(event, page)
    }

    /// Gives a mouse event to the text (bn-dok4). A left click on the text
    /// puts the cursor at the clicked character (past a line's end: at its
    /// end); the wheel over the text scrolls it by three rows or
    /// columns and leaves the cursor where it is. True when something
    /// changed.
    pub fn on_mouse(&mut self, mouse: &Mouse) -> bool {
        let target = self.target();
        if let Some(wheel) = wheel_over(mouse, target) {
            let lines = self.area.line_count();
            let max = lines.saturating_sub(self.page.get().max(1));
            self.top.set(wheel.apply_rows(self.top.get(), max));
            let left = self.left.get().saturating_add_signed(wheel.columns());
            self.left.set(left);
            self.scrolled = true;
            return true;
        }
        let Some(hit) = mouse
            .hit
            .filter(|h| h.target == target && mouse.kind == MouseKind::Down(MouseButton::Left))
        else {
            return false;
        };
        let row = usize::from(mouse.y.saturating_sub(hit.rect.y));
        let column = usize::from(mouse.x.saturating_sub(hit.rect.x)) + self.left.get();
        let line = (self.top.get() + row).min(self.area.line_count() - 1);
        let text = self.area.line(line).unwrap_or_default();
        self.area.set_cursor(Pos {
            line,
            byte: byte_at_column(&text, column),
        });
        self.scrolled = false;
        true
    }

    /// The line that ends the head (the first empty one), if it is near the
    /// top.
    fn head_end(&self) -> usize {
        let count = self.area.line_count();
        (0..count.min(MAX_HEAD_LINES))
            .find(|&i| self.area.line(i).is_some_and(|l| l.is_empty()))
            .unwrap_or(count)
    }

    /// Whether the head says the body is JSON.
    fn json_body(&self, head_end: usize) -> bool {
        (1..head_end).any(|i| {
            self.area.line(i).is_some_and(|l| {
                header_is(&l, "content-type") && l.to_ascii_lowercase().contains("json")
            })
        })
    }

    /// Draws the text in `area`; with `focused` the terminal cursor is put at
    /// the edit position.
    pub fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect, focused: bool) {
        if area.is_empty() {
            return;
        }
        let height = usize::from(area.height);
        let width = usize::from(area.width);
        self.page.set(height);
        let cursor = self.area.cursor();
        let selection = self.area.selection();
        let cursor_text = self.area.line(cursor.line).unwrap_or_default();
        let cursor_col = escaped_width(cursor_text.get(..cursor.byte).unwrap_or(&cursor_text));
        let mut top = self.top.get();
        let mut left = self.left.get();
        if self.scrolled {
            // bn-dok4: the wheel moved the view; keep it within the text.
            top = top.min(self.area.line_count().saturating_sub(height));
        } else {
            // Scroll so the cursor is on screen.
            if cursor.line < top {
                top = cursor.line;
            } else if cursor.line >= top + height {
                top = cursor.line + 1 - height;
            }
            if cursor_col < left {
                left = cursor_col;
            } else if cursor_col + 1 > left + width {
                left = cursor_col + 1 - width;
            }
        }
        self.top.set(top);
        self.left.set(left);
        surface.record_hit(area, self.target(), 0);

        let head_end = self.head_end();
        let json = self.json_body(head_end);
        for row in 0..height {
            let index = top + row;
            let Some(text) = self.area.line(index) else {
                break;
            };
            let pieces = highlighted(index, &text, head_end, json);
            let spans = selected_spans(&pieces, index, selection);
            let Ok(y) = u16::try_from(row) else { break };
            surface.line(area.row(y), &Line::from_spans(columns(spans, left, width)));
        }
        // The cursor, when it is in view (the wheel may have moved it out).
        if focused
            && let (Some(x), Some(y)) = (
                cursor_col
                    .checked_sub(left)
                    .filter(|x| *x < width)
                    .and_then(|x| u16::try_from(x).ok()),
                cursor
                    .line
                    .checked_sub(top)
                    .filter(|y| *y < height)
                    .and_then(|y| u16::try_from(y).ok()),
            )
        {
            surface.set_cursor(area.x.saturating_add(x), area.y.saturating_add(y));
        }
    }
}

/// The byte offset in `text` of the character drawn at `column` (escaped,
/// from the line's start); past the end, the end.
fn byte_at_column(text: &str, column: usize) -> usize {
    let mut at = 0;
    let mut byte = 0;
    for g in crate::render_backend::text_area::graphemes(text) {
        let width = escaped_width(g);
        if at + width > column {
            return byte;
        }
        at += width;
        byte += g.len();
    }
    text.len()
}

/// The columns `text` takes once escaped.
fn escaped_width(text: &str) -> usize {
    body::escape_line(&[Piece::new(text, Class::Plain)])
        .iter()
        .map(|p| highlight::width(&p.text))
        .sum()
}

/// One line's pieces, not yet escaped: the request line, a header, the
/// blank line, or a body line (JSON highlighted when the head says so).
fn highlighted(index: usize, text: &str, head_end: usize, json: bool) -> Pieces {
    if index == 0 {
        return tokenize::http_head(text)
            .into_iter()
            .next()
            .unwrap_or_default();
    }
    if index < head_end {
        return tokenize::header_line(text);
    }
    if index > head_end && json {
        return highlight::highlight(text, Lang::Json)
            .into_iter()
            .next()
            .unwrap_or_default();
    }
    vec![Piece::new(text, Class::Plain)]
}

/// The pieces of line `index` escaped and styled, the selected part
/// reversed.
fn selected_spans(
    pieces: &[Piece],
    index: usize,
    selection: Option<(Pos, Pos)>,
) -> Vec<Span<'static>> {
    // The selected bytes of this line.
    let range = selection.and_then(|(a, b)| {
        if index < a.line || index > b.line {
            return None;
        }
        let from = if index == a.line { a.byte } else { 0 };
        let to = if index == b.line { b.byte } else { usize::MAX };
        Some((from, to))
    });
    let mut out = Vec::new();
    let mut at = 0;
    for piece in pieces {
        let end = at + piece.text.len();
        let mut cut = vec![at, end];
        if let Some((from, to)) = range {
            for edge in <[usize; 2]>::from((from, to)) {
                if edge > at && edge < end && piece.text.is_char_boundary(edge - at) {
                    cut.push(edge);
                }
            }
        }
        cut.sort_unstable();
        cut.dedup();
        for pair in cut.windows(2) {
            let (s, e) = (pair[0], pair[1]);
            let Some(text) = piece.text.get(s - at..e - at) else {
                continue;
            };
            let on = range.is_some_and(|(from, to)| s >= from && e <= to);
            for shown in body::escape_line(&[Piece::new(text, piece.class)]) {
                let style = if on {
                    shown.class.style().reverse()
                } else {
                    shown.class.style()
                };
                out.push(Span::styled(shown.text, style));
            }
        }
        at = end;
    }
    out
}

/// `spans` with the first `left` columns dropped and cut to `width`.
fn columns(spans: Vec<Span<'static>>, left: usize, width: usize) -> Vec<Span<'static>> {
    let mut out = Vec::new();
    let mut col = 0;
    for span in spans {
        let mut keep = String::new();
        for g in graphemes(&span.text) {
            let w = display_cols(g);
            if col >= left && col + w <= left + width {
                keep.push_str(g);
            }
            col += w;
        }
        if !keep.is_empty() {
            out.push(Span::styled(keep, span.style));
        }
        if col >= left + width {
            break;
        }
    }
    out
}

/// `text` as one escaped line of `role`, for messages that may carry
/// captured bytes (a refusal names the host as the request wrote it).
pub(crate) fn escaped(text: &str, role: Role) -> Vec<Span<'static>> {
    let class = Class::Plain;
    body::escape_line(&[Piece::new(text.replace('\n', " "), class)])
        .into_iter()
        .map(|p| {
            let style = if p.class == Class::Escape {
                p.class.style()
            } else {
                role.style()
            };
            Span::styled(p.text, style)
        })
        .collect()
}

pub(crate) const FIX_PREFIX: &str = "Fix: ";

/// Lays out the escaped notes below either request editor.
pub(crate) struct BannerLayout {
    lines: Vec<(Line<'static>, u16, Wrap)>,
    pub(crate) height: u16,
}

impl BannerLayout {
    pub(crate) fn new(notes: &[(Role, String)], width: u16, max_rows: u16) -> Self {
        let notes = notes.iter().take(usize::from(max_rows));
        let fix_index = notes
            .clone()
            .position(|(role, text)| *role == Role::Warning && text.starts_with(FIX_PREFIX));
        let mut lines: Vec<_> = notes
            .enumerate()
            .map(|(index, (role, text))| {
                let line = Line::from_spans(escaped(text, *role));
                if *role == Role::Error || Some(index) == fix_index {
                    let rows = line.word_wrap_height(width);
                    (line, rows, Wrap::Word)
                } else {
                    (line, 1, Wrap::Clip)
                }
            })
            .collect();

        // Give every visible note one row, then use the remaining rows for
        // the Fix command first so a long refusal cannot cut the command off.
        let mut remaining = max_rows - u16::try_from(lines.len()).unwrap_or(max_rows);
        let priority = fix_index
            .into_iter()
            .chain((0..lines.len()).filter(|&index| Some(index) != fix_index));
        for index in priority {
            let (_, rows, _) = &mut lines[index];
            let extra = rows.saturating_sub(1).min(remaining);
            *rows = 1 + extra;
            remaining -= extra;
        }
        Self {
            lines,
            height: max_rows - remaining,
        }
    }

    pub(crate) fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let mut y = area.y;
        for (line, rows, wrap) in &self.lines {
            surface.text(
                Rect::new(area.x, y, area.width, *rows),
                std::slice::from_ref(line),
                *wrap,
            );
            y += rows;
        }
    }
}

// ---- the editor's state -------------------------------------------------------

/// What a worker leaves for the UI thread.
#[derive(Debug)]
enum Arrival {
    /// The flow to edit, read with `flows.show`.
    Loaded(Result<Box<FlowDetail>, String>),
    /// A send finished.
    Sent {
        text: String,
        result: Result<Box<FlowReplayed>, CommandError>,
    },
    /// The response of a send, read with `flows.show`.
    Response {
        flow: u64,
        result: Result<Box<Prepared>, String>,
    },
}

type Inbox = Arc<Mutex<Vec<Arrival>>>;

fn lock(inbox: &Mutex<Vec<Arrival>>) -> MutexGuard<'_, Vec<Arrival>> {
    inbox.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One send of this editor.
#[derive(Debug)]
struct Sent {
    /// The text that was sent.
    text: String,
    /// The new flow.
    flow: Option<u64>,
    /// One line: status, length, time and the diff summary.
    summary: String,
    /// The response's lines, escaped, once fetched.
    response: Option<Vec<Pieces>>,
    /// Why the response could not be shown.
    failure: Option<String>,
}

/// Where the editor's keys go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    Request,
    Response,
}

/// The editor, shared by the overlay and the actions (UI thread only).
struct Session {
    client: SharedClient,
    /// The flow being edited.
    flow: u64,
    /// Where its request went (`flows show`'s URL).
    url: String,
    /// Whether it opened the captured sent request (the flow was edited).
    opened_sent: bool,
    /// What relationship that sent form has to physical upstream bytes.
    opened_representation: RequestRepresentation,
    /// The flow's destination (`scheme://host:port`, from its row): where
    /// a send goes unless the text's target names another (bn-19hu).
    destination: Option<Destination>,
    /// The text it started with; `None` until loaded.
    original: Option<String>,
    /// Why it cannot be edited.
    failure: Option<String>,
    text: RequestText,
    /// Lines under the editor: what happened last.
    banner: Vec<(Role, String)>,
    sending: bool,
    /// A refused text waiting on the scope dialog.
    pending: Option<String>,
    /// bn-2zg9: the host of a send refused by its runtime override, for the
    /// "Clear the override?" offer.
    clear_offer: Option<String>,
    /// Which editor this is (bn-e3up).
    id: u64,
    history: Vec<Sent>,
    /// The send whose response is shown.
    shown: Option<usize>,
    focus: Focus,
    response_scroll: usize,
    response_page: Cell<usize>,
    keys: Keys<ActionId>,
    footer: Vec<(String, &'static str)>,
    inbox: Inbox,
    /// bn-31vi: the sessions read when the editor opened, the project
    /// default among them, and which choice the selector is on.
    sessions: Vec<Brief>,
    choice: usize,
}

impl Session {
    /// bn-31vi: the choices, the first being the project default.
    fn choices(&self) -> Vec<SessionChoice> {
        choices_of(&self.sessions)
    }

    /// bn-31vi: what the next send goes as.
    fn chosen(&self) -> SessionChoice {
        self.choices()
            .into_iter()
            .nth(self.choice)
            .unwrap_or(SessionChoice::Default)
    }

    /// bn-31vi: the selector's text.
    fn session_label(&self) -> String {
        let default = self.sessions.iter().find(|b| b.default);
        choice_label(&self.chosen(), default)
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("flow", &self.flow)
            .field("sending", &self.sending)
            .field("history", &self.history.len())
            .finish_non_exhaustive()
    }
}

thread_local! {
    /// The open editor, if any (the overlay holds the only strong handle,
    /// so closing it ends the session).
    static CURRENT: RefCell<Weak<RefCell<Session>>> = const { RefCell::new(Weak::new()) };
    /// The number the next editor gets (bn-e3up): a scope dialog's yes is
    /// bound to the editor that asked, by this number.
    static NEXT_ID: Cell<u64> = const { Cell::new(1) };
}

fn current() -> Option<Rc<RefCell<Session>>> {
    CURRENT.with(|c| c.borrow().upgrade())
}

/// What `flows show` gives the editor: the request body as long as a replay
/// takes. Blocks: call it on a worker.
fn fetch(client: &SharedClient, id: u64) -> Result<FlowDetail, CommandError> {
    let call = Call::new(
        "flows.show",
        json!({ "flow": id.to_string(), "max_body": FETCH_REQUEST }),
    );
    let envelope = client.call(&call)?;
    teapot_api::registry::from_wire(envelope.value).map_err(|e| {
        CommandError::system(
            "bad-reply",
            format!("flows.show answered something else: {e}"),
        )
    })
}

/// The `flows.replay` call that sends `text` as flow `flow`'s request.
///
/// The same call `teapot flows replay <flow> --request FILE` makes once the
/// CLI has read the file. No `session` argument: the project default applies.
#[must_use]
pub fn send_call(flow: u64, text: &str) -> Call {
    send_call_as(flow, text, &SessionChoice::Default)
}

/// [`send_call`] with the editor's session choice (bn-31vi): `--session
/// <choice>` for a session, `anon` or `none`, and nothing at all for the
/// project default, so the result's `source` says `default`.
#[must_use]
pub fn send_call_as(flow: u64, text: &str, choice: &SessionChoice) -> Call {
    let mut args = json!({ "flow": flow.to_string(), "request": text });
    if let Some(session) = choice.arg() {
        args["session"] = json!(session);
    }
    Call::new("flows.replay", args)
}

/// How the editor says where a send's session came from (bn-3px6): the
/// engine's `flag` is the choice made here with Ctrl+t, `default` the
/// project default the editor started from.
const fn session_origin_words(
    source: teapot_api::commands::sessions::SessionSource,
) -> &'static str {
    use teapot_api::commands::sessions::SessionSource;
    match source {
        SessionSource::Flag => "chosen with Ctrl+t",
        SessionSource::Default => "project default",
        SessionSource::None => "no session",
    }
}

/// What the editor's send goes as (bn-31vi): the `--session` of the send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionChoice {
    /// The project default (no `--session`).
    Default,
    /// This session.
    Named(String),
    /// The anonymous identity: credentials stripped.
    Anon,
    /// No session: the request as written.
    None,
}

impl SessionChoice {
    /// The `--session` value; `None` for the project default.
    #[must_use]
    pub fn arg(&self) -> Option<&str> {
        match self {
            Self::Default => None,
            Self::Named(name) => Some(name),
            Self::Anon => Some("anon"),
            Self::None => Some("none"),
        }
    }
}

/// The choices the selector steps through, in order: the default, each
/// session by name, `anon`, `none`.
fn choices_of(names: &[Brief]) -> Vec<SessionChoice> {
    let mut out = vec![SessionChoice::Default];
    out.extend(names.iter().map(|b| SessionChoice::Named(b.name.clone())));
    out.push(SessionChoice::Anon);
    out.push(SessionChoice::None);
    out
}

/// What the selector shows for a choice; the default says which session
/// that is.
fn choice_label(choice: &SessionChoice, default: Option<&Brief>) -> String {
    match choice {
        SessionChoice::Default => match default {
            Some(b) if b.paused => format!("default ({}, paused)", b.name),
            Some(b) => format!("default ({})", b.name),
            None => "default (no session)".to_owned(),
        },
        SessionChoice::Named(name) => name.clone(),
        SessionChoice::Anon => "anon".to_owned(),
        SessionChoice::None => "none".to_owned(),
    }
}

/// The host of a scope refusal's fix when it is `teapot scope add <host>`
/// and nothing more; `None` for a narrower entry (an origin, a path).
pub(crate) fn fix_host(fix: Option<&str>) -> Option<String> {
    let host = fix?.strip_prefix("teapot scope add ")?;
    let plain = !host.is_empty()
        && !host.contains("://")
        && !host.contains(['\'', '"', ' ', '/'])
        && !host.starts_with('-');
    plain.then(|| host.to_owned())
}

fn grouped(n: u64) -> String {
    body::grouped(n)
}

/// One line for a finished send.
fn summary(r: &FlowReplayed) -> String {
    let mut out = r.id.map_or_else(
        || "Sent (not recorded)".to_owned(),
        |id| format!("Sent as #{id}"),
    );
    match r.status {
        Some(s) => {
            let _ = write!(out, " · {s}");
        }
        None => out.push_str(" · no response"),
    }
    if let Some(len) = r.length {
        let _ = write!(out, " · {} B", grouped(len));
    }
    if let Some(ms) = r.time_ms {
        let _ = write!(out, " · {ms} ms");
    }
    if let Some(d) = &r.diff {
        if d.identical {
            let _ = write!(out, " · same as #{}", r.parent);
        } else {
            let _ = write!(
                out,
                " · vs #{}: status {}, body similarity {}",
                r.parent,
                d.status,
                (d.body_similarity).map_or_else(|| "?".to_owned(), |s| format!("{s:.2}"))
            );
        }
    }
    out
}

impl Session {
    fn ready_banner(&mut self) {
        self.banner = vec![(
            Role::Muted,
            format!(
                "A send takes {UNITS_PER_SEND} unit and makes a new flow from #{}.",
                self.flow
            ),
        )];
        if self.opened_sent {
            let form = match self.opened_representation {
                RequestRepresentation::PhysicalUpstream => "physical upstream request",
                RequestRepresentation::LogicalChecked => {
                    "logical checked request; physical upstream form unavailable"
                }
                _ => "captured sent request; physical upstream form unknown",
            };
            self.banner.push((
                Role::Warning,
                format!(
                    "Opened the {form}; the client-received original differs (message view, u: teapot flows show {} --json)", self.flow
                ),
            ));
        }
    }

    /// Starts sending `text`.
    fn start_send(&mut self, text: String) -> Cmd<Msg> {
        self.sending = true;
        self.banner = vec![(Role::Muted, "Sending…".to_owned())];
        let call = send_call_as(self.flow, &text, &self.chosen());
        spawn_send(self.client.clone(), Arc::clone(&self.inbox), call, text)
    }

    /// Fetches the response of the send `flow`.
    fn fetch_response(&self, flow: u64) -> Cmd<Msg> {
        let client = self.client.clone();
        let inbox = Arc::clone(&self.inbox);
        Cmd::task(move || {
            let result = message::fetch(&client, flow)
                .map(|detail| Box::new(message::prepare(detail)))
                .map_err(|e| e.message().to_owned());
            lock(&inbox).push(Arrival::Response { flow, result });
            Msg::Action(REFRESH)
        })
    }

    /// Takes in one arrival. Returns the follow-up command and, for a scope
    /// refusal, the host to offer and whether the send may be repeated.
    fn take(&mut self, arrival: Arrival) -> (Cmd<Msg>, Option<Offer>) {
        match arrival {
            Arrival::Loaded(Ok(detail)) => {
                self.url = detail.url.clone().unwrap_or_default();
                self.opened_sent = opens_as_sent(&detail);
                self.opened_representation = detail
                    .request_sent_representation
                    .unwrap_or(RequestRepresentation::Unknown);
                match request_text(&detail) {
                    Ok(text) => {
                        self.text.set_text(&text);
                        self.original = Some(text);
                        self.ready_banner();
                    }
                    Err(e) => self.failure = Some(e.to_string()),
                }
            }
            Arrival::Loaded(Err(why)) => {
                self.failure = Some(format!("flow {} could not be read: {why}", self.flow));
            }
            Arrival::Sent { text, result } => {
                self.sending = false;
                return self.sent(text, result);
            }
            Arrival::Response { flow, result } => {
                if let Some(entry) = self.history.iter_mut().find(|s| s.flow == Some(flow)) {
                    match result {
                        Ok(prepared) => {
                            let lines = prepared
                                .message(message::Tab::Response, message::Form::Received)
                                .map_or_else(Vec::new, |m| {
                                    m.lines().into_iter().map(|(p, _)| p).collect()
                                });
                            entry.response = Some(lines);
                        }
                        Err(why) => entry.failure = Some(why),
                    }
                }
            }
        }
        (Cmd::None, None)
    }

    fn sent(
        &mut self,
        text: String,
        result: Result<Box<FlowReplayed>, CommandError>,
    ) -> (Cmd<Msg>, Option<Offer>) {
        match result {
            Ok(replayed) => {
                let line = summary(&replayed);
                self.banner = vec![(Role::Success, line.clone())];
                // bn-31vi: the session the engine used and why, and the
                // header names its origin rule kept off (names only).
                self.banner.push((
                    Role::Muted,
                    format!(
                        "session: {} ({})",
                        replayed.session.name.as_deref().unwrap_or("none"),
                        session_origin_words(replayed.session.source)
                    ),
                ));
                if let Some(withheld) = &replayed.withheld
                    && !withheld.names.is_empty()
                {
                    self.banner.push((
                        Role::Warning,
                        format!(
                            "kept off ({}); {}",
                            withheld.reason,
                            withheld.names.join(", ")
                        ),
                    ));
                }
                for note in &replayed.notes {
                    self.banner.push((Role::Muted, note.clone()));
                }
                if let Some(end) = &replayed.ended_by {
                    self.banner.push((Role::Warning, end.clone()));
                }
                if self.history.len() >= MAX_HISTORY {
                    self.history.remove(0);
                }
                self.history.push(Sent {
                    text,
                    flow: replayed.id,
                    summary: line,
                    response: None,
                    failure: None,
                });
                self.shown = Some(self.history.len() - 1);
                self.response_scroll = 0;
                let cmd = replayed.id.map_or(Cmd::None, |id| self.fetch_response(id));
                (cmd, None)
            }
            Err(e) => {
                let host = (e.reason() == OutOfScope::CODE)
                    .then(|| fix_host(e.fix()))
                    .flatten();
                // bn-e3up: the send is repeated after the add only when the
                // engine proves the call wrote nothing (`requests-sent` 0);
                // a count above 0, or none, only adds the host.
                let resend = scope::proves_nothing_sent(&e);
                self.banner = vec![(
                    Role::Error,
                    format!(
                        "Not sent ({}, exit {}); {}",
                        e.reason(),
                        e.exit().code(),
                        e.message()
                    ),
                )];
                if let Some(fix) = e.fix() {
                    self.banner
                        .push((Role::Warning, format!("{FIX_PREFIX}{fix}")));
                }
                for advice in e.advice() {
                    if let Some(command) = &advice.command
                        && Some(command.as_str()) != e.fix()
                    {
                        self.banner.push((Role::Muted, format!("Next: {command}")));
                    }
                }
                if host.is_some() && resend {
                    self.pending = Some(text);
                }
                // bn-2zg9: a runtime override refused it; offer the clear.
                self.clear_offer = crate::overlays::override_offer::clear_host(&e);
                (Cmd::None, host.map(|host| Offer { host, resend }))
            }
        }
    }

    /// A mouse event over the editor (bn-dok4): the text takes a click or
    /// the wheel over it; the response pane scrolls under the wheel; a
    /// click on either gives it the keys.
    fn on_mouse(&mut self, mouse: &Mouse) {
        let click = mouse.kind == MouseKind::Down(MouseButton::Left);
        if self.text.on_mouse(mouse) {
            if click {
                self.focus = Focus::Request;
            }
            return;
        }
        let Some(lines) = self
            .shown
            .and_then(|i| self.history.get(i))
            .and_then(|e| e.response.as_ref())
            .map(Vec::len)
        else {
            return;
        };
        if let Some(wheel) = wheel_over(mouse, RESPONSE) {
            let page = self.response_page.get().max(1);
            self.response_scroll =
                wheel.apply_rows(self.response_scroll.min(lines), lines.saturating_sub(page));
        } else if click && mouse.hits(RESPONSE) {
            self.focus = Focus::Response;
        }
    }

    /// Shows send `index` of the history: its text in the editor.
    fn show(&mut self, index: usize) {
        if let Some(entry) = self.history.get(index) {
            let text = entry.text.clone();
            let line = entry.summary.clone();
            if self.text.text() != text {
                self.text.set_text(&text);
            }
            self.shown = Some(index);
            self.response_scroll = 0;
            self.banner = vec![(
                Role::Muted,
                format!("Send {} of {}: {line}", index + 1, self.history.len()),
            )];
        }
    }
}

// ---- the overlay -------------------------------------------------------------

/// The request editor overlay. See the module docs.
pub struct RequestEditor {
    session: Rc<RefCell<Session>>,
}

impl std::fmt::Debug for RequestEditor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestEditor")
            .field("session", &self.session.borrow())
            .finish()
    }
}

impl RequestEditor {
    /// The text in the editor.
    #[must_use]
    pub fn text(&self) -> String {
        self.session.borrow().text.text()
    }
}

/// The text in the open editor, if one is open (for tests and bn-317).
#[must_use]
pub fn open_text() -> Option<String> {
    current().map(|s| s.borrow().text.text())
}

/// The cursor of the open editor as `(line, byte)`.
#[must_use]
pub fn open_cursor() -> Option<(usize, usize)> {
    current().map(|s| {
        let at = s.borrow().text.cursor();
        (at.line, at.byte)
    })
}

/// The editor's keys as the keymap binds them in the `editor` context, and
/// their footer entries.
fn editor_keys(app: &App) -> (Keys<ActionId>, Vec<(String, &'static str)>) {
    let mut keys = Keys::new();
    let mut footer = Vec::new();
    for binding in app.keymap().keys().bindings() {
        if binding.context.as_deref() != Some(actions::EDITOR) {
            continue;
        }
        let Ok(chord) = Chord::parse(&binding.chord) else {
            continue;
        };
        keys.bind(
            &chord,
            None,
            binding.action,
            binding.label.as_deref().unwrap_or(""),
        );
        let hint = app.keymap().find(binding.action).map_or("", |d| d.hint);
        footer.push((binding.chord, hint));
    }
    (keys, footer)
}

impl Modal<Msg> for RequestEditor {
    fn name(&self) -> &'static str {
        actions::EDITOR
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        let mut s = self.session.borrow_mut();
        // An event here means the scope dialog is closed: a send it was
        // asked about and did not confirm is dropped.
        s.pending = None;
        if let Event::Key(key) = event {
            if key.code == KeyCode::Esc {
                return Handled::Close;
            }
            if let Some(id) = s.keys.lookup("", *key) {
                return Handled::Emit(Msg::Action(id));
            }
        }
        if s.original.is_none() {
            return Handled::Consumed;
        }
        // bn-dok4: a click on the text or the response gives it the keys;
        // the wheel scrolls the pane under the pointer.
        if let Event::Mouse(mouse) = event {
            s.on_mouse(mouse);
            return Handled::Consumed;
        }
        match (s.focus, event) {
            (Focus::Response, Event::Key(key)) => {
                let page = s.response_page.get().max(2) - 1;
                s.response_scroll = match key.code {
                    KeyCode::Up => s.response_scroll.saturating_sub(1),
                    KeyCode::Down => s.response_scroll + 1,
                    KeyCode::PageUp => s.response_scroll.saturating_sub(page),
                    KeyCode::PageDown => s.response_scroll + page,
                    KeyCode::Home => 0,
                    _ => s.response_scroll,
                };
            }
            (Focus::Request, Event::Key(_) | Event::Paste(_)) => {
                s.text.handle(event);
            }
            _ => {}
        }
        Handled::Consumed
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let s = self.session.borrow();
        let area = screen.inset(1);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let title = s.send_destination().map_or_else(
            || {
                if s.url.is_empty() {
                    format!("Edit request #{}", s.flow)
                } else {
                    format!("Edit request #{} · {}", s.flow, s.url)
                }
            },
            |destination| {
                format!(
                    "Edit request #{} · to {}",
                    s.flow,
                    origin_text(&destination)
                )
            },
        );
        let title: String = escaped(&title, Role::Header)
            .iter()
            .map(|span| span.text.to_string())
            .collect();
        let inner = surface.panel(area, &title, Style::new());
        let body = Rect::new(
            inner.x.saturating_add(1),
            inner.y,
            inner.width.saturating_sub(2),
            inner.height,
        );
        if body.height < 3 {
            return;
        }
        let footer_y = body.bottom().saturating_sub(1);
        draw_footer(surface, Rect::new(body.x, footer_y, body.width, 1), &s);
        let usable = body.height - 1;

        if let Some(why) = &s.failure {
            surface.line(
                body.row(0),
                &Line::from_spans(escaped(&format!("Cannot edit: {why}"), Role::Error)),
            );
            return;
        }
        if s.original.is_none() {
            surface.line(
                body.row(0),
                &Line::from_spans([Span::role("Reading the request…", Role::Muted)]),
            );
            return;
        }

        let banner = BannerLayout::new(
            &s.banner[..s.banner.len().min(4)],
            body.width,
            usable.saturating_sub(2),
        );
        let entry = s.shown.and_then(|i| s.history.get(i));
        let response_rows = if entry.is_some() {
            usable.saturating_sub(banner.height) * 2 / 5
        } else {
            0
        };
        let editor_rows = usable.saturating_sub(banner.height + response_rows + 1);
        let editor = Rect::new(body.x, body.y, body.width, editor_rows);
        s.text.draw(surface, editor, s.focus == Focus::Request);

        let rule_y = body.y + editor_rows;
        // bn-31vi: the session selector sits in the rule: what a send goes as.
        // bn-2fu7: with a response shown, the rule says where the keys go in
        // words (the response title says it too), not only by colour.
        let lead = match (entry.is_some(), s.focus) {
            (false, _) => "── session: ",
            (true, Focus::Request) => "── typing · session: ",
            (true, Focus::Response) => "── reading · session: ",
        };
        let mut rule = vec![Span::role(lead, Role::Border)];
        rule.extend(escaped(&s.session_label(), Role::Accent));
        // bn-1k0b: the destination hint goes whole or not at all.
        let tail = " · destination: use absolute URL ";
        let used: usize = rule.iter().map(Span::width).sum();
        if used + display_cols(tail) <= usize::from(body.width) {
            rule.push(Span::role(tail, Role::Border));
        }
        let used: usize = rule.iter().map(Span::width).sum();
        rule.push(Span::role(
            "─".repeat(usize::from(body.width).saturating_sub(used)),
            Role::Border,
        ));
        surface.line(
            Rect::new(body.x, rule_y, body.width, 1),
            &Line::from_spans(rule),
        );
        banner.draw(
            surface,
            Rect::new(body.x, rule_y + 1, body.width, banner.height),
        );
        if let Some(entry) = entry {
            let top = rule_y + 1 + banner.height;
            let pane = Rect::new(body.x, top, body.width, response_rows);
            draw_response(surface, pane, &s, entry);
        }
    }
}

/// The destination a flow row names (`scheme`, `host`, `port`).
fn row_destination(row: &FlowRow) -> Option<Destination> {
    let scheme = match row.scheme.as_deref()? {
        "https" => Scheme::Https,
        "http" => Scheme::Http,
        _ => return None,
    };
    Some(Destination {
        scheme,
        host: row.host.clone()?,
        port: row.port?,
    })
}

/// The request target of a text: the second word of its first line.
fn target_of(text: &str) -> Option<&[u8]> {
    text.lines()
        .next()?
        .split(' ')
        .filter(|w| !w.is_empty())
        .nth(1)
        .map(str::as_bytes)
}

/// `scheme://host:port`, brackets around IPv6.
fn origin_text(d: &Destination) -> String {
    if d.host.contains(':') {
        format!("{}://[{}]:{}", d.scheme.as_str(), d.host, d.port)
    } else {
        format!("{}://{}:{}", d.scheme.as_str(), d.host, d.port)
    }
}

fn host_values(text: &str) -> Vec<&str> {
    text.lines()
        .skip(1)
        .take_while(|line| !line.trim_end_matches('\r').is_empty())
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("host").then(|| value.trim())
        })
        .collect()
}

impl Session {
    /// Where a send of the text now in the editor goes: the engine's rule
    /// (`Destination::retargeted`, shared with `flows replay` and intercept
    /// resumes): an absolute-form target naming another destination than
    /// the original's moves it; a `Host` alone does not. `None` until the
    /// flow is known.
    fn send_destination(&self) -> Option<Destination> {
        let text = self.text.text();
        let original = self.original.as_deref().and_then(target_of);
        Destination::retargeted(original, target_of(&text)).or_else(|| self.destination.clone())
    }
}

/// Keep an unedited Host in step when the request target moves. An explicitly
/// edited or ambiguous Host is left alone for the engine to validate.
pub(crate) fn retarget_host(original: &str, text: &str, current: &Destination) -> String {
    let Some(to) = Destination::retargeted(target_of(original), target_of(text)) else {
        return text.to_owned();
    };
    if &to == current {
        return text.to_owned();
    }
    let before = host_values(original);
    let after = host_values(text);
    if before.len() != 1
        || after.len() != 1
        || before[0] != after[0]
        || Destination::of_authority(before[0].as_bytes(), current.scheme).as_ref() != Some(current)
    {
        return text.to_owned();
    }
    let authority = if to.host.contains(':') {
        format!("[{}]:{}", to.host, to.port)
    } else {
        format!("{}:{}", to.host, to.port)
    };
    let mut head = true;
    let mut result = String::new();
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        if bare.is_empty() {
            head = false;
        }
        if head
            && bare
                .split_once(':')
                .is_some_and(|(n, _)| n.eq_ignore_ascii_case("host"))
        {
            let ending = &line[bare.len()..];
            let _ = write!(result, "Host: {authority}{ending}");
        } else {
            result.push_str(line);
        }
    }
    result
}

/// Footer hints dropped first, in order, when the row is too narrow
/// (bn-1k0b): a key is shown whole or not at all.
const FOOTER_DROP: [&str; 6] = ["newer", "older", "original", "diff", "help", "focus"];

/// The footer entries that fit in `width`: `(chord, hint)`, `Esc close` last.
fn footer_entries(s: &Session, width: usize) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = s
        .footer
        .iter()
        .map(|(chord, hint)| {
            let hint = if *hint == "send" {
                format!("send ({UNITS_PER_SEND} unit)")
            } else {
                (*hint).to_owned()
            };
            (chord.clone(), hint)
        })
        .collect();
    entries.push(("Esc".to_owned(), "close".to_owned()));
    let total = |e: &[(String, String)]| {
        e.iter()
            .map(|(c, h)| display_cols(c) + 1 + display_cols(h) + 2)
            .sum::<usize>()
    };
    for name in FOOTER_DROP {
        if total(&entries) <= width {
            break;
        }
        entries.retain(|(_, h)| h != name);
    }
    entries
}

fn draw_footer(surface: &mut Surface<'_, '_>, area: Rect, s: &Session) {
    let mut spans = Vec::new();
    for (chord, hint) in footer_entries(s, usize::from(area.width)) {
        spans.push(Span::role(chord, Role::Accent));
        spans.push(Span::role(format!(" {hint}  "), Role::Muted));
    }
    surface.line(area, &Line::from_spans(spans));
}

fn draw_response(surface: &mut Surface<'_, '_>, area: Rect, s: &Session, entry: &Sent) {
    if area.height == 0 {
        return;
    }
    let focus = if s.focus == Focus::Response {
        Role::Accent
    } else {
        Role::Header
    };
    let index = s.shown.map_or(0, |i| i + 1);
    let title = entry
        .flow
        .map_or_else(|| "Response".to_owned(), |id| format!("Response of #{id}"));
    // bn-2fu7: a text cue for the focus, readable without colour.
    let title = if s.focus == Focus::Response {
        format!("▶ {title} (keys here, Ctrl+o: back to the request)")
    } else {
        title
    };
    let head = [
        Span::role(title, focus),
        Span::role(
            format!("  send {index} of {}", s.history.len()),
            Role::Muted,
        ),
    ];
    surface.line(area.row(0), &Line::from_spans(head));
    // bn-dok4: the pane is a region: the wheel scrolls it, a click focuses it.
    surface.record_hit(area, RESPONSE, 0);
    let rows = usize::from(area.height.saturating_sub(1));
    s.response_page.set(rows);
    let width = usize::from(area.width);
    let Some(lines) = &entry.response else {
        let text = entry.failure.as_ref().map_or_else(
            || "Reading the response…".to_owned(),
            |why| format!("The response could not be read: {why}"),
        );
        surface.line(area.row(1), &Line::from_spans(escaped(&text, Role::Muted)));
        return;
    };
    let from = s.response_scroll.min(lines.len().saturating_sub(1));
    for (i, pieces) in lines.iter().skip(from).take(rows).enumerate() {
        let Ok(y) = u16::try_from(i + 1) else { break };
        let spans: Vec<Span<'static>> = pieces
            .iter()
            .map(|p| Span::styled(p.text.clone(), p.class.style()))
            .collect();
        surface.line(area.row(y), &Line::from_spans(columns(spans, 0, width)));
    }
}

// ---- actions -----------------------------------------------------------------

/// `e`: opens the editor on the selected flow's request and reads it (on a
/// worker).
pub fn open(app: &mut App) -> Cmd<Msg> {
    let Some(flow) = app.selected_flow() else {
        app.toast(Level::Info, "Select a flow to edit its request");
        return Cmd::None;
    };
    let Some(client) = app.client.clone() else {
        app.toast(
            Level::Error,
            "No engine is connected, so nothing can be sent: teapot proxy start",
        );
        return Cmd::None;
    };
    let (keys, footer) = editor_keys(app);
    let inbox: Inbox = Arc::default();
    let session = Rc::new(RefCell::new(Session {
        client: client.clone(),
        flow,
        url: String::new(),
        opened_sent: false,
        opened_representation: RequestRepresentation::Unknown,
        destination: app.selected_row().and_then(|row| row_destination(&row)),
        original: None,
        failure: None,
        text: RequestText::default(),
        banner: Vec::new(),
        sending: false,
        pending: None,
        clear_offer: None,
        id: NEXT_ID.with(|n| n.replace(n.get() + 1)),
        history: Vec::new(),
        shown: None,
        focus: Focus::Request,
        response_scroll: 0,
        response_page: Cell::new(0),
        keys,
        footer,
        inbox: Arc::clone(&inbox),
        sessions: app.session_state.sessions(),
        choice: 0,
    }));
    CURRENT.with(|c| *c.borrow_mut() = Rc::downgrade(&session));
    app.open(RequestEditor { session });
    Cmd::task(move || {
        let result = fetch(&client, flow)
            .map(Box::new)
            .map_err(|e| e.message().to_owned());
        lock(&inbox).push(Arrival::Loaded(result));
        Msg::Action(REFRESH)
    })
}

/// [`REFRESH`]: takes in what the workers left (the request, a send's
/// result, a response) and opens the scope dialog for a scope refusal.
pub fn refresh(app: &mut App) -> Cmd<Msg> {
    let Some(session) = current() else {
        return Cmd::None;
    };
    let arrivals: Vec<Arrival> = {
        let s = session.borrow();
        let mut inbox = lock(&s.inbox);
        std::mem::take(&mut *inbox)
    };
    let mut cmds = Vec::new();
    let mut offer = None;
    let clear;
    {
        let mut s = session.borrow_mut();
        for arrival in arrivals {
            let (cmd, host) = s.take(arrival);
            cmds.push(cmd);
            offer = offer.or(host);
        }
        clear = s.clear_offer.take();
    }
    if let Some(host) = clear {
        crate::overlays::override_offer::offer_host(app, host);
    }
    if let Some(Offer { host, resend }) = offer
        && let Err(e) = if resend {
            offer_resend(app, &session, &host)
        } else {
            scope::offer_add_only(app, &host)
        }
    {
        let mut s = session.borrow_mut();
        s.pending = None;
        s.banner
            .push((Role::Error, format!("{host} cannot be a scope entry: {e}")));
    }
    Cmd::Batch(cmds)
}

/// Sends `call` (the request `text`, as a replay) and leaves the answer in
/// `inbox`.
fn spawn_send(client: SharedClient, inbox: Inbox, call: Call, text: String) -> Cmd<Msg> {
    Cmd::task(move || {
        let result = client.call(&call).and_then(|envelope| {
            teapot_api::registry::from_wire::<FlowReplayed>(envelope.value)
                .map(Box::new)
                .map_err(|e| {
                    CommandError::system(
                        "bad-reply",
                        format!("flows.replay answered something else: {e}"),
                    )
                })
        });
        lock(&inbox).push(Arrival::Sent { text, result });
        Msg::Action(REFRESH)
    })
}

/// A scope refusal's host and whether the send may be repeated after the
/// add (bn-e3up).
struct Offer {
    host: String,
    resend: bool,
}

/// "Add <host> to scope and send?" for the refused text of `session`
/// (bn-e3up). The yes carries everything it will send, taken now: the call
/// and the text, and the number of the editor that asked. It reads no editor
/// state when it runs, so another editor, open by then, never sends or loses
/// its own text to it.
fn offer_resend(
    app: &mut App,
    session: &Rc<RefCell<Session>>,
    host: &str,
) -> Result<(), teapot_core::scope::EntryError> {
    let (id, call, text, client, inbox) = {
        let mut s = session.borrow_mut();
        let Some(text) = s.pending.take() else {
            return scope::offer_add_only(app, host);
        };
        let call = send_call_as(s.flow, &text, &s.chosen());
        (s.id, call, text, s.client.clone(), Arc::clone(&s.inbox))
    };
    scope::offer_add_and_send_with(
        app,
        host,
        Box::new(move |app| {
            // The editor that asked, if it is still the open one: it shows
            // the send. Another editor is left alone.
            if let Some(open) = current()
                && open.borrow().id == id
            {
                let mut s = open.borrow_mut();
                if s.sending {
                    return Cmd::None;
                }
                s.sending = true;
                s.banner = vec![(Role::Muted, "Sending…".to_owned())];
            } else {
                app.toast(
                    Level::Info,
                    "The editor was closed: its request is sent as you confirmed",
                );
            }
            spawn_send(client, inbox, call, text)
        }),
    )
}

/// `Ctrl+S`: sends the text in the editor.
pub fn send(_app: &mut App) -> Cmd<Msg> {
    let Some(session) = current() else {
        return Cmd::None;
    };
    let mut s = session.borrow_mut();
    if s.sending || s.original.is_none() {
        return Cmd::None;
    }
    s.pending = None;
    let mut text = s.text.text();
    if let (Some(original), Some(destination)) = (&s.original, &s.destination) {
        let retargeted = retarget_host(original, &text, destination);
        // bn-2fu7: only a changed text is put back (it resets the cursor).
        if retargeted != text {
            s.text.set_text(&retargeted);
            text = retargeted;
        }
    }
    s.start_send(text)
}

/// [`SEND_CONFIRMED`]: the scope dialog added the host; sends the text it
/// was asked about. Nothing when no send waits for it.
pub fn send_confirmed(_app: &mut App) -> Cmd<Msg> {
    let Some(session) = current() else {
        return Cmd::None;
    };
    let mut s = session.borrow_mut();
    match s.pending.take() {
        Some(text) if !s.sending => s.start_send(text),
        _ => Cmd::None,
    }
}

/// `Ctrl+D`: the diff view of the original and the send shown.
pub fn open_diff(app: &mut App) -> Cmd<Msg> {
    let Some(session) = current() else {
        return Cmd::None;
    };
    let pair = {
        let s = session.borrow();
        s.shown
            .and_then(|i| s.history.get(i))
            .and_then(|e| e.flow)
            .map(|new| (s.flow, new))
    };
    if let Some((original, new)) = pair {
        return diff::open_pair(app, original, new);
    }
    session.borrow_mut().banner = vec![(
        Role::Muted,
        "Send it first: the diff compares the original with a send.".to_owned(),
    )];
    Cmd::None
}

/// `Ctrl+R`: puts the original request back.
pub fn reset(_app: &mut App) -> Cmd<Msg> {
    if let Some(session) = current() {
        let mut s = session.borrow_mut();
        if let Some(text) = s.original.clone() {
            s.text.set_text(&text);
            s.shown = None;
            s.focus = Focus::Request;
            s.ready_banner();
        }
    }
    Cmd::None
}

/// `Ctrl+P`: the send before the one shown.
pub fn older(_app: &mut App) -> Cmd<Msg> {
    if let Some(session) = current() {
        let mut s = session.borrow_mut();
        let at = s.shown.unwrap_or(s.history.len());
        if at > 0 {
            s.show(at - 1);
        }
    }
    Cmd::None
}

/// `Ctrl+N`: the send after the one shown.
pub fn newer(_app: &mut App) -> Cmd<Msg> {
    if let Some(session) = current() {
        let mut s = session.borrow_mut();
        if let Some(at) = s.shown
            && at + 1 < s.history.len()
        {
            s.show(at + 1);
        }
    }
    Cmd::None
}

/// `Ctrl+O`: moves the keys between the request and the response.
pub fn switch_focus(_app: &mut App) -> Cmd<Msg> {
    if let Some(session) = current() {
        let mut s = session.borrow_mut();
        s.focus = match s.focus {
            Focus::Request if s.shown.is_some() => Focus::Response,
            _ => Focus::Request,
        };
    }
    Cmd::None
}

/// `Ctrl+T`: the next session choice: default, each session, `anon`, `none`.
pub fn next_session(_app: &mut App) -> Cmd<Msg> {
    if let Some(session) = current() {
        let mut s = session.borrow_mut();
        let n = s.choices().len();
        s.choice = (s.choice + 1) % n.max(1);
    }
    Cmd::None
}

/// The label of the selector in the open editor, if one is open (for tests).
#[must_use]
pub fn open_session_label() -> Option<String> {
    current().map(|s| s.borrow().session_label())
}

/// `F1`: the editor's keys and the matching CLI commands.
pub fn open_help(app: &mut App) -> Cmd<Msg> {
    help::open_for(app, &[actions::EDITOR])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retarget_updates_only_an_unchanged_matching_host() {
        let current = Destination::of_absolute_target(b"https://a.test:443/")
            .expect("absolute fixture target");
        let original = "GET /x HTTP/1.1\r\nHost: a.test\r\n\r\nbody";
        let same = original.replace("/x", "https://a.test/x");
        assert_eq!(retarget_host(original, &same, &current), same);
        let moved = original.replace("/x", "https://b.test:8443/x");
        assert!(retarget_host(original, &moved, &current).contains("Host: b.test:8443\r\n"));
        let custom = moved.replace("Host: a.test", "Host: other.test");
        assert_eq!(retarget_host(original, &custom, &current), custom);
        let duplicate = format!(
            "{}\r\nHost: a.test\r\n\r\n",
            moved
                .split("\r\n\r\n")
                .next()
                .expect("request fixture has a head")
        );
        assert_eq!(retarget_host(original, &duplicate, &current), duplicate);
    }

    fn detail(head: &str, body: Option<&str>, info: Option<&serde_json::Value>) -> FlowDetail {
        teapot_api::registry::from_wire(json!({
            "id": 7, "state": "complete", "origin": "proxy",
            "started_at": "2026-11-20T10:00:00Z", "tags": [],
            "request_head": head, "request_body": body,
            "request_body_info": info,
        }))
        .expect("a detail")
    }

    fn info(capture: &str, decoding: &str, whole: bool, binary: bool) -> serde_json::Value {
        json!({
            "kind": "json", "content_type": "application/json", "captured": 9,
            "observed": 9, "shown": 9, "capture": capture, "decoding": decoding,
            "whole": whole, "binary": binary,
        })
    }

    #[test]
    fn the_text_is_the_head_a_blank_line_and_the_body() {
        let d = detail(
            "POST /v1/orders HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n",
            Some("{\"qty\":1}"),
            Some(&info("complete", "as-stored", true, false)),
        );
        assert_eq!(
            request_text(&d).expect("text"),
            "POST /v1/orders HTTP/1.1\nHost: a\nContent-Type: application/json\n\n{\"qty\":1}"
        );
    }

    #[test]
    fn a_decoded_body_drops_content_encoding_and_partial_or_binary_bodies_are_refused() {
        let d = detail(
            "POST / HTTP/1.1\nContent-Encoding: gzip\nHost: a",
            Some("{}"),
            Some(&info("complete", "decoded:gzip", true, false)),
        );
        assert_eq!(
            request_text(&d).expect("text"),
            "POST / HTTP/1.1\nHost: a\n\n{}"
        );
        let d = detail(
            "POST / HTTP/1.1",
            None,
            Some(&info("truncated", "as-stored", false, false)),
        );
        let refused = request_text(&d).expect_err("cut").to_string();
        assert!(refused.contains("flows replay 7 --body"), "{refused}");
        // Kept whole and too long to show: a replay can still edit it.
        let long = info("complete", "as-stored", false, false);
        let d = detail("POST / HTTP/1.1", None, Some(&long));
        assert!(matches!(request_text(&d), Err(NotEditable::Partial { .. })));
        // bn-16iwi: no body stored; it has none, or one that is not known.
        for (capture, opens) in [("none", true), ("partial", false), ("interrupted", false)] {
            let mut none = info(capture, "as-stored", false, false);
            none["kind"] = json!("none");
            none["captured"] = json!(0);
            none["observed"] = json!(null);
            let d = detail("POST / HTTP/1.1", None, Some(&none));
            assert_eq!(request_text(&d).is_ok(), opens, "{capture}");
        }
        let d = detail(
            "POST / HTTP/1.1",
            None,
            Some(&info("complete", "as-stored", true, true)),
        );
        assert_eq!(request_text(&d), Err(NotEditable::Binary(7)));
        let d = detail("GET / HTTP/1.1\nHost: a\n", None, None);
        assert_eq!(
            request_text(&d).expect("text"),
            "GET / HTTP/1.1\nHost: a\n\n"
        );
    }

    #[test]
    fn only_a_plain_host_fix_opens_the_dialog() {
        assert_eq!(
            fix_host(Some("teapot scope add 127.0.0.1")).as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            fix_host(Some("teapot scope add other.testbed.test")).as_deref(),
            Some("other.testbed.test")
        );
        assert_eq!(fix_host(Some("teapot scope add http://a.test:8080")), None);
        assert_eq!(fix_host(Some("teapot scope add a.test --path '/x'")), None);
        assert_eq!(fix_host(Some("name the host plainly")), None);
        assert_eq!(fix_host(None), None);
    }

    #[test]
    fn a_selection_is_reversed_and_control_characters_are_escaped() {
        let pieces = vec![Piece::new("ab\u{1b}[2Jcd", Class::Plain)];
        let spans = selected_spans(&pieces, 0, None);
        let text: String = spans.iter().map(|s| s.text.to_string()).collect();
        assert_eq!(text, "ab\\x1b[2Jcd");
        assert!(spans.iter().all(|s| !s.text.contains('\u{1b}')));
        assert_eq!(escaped_width("a\u{1b}"), 5);

        let pieces = vec![Piece::new("ab", Class::Key), Piece::new("cd", Class::Plain)];
        let sel = Some((Pos { line: 0, byte: 1 }, Pos { line: 0, byte: 3 }));
        let reversed: String = selected_spans(&pieces, 0, sel)
            .iter()
            .filter(|s| {
                s.style
                    .attrs
                    .contains(crate::render_backend::Attrs::REVERSE)
            })
            .map(|s| s.text.to_string())
            .collect();
        assert_eq!(reversed, "bc");
        // A selection over several lines covers the whole middle line.
        let sel = Some((Pos { line: 0, byte: 1 }, Pos { line: 2, byte: 0 }));
        let all: String = selected_spans(&pieces, 1, sel)
            .iter()
            .filter(|s| {
                s.style
                    .attrs
                    .contains(crate::render_backend::Attrs::REVERSE)
            })
            .map(|s| s.text.to_string())
            .collect();
        assert_eq!(all, "abcd");
    }

    #[test]
    fn columns_scroll_and_cut() {
        let spans = vec![Span::styled("abcdef", Style::new())];
        let text: String = columns(spans, 2, 3)
            .iter()
            .map(|s| s.text.to_string())
            .collect();
        assert_eq!(text, "cde");
    }
}
