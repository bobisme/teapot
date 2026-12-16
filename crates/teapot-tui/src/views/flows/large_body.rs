//! Large-body virtualization: a line index built once off the UI thread
//! (`Cmd::task`), rendering only the visible window.
//!
//! The message pane shows at most [`message::FETCH_BODY`] bytes of a body
//! (and says CUT). [`BodyPane`] shows a body whole, however long (the
//! capture cap is 20 MB), as text (`w`) or hex (`x`, [`super::hex`]), over
//! the message pane's content area, for the flow, tab and form it was opened
//! on. It never holds the body:
//!
//! - **Windows.** Bytes come through the registry, `flows show --part <side>
//!   --offset N --max-body M --base64`, on a [`Cmd::task`] worker, never on
//!   the UI thread and never from the store directly. At most
//!   [`MAX_WINDOWS`] windows of [`WINDOW`] bytes are kept (2 MiB); the ones
//!   farthest from the view are dropped first. The window under the view and
//!   its neighbours are fetched ahead, so scrolling finds them in memory.
//! - **Index.** When the view opens, a worker reads the body once, a
//!   [`SCAN_WINDOW`] at a time, and keeps one row start in every [`STRIDE`]
//!   (an [`Index`], 8 bytes per 64 rows). A row is a line, or a
//!   [`SEGMENT`]-byte piece of a longer one (cut on a UTF-8 boundary), so a
//!   20 MB body on one line scrolls like any other.
//! - **Drawing.** A frame walks from the index mark before the top row to
//!   the last row on screen (at the end of the body, from a page before the
//!   top, to fill the screen): at most (2 × [`STRIDE`] + 4 × rows on screen)
//!   × ([`SEGMENT`] + 4) bytes, whatever the body's size ([`DrawStats`]
//!   records it, the tests bound it). Rows are lossy UTF-8, escaped
//!   ([`body::escape_line`]) and wrapped at the pane width; no highlighting.
//!   Bytes not fetched yet draw as `…`.
//! - **Completeness.** The header line says the body's kind, size and
//!   decoding, and warns when the capture is not the whole body (plan 6.6).
//!
//! Keys (context `flows`): `w` whole body, `x` hex (each toggles; one turns
//! the view into the other), `J`/`K`, `Ctrl+d`/`Ctrl+u` and the wheel scroll
//! it, `<`/`>` jump to its start and end.
//!
//! Owner: bn-1ti.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use teapot_api::commands::flows::{
    BodyInfo, FlowDetail, RequestRepresentation, ResponseRepresentation,
};
use teapot_api::registry::CommandError;
use teapot_core::codec_text::b64;

use super::message::{self, Form, Tab};
use super::{body, hex};
use crate::app::actions::ActionId;
use crate::app::client::{Call, SharedClient};
use crate::app::{App, Msg};
use crate::render_backend::cols::display_cols;
use crate::render_backend::highlight::{Class, Piece, Pieces};
use crate::render_backend::text_area::graphemes;
use crate::render_backend::{Cmd, Line, Mouse, MouseKind, Rect, Role, Span, Style, Surface};
use crate::shell::toasts::Level;

/// The action a worker answers with; it takes the result in.
pub const REFRESH: ActionId = "body.refresh";

/// Hit target of the view's content (the wheel scrolls it).
pub const CONTENT: &str = "body.content";

/// Bytes of one cached window.
pub const WINDOW: u64 = 256 * 1024;

/// Bytes asked for per call while the index is built (`flows show`'s
/// largest `--max-body`).
pub const SCAN_WINDOW: u64 = 1024 * 1024;

/// Most windows kept in memory.
pub const MAX_WINDOWS: usize = 8;

/// Most bytes of one row before a long line is cut into the next row.
pub const SEGMENT: u64 = 512;

/// The index keeps the start of one row in this many.
pub const STRIDE: u64 = 64;

/// Most bytes the index reads: more than any capture holds.
pub const MAX_SCAN: u64 = 64 * 1024 * 1024;

/// Rows the wheel scrolls.
const WHEEL: i64 = 3;

/// A row is cut here even inside a (broken) UTF-8 sequence.
const FORCE: u64 = SEGMENT + 3;

/// Most bytes a row can span: [`FORCE`] and the newline that ends it.
const ROW_MAX: u64 = FORCE + 1;

/// Which side of the flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// The request.
    Request,
    /// The response.
    Response,
}

/// What relationship the open body's message has to physical HTTP bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Representation {
    /// A request form.
    Request(RequestRepresentation),
    /// A response form.
    Response(ResponseRepresentation),
}

impl Representation {
    fn of(detail: Option<&FlowDetail>, side: Side, form: Form) -> Self {
        match (side, form, detail) {
            (Side::Request, Form::Received, Some(detail)) if detail.origin == "proxy" => {
                Self::Request(RequestRepresentation::ClientReceived)
            }
            (Side::Request, Form::Received, Some(_)) => {
                Self::Request(RequestRepresentation::CommandInput)
            }
            (Side::Request, Form::Received, None) => Self::Request(RequestRepresentation::Unknown),
            (Side::Request, Form::Sent, detail) => Self::Request(
                detail
                    .and_then(|detail| detail.request_sent_representation)
                    .unwrap_or(RequestRepresentation::Unknown),
            ),
            (Side::Response, Form::Received, detail) => {
                Self::Response(detail.map_or(ResponseRepresentation::Unknown, |detail| {
                    detail.response_representation
                }))
            }
            (Side::Response, Form::Sent, Some(_)) => {
                Self::Response(ResponseRepresentation::ClientSent)
            }
            (Side::Response, Form::Sent, None) => Self::Response(ResponseRepresentation::Unknown),
        }
    }

    const fn label(self) -> (&'static str, Class) {
        match self {
            Self::Request(RequestRepresentation::PhysicalUpstream) => {
                ("physical upstream request form", Class::Muted)
            }
            Self::Request(RequestRepresentation::LogicalChecked) => (
                "logical checked request · physical upstream form unavailable",
                Class::Error,
            ),
            Self::Request(RequestRepresentation::CommandInput) => (
                "command input request · not physical upstream evidence",
                Class::Muted,
            ),
            Self::Request(RequestRepresentation::ClientReceived) => {
                ("client-received request form", Class::Muted)
            }
            Self::Request(RequestRepresentation::Unknown) => (
                "request representation unknown · not physical upstream evidence",
                Class::Error,
            ),
            Self::Response(ResponseRepresentation::PhysicalUpstream) => {
                ("physical upstream response form", Class::Muted)
            }
            Self::Response(ResponseRepresentation::ParsedRebuilt) => (
                "parsed/rebuilt response · physical origin form unavailable",
                Class::Error,
            ),
            Self::Response(ResponseRepresentation::ClientSent) => {
                ("client-sent response form", Class::Muted)
            }
            Self::Response(ResponseRepresentation::Unknown) => (
                "response representation unknown · not physical origin evidence",
                Class::Error,
            ),
        }
    }
}

impl Side {
    /// The side a message tab shows.
    #[must_use]
    pub const fn of(tab: Tab) -> Option<Self> {
        match tab {
            Tab::Request => Some(Self::Request),
            Tab::Response => Some(Self::Response),
            Tab::Timing | Tab::Notes | Tab::Messages => None,
        }
    }

    /// The word for commands (`--part response`).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// The body a view shows: a flow, a side, a form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    /// The flow.
    pub id: u64,
    /// Request or response.
    pub side: Side,
    /// As received or as sent.
    pub form: Form,
    /// How this message form relates to physical HTTP bytes.
    pub representation: Representation,
}

impl Target {
    /// Names one displayed body and carries its evidence classification into
    /// whole-body and hex modes.
    #[must_use]
    pub fn of(id: u64, side: Side, form: Form, detail: Option<&FlowDetail>) -> Self {
        Self {
            id,
            side,
            form,
            representation: Representation::of(detail, side, form),
        }
    }
}

/// How the body is drawn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Text rows.
    #[default]
    Text,
    /// Offset, hex, ASCII.
    Hex,
}

/// One window of a body, as `flows show` gave it.
#[derive(Debug, Clone)]
pub struct Window {
    /// The bytes, at most what was asked.
    pub bytes: Vec<u8>,
    /// What `flows show` said about the body.
    pub info: Option<BodyInfo>,
}

/// Reads `len` bytes of `target`'s body from `offset` through the registry
/// (`flows show --offset --max-body --base64`). Blocks: call it on a worker.
///
/// # Errors
///
/// The command's error, or a `bad-reply` system error for a reply that is not
/// a flow, is not base64, or holds more than was asked.
pub fn fetch_window(
    client: &SharedClient,
    target: Target,
    offset: u64,
    len: u64,
) -> Result<Window, CommandError> {
    let call = Call::new(
        "flows.show",
        serde_json::json!({
            "flow": target.id.to_string(),
            "part": target.side.word(),
            "max_body": len,
            "offset": offset,
            "base64": true,
        }),
    );
    let envelope = client.call(&call)?;
    let bad = |why: String| CommandError::system("bad-reply", why);
    let detail: FlowDetail = teapot_api::registry::from_wire(envelope.value)
        .map_err(|e| bad(format!("flows.show answered something else: {e}")))?;
    let (base64, text, info) = pick(&detail, target);
    let max = usize::try_from(len).unwrap_or(usize::MAX);
    let bytes = match (base64, text) {
        (Some(encoded), _) if !encoded.is_empty() => {
            b64::decode(encoded, max)
                .map_err(|e| bad(format!("the body is not base64: {e}")))?
                .0
        }
        // An engine that does not know `--base64` sends text.
        (None, Some(text)) => text.as_bytes().to_vec(),
        (Some(_) | None, None) | (Some(_), Some(_)) => Vec::new(),
    };
    if bytes.len() > max {
        return Err(bad(format!("asked for {len} bytes, got {}", bytes.len())));
    }
    Ok(Window {
        bytes,
        info: info.cloned(),
    })
}

/// The body fields of `target`'s side and form; the received form when the
/// sent one is the same (`flows show` leaves it out then).
fn pick(d: &FlowDetail, target: Target) -> (Option<&str>, Option<&str>, Option<&BodyInfo>) {
    match (target.side, target.form) {
        (Side::Request, Form::Sent) if d.request_sent_body_info.is_some() => (
            d.request_sent_body_base64.as_deref(),
            d.request_sent_body.as_deref(),
            d.request_sent_body_info.as_ref(),
        ),
        (Side::Request, _) => (
            d.request_body_base64.as_deref(),
            d.request_body.as_deref(),
            d.request_body_info.as_ref(),
        ),
        (Side::Response, Form::Sent) if d.response_sent_body_info.is_some() => (
            d.response_sent_body_base64.as_deref(),
            d.response_sent_body.as_deref(),
            d.response_sent_body_info.as_ref(),
        ),
        (Side::Response, _) => (
            d.response_body_base64.as_deref(),
            d.response_body.as_deref(),
            d.response_body_info.as_ref(),
        ),
    }
}

// --- Rows ------------------------------------------------------------------

/// Finds row starts byte by byte. A row ends after a `\n`, or at the first
/// byte at least [`SEGMENT`] bytes in that does not continue a UTF-8
/// sequence (at most 3 more) and is not the newline itself. The rule looks at one byte at a time, so the
/// index (streaming) and a frame (from a mark) find the same rows.
#[derive(Debug, Clone, Copy)]
struct Rows {
    start: u64,
}

impl Rows {
    /// Feeds the byte `b` at `pos`: a row that starts at `pos` (a long line
    /// cut), and one that starts after it (a newline).
    const fn feed(&mut self, pos: u64, b: u8) -> (Option<u64>, Option<u64>) {
        let mut before = None;
        let into = pos - self.start;
        // A newline stays on the row it ends.
        if into >= SEGMENT && b != b'\n' && (b & 0xC0 != 0x80 || into >= FORCE) {
            self.start = pos;
            before = Some(pos);
        }
        if b == b'\n' {
            self.start = pos + 1;
            return (before, Some(pos + 1));
        }
        (before, None)
    }
}

/// Row starts of a whole body, one in every [`STRIDE`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Index {
    /// The body's length (decoded, as shown).
    pub total: u64,
    /// Rows in it.
    pub rows: u64,
    /// The start of rows 0, [`STRIDE`], 2 × [`STRIDE`], ...
    marks: Vec<u64>,
}

/// Builds an [`Index`] from a body fed in order.
#[derive(Debug)]
struct Indexer {
    rows: Rows,
    index: Index,
    last: u64,
}

impl Indexer {
    fn new() -> Self {
        Self {
            rows: Rows { start: 0 },
            index: Index {
                total: 0,
                rows: 1,
                marks: vec![0],
            },
            last: 0,
        }
    }

    fn start(&mut self, at: u64) {
        if self.index.rows.is_multiple_of(STRIDE) {
            self.index.marks.push(at);
        }
        self.index.rows += 1;
        self.last = at;
    }

    fn feed(&mut self, offset: u64, bytes: &[u8]) {
        for (pos, &b) in (offset..).zip(bytes) {
            let (before, after) = self.rows.feed(pos, b);
            if let Some(at) = before {
                self.start(at);
            }
            if let Some(at) = after {
                self.start(at);
            }
        }
        self.index.total = offset + bytes.len() as u64;
    }

    /// The index; a row that would start at the very end (after a last
    /// newline, or in an empty body) is not a row.
    fn finish(mut self) -> Index {
        if self.last == self.index.total {
            self.index.rows -= 1;
            if self.index.rows.is_multiple_of(STRIDE) {
                self.index.marks.pop();
            }
        }
        self.index
    }
}

/// Indexes `bytes` as one body (tests and the scan use the same code).
#[must_use]
pub fn index_of(bytes: &[u8]) -> Index {
    let mut indexer = Indexer::new();
    indexer.feed(0, bytes);
    indexer.finish()
}

/// What the last frame of the view did, for tests: the bounded work of a
/// key press, whatever the body's size.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrawStats {
    /// Body bytes the frame walked.
    pub walked: u64,
    /// Content rows drawn.
    pub rows: usize,
    /// Whether some bytes were not fetched yet.
    pub missing: bool,
}

/// The cached windows of one body.
#[derive(Debug, Default)]
struct Windows {
    map: BTreeMap<u64, Arc<[u8]>>,
}

impl Windows {
    /// The bytes from `pos` to the end of its window, at most to `total`.
    fn from(&self, pos: u64, total: u64) -> Option<&[u8]> {
        let window = self.map.get(&(pos / WINDOW))?;
        let at = usize::try_from(pos % WINDOW).ok()?;
        let end = usize::try_from(total.saturating_sub(pos / WINDOW * WINDOW)).ok()?;
        window.get(at..window.len().min(end))
    }

    /// `range`, if every byte of it is here (`None` names nothing missing:
    /// the caller asks [`Self::from`] again).
    fn range(&self, range: Range<u64>, total: u64) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(usize::try_from(range.end - range.start).unwrap_or(0));
        let mut pos = range.start;
        while pos < range.end {
            let have = self.from(pos, total)?;
            let want = usize::try_from(range.end - pos).unwrap_or(usize::MAX);
            let take = &have[..have.len().min(want)];
            if take.is_empty() {
                return None;
            }
            out.extend_from_slice(take);
            pos += take.len() as u64;
        }
        Some(out)
    }

    /// Keeps the [`MAX_WINDOWS`] windows nearest `around`.
    fn trim(&mut self, around: u64) {
        while self.map.len() > MAX_WINDOWS {
            let far = self.map.keys().copied().max_by_key(|w| w.abs_diff(around));
            if let Some(far) = far {
                self.map.remove(&far);
            }
        }
    }

    fn bytes(&self) -> u64 {
        self.map.values().map(|w| w.len() as u64).sum()
    }
}

/// Where the index is.
#[derive(Debug)]
enum State {
    /// A worker is reading the body; the bytes read so far.
    Indexing(Arc<AtomicU64>),
    /// Built.
    Ready(Index),
    /// The body could not be read.
    Failed(String),
}

/// An open view.
#[derive(Debug)]
struct Open {
    target: Target,
    mode: Mode,
    /// Tells this view's worker results from an older view's.
    generation: u64,
    state: State,
    info: Option<BodyInfo>,
    windows: Windows,
    /// A window fetch is running.
    fetching: bool,
    /// The first row shown (text).
    top: u64,
    /// The byte offset of the first row shown (hex).
    hex_top: u64,
    /// Content rows on screen at the last draw.
    page: Cell<u64>,
    /// The top row asked for and the one the last draw showed (text).
    shown: Cell<Option<(u64, u64)>>,
    /// Hex bytes per row at the last draw.
    per_row: Cell<u64>,
    stats: Cell<DrawStats>,
}

/// What the index worker gives: the index, the body's info, the first
/// windows.
type Scanned = (Index, Option<BodyInfo>, Vec<(u64, Vec<u8>)>);

/// What a worker leaves for the UI thread.
#[derive(Debug)]
enum Arrived {
    /// The index, the body's info and the first windows.
    Index {
        generation: u64,
        result: Result<Scanned, String>,
    },
    /// Windows asked for (those it got before an error).
    Windows {
        generation: u64,
        windows: Vec<(u64, Vec<u8>)>,
        error: Option<String>,
    },
}

/// The whole-body and hex view. See the module docs.
#[derive(Debug, Default)]
pub struct BodyPane {
    open: Option<Open>,
    generation: u64,
    inbox: Arc<Mutex<Vec<Arrived>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `1,234,567`.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

impl BodyPane {
    /// The open view's body and mode, if one is open.
    #[must_use]
    pub fn open(&self) -> Option<(Target, Mode)> {
        self.open.as_ref().map(|o| (o.target, o.mode))
    }

    /// The index, once built.
    #[must_use]
    pub fn index(&self) -> Option<&Index> {
        match &self.open.as_ref()?.state {
            State::Ready(index) => Some(index),
            State::Indexing(_) | State::Failed(_) => None,
        }
    }

    /// The first row shown (text), or the offset of the first row (hex).
    #[must_use]
    pub fn position(&self) -> Option<u64> {
        self.open.as_ref().map(|o| match o.mode {
            Mode::Text => o.shown_top(),
            Mode::Hex => o.hex_top,
        })
    }

    /// Bytes of the body held in memory now.
    #[must_use]
    pub fn cached_bytes(&self) -> u64 {
        self.open.as_ref().map_or(0, |o| o.windows.bytes())
    }

    /// What the last frame did.
    #[must_use]
    pub fn last_draw(&self) -> DrawStats {
        self.open
            .as_ref()
            .map_or_else(DrawStats::default, |o| o.stats.get())
    }

    fn open_for(&self, target: Option<Target>) -> Option<&Open> {
        self.open.as_ref().filter(|o| Some(o.target) == target)
    }

    /// Draws the view over the message pane's content, when it is open for
    /// `target` (the pane's flow, tab and form). `area` is the pane.
    pub fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect, target: Option<Target>) {
        let Some(open) = self.open_for(target) else {
            return;
        };
        let content = Rect::new(
            area.x,
            area.y.saturating_add(2),
            area.width,
            area.height.saturating_sub(2),
        );
        if content.is_empty() {
            return;
        }
        surface.fill(content, Style::default());
        surface.record_hit(content, CONTENT, 0);
        let mut rows = content.height;
        for (y, line) in (content.y..).zip(open.header()) {
            if rows == 0 {
                break;
            }
            surface.line(Rect::new(content.x, y, content.width, 1), &line);
            rows -= 1;
        }
        let used = content.height - rows;
        let body = Rect::new(content.x, content.y + used, content.width, rows);
        open.page.set(u64::from(body.height));
        match &open.state {
            State::Ready(index) => match open.mode {
                Mode::Text => open.draw_text(surface, body, index),
                Mode::Hex => open.draw_hex(surface, body, index),
            },
            State::Indexing(read) => {
                let text = format!(
                    "reading the body… {} bytes",
                    grouped(read.load(Ordering::Relaxed))
                );
                surface.line(body.row(0), &muted(text));
            }
            State::Failed(why) => {
                let text =
                    body::escape_line(&[Piece::new(format!("Not loaded: {why}"), Class::Muted)]);
                surface.line(body.row(0), &to_line(&text));
            }
        }
    }
}

fn muted(text: String) -> Line<'static> {
    Line::from_spans([Span::role(text, Role::Muted)])
}

fn to_line(pieces: &[Piece]) -> Line<'_> {
    Line::from_spans(
        pieces
            .iter()
            .map(|p| Span::styled(p.text.as_str(), p.class.style())),
    )
}

/// Wraps `pieces` at `width` columns into rows.
fn wrap(pieces: Pieces, width: usize, out: &mut Vec<Pieces>) {
    let mut row: Pieces = Vec::new();
    let mut used = 0;
    for piece in pieces {
        let mut run = String::new();
        for g in graphemes(&piece.text) {
            let w = display_cols(g);
            if used + w > width && used > 0 {
                if !run.is_empty() {
                    row.push(Piece::new(std::mem::take(&mut run), piece.class));
                }
                out.push(std::mem::take(&mut row));
                used = 0;
            }
            run.push_str(g);
            used += w;
        }
        if !run.is_empty() {
            row.push(Piece::new(run, piece.class));
        }
    }
    out.push(row);
}

impl Open {
    /// The header: what the body is, and how whole.
    fn header(&self) -> Vec<Line<'static>> {
        let mut text = match self.mode {
            Mode::Text => "whole body".to_owned(),
            Mode::Hex => "hex".to_owned(),
        };
        if let State::Ready(index) = &self.state {
            let _ = write!(text, " · {} bytes", grouped(index.total));
            if self.mode == Mode::Text {
                let _ = write!(text, " · {} rows", grouped(index.rows));
            }
        }
        if let Some(info) = &self.info {
            let kind: String = info.kind.chars().take(20).collect();
            let _ = write!(text, " · {kind}");
            if let Some(codings) = info.decoding.strip_prefix("decoded:") {
                let _ = write!(text, " · decoded from {codings}");
            }
        }
        text.push_str(match self.mode {
            Mode::Text => "  (x: hex, w: close)",
            Mode::Hex => "  (w: text, x: close)",
        });
        let text = body::escape_line(&[Piece::new(text, Class::Muted)]);
        let mut lines = vec![Line::from_spans(
            text.into_iter()
                .map(|p| Span::styled(p.text, p.class.style())),
        )];
        let (representation, class) = self.target.representation.label();
        let representation = body::escape_line(&[Piece::new(representation, class)]);
        lines.push(Line::from_spans(
            representation
                .into_iter()
                .map(|p| Span::styled(p.text, p.class.style())),
        ));
        if let Some(warning) = self.info.as_ref().and_then(warning) {
            // The reasons quote header values: escaped as body text is.
            let pieces = body::escape_line(&[Piece::new(warning, Class::StatusClient)]);
            lines.push(Line::from_spans(
                pieces
                    .into_iter()
                    .map(|p| Span::styled(p.text, p.class.style())),
            ));
        }
        lines
    }

    /// The rows of `ranges`, wrapped at `width`, one list per row of the
    /// body; `true` when some bytes are not here yet.
    fn wrapped(
        &self,
        ranges: &[Option<Range<u64>>],
        index: &Index,
        width: usize,
        walked: &mut u64,
    ) -> (Vec<Vec<Pieces>>, bool) {
        let mut out = Vec::with_capacity(ranges.len());
        for range in ranges {
            let Some(bytes) = range
                .clone()
                .and_then(|r| self.windows.range(r, index.total))
            else {
                return (out, true);
            };
            *walked += bytes.len() as u64;
            let text = String::from_utf8_lossy(&bytes);
            let text = text.strip_suffix('\n').unwrap_or(&text);
            let line = body::escape_line(&[Piece::new(text, Class::Plain)]);
            let mut rows = Vec::new();
            wrap(line, width.max(1), &mut rows);
            out.push(rows);
        }
        (out, false)
    }

    /// The first row a draw showed: the row asked for, or an earlier one
    /// when the end of the body left the screen part empty.
    const fn shown_top(&self) -> u64 {
        match self.shown.get() {
            Some((asked, shown)) if asked == self.top => shown,
            _ => self.top,
        }
    }

    fn draw_text(&self, surface: &mut Surface<'_, '_>, area: Rect, index: &Index) {
        let height = usize::from(area.height);
        let width = usize::from(area.width);
        let mut top = self.top;
        let (ranges, mut walked) = walk(&self.windows, index, top, height);
        let (mut rows, mut missing) = self.wrapped(&ranges, index, width, &mut walked);
        let used: usize = rows.iter().map(Vec::len).sum();
        let at_end = ranges
            .last()
            .is_none_or(|r| r.as_ref().is_some_and(|r| r.end >= index.total));
        if !missing && at_end && used < height && top > 0 {
            // The end of the body: show the rows before it too, so the
            // screen is full (each row takes a line at least).
            let from = top.saturating_sub(height as u64);
            let count = usize::try_from(top - from).unwrap_or(0);
            let (before, w) = walk(&self.windows, index, from, count);
            walked += w;
            let (earlier, gap) = self.wrapped(&before, index, width, &mut walked);
            if !gap && earlier.len() == count {
                let mut used = used;
                let mut take = 0;
                for row in earlier.iter().rev() {
                    if used + row.len() > height {
                        break;
                    }
                    used += row.len();
                    take += 1;
                }
                top -= take as u64;
                let mut all = earlier[count - take..].to_vec();
                all.append(&mut rows);
                rows = all;
            }
            missing |= gap;
        }
        self.shown.set(Some((self.top, top)));
        let mut lines: Vec<Pieces> = rows.into_iter().flatten().collect();
        if index.total == 0 {
            lines.push(vec![Piece::new("(empty body)", Class::Muted)]);
        }
        let mut stats = DrawStats {
            walked,
            rows: 0,
            missing: false,
        };
        for (y, row) in (area.y..).zip(lines.iter().take(height)) {
            surface.line(Rect::new(area.x, y, area.width, 1), &to_line(row));
            stats.rows += 1;
        }
        if missing && stats.rows < height {
            let y = area.y + u16::try_from(stats.rows).unwrap_or(0);
            surface.line(Rect::new(area.x, y, area.width, 1), &muted("…".to_owned()));
            stats.missing = true;
        }
        self.stats.set(stats);
    }

    fn draw_hex(&self, surface: &mut Surface<'_, '_>, area: Rect, index: &Index) {
        let per_row = hex::bytes_per_row(area.width);
        self.per_row.set(per_row);
        // A view opened or resized since the last key may hold more rows
        // than before: the last page is still full.
        let last = index
            .total
            .div_ceil(per_row)
            .saturating_sub(u64::from(area.height))
            * per_row;
        let top = (self.hex_top / per_row * per_row).min(last);
        let mut stats = DrawStats::default();
        for y in 0..area.height {
            let offset = top + u64::from(y) * per_row;
            if offset >= index.total {
                break;
            }
            let end = (offset + per_row).min(index.total);
            let Some(bytes) = self.windows.range(offset..end, index.total) else {
                surface.line(area.row(y), &muted("…".to_owned()));
                stats.missing = true;
                break;
            };
            stats.walked += bytes.len() as u64;
            stats.rows += 1;
            let row = body::escape_line(&hex::row(offset, &bytes, per_row));
            surface.line(area.row(y), &to_line(&row));
        }
        if index.total == 0 {
            surface.line(area.row(0), &muted("(empty body)".to_owned()));
        }
        self.stats.set(stats);
    }

    /// The bytes the view needs now: from the mark before the top row to
    /// past the last row on screen, and a window either side.
    fn wanted(&self, index: &Index) -> Vec<u64> {
        let page = self.page.get().max(1);
        let (from, to) = match self.mode {
            Mode::Text => {
                // A draw at the end walks up to a page before the top.
                let base = self.top.saturating_sub(page) / STRIDE;
                let mark = index.marks.get(usize::try_from(base).unwrap_or(0));
                let from = mark.copied().unwrap_or(0);
                (from, from.saturating_add((STRIDE + 2 * page) * ROW_MAX))
            }
            Mode::Hex => {
                let from = self.hex_top;
                (from, from.saturating_add(page * 16))
            }
        };
        let to = to.min(index.total);
        if to == 0 {
            return Vec::new();
        }
        let first = (from / WINDOW).saturating_sub(1);
        let last = ((to - 1) / WINDOW + 1).min((index.total - 1) / WINDOW);
        (first..=last)
            .filter(|w| !self.windows.map.contains_key(w))
            .collect()
    }

    /// The window the view is at, for trimming.
    fn here(&self, index: &Index) -> u64 {
        match self.mode {
            Mode::Text => {
                index
                    .marks
                    .get(usize::try_from(self.top / STRIDE).unwrap_or(0))
                    .copied()
                    .unwrap_or(0)
                    / WINDOW
            }
            Mode::Hex => self.hex_top / WINDOW,
        }
    }

    /// The last top row (text) or offset (hex) a key can ask for; the draw
    /// shows earlier rows when the end leaves the screen part empty.
    const fn max_position(&self, index: &Index) -> u64 {
        match self.mode {
            Mode::Text => index.rows.saturating_sub(1),
            // The draw keeps the last page full with the width it has.
            Mode::Hex => index.total.saturating_sub(1),
        }
    }
}

/// The warning for a body whose capture is not whole.
fn warning(info: &BodyInfo) -> Option<String> {
    let capture = match info.capture.as_str() {
        "truncated" => Some(format!(
            "TRUNCATED at capture: {} of {} bytes were kept",
            grouped(info.captured),
            info.observed.map_or_else(|| "more".to_owned(), grouped)
        )),
        "interrupted" => Some("INTERRUPTED: the body ended early".to_owned()),
        // bn-2xer: read while it streams.
        "partial" => Some(format!(
            "LIVE: still arriving, {} bytes so far",
            grouped(info.captured)
        )),
        _ => None,
    };
    let decode = info
        .decoding
        .strip_prefix("decode-stopped:")
        .map(|why| format!("decoding stopped ({why}); shown as far as it decoded"))
        .or_else(|| {
            info.decoding
                .strip_prefix("unsupported:")
                .map(|why| format!("not decoded ({why}); shown as stored"))
        });
    let text = match (capture, decode) {
        (Some(a), Some(b)) => format!("{a}; {b}"),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => return None,
    };
    Some(text.chars().take(200).collect())
}

/// The byte ranges of `count` rows from row `top`, walking from the index
/// mark before it, and the bytes walked. A range is `None` from the first
/// row whose bytes are not all here.
fn walk(
    windows: &Windows,
    index: &Index,
    top: u64,
    count: usize,
) -> (Vec<Option<Range<u64>>>, u64) {
    let mut out = Vec::new();
    let Some(&mark) = index
        .marks
        .get(usize::try_from(top / STRIDE).unwrap_or(usize::MAX))
    else {
        return (out, 0);
    };
    let mut row = top / STRIDE * STRIDE;
    let mut rows = Rows { start: mark };
    let mut start = mark;
    let mut pos = mark;
    let mut walked = 0;
    let close = |s: u64, e: u64, row: &mut u64, out: &mut Vec<Option<Range<u64>>>| {
        if *row >= top {
            out.push(Some(s..e));
        }
        *row += 1;
    };
    'bytes: while pos < index.total && out.len() < count {
        let Some(slice) = windows.from(pos, index.total) else {
            out.push(None);
            return (out, walked);
        };
        for &b in slice {
            let (before, after) = rows.feed(pos, b);
            if let Some(at) = before {
                close(start, at, &mut row, &mut out);
                start = at;
            }
            if let Some(at) = after {
                close(start, at, &mut row, &mut out);
                start = at;
            }
            pos += 1;
            walked += 1;
            if out.len() >= count {
                break 'bytes;
            }
        }
    }
    if pos >= index.total && start < index.total && out.len() < count {
        close(start, index.total, &mut row, &mut out);
    }
    (out, walked)
}

// --- Actions ---------------------------------------------------------------

/// The body the message pane shows now (its flow, tab and form).
fn current(app: &App) -> Option<Target> {
    let side = Side::of(app.message().tab())?;
    let id = app.selected_flow()?;
    let shown = app
        .message()
        .shown()
        .and_then(|(shown, prepared)| (shown == id).then_some(prepared));
    let form = match shown {
        Some(prepared) if prepared.has_sent(app.message().tab()) => app.message().form(),
        Some(_) | None => Form::Received,
    };
    Some(Target::of(
        id,
        side,
        form,
        shown.map(|prepared| &prepared.detail),
    ))
}

/// `w`: the whole body as text; `x`: the hex view. Opens the view for the
/// pane's body, switches mode, or closes it.
fn toggle(app: &mut App, mode: Mode) -> Cmd<Msg> {
    let Some(target) = current(app) else {
        app.toast(
            Level::Info,
            "The whole body and hex views work on the Request and Response tabs of a flow",
        );
        return Cmd::None;
    };
    let pane = &mut app.flows.body;
    if let Some(open) = pane.open.as_mut().filter(|o| o.target == target) {
        if open.mode == mode {
            pane.open = None;
            return Cmd::None;
        }
        open.mode = mode;
        return ensure(app);
    }
    let Some(client) = app.client.clone() else {
        app.toast(
            Level::Error,
            "No engine is connected: the body cannot be read",
        );
        return Cmd::None;
    };
    let pane = &mut app.flows.body;
    pane.generation = pane.generation.wrapping_add(1);
    let generation = pane.generation;
    let read = Arc::new(AtomicU64::new(0));
    pane.open = Some(Open {
        target,
        mode,
        generation,
        state: State::Indexing(Arc::clone(&read)),
        info: None,
        windows: Windows::default(),
        fetching: false,
        top: 0,
        hex_top: 0,
        page: Cell::new(1),
        shown: Cell::new(None),
        per_row: Cell::new(16),
        stats: Cell::new(DrawStats::default()),
    });
    let inbox = Arc::clone(&pane.inbox);
    Cmd::task(move || {
        let result = scan(&client, target, &read);
        lock(&inbox).push(Arrived::Index { generation, result });
        Msg::Action(REFRESH)
    })
}

/// Reads the whole body once, a [`SCAN_WINDOW`] at a time, into an index;
/// keeps the first two windows.
fn scan(client: &SharedClient, target: Target, read: &AtomicU64) -> Result<Scanned, String> {
    let mut indexer = Indexer::new();
    let mut info = None;
    let mut first = Vec::new();
    let mut offset = 0;
    loop {
        let window = fetch_window(client, target, offset, SCAN_WINDOW)
            .map_err(|e| e.message().to_owned())?;
        if info.is_none() {
            info = window.info;
        }
        indexer.feed(offset, &window.bytes);
        let len = window.bytes.len() as u64;
        if offset == 0 {
            for (n, chunk) in (0..2).zip(window.bytes.chunks(usize::try_from(WINDOW).unwrap_or(1)))
            {
                first.push((n, chunk.to_vec()));
            }
        }
        offset += len;
        read.store(offset, Ordering::Relaxed);
        if len < SCAN_WINDOW || offset >= MAX_SCAN {
            break;
        }
    }
    Ok((indexer.finish(), info, first))
}

/// Starts fetching the windows the view needs, unless a fetch runs.
fn ensure(app: &mut App) -> Cmd<Msg> {
    let Some(open) = app.flows.body.open.as_mut() else {
        return Cmd::None;
    };
    let State::Ready(index) = &open.state else {
        return Cmd::None;
    };
    if open.fetching {
        return Cmd::None;
    }
    let wanted = open.wanted(index);
    if wanted.is_empty() {
        return Cmd::None;
    }
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    open.fetching = true;
    let (target, generation) = (open.target, open.generation);
    let inbox = Arc::clone(&app.flows.body.inbox);
    Cmd::task(move || {
        let mut windows = Vec::new();
        let mut error = None;
        for w in wanted {
            match fetch_window(&client, target, w * WINDOW, WINDOW) {
                Ok(got) => windows.push((w, got.bytes)),
                Err(e) => {
                    error = Some(e.message().to_owned());
                    break;
                }
            }
        }
        lock(&inbox).push(Arrived::Windows {
            generation,
            windows,
            error,
        });
        Msg::Action(REFRESH)
    })
}

/// [`REFRESH`]: takes in what workers left, then fetches what the view
/// still needs.
pub fn refresh(app: &mut App) -> Cmd<Msg> {
    let arrived = std::mem::take(&mut *lock(&app.flows.body.inbox));
    let mut failed = None;
    if let Some(open) = app.flows.body.open.as_mut() {
        for item in arrived {
            match item {
                Arrived::Index { generation, result } if generation == open.generation => {
                    match result {
                        Ok((index, info, first)) => {
                            open.info = info;
                            for (w, bytes) in first {
                                open.windows.map.insert(w, bytes.into());
                            }
                            open.state = State::Ready(index);
                        }
                        Err(why) => {
                            tracing::warn!("body of flow {}: {why}", open.target.id);
                            open.state = State::Failed(why);
                        }
                    }
                }
                Arrived::Windows {
                    generation,
                    windows,
                    error,
                } if generation == open.generation => {
                    open.fetching = false;
                    for (w, bytes) in windows {
                        open.windows.map.insert(w, bytes.into());
                    }
                    if let Some(why) = error {
                        failed = Some(why);
                    }
                }
                Arrived::Index { .. } | Arrived::Windows { .. } => {}
            }
        }
        if let State::Ready(index) = &open.state {
            let here = open.here(index);
            open.windows.trim(here);
        }
    }
    if let Some(why) = failed {
        // Not retried in a loop: the next scroll asks again.
        tracing::warn!("body window: {why}");
        app.toast(
            Level::Error,
            &format!("Part of the body could not be read: {why}"),
        );
        return Cmd::None;
    }
    ensure(app)
}

/// Scrolls the open view by `rows` (text rows, or hex rows). `None` when
/// the view is not showing, so the message pane scrolls instead.
pub(crate) fn scroll(app: &mut App, rows: i64) -> Option<Cmd<Msg>> {
    let target = current(app);
    let open = app
        .flows
        .body
        .open
        .as_mut()
        .filter(|o| Some(o.target) == target)?;
    let State::Ready(index) = &open.state else {
        return Some(Cmd::None);
    };
    let max = open.max_position(index);
    match open.mode {
        Mode::Text => {
            open.top = open
                .shown_top()
                .min(max)
                .saturating_add_signed(rows)
                .min(max);
        }
        Mode::Hex => {
            let per = open.per_row.get().max(1);
            let step = rows.saturating_mul(i64::try_from(per).unwrap_or(16));
            let last = index.total.div_ceil(per).saturating_sub(open.page.get()) * per;
            open.hex_top = (open.hex_top / per * per)
                .min(last)
                .saturating_add_signed(step)
                .min(max);
        }
    }
    Some(ensure(app))
}

/// Half the page of the open view, for `Ctrl+d` / `Ctrl+u`.
pub(crate) fn half_page(app: &App) -> i64 {
    let page = app.flows.body.open.as_ref().map_or(1, |o| o.page.get());
    i64::try_from((page / 2).max(1)).unwrap_or(1)
}

/// The wheel over the view. `None` when the event is not the view's.
pub(crate) fn on_mouse(app: &mut App, mouse: &Mouse) -> Option<Cmd<Msg>> {
    let hit = mouse.hit?;
    if hit.target != CONTENT {
        return None;
    }
    match mouse.kind {
        MouseKind::ScrollDown => scroll(app, WHEEL),
        MouseKind::ScrollUp => scroll(app, -WHEEL),
        _ => Some(Cmd::None),
    }
}

/// `w`: the whole body as text (again: close).
pub fn whole(app: &mut App) -> Cmd<Msg> {
    toggle(app, Mode::Text)
}

/// `x`: the body in hex (again: close).
pub fn hex_view(app: &mut App) -> Cmd<Msg> {
    toggle(app, Mode::Hex)
}

/// `<`: the start of the body.
pub fn start(app: &mut App) -> Cmd<Msg> {
    scroll(app, i64::MIN / 2).unwrap_or(Cmd::None)
}

/// `>`: the end of the body.
pub fn end(app: &mut App) -> Cmd<Msg> {
    scroll(app, i64::MAX / 2).unwrap_or(Cmd::None)
}

impl App {
    /// The whole-body and hex view (bn-1ti).
    #[must_use]
    pub const fn body_view(&self) -> &BodyPane {
        &self.flows.body
    }

    /// The body the message pane shows now, as the body view names it.
    #[must_use]
    pub fn body_target(&self) -> Option<Target> {
        current(self)
    }
}

/// The threshold above which the message pane cuts a body: `w` shows it
/// whole.
pub const THRESHOLD: u64 = message::FETCH_BODY;

#[cfg(test)]
mod tests {
    use super::*;

    fn at(n: u64) -> usize {
        usize::try_from(n).expect("fits")
    }

    fn rows_of(bytes: &[u8]) -> Vec<Vec<u8>> {
        let index = index_of(bytes);
        let mut windows = Windows::default();
        for (n, chunk) in (0..).zip(bytes.chunks(usize::try_from(WINDOW).unwrap_or(1))) {
            windows.map.insert(n, chunk.into());
        }
        let count = usize::try_from(index.rows).unwrap_or(0);
        let (ranges, _) = walk(&windows, &index, 0, count);
        ranges
            .into_iter()
            .map(|r| {
                let r = r.expect("here");
                bytes[at(r.start)..at(r.end)].to_vec()
            })
            .collect()
    }

    #[test]
    fn rows_are_lines_and_long_lines_are_cut_on_a_character() {
        assert_eq!(rows_of(b"a\nbb\n"), [b"a\n".to_vec(), b"bb\n".to_vec()]);
        assert_eq!(rows_of(b"a\nbb"), [b"a\n".to_vec(), b"bb".to_vec()]);
        assert_eq!(rows_of(b"").len(), 0);
        assert_eq!(index_of(b"").rows, 0);
        assert_eq!(index_of(b"\n").rows, 1);
        // 511 ASCII bytes, then a 3-byte character across the cut.
        let mut long = vec![b'x'; 511];
        long.extend_from_slice("界".as_bytes());
        long.extend_from_slice(&[b'y'; 600]);
        let rows = rows_of(&long);
        assert_eq!(rows.concat(), long, "rows make up the body");
        assert_eq!(rows[0].len(), 514, "the character stays whole");
        assert!(std::str::from_utf8(&rows[0]).is_ok());
        assert!(rows.iter().all(|r| r.len() as u64 <= ROW_MAX));
    }

    #[test]
    fn a_row_walked_from_any_mark_is_the_row_the_index_counted() {
        let mut body = Vec::new();
        for i in 0..5000_u64 {
            body.extend(std::iter::repeat_n(
                b'a' + (i % 26) as u8,
                (i * 37 % 900) as usize,
            ));
            body.push(b'\n');
        }
        let index = index_of(&body);
        let all = rows_of(&body);
        assert_eq!(all.len() as u64, index.rows);
        let mut windows = Windows::default();
        for (n, chunk) in (0..).zip(body.chunks(usize::try_from(WINDOW).unwrap_or(1))) {
            windows.map.insert(n, chunk.into());
        }
        for top in [0, 1, 63, 64, 65, 1000, index.rows - 1] {
            let (ranges, walked) = walk(&windows, &index, top, 3);
            let first = ranges[0].clone().expect("here");
            let i = usize::try_from(top).unwrap_or(0);
            assert_eq!(
                &body[usize::try_from(first.start).unwrap_or(0)
                    ..usize::try_from(first.end).unwrap_or(0)],
                all[i].as_slice()
            );
            assert!(walked <= (STRIDE + 3) * ROW_MAX, "{walked}");
        }
    }

    #[test]
    fn the_cache_keeps_the_windows_near_the_view() {
        let mut windows = Windows::default();
        for w in 0..20 {
            windows.map.insert(w, vec![0_u8; 4].into());
        }
        windows.trim(10);
        assert_eq!(windows.map.len(), MAX_WINDOWS);
        assert!(windows.map.contains_key(&10) && windows.map.contains_key(&7));
        assert!(!windows.map.contains_key(&0) && !windows.map.contains_key(&19));
    }

    #[test]
    fn grouping() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(1234), "1,234");
        assert_eq!(grouped(20_971_520), "20,971,520");
    }
}
