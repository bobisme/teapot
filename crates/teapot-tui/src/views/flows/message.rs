//! The message view: tabs Request, Response, Timing, Notes; completeness and
//! provenance shown; both forms of an edited flow.
//!
//! [`MessagePane`] is the right half of the Flows view. It shows the flow the
//! table has selected ([`App::selected_flow`]):
//!
//! - **Fetching.** The pane never reads the store on the UI thread. When the
//!   selection changes (a key, a click, a Dirty that moved the follow), it
//!   sends `flows.show <id> --max-body` [`FETCH_BODY`] through the command
//!   client on a [`Cmd::task`] worker, which also lays the flow out
//!   ([`prepare`]: tokenizing, pretty-printing, JSON parsing). The worker
//!   leaves the result in an inbox and answers with the [`REFRESH`] action,
//!   which takes it in. At most one fetch runs; a selection that moved
//!   meanwhile is fetched when it ends, so holding `j` fetches the flow it
//!   stops on, not each one it passes. A flow whose row changes state (a
//!   response arrived) is fetched again.
//! - **Tabs.** Request and Response show the head in received order and
//!   casing ([`tokenize::http_head`]) and the body by sniffed type
//!   ([`body::render`]); Timing the start, duration, state, origin and
//!   provenance; Notes the tags and the note. `Tab`/`BackTab` (Shift+Tab) or a click on a tab
//!   switches.
//! - **Both forms.** When the captured sent form (or what went back to the client) differs
//!   from what was received, a line under the tabs says which form is shown
//!   and `u` switches between them. An edited relayed flow (provenance
//!   `originated`, origin `proxy`) says so on that line.
//! - **Hostile bytes.** Everything drawn passes through
//!   [`body::escape_line`]; layout is bounded by the fetch size and
//!   [`body::MAX_LINES`].
//! - **Keys** (context `flows`): `Tab`/`BackTab` tabs, `J`/`K` scroll a
//!   line, `Ctrl+d`/`Ctrl+u` half a page, `u` the other form, `z` folds the
//!   first foldable JSON line on screen, `Z` folds or unfolds all. The wheel
//!   over the pane scrolls it.
//!
//! **For other views (bn-3lf diff, bn-1ti hex and large bodies, bn-14o
//! editor).** [`fetch`] runs `flows.show` and [`prepare`] lays a
//! [`FlowDetail`] out as [`Prepared`] (off the UI thread); [`Message`] holds
//! one side in one form and [`Message::lines`] gives its escaped lines to
//! draw; [`App::message`] gives the pane, and [`MessagePane::shown`] the
//! flow it has loaded (its [`FlowDetail`] included).
//!
//! Owner: bn-2un.

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use teapot_api::commands::flows::{
    BodyInfo, FlowDetail, HeaderJwt, RefusedJwt, RequestRepresentation, ResponseRepresentation,
};
use teapot_api::registry::CommandError;
use teapot_core::flow::FlowProtocol;

use super::body::{self, Body, Content, FoldPoint};
use super::tokenize;
use crate::app::actions::ActionId;
use crate::app::client::{Call, SharedClient};
use crate::app::{App, Msg};
use crate::bridge::store::Row;
use crate::render_backend::cols::{display_cols, pad};
use crate::render_backend::grid::escape;
use crate::render_backend::highlight::{self, Class, Piece, Pieces};
use crate::render_backend::text_area::graphemes;
use crate::render_backend::{
    Cmd, Line, Mouse, MouseButton, MouseKind, Rect, RenderCell, Role, Span, Surface,
};

/// The action a fetch worker answers with; it takes the result in.
pub const REFRESH: ActionId = "message.refresh";

/// Hit target of a tab; the index is the tab's place in [`Tab::ALL`].
pub const TAB: &str = "message.tab";

/// Hit target of the pane's content (the wheel scrolls it).
pub const CONTENT: &str = "message.content";

/// Body bytes the pane asks for, per body. Longer bodies are cut, and say so
/// (bn-1ti shows large bodies whole).
pub const FETCH_BODY: u64 = 256 * 1024;

/// Rows the wheel scrolls.
const WHEEL: usize = 3;

/// A tab of the pane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Tab {
    /// The request head and body.
    #[default]
    Request,
    /// The response head and body.
    Response,
    /// Start, duration, state, origin, provenance.
    Timing,
    /// Tags, note and WebSocket message count.
    Notes,
    /// Captured and paused WebSocket messages.
    Messages,
}

impl Tab {
    /// Every tab, in order.
    pub const ALL: [Self; 5] = [
        Self::Request,
        Self::Response,
        Self::Timing,
        Self::Notes,
        Self::Messages,
    ];

    /// The tab's title.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Request => "Request",
            Self::Response => "Response",
            Self::Timing => "Timing",
            Self::Notes => "Notes",
            Self::Messages => "Messages",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Request => 0,
            Self::Response => 1,
            Self::Timing => 2,
            Self::Notes => 3,
            Self::Messages => 4,
        }
    }

    const fn by(self, step: isize, websocket: bool) -> Self {
        let n = if websocket { 5 } else { 4 };
        let i = (self.index().cast_signed() + step).rem_euclid(n);
        Self::ALL[i.cast_unsigned()]
    }
}

/// Which form of a message is shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Form {
    /// As teapot received it: from the client (request) or the captured
    /// upstream form (response, which can be parsed/rebuilt).
    #[default]
    Received,
    /// As teapot wrote it: upstream (request) or to the client (response).
    Sent,
}

/// One side of a flow in one form, laid out (not yet escaped).
#[derive(Debug, Clone)]
pub struct Message {
    /// The head, one line per entry.
    pub head: Vec<Pieces>,
    /// The body.
    pub body: Body,
    /// Notes about this form (`same as received`).
    pub notes: Vec<Pieces>,
    /// JWTs found in the head's headers and cookies, decoded and marked
    /// unverified (bn-drg4). Shown under the head.
    pub tokens: Vec<Pieces>,
}

impl Message {
    fn new(head: Option<&str>, text: Option<&str>, info: Option<&BodyInfo>) -> Self {
        Self {
            head: head.map_or_else(
                || vec![vec![Piece::new("(no head)", Class::Muted)]],
                tokenize::http_head,
            ),
            body: body::render(text, info),
            notes: Vec::new(),
            tokens: Vec::new(),
        }
    }

    /// The message's lines, escaped: notes, head, a blank line, the body's
    /// notes and content. Each line comes with the JSON fold it opens.
    #[must_use]
    pub fn lines(&self) -> Vec<(Pieces, Option<FoldPoint>)> {
        let mut out: Vec<(Pieces, Option<FoldPoint>)> = Vec::new();
        let plain = |l: &Pieces| (body::escape_line(l), None);
        out.extend(self.notes.iter().map(plain));
        out.extend(self.head.iter().map(plain));
        out.extend(self.tokens.iter().map(plain));
        out.push((Vec::new(), None));
        out.extend(self.body.notes.iter().map(plain));
        match &self.body.content {
            Content::None => {}
            Content::Lines(lines) => out.extend(lines.iter().map(plain)),
            Content::Json(doc) => out.extend(
                doc.lines()
                    .into_iter()
                    .map(|l| (body::escape_line(&l.pieces), l.fold)),
            ),
        }
        out
    }
}

/// A flow laid out for the pane: its detail and every side in every form
/// it has.
#[derive(Debug, Clone)]
pub struct Prepared {
    /// What `flows show` said.
    pub detail: FlowDetail,
    /// The request as the client sent it.
    pub request: Message,
    /// The captured sent request, when it differs. Its representation is in
    /// [`Self::detail`].
    pub request_sent: Option<Message>,
    /// The captured upstream response; its representation is in
    /// [`Self::detail`].
    pub response: Message,
    /// The response as written to the client, when it differs.
    pub response_sent: Option<Message>,
}

impl Prepared {
    /// The message of `tab` in `form`; the received form when `form` is
    /// [`Form::Sent`] and there is no other.
    #[must_use]
    pub fn message(&self, tab: Tab, form: Form) -> Option<&Message> {
        match (tab, form) {
            (Tab::Request, Form::Sent) => self.request_sent.as_ref().or(Some(&self.request)),
            (Tab::Request, Form::Received) => Some(&self.request),
            (Tab::Response, Form::Sent) => self.response_sent.as_ref().or(Some(&self.response)),
            (Tab::Response, Form::Received) => Some(&self.response),
            _ => None,
        }
    }

    const fn message_mut(&mut self, tab: Tab, form: Form) -> Option<&mut Message> {
        match (tab, form) {
            (Tab::Request, Form::Sent) if self.request_sent.is_some() => self.request_sent.as_mut(),
            (Tab::Request, _) => Some(&mut self.request),
            (Tab::Response, Form::Sent) if self.response_sent.is_some() => {
                self.response_sent.as_mut()
            }
            (Tab::Response, _) => Some(&mut self.response),
            _ => None,
        }
    }

    /// Whether `tab` has a second form.
    #[must_use]
    pub const fn has_sent(&self, tab: Tab) -> bool {
        match tab {
            Tab::Request => self.request_sent.is_some(),
            Tab::Response => self.response_sent.is_some(),
            Tab::Timing | Tab::Notes | Tab::Messages => false,
        }
    }

    /// An edited relayed flow: teapot changed what a client was sending.
    #[must_use]
    pub fn edited(&self) -> bool {
        self.detail.origin == "proxy" && self.detail.provenance.as_deref() == Some("originated")
    }
}

/// Lays `detail` out: tokenizes the heads, renders the bodies. For a worker
/// thread; the work is linear in the reply, which `flows show` bounds.
#[must_use]
pub fn prepare(detail: FlowDetail) -> Prepared {
    let d = &detail;
    let mut request = Message::new(
        d.request_head.as_deref(),
        d.request_body.as_deref(),
        d.request_body_info.as_ref(),
    );
    request.tokens = jwt_lines(&d.jwts, &d.refused_jwts, "request");
    let request_sent = sent(
        &request,
        d.request_sent_head.as_deref(),
        d.request_sent_body.as_deref(),
        d.request_sent_body_info.as_ref(),
    );
    let mut response = Message::new(
        d.response_head.as_deref(),
        d.response_body.as_deref(),
        d.response_body_info.as_ref(),
    );
    if d.response_head.is_some() || d.response_body_info.is_some() {
        match d.response_representation {
            ResponseRepresentation::PhysicalUpstream => {}
            ResponseRepresentation::ParsedRebuilt => response.notes.push(vec![Piece::new(
                "parsed/rebuilt response · physical origin form unavailable",
                Class::Error,
            )]),
            ResponseRepresentation::ClientSent => response
                .notes
                .push(vec![Piece::new("client-sent response form", Class::Muted)]),
            ResponseRepresentation::Unknown => response.notes.push(vec![Piece::new(
                "response representation unknown · not physical origin evidence",
                Class::Error,
            )]),
        }
    }
    response.tokens = jwt_lines(&d.jwts, &d.refused_jwts, "response");
    let response_sent = sent(
        &response,
        d.response_sent_head.as_deref(),
        d.response_sent_body.as_deref(),
        d.response_sent_body_info.as_ref(),
    );
    Prepared {
        detail,
        request,
        request_sent,
        response,
        response_sent,
    }
}

/// bn-drg4: the lines that show the JWTs `flows show` decoded from one
/// side's headers. Each says it is not verified, shows the header and the
/// claims and when the token expires; the signature is never shown.
/// bn-1yzh: then one line for each token the token reader refused, with
/// its reason; nothing of such a token is shown.
fn jwt_lines(jwts: &[HeaderJwt], refused: &[RefusedJwt], side: &str) -> Vec<Pieces> {
    let mut out = Vec::new();
    for jwt in jwts.iter().filter(|j| j.at.starts_with(side)) {
        out.push(vec![
            Piece::new("jwt · ", Class::Key),
            Piece::new(jwt.at.clone(), Class::Plain),
            Piece::new(
                " · decoded, NOT verified: any party can write these claims",
                Class::Error,
            ),
        ]);
        let field = |name: &str, value: String, class: Class| {
            vec![
                Piece::new(format!("  {}", pad(name, 10)), Class::Muted),
                Piece::new(value, class),
            ]
        };
        out.push(field("header", jwt.header.to_string(), Class::Plain));
        out.push(field("claims", jwt.claims.to_string(), Class::Plain));
        if let Some(at) = &jwt.summary.expires_at {
            let (state, class) = match jwt.expired_when_sent {
                Some(true) => (" · expired when sent", Class::Error),
                _ => ("", Class::Plain),
            };
            out.push(field("expires", format!("{at}{state}"), class));
        }
        out.push(field(
            "signature",
            format!("{} bytes, not checked", jwt.summary.signature_bytes),
            Class::Muted,
        ));
    }
    for jwt in refused.iter().filter(|j| j.at.starts_with(side)) {
        out.push(vec![
            Piece::new("jwt · ", Class::Key),
            Piece::new(jwt.at.clone(), Class::Plain),
            Piece::new(
                format!(" · not decoded: {} ({})", jwt.message, jwt.reason),
                Class::Error,
            ),
        ]);
    }
    out
}

/// The sent form: what differs from `received`, the rest taken from it with
/// a note.
fn sent(
    received: &Message,
    head: Option<&str>,
    text: Option<&str>,
    info: Option<&BodyInfo>,
) -> Option<Message> {
    if head.is_none() && info.is_none() {
        return None;
    }
    let mut notes = Vec::new();
    let head = head.map_or_else(
        || {
            notes.push(vec![Piece::new("head: as received", Class::Muted)]);
            received.head.clone()
        },
        tokenize::http_head,
    );
    let body = if info.is_some() {
        body::render(text, info)
    } else {
        let mut body = received.body.clone();
        body.notes
            .insert(0, vec![Piece::new("body: as received", Class::Muted)]);
        body
    };
    Some(Message {
        head,
        body,
        notes,
        tokens: Vec::new(),
    })
}

/// Runs `flows show` for `id` (bodies up to [`FETCH_BODY`]) and reads the
/// reply. Blocks: call it on a worker.
///
/// # Errors
///
/// The command's error, or a `bad-reply` system error when the reply is not
/// a flow.
pub fn fetch(client: &SharedClient, id: u64) -> Result<FlowDetail, CommandError> {
    let call = Call::new(
        "flows.show",
        serde_json::json!({ "flow": id.to_string(), "max_body": FETCH_BODY }),
    );
    let envelope = client.call(&call)?;
    teapot_api::registry::from_wire(envelope.value).map_err(|e| {
        CommandError::system(
            "bad-reply",
            format!("flows.show answered something else: {e}"),
        )
    })
}

/// What a fetch worker leaves for the UI thread.
#[derive(Debug)]
struct Fetched {
    id: u64,
    result: Result<Box<Prepared>, String>,
}

/// The fetch in flight and what was last asked.
#[derive(Debug, Default)]
struct Fetch {
    /// The flow being fetched.
    running: Option<u64>,
    /// The flow and row state of the last fetch started, so a row that
    /// changes state is fetched again, once.
    asked: Option<(u64, String)>,
    /// Why the last fetch of this flow failed.
    failure: Option<(u64, String)>,
}

/// Rows laid out for one width, kept between frames.
#[derive(Debug, Default)]
struct Layout {
    key: Option<(u64, Tab, Form, u16)>,
    rows: Vec<(Line<'static>, Option<FoldPoint>)>,
    /// The first fold point on screen at the last draw (`z` folds it).
    top_fold: Option<FoldPoint>,
}

/// The message pane. See the module docs.
#[derive(Debug, Default)]
pub struct MessagePane {
    tab: Tab,
    form: Form,
    scroll: usize,
    shown: Option<(u64, Box<Prepared>)>,
    fetch: Fetch,
    inbox: Arc<Mutex<Option<Fetched>>>,
    /// Changes whenever what is shown changes (a load, a fold), so the
    /// layout is rebuilt.
    generation: u64,
    layout: RenderCell<Layout>,
    /// The last scroll position the content allowed, recorded by `draw`.
    max_scroll: Cell<usize>,
    /// Content rows on screen at the last draw.
    page: Cell<usize>,
}

impl MessagePane {
    /// The tab shown.
    #[must_use]
    pub const fn tab(&self) -> Tab {
        self.tab
    }

    /// The form shown.
    #[must_use]
    pub const fn form(&self) -> Form {
        self.form
    }

    /// The first content row shown.
    #[must_use]
    pub const fn scroll(&self) -> usize {
        self.scroll
    }

    /// The flow loaded, if any: its id and its layout. It may be an older
    /// selection while the new one is fetched.
    #[must_use]
    pub fn shown(&self) -> Option<(u64, &Prepared)> {
        self.shown.as_ref().map(|(id, p)| (*id, p.as_ref()))
    }

    /// Whether a fetch is running.
    #[must_use]
    pub const fn is_fetching(&self) -> bool {
        self.fetch.running.is_some()
    }

    const fn changed(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    /// Draws the pane in `area` for the selected flow `selected` (its row).
    pub fn draw(
        &self,
        surface: &mut Surface<'_, '_>,
        area: Rect,
        selected: Option<&Row>,
        websocket: &super::websocket::History,
    ) {
        if area.is_empty() {
            return;
        }
        let is_websocket = selected.is_some_and(|row| row.websocket);
        self.draw_tabs(surface, area.row(0), is_websocket);
        let Some(row) = selected else {
            surface.line(
                area.row(1),
                &Line::from_spans([Span::role("No flow selected", Role::Muted)]),
            );
            return;
        };
        let shown = self
            .shown
            .as_ref()
            .filter(|(id, _)| *id == row.id)
            .map(|(_, p)| p.as_ref());
        surface.line(area.row(1), &summary(row, shown));
        let content = Rect::new(
            area.x,
            area.y.saturating_add(2),
            area.width,
            area.height.saturating_sub(2),
        );
        if self.tab == Tab::Messages {
            websocket.draw(surface, content, row.id);
            return;
        }
        let Some(prepared) = shown else {
            let text = match &self.fetch.failure {
                Some((id, why)) if *id == row.id => format!("Not loaded: {why}"),
                _ => "Loading…".to_owned(),
            };
            let line = body::escape_line(&[Piece::new(text, Class::Muted)]);
            surface.line(content.row(0), &to_line(line));
            return;
        };
        let mut top = content;
        // bn-17hn: a flow that looks like a login says how to capture it.
        let login = self.login_line(prepared);
        // bn-1k0b: the command wraps at its spaces, whole, instead of being cut.
        let login = login.into_iter().flat_map(|line| {
            let width = usize::from(content.width).max(1);
            let command: String = line
                .spans
                .iter()
                .skip(1)
                .map(|s| s.text.to_string())
                .collect();
            let prefix = LOGIN_LEAD;
            let rows = wrap_command(&command, width, display_cols(prefix));
            rows.into_iter()
                .enumerate()
                .map(|(n, row)| {
                    let lead = if n == 0 { prefix } else { "  " };
                    Line::from_spans(vec![
                        Span::role(lead, Role::Accent),
                        Span::role(row, Role::Muted),
                    ])
                })
                .collect::<Vec<_>>()
        });
        for line in self.form_line(prepared).into_iter().chain(login) {
            if top.height == 0 {
                break;
            }
            surface.line(top.row(0), &line);
            top = Rect::new(
                top.x,
                top.y.saturating_add(1),
                top.width,
                top.height.saturating_sub(1),
            );
        }
        surface.record_hit(top, CONTENT, 0);
        self.draw_content(surface, top, prepared);
    }

    fn draw_tabs(&self, surface: &mut Surface<'_, '_>, area: Rect, websocket: bool) {
        let titles = Tab::ALL.map(Tab::title);
        let count = Tab::ALL.len() - usize::from(!websocket);
        let full_width = titles[..count]
            .iter()
            .map(|title| title.len())
            .sum::<usize>()
            + count
            - 1;
        let width = usize::from(area.width);
        let padded = width >= full_width + count * 2;
        let titles = if width >= full_width {
            titles
        } else {
            ["Req", "Resp", "Time", "Notes", "Messages"]
        };
        let mut x = area.x;
        for (i, (tab, title)) in Tab::ALL.into_iter().zip(titles).take(count).enumerate() {
            let role = if tab == self.tab {
                Role::Selected
            } else {
                Role::Muted
            };
            let line = if padded {
                Line::styled(format!(" {title} "), role.style())
            } else {
                Line::styled(title, role.style())
            };
            let used = u16::try_from(line.width())
                .unwrap_or(u16::MAX)
                .min(area.right().saturating_sub(x));
            let hit = Rect::new(x, area.y, used, area.height);
            surface.line(hit, &line);
            surface.record_hit(hit, TAB, i);
            x = x.saturating_add(used).saturating_add(1);
            if x >= area.right() {
                break;
            }
        }
    }

    /// The line that says which form is shown, for a tab that has two, and
    /// that teapot edited the flow.
    fn form_line(&self, prepared: &Prepared) -> Option<Line<'static>> {
        let (received, sent) = match self.tab {
            Tab::Request => (
                "as the client sent it",
                match prepared.detail.request_sent_representation {
                    Some(RequestRepresentation::PhysicalUpstream) => "physical upstream",
                    Some(RequestRepresentation::LogicalChecked) => {
                        "logical checked · physical form unavailable"
                    }
                    _ => "captured sent form · physical form unknown",
                },
            ),
            Tab::Response => (
                match prepared.detail.response_representation {
                    ResponseRepresentation::PhysicalUpstream => "physical upstream",
                    ResponseRepresentation::ParsedRebuilt => {
                        "parsed/rebuilt · physical origin unavailable"
                    }
                    ResponseRepresentation::ClientSent => "client-sent form",
                    ResponseRepresentation::Unknown => "captured upstream · physical form unknown",
                },
                "as sent to the client",
            ),
            Tab::Timing | Tab::Notes | Tab::Messages => return None,
        };
        if !prepared.has_sent(self.tab) {
            return None;
        }
        let (now, other) = match self.form {
            Form::Received => (received, sent),
            Form::Sent => (sent, received),
        };
        let mut spans = Vec::new();
        if prepared.edited() {
            spans.push(Span::role("edited · ", Role::Warning));
        }
        spans.push(Span::role(format!("[{now}]"), Role::Accent));
        spans.push(Span::role(format!("  u: {other}"), Role::Muted));
        Some(Line::from_spans(spans))
    }

    /// bn-17hn: on the request tab, the line that says the flow looks like a
    /// login, and the command that shows what capturing it would store.
    fn login_line(&self, prepared: &Prepared) -> Option<Line<'static>> {
        if self.tab != Tab::Request {
            return None;
        }
        let command = prepared.detail.login.as_ref()?;
        Some(Line::from_spans(vec![
            Span::role(LOGIN_LEAD, Role::Accent),
            // The command carries names from traffic: escaped before it is
            // measured and wrapped.
            Span::role(escape(command, 1024).0, Role::Muted),
        ]))
    }

    fn draw_content(&self, surface: &mut Surface<'_, '_>, area: Rect, prepared: &Prepared) {
        let height = usize::from(area.height);
        self.page.set(height);
        let key = (self.generation, self.tab, self.form, area.width);
        self.layout.with(|layout| {
            if layout.key != Some(key) {
                let lines = prepared
                    .message(self.tab, self.form)
                    .map_or_else(|| facts(&prepared.detail, self.tab), Message::lines);
                let width = usize::from(area.width);
                layout.rows = if self.tab == Tab::Notes {
                    lines
                        .into_iter()
                        .flat_map(|(pieces, _)| highlight::wrap_words(pieces, width))
                        .map(|line| (line, None))
                        .collect()
                } else {
                    wrap(lines, width)
                        .into_iter()
                        .map(|(pieces, fold)| (to_line(pieces), fold))
                        .collect()
                };
                layout.key = Some(key);
            }
            let max = layout.rows.len().saturating_sub(height);
            self.max_scroll.set(max);
            let from = self.scroll.min(max);
            let visible = layout.rows.iter().skip(from).take(height);
            layout.top_fold = None;
            for (i, (line, fold)) in visible.enumerate() {
                let Ok(y) = u16::try_from(i) else { break };
                surface.line(area.row(y), line);
                if layout.top_fold.is_none() {
                    layout.top_fold = *fold;
                }
            }
        });
    }

    fn scroll_by(&mut self, rows: isize) {
        let max = self.max_scroll.get();
        let now = self.scroll.min(max);
        self.scroll = now.saturating_add_signed(rows).min(max);
    }
}

/// `#12 h2 GET https://example.com/x → 200 OK · 83 ms`, from the loaded detail
/// or, while it loads, the table's row.
fn summary(row: &Row, shown: Option<&Prepared>) -> Line<'static> {
    let (method, url, status, reason, time) = shown.map_or_else(
        || {
            let url = format!(
                "{}://{}{}",
                row.scheme.as_deref().unwrap_or("?"),
                row.host.as_deref().unwrap_or("?"),
                row.path.as_deref().unwrap_or(""),
            );
            (
                row.method.clone().unwrap_or_default(),
                url,
                row.status,
                None,
                row.time_ms,
            )
        },
        |p| {
            let d = &p.detail;
            (
                d.method.clone().unwrap_or_default(),
                d.url.clone().unwrap_or_default(),
                d.status,
                d.reason.clone(),
                d.time_ms,
            )
        },
    );
    let protocol = shown
        .and_then(|p| {
            FlowProtocol::of(p.detail.websocket_messages.is_some(), p.detail.http_version)
        })
        .or(row.proto);
    let mut pieces = vec![Piece::new(format!("#{} ", row.id), Class::Muted)];
    if let Some(protocol) = protocol {
        pieces.push(Piece::new(format!("{protocol} "), Class::Muted));
    }
    pieces.extend([
        Piece::new(format!("{method} "), Class::Method),
        Piece::new(url, Class::Target),
    ]);
    if let Some(status) = status {
        pieces.push(Piece::new(" → ", Class::Muted));
        let class = match status {
            100..=399 => Class::StatusOk,
            400..=499 => Class::StatusClient,
            _ => Class::StatusServer,
        };
        pieces.push(Piece::new(status.to_string(), class));
        if let Some(reason) = reason {
            pieces.push(Piece::new(format!(" {reason}"), Class::Plain));
        }
    }
    if let Some(ms) = time {
        pieces.push(Piece::new(format!(" · {ms} ms"), Class::Muted));
    }
    Line::from_spans(
        body::escape_line(&pieces)
            .into_iter()
            .map(|p| Span::styled(p.text, p.class.style())),
    )
}

/// The Timing and Notes tabs.
fn facts(d: &FlowDetail, tab: Tab) -> Vec<(Pieces, Option<FoldPoint>)> {
    let field = |name: &str, value: String| {
        (
            body::escape_line(&[
                Piece::new(pad(name, 11), Class::Key),
                Piece::new(value, Class::Plain),
            ]),
            None,
        )
    };
    let mut out = Vec::new();
    match tab {
        Tab::Timing => {
            out.push(field("started", d.started_at.clone()));
            out.push(field(
                "duration",
                d.time_ms
                    .map_or_else(|| "not finished".to_owned(), |ms| format!("{ms} ms")),
            ));
            out.push(field("state", d.state.clone()));
            out.push(field("origin", d.origin.clone()));
            if let Some(version) = d.http_version {
                out.push(field("version", version.to_string()));
            }
            if let Some(stream) = d.h2_stream {
                out.push(field("h2 stream", stream.to_string()));
            }
            if let Some(p) = &d.provenance {
                out.push(field("provenance", p.clone()));
            }
            if let Some(code) = &d.refused {
                out.push(field("refused", code.clone()));
            }
            if let Some(error) = &d.error {
                out.push(field("error", error.clone()));
            }
        }
        Tab::Notes => {
            let tags = if d.tags.is_empty() {
                "none".to_owned()
            } else {
                d.tags.join(", ")
            };
            out.push(field("tags", tags));
            // bn-1ti: the flow's note, one row per line of it.
            if let Some(note) = &d.note {
                for (i, line) in note.lines().take(200).enumerate() {
                    out.push(field(if i == 0 { "note" } else { "" }, line.to_owned()));
                }
            }
            if let Some(n) = d.websocket_messages {
                out.push(field("websocket", format!("{n} messages")));
            }
        }
        Tab::Request | Tab::Response | Tab::Messages => {}
    }
    out
}

fn to_line(pieces: Pieces) -> Line<'static> {
    Line::from_spans(
        pieces
            .into_iter()
            .map(|p| Span::styled(p.text, p.class.style())),
    )
}

/// Wraps each line at `width` columns (a wide character that does not fit
/// starts the next row). The fold point stays on a line's first row.
/// What the login line starts with.
const LOGIN_LEAD: &str = "login seen · ";

/// `command` broken at its spaces into rows of `width` columns, the first
/// row after `lead` columns and the others after two (bn-1k0b: a command
/// shown whole, not cut).
fn wrap_command(command: &str, width: usize, lead: usize) -> Vec<String> {
    let mut rows: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in command.split(' ') {
        let start = if rows.is_empty() { lead } else { 2 };
        if !current.is_empty() && start + display_cols(&current) + 1 + display_cols(word) > width {
            rows.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    rows.push(current);
    rows
}

fn wrap(lines: Vec<(Pieces, Option<FoldPoint>)>, width: usize) -> Vec<(Pieces, Option<FoldPoint>)> {
    if width == 0 {
        return lines;
    }
    let mut rows = Vec::with_capacity(lines.len());
    for (pieces, fold) in lines {
        let mut row: Pieces = Vec::new();
        let mut used = 0;
        let mut fold = fold;
        for piece in pieces {
            let mut run = String::new();
            // By grapheme cluster: a cut never splits an emoji or a letter
            // from its marks, and a cluster counts what it takes (bn-y6tby).
            for g in graphemes(&piece.text) {
                let w = display_cols(g);
                if used + w > width && used > 0 {
                    if !run.is_empty() {
                        row.push(Piece::new(std::mem::take(&mut run), piece.class));
                    }
                    rows.push((std::mem::take(&mut row), fold.take()));
                    used = 0;
                }
                run.push_str(g);
                used += w;
            }
            if !run.is_empty() {
                row.push(Piece::new(run, piece.class));
            }
        }
        rows.push((row, fold));
    }
    rows
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Follows the table's selection: starts a fetch of the selected flow when it
/// is not loaded (or its row changed state), unless one is running. Called
/// after everything that can move the selection.
pub(crate) fn follow(app: &mut App) -> Cmd<Msg> {
    let Some(row) = app.selected_row() else {
        let pane = &mut app.flows.message;
        if pane.tab == Tab::Messages {
            pane.set_tab(Tab::Request);
        }
        if pane.shown.take().is_some() {
            pane.changed();
        }
        return Cmd::None;
    };
    let pane = &mut app.flows.message;
    let id = row.id;
    if !row.websocket && pane.tab == Tab::Messages {
        pane.set_tab(Tab::Request);
    }
    if pane.shown.as_ref().is_some_and(|(shown, _)| *shown != id) {
        pane.scroll = 0;
    }
    let asked = Some((id, row.state.clone()));
    let loaded = pane
        .shown
        .as_ref()
        .is_some_and(|(shown, p)| *shown == id && p.detail.state == row.state);
    if loaded || pane.fetch.running.is_some() || pane.fetch.asked == asked {
        return Cmd::None;
    }
    let Some(client) = app.client.clone() else {
        pane.fetch.failure = Some((id, "no engine is connected".to_owned()));
        pane.fetch.asked = asked;
        return Cmd::None;
    };
    pane.fetch.running = Some(id);
    pane.fetch.asked = asked;
    let inbox = Arc::clone(&pane.inbox);
    Cmd::task(move || {
        let result = fetch(&client, id)
            .map_err(|e| e.message().to_owned())
            .and_then(|detail| {
                // Layout code is ours and ftui's; a bug there must cost this
                // flow's view, not the TUI.
                catch_unwind(AssertUnwindSafe(|| Box::new(prepare(detail))))
                    .map_err(|_| "the flow could not be laid out".to_owned())
            });
        *lock(&inbox) = Some(Fetched { id, result });
        Msg::Action(REFRESH)
    })
}

/// [`REFRESH`]: takes in what the worker left, then follows the selection
/// again (it may have moved while the fetch ran).
pub fn refresh(app: &mut App) -> Cmd<Msg> {
    let fetched = lock(&app.flows.message.inbox).take();
    let selected = app.selected_flow();
    let pane = &mut app.flows.message;
    if let Some(Fetched { id, result }) = fetched {
        pane.fetch.running = None;
        match result {
            Ok(prepared) if Some(id) == selected => {
                if pane.shown.as_ref().is_none_or(|(old, _)| *old != id) {
                    pane.scroll = 0;
                }
                pane.shown = Some((id, prepared));
                pane.fetch.failure = None;
                pane.changed();
            }
            Ok(_) => {}
            Err(why) => {
                tracing::warn!("flows.show {id}: {why}");
                pane.fetch.failure = Some((id, why));
            }
        }
    }
    follow(app)
}

/// The mouse over the pane: a click on a tab, the wheel over the content.
/// True if the event was the pane's.
pub(crate) fn on_mouse(app: &mut App, mouse: &Mouse) -> bool {
    let Some(hit) = mouse.hit else { return false };
    let pane = &mut app.flows.message;
    match (hit.target, mouse.kind) {
        (TAB, MouseKind::Down(MouseButton::Left)) => {
            if let Some(tab) = Tab::ALL.get(hit.index) {
                pane.set_tab(*tab);
            }
        }
        (CONTENT, MouseKind::ScrollDown) => pane.scroll_by(WHEEL.cast_signed()),
        (CONTENT, MouseKind::ScrollUp) => pane.scroll_by(-WHEEL.cast_signed()),
        _ => return false,
    }
    true
}

impl MessagePane {
    fn set_tab(&mut self, tab: Tab) {
        if tab != self.tab {
            self.tab = tab;
            self.scroll = 0;
        }
    }

    fn half_page(&self) -> isize {
        (self.page.get() / 2).max(1).cast_signed()
    }
}

// The actions of `app/actions.rs` (context `flows`).

/// `Tab`: the next tab.
pub fn next_tab(app: &mut App) -> Cmd<Msg> {
    change_tab(app, 1)
}

/// `BackTab` (Shift+Tab): the previous tab.
pub fn prev_tab(app: &mut App) -> Cmd<Msg> {
    change_tab(app, -1)
}

fn change_tab(app: &mut App, step: isize) -> Cmd<Msg> {
    let websocket = app.selected_row().is_some_and(|row| row.websocket);
    let pane = &mut app.flows.message;
    pane.set_tab(pane.tab.by(step, websocket));
    super::websocket::follow(app)
}

/// `J`: scroll the message a line down.
pub fn scroll_down(app: &mut App) -> Cmd<Msg> {
    if super::websocket::active(app) {
        return super::websocket::move_by(app, 1);
    }
    // bn-1ti: the whole body or hex view scrolls instead, when it shows.
    if let Some(cmd) = super::large_body::scroll(app, 1) {
        return cmd;
    }
    app.flows.message.scroll_by(1);
    Cmd::None
}

/// `K`: scroll the message a line up.
pub fn scroll_up(app: &mut App) -> Cmd<Msg> {
    if super::websocket::active(app) {
        return super::websocket::move_by(app, -1);
    }
    if let Some(cmd) = super::large_body::scroll(app, -1) {
        return cmd;
    }
    app.flows.message.scroll_by(-1);
    Cmd::None
}

/// `Ctrl+d`: scroll the message half a page down.
pub fn half_page_down(app: &mut App) -> Cmd<Msg> {
    if super::websocket::active(app) {
        return super::websocket::half_page(app, 1);
    }
    if let Some(cmd) = super::large_body::scroll(app, super::large_body::half_page(app)) {
        return cmd;
    }
    let pane = &mut app.flows.message;
    pane.scroll_by(pane.half_page());
    Cmd::None
}

/// `Ctrl+u`: scroll the message half a page up.
pub fn half_page_up(app: &mut App) -> Cmd<Msg> {
    if super::websocket::active(app) {
        return super::websocket::half_page(app, -1);
    }
    if let Some(cmd) = super::large_body::scroll(app, -super::large_body::half_page(app)) {
        return cmd;
    }
    let pane = &mut app.flows.message;
    pane.scroll_by(-pane.half_page());
    Cmd::None
}

/// `u`: the other form of the message (as received or as sent), when the
/// tab has two.
pub fn toggle_form(app: &mut App) -> Cmd<Msg> {
    let pane = &mut app.flows.message;
    let has = pane
        .shown
        .as_ref()
        .is_some_and(|(_, p)| p.has_sent(pane.tab));
    if has {
        pane.form = match pane.form {
            Form::Received => Form::Sent,
            Form::Sent => Form::Received,
        };
        pane.scroll = 0;
    } else {
        tracing::info!("this message has one form: nothing was changed on the way");
    }
    Cmd::None
}

/// `z`: fold or unfold the first foldable JSON line on screen.
pub fn fold(app: &mut App) -> Cmd<Msg> {
    let pane = &mut app.flows.message;
    let Some(point) = pane.layout.get_mut().top_fold else {
        return Cmd::None;
    };
    let (tab, form) = (pane.tab, pane.form);
    if let Some((_, prepared)) = pane.shown.as_mut()
        && let Some(message) = prepared.message_mut(tab, form)
        && let Content::Json(doc) = &mut message.body.content
    {
        doc.toggle(point);
        pane.changed();
    }
    Cmd::None
}

/// `Z`: fold every JSON object and array below the top, or unfold all.
pub fn fold_all(app: &mut App) -> Cmd<Msg> {
    let pane = &mut app.flows.message;
    let (tab, form) = (pane.tab, pane.form);
    if let Some((_, prepared)) = pane.shown.as_mut()
        && let Some(message) = prepared.message_mut(tab, form)
        && let Content::Json(doc) = &mut message.body.content
    {
        doc.toggle_all();
        pane.scroll = 0;
        pane.changed();
    }
    Cmd::None
}

impl App {
    /// The message pane of the Flows view.
    #[must_use]
    pub const fn message(&self) -> &MessagePane {
        &self.flows.message
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabs_cycle_both_ways() {
        assert_eq!(Tab::Request.by(1, false), Tab::Response);
        assert_eq!(Tab::Notes.by(1, false), Tab::Request);
        assert_eq!(Tab::Request.by(-1, false), Tab::Notes);
    }

    #[test]
    fn wrapping_keeps_text_and_width() {
        let line = vec![
            Piece::new("abcdef", Class::Key),
            Piece::new("界界g", Class::Plain),
        ];
        let rows = wrap(vec![(line, None)], 4);
        let texts: Vec<String> = rows
            .iter()
            .map(|(r, _)| r.iter().map(|p| p.text.as_str()).collect())
            .collect();
        assert_eq!(texts, ["abcd", "ef界", "界g"]);
        assert_eq!(wrap(vec![(Vec::new(), None)], 4).len(), 1);
    }

    #[test]
    fn a_long_capture_command_wraps_at_its_spaces_and_is_not_cut() {
        let command = "teapot sessions capture flow-4 --from 4 --dry-run";
        let rows = wrap_command(command, 40, display_cols(LOGIN_LEAD));
        assert!(rows.len() > 1, "{rows:?}");
        assert_eq!(rows.join(" "), command);
        assert!(display_cols(&rows[0]) + display_cols(LOGIN_LEAD) <= 40);
        assert!(rows[1..].iter().all(|r| display_cols(r) + 2 <= 40));
        assert_eq!(wrap_command(command, 120, 13), [command]);
    }

    // bn-17hn: a login flow says how to capture it, on the request tab.
    #[test]
    fn a_login_flow_shows_its_capture_command_on_the_request_tab() {
        let mut detail: FlowDetail = teapot_api::registry::from_wire(serde_json::json!({
            "id": 7, "state": "complete", "origin": "proxy",
            "started_at": "2026-11-21T10:00:00Z", "tags": [],
        }))
        .expect("a detail");
        let mut pane = MessagePane::default();
        let plain = prepare(detail.clone());
        assert!(pane.login_line(&plain).is_none());
        detail.login = Some(teapot_api::registry::CommandLine::fixed(
            "teapot sessions capture flow-7 --from 7 --dry-run",
        ));
        let login = prepare(detail);
        let line = pane.login_line(&login).expect("a login line");
        let text: String = line.spans.iter().map(|s| s.text.as_ref()).collect();
        assert_eq!(
            text,
            "login seen · teapot sessions capture flow-7 --from 7 --dry-run"
        );
        pane.tab = Tab::Response;
        assert!(pane.login_line(&login).is_none());
    }
}
