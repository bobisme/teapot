//! Copy URL, header value, body, or the flow as curl (bn-148's complete export:
//! the toast says it holds credentials).
//!
//! Keys (context `flows`): `y u` the URL, `y h` a header value (a picker
//! lists the headers of the tab's message), `y b` the body, `y c` the flow as
//! a `curl` command (`flows export --as curl`, fetched on a worker). Each
//! goes to the clipboard through the render backend's OSC 52 adapter
//! ([`Clipboard`]), the one path where captured bytes are written to the
//! terminal on purpose (base64, capped at [`MAX_COPY`]). On a terminal that
//! does not take OSC 52, or for text over the cap, nothing is written and a
//! toast says so, with the command that gets the value instead.
//!
//! Owner: bn-1ti.

use std::sync::{Arc, Mutex, PoisonError};

use teapot_api::commands::flows::FlowDetail;

use super::body;
use super::large_body::Side;
use super::message::Form;
use crate::app::actions::ActionId;
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::clipboard::{Clipboard, CopyError, MAX_COPY};
use crate::render_backend::highlight::{Class, Piece};
use crate::render_backend::modal::fill_overlay;
use crate::render_backend::{
    Cmd, Event, Handled, KeyCode, Line, Modal, MouseButton, MouseKind, Rect, Role, Span, Style,
    Surface,
};
use crate::shell::toasts::Level;

/// The action the curl worker and the header picker answer with.
pub const DONE: ActionId = "copy.done";

/// Name of the header picker overlay.
pub const PICKER: &str = "copy.header";

/// Hit target of a picker row; the index is the header.
const PICK_ROW: &str = "copy.header.row";

/// What waits to be copied: from a worker or the picker.
#[derive(Debug)]
enum Pending {
    /// Text to copy, what it is, and the command that gets it otherwise.
    Text {
        what: String,
        text: String,
        fallback: String,
        credentials: bool,
    },
    /// The export failed.
    Failed(String),
}

/// The copy state of the Flows view: the clipboard and what a worker left.
#[derive(Debug, Default)]
pub struct Copier {
    clipboard: Clipboard,
    inbox: Arc<Mutex<Option<Pending>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl App {
    /// Copies through `clipboard` from now on (tests give a recording one).
    pub fn set_clipboard(&mut self, clipboard: Clipboard) {
        self.flows.copy.clipboard = clipboard;
    }
}

/// The selected flow's id and its loaded detail, when the pane has it.
fn selected(app: &App) -> Option<(u64, Option<&FlowDetail>)> {
    let id = app.selected_flow()?;
    let detail = app
        .message()
        .shown()
        .filter(|(shown, _)| *shown == id)
        .map(|(_, p)| &p.detail);
    Some((id, detail))
}

/// Copies `text` and says how it went.
fn put(app: &mut App, what: &str, text: &str, fallback: &str, credentials: bool) {
    match app.flows.copy.clipboard.copy(text) {
        Ok(n) => {
            let note = if credentials {
                ": a complete export, it holds the flow's credentials (cookies, tokens)"
            } else {
                ""
            };
            app.toast(
                Level::Success,
                &format!("Copied {what} ({n} bytes){note}"),
            );
        }
        Err(CopyError::Unsupported) => app.toast(
            Level::Error,
            &format!(
                "Not copied: this terminal does not take OSC 52 clipboard writes. Get {what} with: {fallback}"
            ),
        ),
        Err(CopyError::TooLarge { len, max }) => app.toast(
            Level::Error,
            &format!("Not copied: {what} is {len} bytes, over the {max}-byte copy limit. Get it with: {fallback}"),
        ),
        Err(CopyError::Write(why)) => {
            tracing::warn!("copy: {why}");
            app.toast(Level::Error, &format!("Not copied: {why}"));
        }
    }
}

/// Says that nothing is selected or loaded.
fn nothing(app: &mut App, what: &str) -> Cmd<Msg> {
    app.toast(Level::Info, &format!("Nothing to copy: no flow {what}"));
    Cmd::None
}

/// The side the message pane shows; the response on Timing and Notes.
fn side(app: &App) -> Side {
    Side::of(app.message().tab()).unwrap_or(Side::Response)
}

/// `y u`: the selected flow's URL.
pub fn url(app: &mut App) -> Cmd<Msg> {
    let Some((id, detail)) = selected(app) else {
        return nothing(app, "is selected");
    };
    let url = detail.and_then(|d| d.url.clone()).or_else(|| {
        let row = app.selected_row()?;
        Some(format!(
            "{}://{}{}",
            row.scheme.as_deref().unwrap_or("http"),
            row.host.as_deref()?,
            row.path.as_deref().unwrap_or("/"),
        ))
    });
    let Some(url) = url else {
        return nothing(app, "URL is known");
    };
    put(
        app,
        "the URL",
        &url,
        &format!("teapot flows show {id} --json"),
        false,
    );
    Cmd::None
}

/// `y b`: the body of the tab's message (the response on Timing and
/// Notes), when the pane holds it whole.
pub fn body(app: &mut App) -> Cmd<Msg> {
    let Some((id, Some(detail))) = selected(app) else {
        return nothing(app, "is loaded");
    };
    let side = side(app);
    let sent = app.message().form() == Form::Sent;
    let (text, info, part) = match (side, sent) {
        (Side::Request, true) if detail.request_sent_body_info.is_some() => (
            detail.request_sent_body.clone(),
            detail.request_sent_body_info.clone(),
            "request",
        ),
        (Side::Request, _) => (
            detail.request_body.clone(),
            detail.request_body_info.clone(),
            "request-received",
        ),
        (Side::Response, true) if detail.response_sent_body_info.is_some() => (
            detail.response_sent_body.clone(),
            detail.response_sent_body_info.clone(),
            "response-sent",
        ),
        (Side::Response, _) => (
            detail.response_body.clone(),
            detail.response_body_info.clone(),
            "response",
        ),
    };
    let what = format!("the {} body", side.word());
    let fallback = format!("teapot flows export {id} --as raw --part {part} --output FILE");
    match (text, info) {
        (Some(text), Some(info)) if info.whole => put(app, &what, &text, &fallback, false),
        (_, Some(info)) if info.binary => app.toast(
            Level::Error,
            &format!("Not copied: {what} is binary. Get it with: {fallback}"),
        ),
        (_, Some(info)) if info.captured > 0 => app.toast(
            Level::Error,
            &format!(
                "Not copied: {what} is not whole here ({} bytes captured). Get it with: {fallback}",
                info.captured
            ),
        ),
        _ => app.toast(Level::Info, &format!("Nothing to copy: {what} is empty")),
    }
    Cmd::None
}

/// `y c`: the flow as a `curl` command, from `flows export --as curl` (a
/// complete export) on a worker.
pub fn curl(app: &mut App) -> Cmd<Msg> {
    let Some(id) = app.selected_flow() else {
        return nothing(app, "is selected");
    };
    let fallback = format!("teapot flows export {id} --as curl");
    if !app.flows.copy.clipboard.supported() {
        put(app, &format!("flow {id} as curl"), "", &fallback, false);
        return Cmd::None;
    }
    let Some(client) = app.client.clone() else {
        app.toast(
            Level::Error,
            "No engine is connected: nothing to export from",
        );
        return Cmd::None;
    };
    let inbox = Arc::clone(&app.flows.copy.inbox);
    Cmd::task(move || {
        let call = Call::new(
            "flows.export",
            serde_json::json!({ "flows": [id.to_string()], "as": "curl" }),
        );
        let pending = match client.call(&call) {
            Ok(envelope) => envelope
                .value
                .get("content")
                .and_then(|c| c.as_str())
                .map_or_else(
                    || Pending::Failed("the export holds no text".to_owned()),
                    |text| Pending::Text {
                        what: format!("flow {id} as curl"),
                        text: text.to_owned(),
                        fallback,
                        credentials: true,
                    },
                ),
            Err(e) => Pending::Failed(e.message().to_owned()),
        };
        *lock(&inbox) = Some(pending);
        Msg::Action(DONE)
    })
}

/// [`DONE`]: copies what a worker or the picker left.
pub fn done(app: &mut App) -> Cmd<Msg> {
    let pending = lock(&app.flows.copy.inbox).take();
    match pending {
        Some(Pending::Text {
            what,
            text,
            fallback,
            credentials,
        }) => put(app, &what, &text, &fallback, credentials),
        Some(Pending::Failed(why)) => {
            app.toast(Level::Error, &format!("Not copied: {why}"));
        }
        None => {}
    }
    Cmd::None
}

/// `y h`: pick a header of the tab's message (the response on Timing and
/// Notes) and copy its value.
pub fn header(app: &mut App) -> Cmd<Msg> {
    let Some((id, Some(detail))) = selected(app) else {
        return nothing(app, "is loaded");
    };
    let side = side(app);
    let sent = app.message().form() == Form::Sent;
    let head = match side {
        Side::Request if sent => detail
            .request_sent_head
            .as_ref()
            .or(detail.request_head.as_ref()),
        Side::Request => detail.request_head.as_ref(),
        Side::Response if sent => detail
            .response_sent_head
            .as_ref()
            .or(detail.response_head.as_ref()),
        Side::Response => detail.response_head.as_ref(),
    };
    let headers: Vec<(String, String)> = head.map_or_else(Vec::new, |h| {
        h.lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            .collect()
    });
    if headers.is_empty() {
        return nothing(app, &format!("{} headers are loaded", side.word()));
    }
    let picker = Picker {
        title: format!(" Copy a {} header of flow {id} ", side.word()),
        headers,
        selected: 0,
        id,
        inbox: Arc::clone(&app.flows.copy.inbox),
    };
    app.open(picker);
    Cmd::None
}

/// The header picker: Up/Down (`k`/`j`) move, Enter or a click copies,
/// Escape closes.
struct Picker {
    title: String,
    headers: Vec<(String, String)>,
    selected: usize,
    id: u64,
    inbox: Arc<Mutex<Option<Pending>>>,
}

impl Picker {
    fn pick(&self, i: usize) -> Handled<Msg> {
        let Some((name, value)) = self.headers.get(i) else {
            return Handled::Consumed;
        };
        *lock(&self.inbox) = Some(Pending::Text {
            what: format!("the {name} header"),
            text: value.clone(),
            fallback: format!("teapot flows show {} --part headers", self.id),
            credentials: false,
        });
        Handled::CloseWith(Msg::Action(DONE))
    }
}

impl Modal<Msg> for Picker {
    fn name(&self) -> &'static str {
        PICKER
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        let last = self.headers.len().saturating_sub(1);
        match event {
            Event::Key(k) if k.code == KeyCode::Enter => self.pick(self.selected),
            Event::Key(k) if k.code == KeyCode::Down || k.typed() == Some('j') => {
                self.selected = (self.selected + 1).min(last);
                Handled::Consumed
            }
            Event::Key(k) if k.code == KeyCode::Up || k.typed() == Some('k') => {
                self.selected = self.selected.saturating_sub(1);
                Handled::Consumed
            }
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => match m.hit {
                Some(hit) if hit.target == PICK_ROW => self.pick(hit.index),
                _ => Handled::Consumed,
            },
            _ => Handled::Ignored,
        }
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let rows = u16::try_from(self.headers.len()).unwrap_or(u16::MAX);
        let height = rows.saturating_add(3).min(screen.height);
        let width = screen.width.saturating_sub(4).min(100);
        let area = screen.centered(width, height);
        fill_overlay(surface, area, Style::default());
        let inner = surface.panel(area, &self.title, Role::Border.style());
        let shown = usize::from(inner.height.saturating_sub(1));
        let from = self.selected.saturating_sub(shown.saturating_sub(1));
        for (y, (i, (name, value))) in
            (0..).zip(self.headers.iter().enumerate().skip(from).take(shown))
        {
            let class = if i == self.selected {
                Class::Key
            } else {
                Class::HeaderName
            };
            let pieces = body::escape_line(&[
                Piece::new(format!("{name}: "), class),
                Piece::new(
                    value.chars().take(400).collect::<String>(),
                    Class::HeaderValue,
                ),
            ]);
            let mut spans: Vec<Span<'_>> = pieces
                .into_iter()
                .map(|p| Span::styled(p.text, p.class.style()))
                .collect();
            if i == self.selected {
                spans.insert(0, Span::role("› ", Role::Selected));
            } else {
                spans.insert(0, Span::raw("  "));
            }
            let row = inner.row(y);
            surface.line(row, &Line::from_spans(spans));
            surface.record_hit(row, PICK_ROW, i);
        }
        let help = format!("Enter copies the value (at most {MAX_COPY} bytes) · Esc closes");
        surface.line(
            inner.row(inner.height.saturating_sub(1)),
            &Line::from_spans([Span::role(help, Role::Muted)]),
        );
    }

    fn footer(&self) -> Vec<(String, &'static str)> {
        vec![
            ("Up/Down".to_owned(), "choose"),
            ("Enter".to_owned(), "copy"),
            ("Esc".to_owned(), "close"),
        ]
    }
}
