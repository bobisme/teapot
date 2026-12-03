//! Captured WebSocket body, paused-message editor, and injection editor.

use std::cell::RefCell;
use std::rc::Rc;

use serde_json::json;
use teapot_api::commands::flows_ws::{MAX_PAYLOAD_BYTES, WsMessageDetail, WsSendTarget};
use teapot_api::commands::intercept_ws::{PausedWsDetail, PausedWsRow};
use teapot_api::registry::{CommandError, Envelope};

use crate::app::actions::{ActionId, CommandDone, run_call};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::keys::Keys;
use crate::render_backend::{
    Cmd, Confirm, Event, Handled, KeyCode, Line, Modal, Rect, Role, Style, Surface,
};
use crate::shell::toasts::Level;

use super::request_editor::{BannerLayout, FIX_PREFIX, RequestText, escaped};

/// Keymap context for WebSocket payload overlays.
pub const CONTEXT: &str = "websocket-editor";
/// The WebSocket editor overlay's name.
pub(crate) const NAME: &str = "websocket-editor";
const LOAD: &str = "websocket.load-result";
pub(crate) const DECIDE: &str = "websocket.decision-result";

#[derive(Debug)]
enum Target {
    Body { flow: u64, seq: u64 },
    Paused(PausedWsRow),
    Inject { flow: u64, to: WsSendTarget },
}

impl Target {
    fn title(&self) -> String {
        match self {
            Self::Body { flow, seq } => format!("WebSocket flow #{flow} · message #{seq}"),
            Self::Paused(row) => format!(
                "Paused WebSocket #{} · {} · {}",
                row.id, row.direction, row.opcode
            ),
            Self::Inject { flow, to } => {
                format!("Inject WebSocket message · flow #{flow} · {}", peer(*to))
            }
        }
    }
}

const fn peer(target: WsSendTarget) -> &'static str {
    match target {
        WsSendTarget::Server => "to server",
        WsSendTarget::Client => "to client",
    }
}

#[derive(Debug)]
struct Editor {
    target: Target,
    text: RequestText,
    original: Option<String>,
    outstanding: Option<Call>,
    confirm: Option<Call>,
    banner: Vec<(Role, String)>,
    keys: Keys<ActionId>,
    footer: Vec<(String, &'static str)>,
}

/// Shared between the overlay's draw/input and the application result handler.
#[derive(Debug, Default)]
pub(crate) struct Handle(Rc<RefCell<Option<Editor>>>);

/// The hit target of the message text (bn-dok4).
pub const TEXT: &str = "websocket-edit.text";

#[derive(Debug)]
struct Overlay(Rc<RefCell<Option<Editor>>>);

impl Modal<Msg> for Overlay {
    fn name(&self) -> &'static str {
        NAME
    }

    fn handle(&mut self, event: &Event) -> Handled<Msg> {
        let mut state = self.0.borrow_mut();
        let Some(editor) = state.as_mut() else {
            return Handled::Close;
        };
        // The confirmation consumes its own key. An event here means it was
        // dismissed, so there is no longer a pending approval to act on.
        editor.confirm = None;
        if let Event::Key(key) = event {
            if key.code == KeyCode::Esc && editor.outstanding.is_none() {
                *state = None;
                return Handled::Close;
            }
            if let Some(action) = editor.keys.lookup("", *key) {
                return Handled::Emit(Msg::Action(action));
            }
        }
        // bn-dok4: the text takes a click and the wheel as the request
        // editors' does.
        if let Event::Mouse(mouse) = event {
            if editor.original.is_some() {
                editor.text.on_mouse(mouse);
            }
            return Handled::Consumed;
        }
        if editor.outstanding.is_none() {
            if editor.original.is_some() {
                editor.text.handle(event);
            } else if let Event::Key(key) = event
                && matches!(
                    key.code,
                    KeyCode::Up
                        | KeyCode::Down
                        | KeyCode::Left
                        | KeyCode::Right
                        | KeyCode::PageUp
                        | KeyCode::PageDown
                        | KeyCode::Home
                        | KeyCode::End
                )
            {
                editor.text.handle(event);
            }
        }
        Handled::Consumed
    }

    fn view(&self, surface: &mut Surface<'_, '_>, screen: Rect) {
        let state = self.0.borrow();
        let Some(editor) = state.as_ref() else { return };
        let area = screen.inset(1);
        crate::render_backend::modal::fill_overlay(surface, area, Style::new());
        let title: String = escaped(&editor.target.title(), Role::Header)
            .into_iter()
            .map(|span| span.text.into_owned())
            .collect();
        let body = surface.panel(area, &title, Style::new()).inset(1);
        if body.height < 3 {
            return;
        }
        let footer = if matches!(editor.target, Target::Body { .. }) {
            "↑↓/PgUp/PgDn scroll · Esc close".to_owned()
        } else {
            let mut entries: Vec<String> = editor
                .footer
                .iter()
                .filter(|(_, hint)| match editor.target {
                    Target::Inject { .. } => *hint != "drop" && *hint != "original",
                    Target::Paused(_) => *hint != "peer",
                    Target::Body { .. } => false,
                })
                .map(|(chord, hint)| format!("{chord} {hint}"))
                .collect();
            entries.push("Esc close".into());
            entries.join(" · ")
        };
        surface.line(
            body.row(body.height - 1),
            &Line::from_spans(escaped(&footer, Role::Muted)),
        );
        let banner = BannerLayout::new(&editor.banner, body.width, body.height.saturating_sub(3));
        let height = body.height - banner.height - 1;
        editor.text.draw(
            surface,
            Rect::new(body.x, body.y, body.width, height),
            editor.original.is_some() && editor.outstanding.is_none(),
        );
        banner.draw(
            surface,
            Rect::new(body.x, body.y + height, body.width, banner.height),
        );
    }
}

fn open(app: &mut App, target: Target, call: Option<Call>) -> Cmd<Msg> {
    let (keys, footer) = super::intercept::context_keys(app, CONTEXT);
    let editable = matches!(target, Target::Inject { .. });
    let banner = if call.is_some() {
        vec![(Role::Muted, "Reading WebSocket payload…".into())]
    } else {
        vec![(Role::Muted, "Enter a UTF-8 text message".into())]
    };
    *app.websocket_editor.0.borrow_mut() = Some(Editor {
        target,
        text: RequestText::default().with_target(TEXT),
        original: editable.then(String::new),
        outstanding: call.clone(),
        confirm: None,
        banner,
        keys,
        footer,
    });
    app.open(Overlay(Rc::clone(&app.websocket_editor.0)));
    call.map_or(Cmd::None, |call| run_call(app, LOAD, call))
}

pub(crate) fn open_body(app: &mut App, flow: u64, seq: u64) -> Cmd<Msg> {
    open(
        app,
        Target::Body { flow, seq },
        Some(Call::new(
            "flows.ws.show",
            json!({"flow": flow.to_string(), "seq": seq}),
        )),
    )
}

pub(crate) fn open_paused(app: &mut App, row: PausedWsRow) -> Cmd<Msg> {
    let id = row.id;
    open(
        app,
        Target::Paused(row),
        Some(Call::new("intercept.ws.queue.show", json!({"id": id}))),
    )
}

pub(crate) fn open_inject(app: &mut App, flow: u64, to: WsSendTarget) -> Cmd<Msg> {
    open(app, Target::Inject { flow, to }, None)
}

/// Restore the original paused payload.
pub fn reset(app: &mut App) -> Cmd<Msg> {
    if let Some(editor) = app.websocket_editor.0.borrow_mut().as_mut()
        && let Target::Paused(_) = editor.target
        && editor.outstanding.is_none()
        && let Some(original) = &editor.original
    {
        editor.text.set_text(original);
        editor.banner.clear();
    }
    Cmd::None
}

/// Select the outbound peer in the injection editor.
pub fn toggle_peer(app: &mut App) -> Cmd<Msg> {
    if let Some(editor) = app.websocket_editor.0.borrow_mut().as_mut()
        && editor.outstanding.is_none()
        && let Target::Inject { to, .. } = &mut editor.target
    {
        *to = match to {
            WsSendTarget::Server => WsSendTarget::Client,
            WsSendTarget::Client => WsSendTarget::Server,
        };
    }
    Cmd::None
}

/// Show the WebSocket editor keymap.
pub fn help(app: &mut App) -> Cmd<Msg> {
    super::help::open_for(app, &[CONTEXT])
}

/// Forward a paused message or send an injected one.
pub fn send(app: &mut App) -> Cmd<Msg> {
    let (call, confirm) = {
        let mut state = app.websocket_editor.0.borrow_mut();
        let Some(editor) = state.as_mut().filter(|e| e.outstanding.is_none()) else {
            return Cmd::None;
        };
        let text = editor.text.text();
        if text.len() > MAX_PAYLOAD_BYTES {
            editor.banner = vec![(
                Role::Error,
                format!("Payload exceeds {MAX_PAYLOAD_BYTES} bytes"),
            )];
            return Cmd::None;
        }
        match &editor.target {
            Target::Paused(row) => {
                let changed = editor
                    .original
                    .as_ref()
                    .is_some_and(|original| *original != text);
                let call = if changed {
                    Call::new("intercept.ws.edit", json!({"id": row.id, "text": text}))
                } else {
                    Call::new("intercept.ws.forward", json!({"id": row.id}))
                };
                (call, None)
            }
            Target::Inject { flow, to } => (
                Call::new(
                    "flows.ws.send",
                    json!({"flow": flow.to_string(), "to": to, "text": text}),
                ),
                (*to == WsSendTarget::Server).then_some((*flow, text.len())),
            ),
            Target::Body { .. } => return Cmd::None,
        }
    };
    if let Some((flow, bytes)) = confirm {
        if let Some(editor) = app.websocket_editor.0.borrow_mut().as_mut() {
            editor.confirm = Some(call);
        }
        app.confirm(
            Confirm::new(
                "Inject to server",
                format!("Send {bytes} bytes to the server on flow #{flow}?"),
                Msg::Action("websocket.send-confirmed"),
            )
            .labels("Send", "Cancel"),
        );
        return Cmd::None;
    }
    decide(app, call)
}

/// Send the exact payload and peer named in the confirmation dialog.
pub fn send_confirmed(app: &mut App) -> Cmd<Msg> {
    let call = app
        .websocket_editor
        .0
        .borrow_mut()
        .as_mut()
        .and_then(|e| e.confirm.take());
    call.map_or(Cmd::None, |call| decide(app, call.confirmed()))
}

/// Drop the selected paused message.
pub fn drop_message(app: &mut App) -> Cmd<Msg> {
    let id = {
        let state = app.websocket_editor.0.borrow();
        match state.as_ref().map(|e| &e.target) {
            Some(Target::Paused(row)) => row.id,
            _ => return Cmd::None,
        }
    };
    decide(app, Call::new("intercept.ws.drop", json!({"id": id})))
}

fn decide(app: &App, call: Call) -> Cmd<Msg> {
    {
        let mut state = app.websocket_editor.0.borrow_mut();
        let Some(editor) = state.as_mut().filter(|e| e.outstanding.is_none()) else {
            return Cmd::None;
        };
        editor.banner = vec![(Role::Muted, "Waiting for the engine…".into())];
        editor.outstanding = Some(call.clone());
    }
    run_call(app, DECIDE, call)
}

pub(crate) fn on_done(app: &mut App, done: &CommandDone) -> bool {
    if !matches!(done.action, LOAD | DECIDE) {
        return false;
    }
    {
        let mut state = app.websocket_editor.0.borrow_mut();
        let Some(editor) = state
            .as_mut()
            .filter(|e| e.outstanding.as_ref() == Some(&done.call))
        else {
            return true;
        };
        editor.outstanding = None;
        editor.banner.clear();
        match &done.result {
            Err(error) => {
                editor.banner = refusal(error);
                return true;
            }
            Ok(reply) if done.action == LOAD => {
                loaded(editor, reply);
                return true;
            }
            Ok(_) => *state = None,
        }
    }
    app.close_overlay(NAME);
    app.toast(
        Level::Success,
        match done.call.command.as_str() {
            "intercept.ws.forward" => "WebSocket message forwarded",
            "intercept.ws.edit" => "Edited WebSocket message forwarded",
            "intercept.ws.drop" => "WebSocket message dropped",
            _ => "WebSocket message injected",
        },
    );
    true
}

fn refusal(error: &CommandError) -> Vec<(Role, String)> {
    let mut lines = vec![(
        Role::Error,
        format!("{}: {}", error.reason(), error.message()),
    )];
    if let Some(fix) = error.fix() {
        lines.push((Role::Warning, format!("{FIX_PREFIX}{fix}")));
    }
    lines
}

fn pretty_json(text: String) -> String {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return text;
    };
    let mut buffer = vec![0; MAX_PAYLOAD_BYTES];
    let mut writer = std::io::Cursor::new(buffer.as_mut_slice());
    if serde_json::to_writer_pretty(&mut writer, &value).is_err() {
        return text;
    }
    let len = usize::try_from(writer.position()).unwrap_or(MAX_PAYLOAD_BYTES);
    buffer.truncate(len);
    String::from_utf8(buffer).unwrap_or(text)
}

fn loaded(editor: &mut Editor, reply: &Envelope) {
    let parsed = match editor.target {
        Target::Body { .. } => {
            teapot_api::registry::from_wire::<WsMessageDetail>(reply.value.clone()).map(|detail| {
                if detail.cut || detail.captured < detail.bytes {
                    editor
                        .banner
                        .push((Role::Warning, "Showing a captured payload prefix".into()));
                }
                let text = detail
                    .payload
                    .map(pretty_json)
                    .or_else(|| {
                        detail
                            .payload_base64
                            .map(|payload| format!("Base64\n{payload}"))
                    })
                    .unwrap_or_default();
                (text, false)
            })
        }
        Target::Paused(_) => teapot_api::registry::from_wire::<PausedWsDetail>(reply.value.clone())
            .map(|detail| {
                if let Some(payload) = detail.payload {
                    (payload, true)
                } else {
                    editor.banner.push((
                        Role::Muted,
                        "Binary payload · forward unchanged or drop".into(),
                    ));
                    (
                        detail
                            .payload_base64
                            .map_or_default(|payload| format!("Base64\n{payload}")),
                        false,
                    )
                }
            }),
        Target::Inject { .. } => return,
    };
    match parsed {
        Ok((text, editable)) => {
            editor.text.set_text(&text);
            editor.original = editable.then_some(text);
        }
        Err(_) => editor
            .banner
            .push((Role::Error, "Invalid WebSocket payload response".into())),
    }
}
