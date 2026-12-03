//! Cursor-paged captured and paused WebSocket messages in the Flows pane.

use std::cell::Cell;
use std::time::Duration;

use serde_json::json;
use teapot_api::commands::flows_ws::WsMessageRow;
use teapot_api::commands::intercept_ws::PausedWsRow;

use crate::app::actions::{CommandDone, run_call};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::overlays::{request_editor::escaped, websocket_intercept};
use crate::render_backend::{Cmd, Line, Mouse, MouseButton, MouseKind, Rect, Role, Surface};

use super::message::Tab;

const PAGE: usize = 32;
const ROW: &str = "websocket.row";
const PANE: &str = "websocket.pane";
const LIST: &str = "websocket.list-result";
const QUEUE: &str = "websocket.queue-result";

/// One page of rows plus visited sequence boundaries for backward navigation.
#[derive(Debug, Default)]
pub struct History {
    flow: Option<u64>,
    rows: Vec<WsMessageRow>,
    queue: Vec<PausedWsRow>,
    before: Vec<Option<u64>>,
    after: Option<u64>,
    next: Option<u64>,
    cursor: usize,
    visible: Cell<usize>,
    list: Option<Call>,
    paused: bool,
    elapsed: Duration,
    error: Option<String>,
    controls: String,
}

impl History {
    const fn len(&self) -> usize {
        self.queue.len() + self.rows.len()
    }

    const fn top(&self) -> usize {
        self.cursor
            .saturating_add(1)
            .saturating_sub(self.visible.get())
    }

    pub(super) fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect, id: u64) {
        if area.is_empty() {
            return;
        }
        let hint = if self.flow != Some(id) || self.list.is_some() && self.len() == 0 {
            "Loading WebSocket messages…"
        } else if self.len() == 0 {
            "No WebSocket messages captured"
        } else {
            &self.controls
        };
        let hint = self
            .error
            .as_deref()
            .filter(|_| self.flow == Some(id))
            .unwrap_or(hint);
        surface.line(area.row(0), &Line::from_spans(escaped(hint, Role::Muted)));
        if self.flow != Some(id) {
            return;
        }
        let visible = usize::from(area.height.saturating_sub(1));
        self.visible.set(visible);
        let top = self.top();
        surface.record_hit(area, PANE, 0);
        let paused = self.queue.iter().map(|r| {
            format!(
                "‖ #{} {} {} {} B paused",
                r.id,
                arrow(&r.direction),
                r.opcode,
                r.bytes
            )
        });
        let history = self.rows.iter().map(|r| {
            format!(
                "#{} {} {} {} B {} {}",
                r.seq,
                arrow(&r.direction),
                r.opcode,
                r.bytes,
                r.provenance,
                r.preview.as_deref().unwrap_or("")
            )
        });
        for (y, (index, text)) in paused
            .chain(history)
            .enumerate()
            .skip(top)
            .take(visible)
            .enumerate()
        {
            let row = area.row(u16::try_from(y + 1).unwrap_or(u16::MAX));
            let role = if index == self.cursor {
                Role::Selected
            } else {
                Role::Text
            };
            surface.line(row, &Line::from_spans(escaped(&text, role)));
            surface.record_hit(row, ROW, index);
        }
    }
}

fn arrow(direction: &str) -> &str {
    match direction {
        "client_to_server" => "→",
        "server_to_client" => "←",
        other => other,
    }
}

pub(crate) fn active(app: &App) -> bool {
    app.shell().view() == crate::views::View::Flows
        && app.flows.message.tab() == Tab::Messages
        && app.selected_row().is_some_and(|r| r.websocket)
}

fn list(app: &mut App) -> Cmd<Msg> {
    let history = &mut app.flows.websocket;
    let Some(flow) = history.flow else {
        return Cmd::None;
    };
    if history.list.is_some() {
        return Cmd::None;
    }
    let call = Call::new(
        "flows.ws.list",
        json!({
            "flow": flow.to_string(), "after": history.after, "limit": PAGE, "preview": true,
        }),
    );
    history.list = Some(call.clone());
    run_call(app, LIST, call)
}

fn queue(app: &mut App) -> Cmd<Msg> {
    if app.flows.websocket.paused {
        return Cmd::None;
    }
    app.flows.websocket.paused = true;
    run_call(app, QUEUE, Call::new("intercept.ws.queue.list", json!({})))
}

fn controls(app: &App) -> String {
    let keys = app.keymap().help(&[crate::app::actions::FLOWS]);
    let chord = |action| {
        keys.iter()
            .find(|key| key.action == action)
            .map(|key| key.chord.as_str())
    };
    let movement = ["message.scroll-down", "message.scroll-up"]
        .into_iter()
        .filter_map(chord)
        .collect::<Vec<_>>()
        .join("/");
    let mut items = Vec::new();
    if !movement.is_empty() {
        items.push(format!("{movement} move"));
    }
    if let Some(open) = chord("intercept.edit-row") {
        items.push(open.to_owned());
    }
    if let Some(inject) = chord("websocket.inject") {
        items.push(format!("{inject} inject"));
    }
    items.join(" · ")
}

pub(crate) fn follow(app: &mut App) -> Cmd<Msg> {
    if app.flows.message.tab() != Tab::Messages || app.shell().view() != crate::views::View::Flows {
        return Cmd::None;
    }
    let Some(selected) = app.selected_row().filter(|r| r.websocket).map(|r| r.id) else {
        return Cmd::None;
    };
    if app.flows.websocket.flow == Some(selected) {
        return Cmd::None;
    }
    let controls = controls(app);
    let history = &mut app.flows.websocket;
    *history = History {
        flow: Some(selected),
        list: history.list.take(),
        paused: history.paused,
        controls,
        ..History::default()
    };
    Cmd::Batch(vec![list(app), queue(app)])
}

pub(crate) fn on_tick(app: &mut App, delta: Duration) -> Cmd<Msg> {
    if !active(app) || app.selected_flow() != app.flows.websocket.flow {
        return Cmd::None;
    }
    let history = &mut app.flows.websocket;
    history.elapsed = history.elapsed.saturating_add(delta);
    if history.elapsed < Duration::from_secs(1) {
        return Cmd::None;
    }
    history.elapsed = Duration::ZERO;
    if history.next.is_none() {
        Cmd::Batch(vec![list(app), queue(app)])
    } else {
        queue(app)
    }
}

pub(crate) fn on_done(app: &mut App, done: &CommandDone) -> bool {
    let history = &mut app.flows.websocket;
    match done.action {
        LIST => {
            if history.list.as_ref() != Some(&done.call) {
                return true;
            }
            history.list = None;
            if done.call.args["flow"]
                .as_str()
                .and_then(|id| id.parse().ok())
                != history.flow
            {
                return true;
            }
            match &done.result {
                Ok(envelope) => {
                    match teapot_api::registry::from_wire::<Vec<WsMessageRow>>(
                        envelope.value.clone(),
                    ) {
                        Ok(rows) => {
                            history.next = envelope
                                .advice
                                .iter()
                                .any(|item| item.kind == "next-page")
                                .then(|| rows.last().map(|r| r.seq))
                                .flatten();
                            history.rows = rows;
                            history.cursor = history.cursor.min(history.len().saturating_sub(1));
                            history.error = None;
                        }
                        Err(_) => history.error = Some("Invalid WebSocket history response".into()),
                    }
                }
                Err(error) => history.error = Some(error.message().to_owned()),
            }
        }
        QUEUE => {
            history.paused = false;
            if let Ok(reply) = &done.result
                && let Ok(rows) =
                    teapot_api::registry::from_wire::<Vec<PausedWsRow>>(reply.value.clone())
            {
                let selected = history.queue.get(history.cursor).map(|r| r.id);
                let old_len = history.queue.len();
                history.queue = rows
                    .into_iter()
                    .filter(|r| r.flow == history.flow)
                    .collect();
                history.cursor = if let Some(id) = selected {
                    history
                        .queue
                        .iter()
                        .position(|r| r.id == id)
                        .unwrap_or(history.cursor)
                } else if !history.rows.is_empty() {
                    history.cursor.saturating_sub(old_len) + history.queue.len()
                } else {
                    history.cursor
                };
                history.cursor = history.cursor.min(history.len().saturating_sub(1));
            }
        }
        _ => return false,
    }
    true
}

pub(crate) fn half_page(app: &mut App, direction: isize) -> Cmd<Msg> {
    let lines = (app.flows.websocket.visible.get() / 2).max(1).cast_signed();
    move_by(app, lines * direction)
}

pub(crate) fn move_by(app: &mut App, by: isize) -> Cmd<Msg> {
    let history = &mut app.flows.websocket;
    if history.list.is_some() && history.len() == 0 {
        return Cmd::None;
    }
    let target = history.cursor.saturating_add_signed(by);
    if !history.rows.is_empty() && target >= history.len() && history.cursor + 1 == history.len() {
        if let Some(next) = history.next.filter(|_| history.list.is_none()) {
            history.before.push(history.after);
            history.after = Some(next);
            history.next = None;
            history.rows.clear();
            history.cursor = history.queue.len();
            return list(app);
        }
    } else if by < 0
        && history.cursor == history.queue.len()
        && history.list.is_none()
        && let Some(previous) = history.before.pop()
    {
        history.after = previous;
        history.next = None;
        history.rows.clear();
        history.cursor = history.queue.len() + PAGE - 1;
        return list(app);
    }
    history.cursor = target.min(history.len().saturating_sub(1));
    Cmd::None
}

pub(super) fn on_mouse(app: &mut App, mouse: &Mouse) -> Option<Cmd<Msg>> {
    let hit = mouse.hit?;
    if !active(app) || !matches!(hit.target, ROW | PANE) {
        return None;
    }
    Some(match mouse.kind {
        MouseKind::Down(MouseButton::Left) if hit.target == ROW => {
            let history = &mut app.flows.websocket;
            history.cursor = hit.index.min(history.len().saturating_sub(1));
            Cmd::None
        }
        MouseKind::ScrollDown => move_by(app, 3),
        MouseKind::ScrollUp => move_by(app, -3),
        _ => Cmd::None,
    })
}

/// Enter in Messages opens the highlighted payload or paused editor.
pub fn open_message(app: &mut App) -> Cmd<Msg> {
    if !active(app) {
        return crate::overlays::intercept::edit_row(app);
    }
    let history = &app.flows.websocket;
    if let Some(row) = history.queue.get(history.cursor).cloned() {
        return websocket_intercept::open_paused(app, row);
    }
    let Some(row) = history
        .rows
        .get(history.cursor.saturating_sub(history.queue.len()))
    else {
        return Cmd::None;
    };
    let Some(flow) = history.flow else {
        return Cmd::None;
    };
    websocket_intercept::open_body(app, flow, row.seq)
}

/// Open a text injection editor for the selected live WebSocket flow.
pub fn inject(app: &mut App) -> Cmd<Msg> {
    let Some(flow) = app.selected_row().filter(|row| row.websocket) else {
        return Cmd::None;
    };
    let history = &app.flows.websocket;
    let direction = active(app)
        .then(|| {
            history
                .queue
                .get(history.cursor)
                .map(|r| r.direction.as_str())
                .or_else(|| {
                    history
                        .rows
                        .get(history.cursor.saturating_sub(history.queue.len()))
                        .map(|r| r.direction.as_str())
                })
        })
        .flatten();
    let target = if direction == Some("server_to_client") {
        teapot_api::commands::flows_ws::WsSendTarget::Client
    } else {
        teapot_api::commands::flows_ws::WsSendTarget::Server
    };
    websocket_intercept::open_inject(app, flow.id, target)
}
