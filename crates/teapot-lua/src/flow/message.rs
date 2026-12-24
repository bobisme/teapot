//! `flow.message`: the WebSocket message a `websocket_message` hook is
//! called for (plan 8.2; bn-2nel).
//!
//! The engine puts the one message in the snapshot's flow record
//! (`flow.websocket` holds exactly it) and hands the hook a flow object with
//! [`Access::Message`]. `flow.message` reads it:
//!
//! | field | what |
//! |---|---|
//! | `direction` | `client_to_server` or `server_to_client` |
//! | `type` | `text` or `binary` (control frames never reach a hook) |
//! | `seq` | its place in the flow's message list, from 0 |
//! | `payload`, `text` | the payload bytes as a Lua string (unmasked, whole) |
//! | `length` | the payload length in bytes |
//!
//! `flow.message.payload = bytes` (or `.text = ...`) replaces the payload;
//! the opcode stays the message's own, so a text message's new payload must
//! be valid UTF-8 (a peer fails the connection on bad UTF-8 in a text
//! message). `flow:drop()` drops the message. The engine (`engine/lua/
//! events.rs`) forwards the result in the message's place, so the order of
//! frames on the wire is kept.
//!
//! Owner: bn-2nel.

use std::rc::Rc;

use mlua::{LuaString, UserData, UserDataFields, UserDataMethods};
use teapot_core::flow::{BodyRef, Completeness, WireBytes, WsMessage, WsOpcode};

use super::edit::{self, Access, Edit, EditError};
use super::read::{FlowObject, SharedView};
use crate::handoff::FlowSnapshot;

/// The longest payload a hook may set: 16 MiB (a bound on what one hook can
/// make the engine frame and send).
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

/// `flow.message`.
#[derive(Debug, Clone)]
pub struct WsMessageObject {
    /// The flow's view.
    pub view: SharedView,
}

/// The one message of a `websocket_message` snapshot.
#[must_use]
pub fn message_of(snap: &FlowSnapshot) -> Option<&WsMessage> {
    match snap.flow.websocket.as_deref() {
        Some([message]) => Some(message),
        _ => None,
    }
}

/// A message's payload bytes as captured (empty for a stored reference).
#[must_use]
pub fn payload_of(message: &WsMessage) -> &[u8] {
    match &message.payload.content {
        BodyRef::Bytes(bytes) => bytes.as_bytes(),
        _ => &[],
    }
}

/// Puts `bytes` in as the message's payload (the working copy).
pub(super) fn set_payload(snap: &mut FlowSnapshot, bytes: &[u8]) {
    if let Some([message]) = snap.flow.websocket.as_deref_mut() {
        message.payload.content = BodyRef::Bytes(WireBytes(bytes.to_vec()));
        message.payload.captured_len = bytes.len() as u64;
        message.payload.observed_len = Some(bytes.len() as u64);
        message.payload.completeness = Completeness::Complete;
    }
}

/// May `bytes` be the payload of the message in `snap`?
pub(super) fn check_payload(api: &str, snap: &FlowSnapshot, bytes: &[u8]) -> Result<(), EditError> {
    let Some(message) = message_of(snap) else {
        return Err(edit::invalid(api, "there is no WebSocket message here"));
    };
    if bytes.len() > MAX_PAYLOAD {
        return Err(edit::invalid(
            api,
            format!("the payload is longer than {MAX_PAYLOAD} bytes"),
        ));
    }
    if message.opcode == WsOpcode::Text && std::str::from_utf8(bytes).is_err() {
        return Err(edit::invalid(
            api,
            "a text message's payload must be valid UTF-8",
        ));
    }
    Ok(())
}

/// The new payload, when the working copy's differs from the received one.
pub(super) fn changed(received: &FlowSnapshot, current: &FlowSnapshot) -> Option<Vec<u8>> {
    let before = message_of(received)?;
    let now = message_of(current)?;
    (payload_of(before) != payload_of(now)).then(|| payload_of(now).to_vec())
}

/// `flow.message` on a flow object: the message in a `websocket_message`
/// hook, `nil` anywhere else.
pub(super) fn flow_field<F: UserDataFields<FlowObject>>(fields: &mut F) {
    fields.add_field_method_get("message", |lua, this| {
        let view = this.view.borrow();
        if view.access() != Access::Message || message_of(&view.current()).is_none() {
            return Ok(None);
        }
        drop(view);
        lua.create_userdata(WsMessageObject {
            view: Rc::clone(&this.view),
        })
        .map(Some)
    });
}

impl WsMessageObject {
    fn read<T>(&self, f: impl FnOnce(&WsMessage) -> T) -> mlua::Result<T> {
        let snap = self.view.borrow().current();
        message_of(&snap)
            .map(f)
            .ok_or_else(|| mlua::Error::runtime("flow.message: there is no message"))
    }
}

impl UserData for WsMessageObject {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        fields.add_field_method_get("direction", |_, this| this.read(|m| m.direction.as_str()));
        fields.add_field_method_get("type", |_, this| this.read(|m| m.opcode.as_str()));
        fields.add_field_method_get("seq", |_, this| this.read(|m| m.seq));
        fields.add_field_method_get("length", |_, this| this.read(|m| payload_of(m).len()));
        for name in ["payload", "text"] {
            fields.add_field_method_get(name, |lua, this| {
                let bytes = this.read(|m| payload_of(m).to_vec())?;
                lua.create_string(bytes)
            });
            fields.add_field_method_set(name, |_, this, value: LuaString| {
                edit::apply(&this.view, Edit::Message(value.as_bytes().to_vec()))
            });
        }
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(mlua::MetaMethod::ToString, |_, this, ()| {
            this.read(|m| format!("websocket message {} ({})", m.seq, m.opcode.as_str()))
        });
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::{
        Annotations, Body, ConnectionFacts, Delivery, Flow, FlowId, FlowState, Headers,
        HttpVersion, Origin, Provenance, Request, RequestLine, Timing, WsDirection, WsProvenance,
    };

    use super::*;
    use crate::handoff::{BodyState, FlowAction};

    fn timing() -> Timing {
        serde_json::from_str(
            r#"{"start":"2026-11-20T10:00:00Z","headers_done":null,"body_done":null}"#,
        )
        .expect("timing")
    }

    fn message(opcode: WsOpcode, payload: &[u8]) -> WsMessage {
        WsMessage {
            compression: None,
            wire_len: None,
            provenance: WsProvenance::Relayed,
            received_payload: None,
            seq: 3,
            direction: WsDirection::ClientToServer,
            opcode,
            payload: Body {
                captured_len: payload.len() as u64,
                content: BodyRef::Bytes(WireBytes(payload.to_vec())),
                observed_len: Some(payload.len() as u64),
                completeness: Completeness::Complete,
                delivery: Delivery::Streamed { from: 0 },
            },
            at: timing().start,
        }
    }

    fn snapshot(opcode: WsOpcode, payload: &[u8]) -> FlowSnapshot {
        FlowSnapshot {
            flow: Flow {
                http_version: None,
                h2_stream: None,
                id: FlowId(4),
                state: FlowState::Live,
                origin: Origin::Proxy,
                parent: None,
                provenance: Provenance::Relayed,
                destination: None,
                connection: ConnectionFacts::default(),
                request: Request {
                    line: Some(RequestLine {
                        method: "GET".into(),
                        target: "/ws".into(),
                        version: HttpVersion::Http11,
                    }),
                    headers: Headers::new(),
                    body: None,
                    trailers: None,
                    raw_head: WireBytes::default(),
                    anomalies: vec![],
                    timing: timing(),
                },
                request_sent: None,
                response: None,
                response_sent: None,
                tunnel: None,
                websocket: Some(vec![message(opcode, payload)]),
                error: None,
                annotations: Annotations::default(),
            },
            request_body: BodyState::None,
            response_body: BodyState::None,
            in_scope: true,
        }
    }

    fn run(
        access: Access,
        opcode: WsOpcode,
        code: &str,
    ) -> Result<crate::handoff::FlowChange, String> {
        edit::run_once("ws", code, snapshot(opcode, b"hello"), access).map_err(|e| e.message)
    }

    #[test]
    fn a_hook_reads_the_message_and_uppercases_it() {
        let change = run(
            Access::Message,
            WsOpcode::Text,
            r#"
            local m = flow.message
            assert(m.direction == "client_to_server" and m.type == "text")
            assert(m.seq == 3 and m.length == 5 and m.text == "hello")
            m.text = m.text:upper()
            assert(flow.message.payload == "HELLO")
            "#,
        )
        .expect("runs");
        assert_eq!(change.message.as_deref(), Some(&b"HELLO"[..]));
        assert_eq!(change.action, None);
    }

    #[test]
    fn putting_the_payload_back_is_no_change_and_a_drop_is_an_action() {
        let same = run(
            Access::Message,
            WsOpcode::Text,
            "flow.message.text = 'x'; flow.message.text = 'hello'",
        )
        .expect("runs");
        assert!(same.is_empty(), "{same:?}");
        let dropped = run(Access::Message, WsOpcode::Binary, "flow:drop()").expect("runs");
        assert_eq!(dropped.action, Some(FlowAction::Drop));
    }

    #[test]
    fn a_message_hook_may_not_respond_edit_the_request_or_send_bad_utf8() {
        for code in [
            "flow:respond{status = 200}",
            "flow:intercept()",
            "flow.request.headers:set('a', 'b')",
            "flow.message.text = '\\xff'",
        ] {
            let e = run(Access::Message, WsOpcode::Text, code).expect_err(code);
            assert!(!e.is_empty(), "{code}");
        }
        // Binary payloads are any bytes.
        let change = run(
            Access::Message,
            WsOpcode::Binary,
            "flow.message.payload = '\\xff\\0'",
        )
        .expect("binary");
        assert_eq!(change.message.as_deref(), Some(&[0xff_u8, 0][..]));
    }

    #[test]
    fn other_hooks_see_no_message_and_cannot_set_one() {
        for access in [Access::ReadOnly, Access::TagOnly, Access::Request] {
            let change = run(access, WsOpcode::Text, "assert(flow.message == nil)").expect("nil");
            assert!(change.is_empty());
        }
        assert_eq!(
            Access::of(crate::handoff::HookEvent::WebsocketMessage),
            Access::Message
        );
    }
}
