//! Write access to flow objects (plan 6.5, 8.2; bn-1plx).
//!
//! `headers:set/add/remove`, method, URL parts, `set_body`, `set_json`,
//! `set_form`, `flow:tag`, `flow.note = ...`, `flow:drop()`, `flow:respond{status,
//! headers, body}`, `flow:intercept()`. The engine turns the result into its
//! own `RequestChange` / `ResponseChange` (`engine/lua/change.rs`, also
//! bn-1plx), so a hook edit is judged by scope and pass exactly as an
//! intercept edit is: one edit model.
//!
//! # The view
//!
//! Every object of one flow (`flow`, `flow.request`, its `headers`, ...)
//! shares one [`View`]: the snapshot as received and a copy-on-write working
//! copy. Each write is an [`Edit`] value, checked and applied to the working
//! copy at once (so a read after an edit sees the edit) and appended to an
//! ordered log ([`View::edits`]). The working copy is cloned from the
//! received snapshot on the first edit only; a flow nobody edits is never
//! copied.
//!
//! [`View::change`] compares the working copy with the received snapshot
//! and gives a [`FlowChange`]. No edit, or edits that put everything back,
//! give an empty change: the flow stays relayed and byte-identical. A
//! message that changed is handed over whole (line, headers in order with
//! casing and duplicates, trailers, body bytes), which is what the engine's
//! change types carry.
//!
//! # What each hook may edit ([`Access`])
//!
//! | hook | may edit |
//! |---|---|
//! | `request_headers`, `request` | the request; tag, note, drop, respond, intercept |
//! | `response_headers`, `response` | the response; tag, note, drop, respond, intercept |
//! | `websocket_message` | the message's payload (`flow.message.payload`, `flow.message.text`); tag, note, drop (bn-2nel) |
//! | `tls_connect` | tag and note only |
//! | `flow_error`, `start`, `stop`, and `t.flows.get` | nothing |
//!
//! A write a hook may not make raises a Lua error naming the API (catchable
//! with `pcall`), so a mistake is never silently dropped.
//!
//! # Semantics
//!
//! - `headers:set(name, value)`: the first header of that name (ASCII
//!   case-insensitive) keeps its place and casing and takes the value; the
//!   later ones are removed; appended when absent. `headers:add` appends
//!   (duplicates kept). `headers:remove(name)` removes every one and returns
//!   how many. Names must be tokens; values may not hold CR, LF or NUL.
//!   Trailers are read-only.
//! - `request.method`, `.target`, `.path`, `.query` (nil removes it), `.url`,
//!   `.host`, `.port`, `.scheme` are assignable in a request hook;
//!   `response.status` and `.reason` in a response hook.
//! - A host, port, scheme or URL edit is a **destination change** (a new
//!   request: one pass unit, plan 6.5). As `map-remote` does, the `Host`
//!   header becomes the new authority and an absolute-form target gets the
//!   new scheme and authority. A `Host` header or an absolute-form target
//!   set by hand moves the request the same way the engine reads an
//!   intercept edit (`Destination::edited`), and `flow.request.host` shows
//!   it.
//! - `set_body(bytes)`, `set_json(value)` and `set_form(pairs)` replace the
//!   body (bytes, sent as given). As the edit language does (bn-29j), a
//!   `Content-Encoding` is removed, since the new body goes uncompressed; an
//!   existing `Content-Length` shows the new length (the engine corrects it
//!   when it writes the message, as rules do). `set_json` and `set_form` add
//!   a `Content-Type` when there is none. A body that is not buffered (a
//!   headers hook, a streamed or too-large body) cannot be set.
//! - `flow:tag(name)` adds a tag (the store's rules: 1 to 64 bytes of
//!   letters, digits and `_ - . : / @ + =`; at most 32 per call).
//!   `flow.note = text` sets the note (64 KiB at most; the last one wins).
//!   Plan 8.2 writes `flow:note`, but `flow.note` already reads the note
//!   (bn-1px3) and one userdata name cannot be both a field and a method,
//!   so the note is assigned like the other fields.
//! - `flow:drop()`, `flow:respond{status, reason, headers, body}`,
//!   `flow:intercept()`: what the engine does with the flow; the last one
//!   called wins. Respond answers from teapot, nothing is sent upstream (in
//!   a response hook it replaces the server's answer).
//!
//! Owner: bn-1plx.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::rc::Rc;

use mlua::{AnyUserData, Lua, LuaSerdeExt, Table, UserDataFields, UserDataMethods, Value};
use teapot_core::flow::connection::HostEdit;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};

use super::read::{FlowObject, HeadersObject, MessageObject, Side, absolute_rest, state_name};
use crate::error::{ErrorKind, ScriptError};
use crate::handoff::{
    Asked, BodyState, FlowAction, FlowChange, FlowSnapshot, HookEvent, RequestOut, ResponseOut,
};

/// Longest tag, in bytes (the store's `TAG_MAX_BYTES`).
pub const TAG_MAX_BYTES: usize = 64;
/// Most tags one hook call adds (the store's `TAGS_MAX`).
pub const TAGS_MAX: usize = 32;
/// Longest note, in bytes (the store's `NOTE_MAX_BYTES`).
pub const NOTE_MAX_BYTES: usize = 64 * 1024;

/// What ends a call that asked for what may still change
/// ([`View::may_change`]). Its caller drops the call's result, so nobody
/// sees it but a script that catches it.
pub const STOPPED: &str =
    "the flow has not ended: this call stops here and is made again when it has";

/// What a flow object may change, by the hook it was handed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Nothing (`t.flows.get`, `flow_error`, `start`, `stop`).
    ReadOnly,
    /// Tags and the note (`tls_connect`).
    TagOnly,
    /// One WebSocket message: its payload, tags, the note and a drop
    /// (`websocket_message`, bn-2nel).
    Message,
    /// The request, and the flow's fate (`request_headers`, `request`).
    Request,
    /// The response, and the flow's fate (`response_headers`, `response`).
    Response,
}

impl Access {
    /// What a hook for `event` may change.
    #[must_use]
    pub const fn of(event: HookEvent) -> Self {
        match event {
            HookEvent::RequestHeaders | HookEvent::Request => Self::Request,
            HookEvent::ResponseHeaders | HookEvent::Response => Self::Response,
            // bn-2nel: a WebSocket message edit is its own shape.
            HookEvent::WebsocketMessage => Self::Message,
            HookEvent::TlsConnect => Self::TagOnly,
            HookEvent::FlowError | HookEvent::Start | HookEvent::Stop => Self::ReadOnly,
        }
    }

    const fn edits(self, side: Side) -> bool {
        matches!(
            (self, side),
            (Self::Request, Side::Request) | (Self::Response, Side::Response)
        )
    }

    const fn hook(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::TagOnly => "notification",
            Self::Message => "websocket_message",
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// One write to a flow, in the order the hooks made them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Edit {
    /// `headers:set(name, value)`.
    SetHeader {
        /// Which message.
        side: Side,
        /// The name, as written.
        name: Vec<u8>,
        /// The value.
        value: Vec<u8>,
    },
    /// `headers:add(name, value)`.
    AddHeader {
        /// Which message.
        side: Side,
        /// The name, as written.
        name: Vec<u8>,
        /// The value.
        value: Vec<u8>,
    },
    /// `headers:remove(name)`.
    RemoveHeader {
        /// Which message.
        side: Side,
        /// The name (ASCII case-insensitive).
        name: Vec<u8>,
    },
    /// `request.method = ...`.
    Method(Vec<u8>),
    /// `request.target = ...` (also what `.path` and `.query` write).
    Target(Vec<u8>),
    /// `request.host`, `.port`, `.scheme` or `.url`: where it goes.
    Destination(Destination),
    /// `response.status = ...`.
    Status(u16),
    /// `response.reason = ...`.
    Reason(Vec<u8>),
    /// `set_body`, `set_json`, `set_form`.
    Body {
        /// Which message.
        side: Side,
        /// The new body.
        bytes: Vec<u8>,
    },
    /// `flow:tag(name)`.
    Tag(String),
    /// `flow.note = text`.
    Note(String),
    /// `flow:drop()`, `flow:respond{...}`, `flow:intercept()`.
    Action(FlowAction),
    /// bn-2nel: `flow.message.payload = ...` (or `.text`) in a
    /// `websocket_message` hook.
    Message(Vec<u8>),
}

impl Edit {
    /// The API a script called, for error texts.
    #[must_use]
    pub fn api(&self) -> String {
        match self {
            Self::SetHeader { side, .. } => format!("flow.{}.headers:set", side.as_str()),
            Self::AddHeader { side, .. } => format!("flow.{}.headers:add", side.as_str()),
            Self::RemoveHeader { side, .. } => format!("flow.{}.headers:remove", side.as_str()),
            Self::Method(_) => "flow.request.method".to_owned(),
            Self::Target(_) => "flow.request.target".to_owned(),
            Self::Destination(_) => "flow.request.host".to_owned(),
            Self::Status(_) => "flow.response.status".to_owned(),
            Self::Reason(_) => "flow.response.reason".to_owned(),
            Self::Body { side, .. } => format!("flow.{}:set_body", side.as_str()),
            Self::Tag(_) => "flow:tag".to_owned(),
            Self::Note(_) => "flow.note".to_owned(),
            Self::Action(FlowAction::Drop) => "flow:drop".to_owned(),
            Self::Action(FlowAction::Respond(_)) => "flow:respond".to_owned(),
            Self::Action(FlowAction::Intercept) => "flow:intercept".to_owned(),
            Self::Action(_) => "flow:stream".to_owned(),
            Self::Message(_) => "flow.message.payload".to_owned(),
        }
    }

    const fn side(&self) -> Option<Side> {
        match self {
            Self::SetHeader { side, .. }
            | Self::AddHeader { side, .. }
            | Self::RemoveHeader { side, .. }
            | Self::Body { side, .. } => Some(*side),
            Self::Method(_) | Self::Target(_) | Self::Destination(_) => Some(Side::Request),
            Self::Status(_) | Self::Reason(_) => Some(Side::Response),
            Self::Tag(_) | Self::Note(_) | Self::Action(_) | Self::Message(_) => None,
        }
    }
}

/// Why an edit was refused. Raised to the script as a Lua error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EditError {
    /// The flow cannot be changed from here.
    #[error("{api}: the flow is read-only here (a {hook} hook or t.flows)")]
    ReadOnly {
        /// The API called.
        api: String,
        /// The kind of hook.
        hook: &'static str,
    },
    /// The other message: a request hook editing the response, or the
    /// reverse.
    #[error("{api}: flow.{side} cannot be edited in a {hook} hook")]
    WrongSide {
        /// The API called.
        api: String,
        /// The message it would edit.
        side: &'static str,
        /// The kind of hook.
        hook: &'static str,
    },
    /// The body is not buffered (`body_state`).
    #[error("{api}: the body cannot be set: it is {state}")]
    BodyUnavailable {
        /// The API called.
        api: String,
        /// Its `body_state`.
        state: &'static str,
    },
    /// A headers hook: the body has not been read, so it cannot be set
    /// ([`crate::error::BODY_NOT_READ`], bn-s57n).
    #[error("{0}")]
    NotRead(String),
    /// The value is not one the message can carry.
    #[error("{api}: {why}")]
    Invalid {
        /// The API called.
        api: String,
        /// What is wrong with it.
        why: String,
    },
}

pub(super) fn invalid(api: impl Into<String>, why: impl Into<String>) -> EditError {
    EditError::Invalid {
        api: api.into(),
        why: why.into(),
    }
}

/// A flow as the hooks of one call see it: received, working copy, log.
#[derive(Debug)]
pub struct View {
    received: Rc<FlowSnapshot>,
    current: Rc<FlowSnapshot>,
    access: Access,
    /// A headers hook (`request_headers`, `response_headers`): the body has
    /// not been read, `flow:stream()` works and `flow:intercept()` does not
    /// (bn-s57n).
    headers: bool,
    /// An explicit destination (host, port, scheme, URL edit).
    destination: Option<Destination>,
    log: Vec<Edit>,
    tags: Vec<String>,
    note: Option<String>,
    action: Option<FlowAction>,
    /// bn-3k31k: the flow has not ended ([`View::in_progress`]).
    open: Option<Asked>,
}

impl View {
    /// A view of `snapshot` with `access`. Copies nothing.
    #[must_use]
    pub fn new(snapshot: FlowSnapshot, access: Access) -> Self {
        let received = Rc::new(snapshot);
        Self {
            current: Rc::clone(&received),
            received,
            access,
            headers: false,
            destination: None,
            log: Vec::new(),
            tags: Vec::new(),
            note: None,
            action: None,
            open: None,
        }
    }

    /// The same view of a flow in progress (bn-3k31k): a read whose answer
    /// may still change is noted in `open` and raises
    /// ([`View::may_change`]).
    #[must_use]
    pub fn in_progress(mut self, open: Option<Asked>) -> Self {
        self.open = open;
        self
    }

    /// True for a flow in progress ([`View::in_progress`]).
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// The one place every read passes whose answer may still change until
    /// the flow has ended (a body that is arriving, a tag, how the flow
    /// ends): notes it for the caller and ends the call.
    ///
    /// # Errors
    ///
    /// [`STOPPED`] on a flow in progress; never on one that ended.
    pub fn may_change(&self) -> mlua::Result<()> {
        let Some(asked) = &self.open else {
            return Ok(());
        };
        asked.note();
        Err(mlua::Error::runtime(STOPPED))
    }

    /// [`Self::may_change`] for what is settled once the response head is in:
    /// where the request went (a hook or a person may send it elsewhere until
    /// then), and what follows from that and from the heads.
    ///
    /// # Errors
    ///
    /// As [`Self::may_change`], on a flow in progress with no response.
    pub fn may_be_moved(&self) -> mlua::Result<()> {
        if self.current.flow.response.is_none() {
            self.may_change()?;
        }
        Ok(())
    }

    /// The same view for a headers hook (bn-s57n): `flow:stream()` may be
    /// called, `flow:intercept()` may not (the intercept queue holds whole
    /// messages, which a headers hook does not have).
    #[must_use]
    pub const fn in_headers_phase(mut self) -> Self {
        self.headers = true;
        self
    }

    /// True for a headers hook's view ([`View::in_headers_phase`]).
    #[must_use]
    pub const fn headers_phase(&self) -> bool {
        self.headers
    }

    /// The working copy as it stands (the received snapshot until the first
    /// edit).
    #[must_use]
    pub fn current(&self) -> Rc<FlowSnapshot> {
        Rc::clone(&self.current)
    }

    /// What the hooks of this view may change (bn-2nel: `flow.message`
    /// exists only for [`Access::Message`]).
    #[must_use]
    pub const fn access(&self) -> Access {
        self.access
    }

    /// The snapshot as it was handed to the hooks.
    #[must_use]
    pub fn received(&self) -> &FlowSnapshot {
        &self.received
    }

    /// Every edit applied, in order.
    #[must_use]
    pub fn edits(&self) -> &[Edit] {
        &self.log
    }

    /// The flow's tags with the ones hooks added, sorted, without repeats.
    #[must_use]
    pub fn tags_now(&self) -> Vec<String> {
        let mut tags: Vec<String> = self.current.flow.annotations.tags.iter().cloned().collect();
        tags.extend(self.tags.iter().cloned());
        tags.sort_unstable();
        tags.dedup();
        tags
    }

    /// The note a hook set, else the flow's.
    #[must_use]
    pub fn note_now(&self) -> Option<String> {
        self.note
            .clone()
            .or_else(|| self.current.flow.annotations.note.clone())
    }

    /// Checks `edit`, applies it to the working copy and logs it.
    ///
    /// # Errors
    ///
    /// [`EditError`]: the hook may not make it, or the value is not one the
    /// message can carry. Nothing changes then.
    pub fn apply(&mut self, edit: Edit) -> Result<(), EditError> {
        self.check(&edit)?;
        let api = edit.api();
        match &edit {
            Edit::Tag(tag) => {
                if !self.tags.contains(tag) {
                    self.tags.push(tag.clone());
                }
            }
            Edit::Note(text) => self.note = Some(text.clone()),
            Edit::Action(action) => self.action = Some(action.clone()),
            Edit::Message(bytes) => super::message::set_payload(self.working(), bytes),
            Edit::SetHeader { side, name, value } => {
                self.headers_mut(*side).set(name, value.clone());
            }
            Edit::AddHeader { side, name, value } => {
                self.headers_mut(*side).push(name.clone(), value.clone());
            }
            Edit::RemoveHeader { side, name } => {
                if self.headers(*side).contains(name) {
                    self.headers_mut(*side).remove_all(name);
                }
            }
            Edit::Method(method) => {
                let line = self.request_line_mut(&api)?;
                line.method = WireBytes(method.clone());
            }
            Edit::Target(target) => {
                let line = self.request_line_mut(&api)?;
                line.target = WireBytes(target.clone());
            }
            Edit::Destination(to) => self.move_to(to),
            Edit::Status(status) => self.status_line_mut(&api)?.status = *status,
            Edit::Reason(reason) => self.status_line_mut(&api)?.reason = WireBytes(reason.clone()),
            Edit::Body { side, bytes } => self.set_body(*side, bytes),
        }
        if edit.side() == Some(Side::Request) {
            self.refresh_destination();
        }
        self.log.push(edit);
        Ok(())
    }

    /// May this hook's access make `edit` at all (its side, read-only)?
    fn check_access(&self, edit: &Edit) -> Result<(), EditError> {
        let api = edit.api();
        if self.access == Access::ReadOnly {
            return Err(EditError::ReadOnly {
                api,
                hook: self.access.hook(),
            });
        }
        if let Some(side) = edit.side() {
            if !self.access.edits(side) {
                return Err(
                    if matches!(self.access, Access::TagOnly | Access::Message) {
                        EditError::ReadOnly {
                            api,
                            hook: self.access.hook(),
                        }
                    } else {
                        EditError::WrongSide {
                            api,
                            side: side.as_str(),
                            hook: self.access.hook(),
                        }
                    },
                );
            }
            if side == Side::Response && self.current.flow.response.is_none() {
                return Err(invalid(api, "there is no response yet"));
            }
        }
        Ok(())
    }

    /// May this hook make `edit`, and is its value valid?
    fn check(&self, edit: &Edit) -> Result<(), EditError> {
        self.check_access(edit)?;
        let api = edit.api();
        match edit {
            Edit::Tag(tag) => {
                check_tag(&api, tag)?;
                if !self.tags.contains(tag) && self.tags.len() >= TAGS_MAX {
                    return Err(invalid(
                        api,
                        format!("at most {TAGS_MAX} tags per hook call"),
                    ));
                }
            }
            Edit::Note(text) if text.len() > NOTE_MAX_BYTES => {
                return Err(invalid(
                    api,
                    format!("the note is longer than {NOTE_MAX_BYTES} bytes"),
                ));
            }
            Edit::Action(action) => {
                if matches!(self.access, Access::TagOnly) {
                    return Err(EditError::ReadOnly {
                        api,
                        hook: self.access.hook(),
                    });
                }
                // bn-2nel: a message is forwarded or dropped, nothing else.
                if self.access == Access::Message && *action != FlowAction::Drop {
                    return Err(invalid(
                        api,
                        "a websocket_message hook may drop the message (flow:drop()) or set its payload, nothing else",
                    ));
                }
                match action {
                    FlowAction::Respond(out) => check_response(&api, out)?,
                    FlowAction::Stream if !self.headers => {
                        return Err(invalid(
                            api,
                            "only a request_headers or response_headers hook can stream a body; here the body is already read",
                        ));
                    }
                    FlowAction::Intercept if self.headers => {
                        return Err(invalid(
                            api,
                            "the intercept queue holds whole messages: call it from a request or response hook, not a headers hook",
                        ));
                    }
                    _ => {}
                }
            }
            Edit::SetHeader { name, value, .. } | Edit::AddHeader { name, value, .. } => {
                check_token(&api, "header name", name)?;
                check_value(&api, "header value", value)?;
            }
            Edit::RemoveHeader { name, .. } => check_token(&api, "header name", name)?,
            Edit::Method(method) => check_token(&api, "method", method)?,
            Edit::Target(target) => check_target(&api, target)?,
            Edit::Status(status) if !(100..=999).contains(status) => {
                return Err(invalid(api, "status must be a three-digit code"));
            }
            Edit::Reason(reason) => check_value(&api, "reason", reason)?,
            Edit::Body { side, .. } => {
                let state = self.body_state(*side);
                if matches!(state, BodyState::NotRead) {
                    return Err(EditError::NotRead(crate::error::body_not_read(
                        &api,
                        *side == Side::Response,
                    )));
                }
                if !matches!(state, BodyState::Buffered { .. } | BodyState::None) {
                    return Err(EditError::BodyUnavailable {
                        api,
                        state: state_name(state),
                    });
                }
            }
            Edit::Message(bytes) => {
                if self.access != Access::Message {
                    return Err(EditError::ReadOnly {
                        api,
                        hook: self.access.hook(),
                    });
                }
                super::message::check_payload(&api, &self.current, bytes)?;
            }
            Edit::Destination(_) | Edit::Note(_) | Edit::Status(_) => {}
        }
        Ok(())
    }

    /// The working copy, cloned from the received snapshot on first use.
    fn working(&mut self) -> &mut FlowSnapshot {
        Rc::make_mut(&mut self.current)
    }

    fn headers(&self, side: Side) -> &Headers {
        static EMPTY: Headers = Headers::new();
        match side {
            Side::Request => &self.current.flow.request.headers,
            Side::Response => self
                .current
                .flow
                .response
                .as_ref()
                .map_or(&EMPTY, |r| &r.headers),
        }
    }

    /// The headers of `side`; `check` made sure the message exists.
    fn headers_mut(&mut self, side: Side) -> &mut Headers {
        let flow = &mut self.working().flow;
        match side {
            Side::Request => &mut flow.request.headers,
            Side::Response => {
                &mut flow
                    .response
                    .get_or_insert_with(|| empty_response(&flow.request.timing))
                    .headers
            }
        }
    }

    fn body_state(&self, side: Side) -> &BodyState {
        match side {
            Side::Request => &self.current.request_body,
            Side::Response => &self.current.response_body,
        }
    }

    fn request_line_mut(&mut self, api: &str) -> Result<&mut RequestLine, EditError> {
        if self.current.flow.request.line.is_none() {
            return Err(invalid(api, "the request line could not be parsed"));
        }
        self.working()
            .flow
            .request
            .line
            .as_mut()
            .ok_or_else(|| invalid(api, "the request line could not be parsed"))
    }

    fn status_line_mut(&mut self, api: &str) -> Result<&mut StatusLine, EditError> {
        if self
            .current
            .flow
            .response
            .as_ref()
            .and_then(|r| r.line.as_ref())
            .is_none()
        {
            return Err(invalid(api, "the status line could not be parsed"));
        }
        self.working()
            .flow
            .response
            .as_mut()
            .and_then(|r| r.line.as_mut())
            .ok_or_else(|| invalid(api, "the status line could not be parsed"))
    }

    /// `map-remote`'s reading of a new destination: the `Host` header names
    /// it, an absolute-form target gets its scheme and authority.
    fn move_to(&mut self, to: &Destination) {
        let authority = authority(to);
        let request = &mut self.working().flow.request;
        if let Some(line) = request.line.as_mut() {
            let target = line.target.as_bytes();
            if let Some(rest) = absolute_rest(target) {
                let path_at = rest
                    .iter()
                    .position(|b| matches!(b, b'/' | b'?' | b'#'))
                    .unwrap_or(rest.len());
                let mut new = format!("{}://{authority}", to.scheme).into_bytes();
                new.extend_from_slice(&rest[path_at..]);
                line.target = WireBytes(new);
            }
        }
        request.headers.set(b"Host", authority.into_bytes());
        self.destination = Some(to.clone());
    }

    /// Keeps `flow.destination` where the engine will send the request: the
    /// explicit destination, else the engine's reading of the edited target
    /// and `Host` (`Destination::edited`, as for an intercept resume).
    fn refresh_destination(&mut self) {
        let to = match (&self.destination, &self.received.flow.destination) {
            (Some(explicit), _) => Some(explicit.clone()),
            (None, Some(original)) => Some(Destination::edited(
                original,
                &self.received.flow.request,
                &self.current.flow.request,
                HostEdit::MovesDestination,
            )),
            (None, None) => None,
        };
        if self.current.flow.destination != to {
            self.working().flow.destination = to;
        }
    }

    fn set_body(&mut self, side: Side, bytes: &[u8]) {
        let snap = self.working();
        let (state, message_body, headers) = match side {
            Side::Request => (
                &mut snap.request_body,
                &mut snap.flow.request.body,
                &mut snap.flow.request.headers,
            ),
            Side::Response => {
                let Some(response) = snap.flow.response.as_mut() else {
                    return;
                };
                (
                    &mut snap.response_body,
                    &mut response.body,
                    &mut response.headers,
                )
            }
        };
        *state = BodyState::Buffered {
            decoded: bytes.to_vec(),
            raw: None,
        };
        // The captured body's facts (length, completeness) were the old
        // body's; the new one is complete by construction.
        *message_body = None;
        headers.remove_all(b"content-encoding");
        if headers.contains(b"content-length") {
            headers.set(b"content-length", bytes.len().to_string().into_bytes());
        }
    }

    /// What the hooks changed (module docs). Empty when nothing did.
    #[must_use]
    pub fn change(&self) -> FlowChange {
        let (received, current) = (&*self.received, &*self.current);
        let request =
            (self.access == Access::Request && request_changed(received, current)).then(|| {
                let mut request = current.flow.request.clone();
                request.body = None;
                RequestOut {
                    request,
                    body: wire_body(&current.request_body),
                    destination: self.destination.clone(),
                }
            });
        let response = (self.access == Access::Response && response_changed(received, current))
            .then(|| {
                current.flow.response.clone().map(|mut response| {
                    response.body = None;
                    ResponseOut {
                        response,
                        body: wire_body(&current.response_body),
                    }
                })
            })
            .flatten();
        // bn-2nel: the message's payload, when a hook changed it.
        let message = (self.access == Access::Message)
            .then(|| super::message::changed(received, current))
            .flatten();
        FlowChange {
            request,
            response,
            tags: self.tags.clone(),
            note: self.note.clone(),
            action: self.action.clone(),
            // The dispatcher knows which hook ran (`api::on`, bn-39op).
            action_by: None,
            action_script: None,
            message,
            failed: Vec::new(),
            skipped: Vec::new(),
        }
    }

    /// The state to come back to ([`Self::restore`]): taken before a hook
    /// whose failure must leave no trace (bn-9lfc). The working copy is
    /// shared, not cloned, until the next edit makes its own.
    #[must_use]
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            current: Rc::clone(&self.current),
            destination: self.destination.clone(),
            log: self.log.len(),
            tags: self.tags.clone(),
            note: self.note.clone(),
            action: self.action.clone(),
        }
    }

    /// Puts the view back as it was at `checkpoint`: the edits since are
    /// gone, as if the hook had not run.
    pub fn restore(&mut self, checkpoint: Checkpoint) {
        self.current = checkpoint.current;
        self.destination = checkpoint.destination;
        self.log.truncate(checkpoint.log);
        self.tags = checkpoint.tags;
        self.note = checkpoint.note;
        self.action = checkpoint.action;
    }
}

/// A view's state at one moment ([`View::checkpoint`]).
#[derive(Debug)]
pub struct Checkpoint {
    current: Rc<FlowSnapshot>,
    destination: Option<Destination>,
    log: usize,
    tags: Vec<String>,
    note: Option<String>,
    action: Option<FlowAction>,
}

fn request_changed(received: &FlowSnapshot, current: &FlowSnapshot) -> bool {
    let (a, b) = (&received.flow.request, &current.flow.request);
    a.line != b.line
        || a.headers != b.headers
        || a.trailers != b.trailers
        || received.request_body != current.request_body
        || received.flow.destination != current.flow.destination
}

fn response_changed(received: &FlowSnapshot, current: &FlowSnapshot) -> bool {
    match (&received.flow.response, &current.flow.response) {
        (Some(a), Some(b)) => {
            a.line != b.line
                || a.headers != b.headers
                || a.trailers != b.trailers
                || received.response_body != current.response_body
        }
        (None, None) => false,
        _ => true,
    }
}

/// The bytes the engine writes for a body: the wire bytes of an unchanged
/// body (content-coding kept), the new bytes of a set one. `None` for no
/// body section, and for a body the hook did not see (a headers phase: the
/// engine leaves the body alone there).
fn wire_body(state: &BodyState) -> Option<Vec<u8>> {
    match state {
        BodyState::Buffered { decoded, raw } => {
            Some(raw.clone().unwrap_or_else(|| decoded.clone()))
        }
        _ => None,
    }
}

fn empty_response(timing: &Timing) -> Response {
    Response {
        line: None,
        headers: Headers::new(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: timing.clone(),
    }
}

/// `host[:port]` for a `Host` header (`map-remote`'s spelling): brackets
/// around IPv6, the port left out when it is the scheme's default.
fn authority(to: &Destination) -> String {
    let host = if to.host.contains(':') {
        format!("[{}]", to.host)
    } else {
        to.host.clone()
    };
    if to.port == default_port(to.scheme) {
        host
    } else {
        format!("{host}:{}", to.port)
    }
}

const fn default_port(scheme: Scheme) -> u16 {
    match scheme {
        Scheme::Https => 443,
        _ => 80,
    }
}

// ----- checks ------------------------------------------------------------------

const fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn check_token(api: &str, what: &str, bytes: &[u8]) -> Result<(), EditError> {
    if bytes.is_empty() {
        return Err(invalid(api, format!("the {what} is empty")));
    }
    if !bytes.iter().copied().all(is_tchar) {
        return Err(invalid(
            api,
            format!("the {what} may hold only token characters (RFC 9110)"),
        ));
    }
    Ok(())
}

fn check_value(api: &str, what: &str, bytes: &[u8]) -> Result<(), EditError> {
    if bytes.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(invalid(
            api,
            format!("the {what} may not hold CR, LF or NUL"),
        ));
    }
    Ok(())
}

fn check_target(api: &str, bytes: &[u8]) -> Result<(), EditError> {
    if bytes.is_empty() {
        return Err(invalid(api, "the target is empty"));
    }
    if bytes.iter().any(|&b| b <= b' ' || b == 0x7f) {
        return Err(invalid(
            api,
            "the target may not hold spaces or control characters",
        ));
    }
    Ok(())
}

fn check_tag(api: &str, tag: &str) -> Result<(), EditError> {
    let why = if tag.is_empty() {
        Some("the tag is empty")
    } else if tag.len() > TAG_MAX_BYTES {
        Some("the tag is longer than 64 bytes")
    } else if tag.starts_with('-') {
        Some("the tag starts with `-`, which a command line reads as a flag")
    } else if !tag
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/' | '@' | '+' | '='))
    {
        Some("a tag may hold letters, digits and `_ - . : / @ + =` only")
    } else {
        None
    };
    why.map_or(Ok(()), |why| Err(invalid(api, why)))
}

fn check_response(api: &str, out: &ResponseOut) -> Result<(), EditError> {
    let status = out.response.status().unwrap_or_default();
    if !(200..=599).contains(&status) {
        return Err(invalid(api, "status must be from 200 to 599"));
    }
    for header in &out.response.headers {
        check_token(api, "header name", header.name())?;
        check_value(api, "header value", header.value())?;
    }
    if let Some(line) = &out.response.line {
        check_value(api, "reason", line.reason.as_bytes())?;
    }
    Ok(())
}

// ----- the Lua side ------------------------------------------------------------------

/// A flow object for a hook: `access` says what it may change (see
/// [`Access::of`]). The same object is handed to every hook of one call,
/// so each sees the edits of the ones before; [`change_of`] reads the
/// result.
///
/// # Errors
///
/// Only when Lua cannot allocate the userdata (the memory limit).
pub fn hook_flow_object(
    lua: &Lua,
    snapshot: FlowSnapshot,
    access: Access,
) -> mlua::Result<AnyUserData> {
    lua.create_userdata(FlowObject {
        view: Rc::new(RefCell::new(View::new(snapshot, access))),
    })
}

/// A read-only flow object of a flow that may still be in progress
/// (bn-3k31k, [`View::in_progress`]).
///
/// # Errors
///
/// Only when Lua cannot allocate the userdata (the memory limit).
pub fn open_flow_object(
    lua: &Lua,
    snapshot: FlowSnapshot,
    open: Option<Asked>,
) -> mlua::Result<AnyUserData> {
    lua.create_userdata(FlowObject {
        view: Rc::new(RefCell::new(
            View::new(snapshot, Access::ReadOnly).in_progress(open),
        )),
    })
}

/// A flow object for a hook of `event`: [`Access::of`] it, and for a
/// headers hook the headers-phase rules ([`View::in_headers_phase`]).
///
/// # Errors
///
/// Only when Lua cannot allocate the userdata (the memory limit).
pub fn hook_flow_object_for(
    lua: &Lua,
    snapshot: FlowSnapshot,
    event: HookEvent,
) -> mlua::Result<AnyUserData> {
    let view = View::new(snapshot, Access::of(event));
    let view = if matches!(
        event,
        HookEvent::RequestHeaders | HookEvent::ResponseHeaders
    ) {
        view.in_headers_phase()
    } else {
        view
    };
    lua.create_userdata(FlowObject {
        view: Rc::new(RefCell::new(view)),
    })
}

/// What the hooks changed in `flow` so far (a value made by
/// [`hook_flow_object`]). Read it after each hook to keep the edits of the
/// hooks before a failing one (`HookOutcome::Failed::partial`).
///
/// # Errors
///
/// `flow` is not a flow object.
pub fn change_of(flow: &AnyUserData) -> mlua::Result<FlowChange> {
    Ok(flow.borrow::<FlowObject>()?.view.borrow().change())
}

/// A checkpoint of `flow`'s edits (bn-9lfc), for [`restore`].
///
/// # Errors
///
/// `flow` is not a flow object.
pub fn checkpoint_of(flow: &AnyUserData) -> mlua::Result<Checkpoint> {
    Ok(flow.borrow::<FlowObject>()?.view.borrow().checkpoint())
}

/// Takes `flow` back to `checkpoint`: the edits made since are dropped.
///
/// # Errors
///
/// `flow` is not a flow object.
pub fn restore(flow: &AnyUserData, checkpoint: Checkpoint) -> mlua::Result<()> {
    flow.borrow::<FlowObject>()?
        .view
        .borrow_mut()
        .restore(checkpoint);
    Ok(())
}

/// The edits made to `flow` so far, in order.
///
/// # Errors
///
/// `flow` is not a flow object.
pub fn edits_of(flow: &AnyUserData) -> mlua::Result<Vec<Edit>> {
    Ok(flow.borrow::<FlowObject>()?.view.borrow().edits().to_vec())
}

/// Runs `code` once against `snapshot` and returns what it changed.
///
/// The one-shot form of a hook call, in a fresh Lua state on this thread,
/// for callers with no hook thread (the engine's lab tests, fixtures). The
/// chunk gets the flow as `...` and as the global `flow`. The state is made
/// and dropped here, so nothing crosses a thread (thread rule 1).
///
/// # Errors
///
/// The chunk does not compile or raises: a [`ScriptError`] of kind
/// [`ErrorKind::Runtime`] named `script`.
pub fn run_once(
    script: &str,
    code: &str,
    snapshot: FlowSnapshot,
    access: Access,
) -> Result<FlowChange, ScriptError> {
    let failed = |e: mlua::Error| ScriptError::new(script, ErrorKind::Runtime, e.to_string());
    let lua = Lua::new();
    let flow = hook_flow_object(&lua, snapshot, access).map_err(failed)?;
    lua.globals().set("flow", flow.clone()).map_err(failed)?;
    lua.load(code)
        .set_name(script)
        .call::<()>(flow.clone())
        .map_err(failed)?;
    change_of(&flow).map_err(failed)
}

pub(super) fn apply(view: &RefCell<View>, edit: Edit) -> mlua::Result<()> {
    view.borrow_mut().apply(edit).map_err(|e| raise(&e))
}

fn raise(e: &EditError) -> mlua::Error {
    match e {
        // bn-kmq3: the one error shape: reason `body-not-read`.
        EditError::NotRead(message) => {
            crate::error::raised(crate::error::Reason::BodyNotRead.error(message.clone(), None))
        }
        other => mlua::Error::runtime(other.to_string()),
    }
}

/// `flow:tag`, `:note`, `:drop`, `:respond`, `:intercept` (called from
/// `read.rs`'s `UserData` impl).
pub(super) fn flow_methods<M: UserDataMethods<FlowObject>>(methods: &mut M) {
    methods.add_method("tag", |_, this, tag: String| {
        apply(&this.view, Edit::Tag(tag))
    });
    methods.add_method("drop", |_, this, ()| {
        apply(&this.view, Edit::Action(FlowAction::Drop))
    });
    methods.add_method("intercept", |_, this, ()| {
        apply(&this.view, Edit::Action(FlowAction::Intercept))
    });
    // bn-s57n: in a headers hook, stream the body instead of buffering it.
    methods.add_method("stream", |_, this, ()| {
        apply(&this.view, Edit::Action(FlowAction::Stream))
    });
    methods.add_method("respond", |_, this, spec: Option<Table>| {
        let timing = this.view.borrow().current.flow.request.timing.clone();
        let out = respond_of(spec, &timing).map_err(|e| raise(&e))?;
        apply(&this.view, Edit::Action(FlowAction::Respond(Box::new(out))))
    });
}

/// `flow.note = text` (a field, since `flow.note` reads the note: one
/// name cannot be both a field and a method of one userdata).
pub(super) fn flow_fields<F: UserDataFields<FlowObject>>(fields: &mut F) {
    fields.add_field_method_set("note", |_, this, text: String| {
        apply(&this.view, Edit::Note(text))
    });
}

/// The assignable fields of `flow.request` and `flow.response`.
pub(super) fn message_fields<F: UserDataFields<MessageObject>>(fields: &mut F) {
    fields.add_field_method_set("method", |_, this, value: mlua::LuaString| {
        request_only(this, "method")?;
        apply(&this.view, Edit::Method(value.as_bytes().to_vec()))
    });
    fields.add_field_method_set("target", |_, this, value: mlua::LuaString| {
        request_only(this, "target")?;
        apply(&this.view, Edit::Target(value.as_bytes().to_vec()))
    });
    fields.add_field_method_set("path", |_, this, value: mlua::LuaString| {
        request_only(this, "path")?;
        let path = value.as_bytes().to_vec();
        let api = "flow.request.path";
        if !path.starts_with(b"/") {
            return Err(raise(&invalid(api, "the path must start with /")));
        }
        if path.iter().any(|b| matches!(b, b'?' | b'#')) {
            return Err(raise(&invalid(
                api,
                "the path may not hold ? or # (set .query)",
            )));
        }
        let target = current_target(this, api)?;
        let parts = TargetParts::of(&target);
        apply(
            &this.view,
            Edit::Target(parts.with(Some(&path), Query::Keep)),
        )
    });
    fields.add_field_method_set("query", |_, this, value: Option<mlua::LuaString>| {
        request_only(this, "query")?;
        let api = "flow.request.query";
        let query = value.map(|v| v.as_bytes().to_vec());
        if query.as_ref().is_some_and(|q| q.contains(&b'#')) {
            return Err(raise(&invalid(api, "the query may not hold #")));
        }
        let target = current_target(this, api)?;
        let parts = TargetParts::of(&target);
        let query = query.as_deref().map_or(Query::Remove, Query::Set);
        apply(&this.view, Edit::Target(parts.with(None, query)))
    });
    fields.add_field_method_set("url", |_, this, value: mlua::LuaString| {
        request_only(this, "url")?;
        set_url(this, &value.as_bytes())
    });
    fields.add_field_method_set("host", |_, this, value: String| {
        request_only(this, "host")?;
        set_host(this, value)
    });
    fields.add_field_method_set("port", |_, this, value: i64| {
        request_only(this, "port")?;
        let api = "flow.request.port";
        let at = current_destination(this, api)?;
        let port = u16::try_from(value)
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| raise(&invalid(api, "the port must be from 1 to 65535")))?;
        apply(&this.view, Edit::Destination(Destination { port, ..at }))
    });
    fields.add_field_method_set("scheme", |_, this, value: String| {
        request_only(this, "scheme")?;
        let api = "flow.request.scheme";
        let at = current_destination(this, api)?;
        let scheme = if value.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else if value.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else {
            return Err(raise(&invalid(api, "the scheme must be http or https")));
        };
        apply(&this.view, Edit::Destination(Destination { scheme, ..at }))
    });
    fields.add_field_method_set("status", |_, this, value: i64| {
        response_only(this, "status")?;
        let status = u16::try_from(value)
            .ok()
            .filter(|s| (100..=999).contains(s))
            .ok_or_else(|| {
                raise(&invalid(
                    "flow.response.status",
                    "status must be a three-digit code",
                ))
            })?;
        apply(&this.view, Edit::Status(status))
    });
    fields.add_field_method_set("reason", |_, this, value: mlua::LuaString| {
        response_only(this, "reason")?;
        apply(&this.view, Edit::Reason(value.as_bytes().to_vec()))
    });
}

/// `set_body`, `set_json`, `set_form` on both messages.
pub(super) fn message_methods<M: UserDataMethods<MessageObject>>(methods: &mut M) {
    methods.add_method("set_body", |_, this, body: mlua::LuaString| {
        apply(
            &this.view,
            Edit::Body {
                side: this.side,
                bytes: body.as_bytes().to_vec(),
            },
        )
    });
    methods.add_method("set_json", |lua, this, value: Value| {
        let api = format!("flow.{}:set_json", this.side.as_str());
        let json: serde_json::Value = lua
            .from_value(value)
            .map_err(|e| raise(&invalid(&api, e.to_string())))?;
        let bytes = serde_json::to_vec(&json).map_err(|e| raise(&invalid(&api, e.to_string())))?;
        if bytes.len() > crate::api::util::MAX_BYTES {
            return Err(raise(&invalid(
                &api,
                format!(
                    "the body is larger than {} bytes",
                    crate::api::util::MAX_BYTES
                ),
            )));
        }
        set_typed_body(this, bytes, b"application/json")
    });
    methods.add_method("set_form", |_, this, pairs: Table| {
        let api = format!("flow.{}:set_form", this.side.as_str());
        let pairs = pairs_of(&pairs).map_err(|why| raise(&invalid(&api, why)))?;
        set_typed_body(
            this,
            encode_form(&pairs),
            b"application/x-www-form-urlencoded",
        )
    });
}

/// `headers:set`, `:add`, `:remove`.
pub(super) fn headers_methods<M: UserDataMethods<HeadersObject>>(methods: &mut M) {
    methods.add_method(
        "set",
        |_, this, (name, value): (mlua::LuaString, mlua::LuaString)| {
            headers_only(this, "set")?;
            apply(
                &this.view,
                Edit::SetHeader {
                    side: this.side,
                    name: name.as_bytes().to_vec(),
                    value: value.as_bytes().to_vec(),
                },
            )
        },
    );
    methods.add_method(
        "add",
        |_, this, (name, value): (mlua::LuaString, mlua::LuaString)| {
            headers_only(this, "add")?;
            apply(
                &this.view,
                Edit::AddHeader {
                    side: this.side,
                    name: name.as_bytes().to_vec(),
                    value: value.as_bytes().to_vec(),
                },
            )
        },
    );
    methods.add_method("remove", |_, this, name: mlua::LuaString| {
        headers_only(this, "remove")?;
        let name = name.as_bytes().to_vec();
        let count = this.view.borrow().headers(this.side).count(&name);
        apply(
            &this.view,
            Edit::RemoveHeader {
                side: this.side,
                name,
            },
        )?;
        Ok(count)
    });
}

/// `flow.request.url = ...`: a new target and destination.
fn set_url(this: &MessageObject, url: &[u8]) -> mlua::Result<()> {
    let api = "flow.request.url";
    let to = Destination::of_absolute_target(url).ok_or_else(|| {
        raise(&invalid(
            api,
            "not an http:// or https:// URL with a valid host and port",
        ))
    })?;
    let target = current_target(this, api)?;
    // A fragment is never sent.
    let parts = TargetParts {
        fragment: &[],
        ..TargetParts::of(url)
    };
    let new = if TargetParts::of(&target).prefix.is_empty() {
        // Origin-form stays origin-form: the destination moves the request,
        // the target keeps its shape.
        let path: &[u8] = if parts.path.is_empty() {
            b"/"
        } else {
            parts.path
        };
        TargetParts {
            prefix: &[],
            path,
            ..parts
        }
        .with(None, Query::Keep)
    } else {
        parts.with(None, Query::Keep)
    };
    apply(&this.view, Edit::Target(new))?;
    apply(&this.view, Edit::Destination(to))
}

/// `flow.request.host = ...`: same scheme and port, another host.
fn set_host(this: &MessageObject, value: String) -> mlua::Result<()> {
    let api = "flow.request.host";
    let at = current_destination(this, api)?;
    // A bare IPv6 literal gets its brackets; anything else with a colon
    // (`h:81`, `[::1]:81`) carries a port, which is `.port`'s to set.
    let raw = if value.contains(':') && !value.starts_with('[') {
        format!("[{value}]")
    } else {
        value
    };
    let has_port = raw
        .rfind(']')
        .map_or_else(|| raw.contains(':'), |close| raw[close + 1..].contains(':'));
    let named = Destination::of_authority(raw.as_bytes(), at.scheme)
        .filter(|_| !has_port)
        .ok_or_else(|| {
            raise(&invalid(
                api,
                "not a host name or IP address (set the port with .port)",
            ))
        })?;
    apply(
        &this.view,
        Edit::Destination(Destination {
            host: named.host,
            ..at
        }),
    )
}

fn headers_only(this: &HeadersObject, verb: &str) -> mlua::Result<()> {
    if this.trailers {
        return Err(raise(&invalid(
            format!("flow.{}.trailers:{verb}", this.side.as_str()),
            "trailers are read-only",
        )));
    }
    Ok(())
}

fn request_only(this: &MessageObject, field: &str) -> mlua::Result<()> {
    if this.side == Side::Request {
        Ok(())
    } else {
        Err(raise(&invalid(
            format!("flow.response.{field}"),
            "a response has no such field to set",
        )))
    }
}

fn response_only(this: &MessageObject, field: &str) -> mlua::Result<()> {
    if this.side == Side::Response {
        Ok(())
    } else {
        Err(raise(&invalid(
            format!("flow.request.{field}"),
            "a request has no such field to set",
        )))
    }
}

fn current_target(this: &MessageObject, api: &str) -> mlua::Result<Vec<u8>> {
    this.msg()
        .target()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| raise(&invalid(api, "the request line could not be parsed")))
}

fn current_destination(this: &MessageObject, api: &str) -> mlua::Result<Destination> {
    this.view
        .borrow()
        .current
        .flow
        .destination
        .clone()
        .ok_or_else(|| raise(&invalid(api, "the request has no destination")))
}

/// Sets the body and, when the message has none, its `Content-Type`.
fn set_typed_body(this: &MessageObject, bytes: Vec<u8>, content_type: &[u8]) -> mlua::Result<()> {
    apply(
        &this.view,
        Edit::Body {
            side: this.side,
            bytes,
        },
    )?;
    if !this.msg().headers().contains(b"content-type") {
        apply(
            &this.view,
            Edit::AddHeader {
                side: this.side,
                name: b"Content-Type".to_vec(),
                value: content_type.to_vec(),
            },
        )?;
    }
    Ok(())
}

/// A request target cut into what precedes the path (`scheme://authority`
/// of an absolute-form target, else empty), the path, the query and a
/// fragment (with its `#`).
#[derive(Debug, Clone, Copy)]
struct TargetParts<'a> {
    prefix: &'a [u8],
    path: &'a [u8],
    query: Option<&'a [u8]>,
    fragment: &'a [u8],
}

/// What [`TargetParts::with`] does to the query.
#[derive(Debug, Clone, Copy)]
enum Query<'a> {
    Keep,
    Set(&'a [u8]),
    Remove,
}

impl<'a> TargetParts<'a> {
    fn of(target: &'a [u8]) -> Self {
        let (prefix, rest) = absolute_rest(target).map_or((&target[..0], target), |after| {
            let end = after
                .iter()
                .position(|&b| matches!(b, b'/' | b'?' | b'#'))
                .unwrap_or(after.len());
            let cut = target.len() - after.len() + end;
            (&target[..cut], &target[cut..])
        });
        let (rest, fragment) = rest.iter().position(|&b| b == b'#').map_or_else(
            || (rest, &rest[rest.len()..]),
            |at| (&rest[..at], &rest[at..]),
        );
        let (path, query) = rest
            .iter()
            .position(|&b| b == b'?')
            .map_or((rest, None), |at| (&rest[..at], Some(&rest[at + 1..])));
        Self {
            prefix,
            path,
            query,
            fragment,
        }
    }

    /// The target with `path` and/or the query replaced.
    fn with(self, path: Option<&[u8]>, query: Query<'_>) -> Vec<u8> {
        let path = path.unwrap_or(self.path);
        let query = match query {
            Query::Keep => self.query,
            Query::Set(q) => Some(q),
            Query::Remove => None,
        };
        let mut out = Vec::with_capacity(self.prefix.len() + path.len() + 16);
        out.extend_from_slice(self.prefix);
        if path.is_empty() && !self.prefix.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(path);
        if let Some(query) = query {
            out.push(b'?');
            out.extend_from_slice(query);
        }
        out.extend_from_slice(self.fragment);
        out
    }
}

/// Name and value pairs from `{ {name = n, value = v}, {n, v}, ... }` (in
/// order) or `{ name = value, ... }` (sorted by name, so the order does not
/// depend on Lua's table iteration).
/// Name and value bytes, in order.
type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

fn pairs_of(table: &Table) -> Result<Pairs, String> {
    let mut pairs = Vec::new();
    if table.raw_len() > 0 {
        for item in table.sequence_values::<Value>() {
            let Ok(Value::Table(item)) = item else {
                return Err("each item must be a {name, value} table".to_owned());
            };
            let name = bytes_at(&item, "name", 1)?;
            let value = bytes_at(&item, "value", 2)?;
            pairs.push((name, value));
        }
    } else {
        for pair in table.pairs::<Value, Value>() {
            let (key, value) = pair.map_err(|e| e.to_string())?;
            let Value::String(key) = key else {
                return Err("names must be strings".to_owned());
            };
            let name = key.as_bytes().to_vec();
            match value {
                Value::Table(list) => {
                    for item in list.sequence_values::<Value>() {
                        pairs.push((
                            name.clone(),
                            string_bytes(item.map_err(|e| e.to_string())?)?,
                        ));
                    }
                }
                other => pairs.push((name, string_bytes(other)?)),
            }
        }
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
    }
    Ok(pairs)
}

fn bytes_at(item: &Table, key: &str, index: usize) -> Result<Vec<u8>, String> {
    let value = match item.raw_get::<Value>(key).map_err(|e| e.to_string())? {
        Value::Nil => item.raw_get::<Value>(index).map_err(|e| e.to_string())?,
        found => found,
    };
    string_bytes(value)
}

fn string_bytes(value: Value) -> Result<Vec<u8>, String> {
    match value {
        Value::String(s) => Ok(s.as_bytes().to_vec()),
        Value::Integer(n) => Ok(n.to_string().into_bytes()),
        Value::Number(n) => Ok(n.to_string().into_bytes()),
        Value::Boolean(b) => Ok(b.to_string().into_bytes()),
        _ => Err("names and values must be strings".to_owned()),
    }
}

/// `application/x-www-form-urlencoded`: unreserved bytes kept, space as
/// `+`, everything else `%XX`.
fn encode_form(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    fn push(out: &mut String, bytes: &[u8]) {
        for &b in bytes {
            match b {
                b' ' => out.push('+'),
                b if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') => {
                    out.push(char::from(b));
                }
                b => {
                    let _ = write!(out, "%{b:02X}");
                }
            }
        }
    }
    let mut out = String::new();
    for (i, (name, value)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        push(&mut out, name);
        out.push('=');
        push(&mut out, value);
    }
    out.into_bytes()
}

/// `flow:respond{status = 200, reason = ..., headers = {...}, body = ...}`.
fn respond_of(spec: Option<Table>, timing: &Timing) -> Result<ResponseOut, EditError> {
    let api = "flow:respond";
    let wrong = |e: mlua::Error| invalid(api, e.to_string());
    let (mut status, mut reason, mut headers, mut body) =
        (200_u16, None, Headers::new(), Vec::new());
    if let Some(spec) = spec {
        for pair in spec.pairs::<Value, Value>() {
            let (key, value) = pair.map_err(wrong)?;
            let key = match key {
                Value::String(s) => s.to_string_lossy(),
                _ => return Err(invalid(api, "keys must be status, reason, headers or body")),
            };
            match (key.as_str(), value) {
                ("status", Value::Integer(n)) => {
                    status = u16::try_from(n)
                        .map_err(|_| invalid(api, "status must be from 200 to 599"))?;
                }
                ("reason", Value::String(s)) => reason = Some(s.as_bytes().to_vec()),
                ("body", Value::String(s)) => body = s.as_bytes().to_vec(),
                ("headers", Value::Table(t)) => {
                    for (name, value) in pairs_of(&t).map_err(|why| invalid(api, why))? {
                        headers.push(name, value);
                    }
                }
                ("status" | "reason" | "body" | "headers", _) => {
                    return Err(invalid(
                        api,
                        format!(
                            "{key} has the wrong type (status: integer, reason and body: string, headers: table)"
                        ),
                    ));
                }
                _ => {
                    return Err(invalid(
                        api,
                        format!(
                            "unknown key {key:?}: the keys are status, reason, headers and body"
                        ),
                    ));
                }
            }
        }
    }
    let reason = reason.unwrap_or_else(|| standard_reason(status).as_bytes().to_vec());
    let mut response = empty_response(timing);
    response.line = Some(StatusLine {
        version: HttpVersion::Http11,
        status,
        reason: WireBytes(reason),
    });
    response.headers = headers;
    Ok(ResponseOut {
        response,
        body: Some(body),
    })
}

/// The usual reason phrase of `status`, or empty.
const fn standard_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        418 => "I'm a teapot",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::reference::{Availability, REFERENCE};
    use teapot_core::flow::{
        Annotations, Body, ConnectionFacts, Flow, FlowId, FlowState, Origin, Provenance, Request,
    };

    fn timing() -> Timing {
        serde_json::from_str(
            r#"{"start":"2026-11-20T10:00:00Z","headers_done":null,"body_done":null}"#,
        )
        .expect("timing")
    }

    fn request(target: &str, headers: &[(&[u8], &[u8])]) -> Request {
        Request {
            line: Some(RequestLine {
                method: "POST".into(),
                target: target.into(),
                version: HttpVersion::Http11,
            }),
            headers: headers.iter().copied().collect(),
            body: Some(Body::complete_bytes(b"{\"a\":1}".to_vec())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: timing(),
        }
    }

    fn response() -> Response {
        let mut r = empty_response(&timing());
        r.line = Some(StatusLine {
            version: HttpVersion::Http11,
            status: 200,
            reason: "OK".into(),
        });
        r.headers = [
            (&b"Content-Type"[..], &b"text/plain"[..]),
            (b"Content-Encoding", b"gzip"),
            (b"Content-Length", b"4"),
            (b"Set-Cookie", b"a=1"),
            (b"set-cookie", b"b=2"),
        ]
        .into_iter()
        .collect();
        r
    }

    fn snapshot() -> FlowSnapshot {
        FlowSnapshot {
            flow: Flow {
                http_version: None,
                h2_stream: None,
                id: FlowId(9),
                state: FlowState::Live,
                origin: Origin::Proxy,
                parent: None,
                provenance: Provenance::Relayed,
                destination: Some(Destination {
                    scheme: Scheme::Http,
                    host: "app.example.test".to_owned(),
                    port: 80,
                }),
                connection: ConnectionFacts::default(),
                request: request(
                    "/v1/items?page=2",
                    &[
                        (b"Host", b"app.example.test"),
                        (b"X-Dup", b"one"),
                        (b"Content-Type", b"application/json"),
                        (b"x-dup", b"two"),
                        (b"Content-Length", b"7"),
                    ],
                ),
                request_sent: None,
                response: Some(response()),
                response_sent: None,
                tunnel: None,
                websocket: None,
                error: None,
                annotations: Annotations::default(),
            },
            request_body: BodyState::Buffered {
                decoded: b"{\"a\":1}".to_vec(),
                raw: None,
            },
            response_body: BodyState::Buffered {
                decoded: b"text".to_vec(),
                raw: Some(b"GZIP".to_vec()),
            },
            in_scope: true,
        }
    }

    /// A hook state with `t.util` (for the JSON sentinel) and `flow`.
    fn hook(access: Access, snap: FlowSnapshot) -> (Lua, AnyUserData) {
        let lua = Lua::new();
        let t = lua.create_table().expect("t");
        crate::api::util::install(&lua, &t).expect("util");
        lua.globals().set("t", t).expect("t");
        let flow = hook_flow_object(&lua, snap, access).expect("flow");
        lua.globals().set("flow", flow.clone()).expect("flow");
        (lua, flow)
    }

    fn run(access: Access, code: &str) -> FlowChange {
        let (lua, flow) = hook(access, snapshot());
        lua.load(code).exec().unwrap_or_else(|e| panic!("{e}"));
        change_of(&flow).expect("change")
    }

    fn raises(access: Access, code: &str) -> String {
        let (lua, flow) = hook(access, snapshot());
        let err = lua
            .load(code)
            .exec()
            .expect_err("the edit is refused")
            .to_string();
        assert!(
            change_of(&flow).expect("change").is_empty(),
            "a refused edit changes nothing: {code}"
        );
        err
    }

    fn header_list(headers: &Headers) -> Vec<(String, String)> {
        headers
            .iter()
            .map(|h| {
                (
                    String::from_utf8_lossy(h.name()).into_owned(),
                    String::from_utf8_lossy(h.value()).into_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn a_hook_that_changes_nothing_gives_an_empty_change() {
        for access in [
            Access::Request,
            Access::Response,
            Access::TagOnly,
            Access::ReadOnly,
        ] {
            let change = run(
                access,
                "local r = flow.request; local _ = r.headers:get('host'), r.body, r:json(), r.url, flow.response.status",
            );
            assert!(change.is_empty(), "{access:?}: {change:?}");
        }
        // Edits that put everything back are no change either.
        let change = run(
            Access::Request,
            "local h = flow.request.headers; h:add('X-Tmp', '1'); h:remove('x-tmp'); flow.request.method = 'POST'",
        );
        assert!(change.is_empty(), "{change:?}");
    }

    #[test]
    fn copy_on_write_copies_on_the_first_edit_only() {
        let (lua, flow) = hook(Access::Request, snapshot());
        let same = |flow: &AnyUserData| {
            let f = flow.borrow::<FlowObject>().expect("flow");
            let view = f.view.borrow();
            Rc::ptr_eq(&view.current, &view.received)
        };
        lua.load("local _ = flow.request.headers:get('host'), flow.request.body")
            .exec()
            .expect("read");
        assert!(same(&flow), "reading copies nothing");
        lua.load("flow.request.headers:set('X-A', '1')")
            .exec()
            .expect("edit");
        assert!(!same(&flow), "an edit works on a copy");
        let f = flow.borrow::<FlowObject>().expect("flow");
        assert_eq!(
            f.view.borrow().received().flow.request.headers.get(b"x-a"),
            None,
            "the received snapshot is never changed"
        );
    }

    #[test]
    fn header_set_gives_the_expected_change_value() {
        let change = run(
            Access::Request,
            "flow.request.headers:set('x-DUP', 'new'); flow.request.headers:add('X-Added', 'a'); flow.request.headers:add('x-added', 'b')",
        );
        let out = change.request.expect("a request change");
        assert_eq!(
            header_list(&out.request.headers),
            [
                ("Host", "app.example.test"),
                ("X-Dup", "new"),
                ("Content-Type", "application/json"),
                ("Content-Length", "7"),
                ("X-Added", "a"),
                ("x-added", "b"),
            ]
            .map(|(a, b)| (a.to_owned(), b.to_owned())),
            "first keeps place and casing, later ones go, duplicates added in order"
        );
        assert_eq!(
            out.body.as_deref(),
            Some(&b"{\"a\":1}"[..]),
            "body unchanged"
        );
        assert_eq!(
            out.destination, None,
            "a header edit is not a destination change"
        );
        assert_eq!(out.request.line, snapshot().flow.request.line);
        assert!(change.response.is_none() && change.action.is_none());
        assert!(change.tags.is_empty() && change.note.is_none());
    }

    #[test]
    fn body_set_json_gives_the_expected_change_value() {
        let change = run(
            Access::Request,
            "flow.request:set_json({id = 7, tags = {'a', 'b'}, gone = t.util.json.null})",
        );
        let out = change.request.expect("a request change");
        let body = out.body.expect("a body");
        let value: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            value,
            serde_json::json!({"id": 7, "tags": ["a", "b"], "gone": null})
        );
        assert_eq!(
            out.request.headers.get(b"content-length"),
            Some(body.len().to_string().as_bytes()),
            "the existing Content-Length shows the new length"
        );
        assert_eq!(
            out.request.headers.count(b"content-type"),
            1,
            "Content-Type kept, not doubled"
        );
        assert_eq!(out.destination, None);
        // Without a Content-Type one is added.
        let change = run(
            Access::Request,
            "flow.request.headers:remove('content-type'); flow.request:set_json({1, 2})",
        );
        let out = change.request.expect("change");
        assert_eq!(out.body.as_deref(), Some(&b"[1,2]"[..]));
        assert_eq!(
            out.request.headers.get(b"content-type"),
            Some(&b"application/json"[..])
        );
    }

    #[test]
    fn a_host_change_is_a_destination_change() {
        let change = run(Access::Request, "flow.request.host = 'other.example.test'");
        let out = change.request.expect("change");
        assert_eq!(
            out.destination,
            Some(Destination {
                scheme: Scheme::Http,
                host: "other.example.test".to_owned(),
                port: 80,
            })
        );
        assert_eq!(
            out.request.headers.get(b"host"),
            Some(&b"other.example.test"[..]),
            "Host follows, as map-remote does"
        );
        assert_eq!(
            out.request.headers.as_slice()[0].name(),
            b"Host",
            "in its place"
        );
        assert_eq!(out.body.as_deref(), Some(&b"{\"a\":1}"[..]));

        let change = run(
            Access::Request,
            "flow.request.port = 8443; flow.request.scheme = 'https'",
        );
        let out = change.request.expect("change");
        assert_eq!(
            out.destination,
            Some(Destination {
                scheme: Scheme::Https,
                host: "app.example.test".to_owned(),
                port: 8443,
            })
        );
        assert_eq!(
            out.request.headers.get(b"host"),
            Some(&b"app.example.test:8443"[..])
        );
    }

    #[test]
    fn a_host_header_edit_moves_the_request_as_the_engine_reads_it() {
        // No explicit destination: the engine reads the edited Host
        // (`Destination::edited`), and the view shows the same.
        let (lua, flow) = hook(Access::Request, snapshot());
        let host: String = lua
            .load("flow.request.headers:set('Host', 'b.example.test:81'); return flow.request.host .. ':' .. flow.request.port")
            .eval()
            .expect("eval");
        assert_eq!(host, "b.example.test:81");
        let out = change_of(&flow).expect("change").request.expect("change");
        assert_eq!(out.destination, None, "left to Destination::edited");
    }

    #[test]
    fn reading_after_an_edit_sees_the_edit() {
        let (lua, _flow) = hook(Access::Request, snapshot());
        let seen: Vec<String> = lua
            .load(
                r"
                local r = flow.request
                local h = r.headers
                h:add('X-Dup', 'three')
                r.path = '/v2/items'
                r.query = 'page=3'
                r:set_body('abc')
                flow:tag('seen')
                flow.note = 'n'
                local out = {}
                for n, v in h:iter() do out[#out + 1] = n .. '=' .. v end
                out[#out + 1] = r.target
                out[#out + 1] = r.url
                out[#out + 1] = flow.request.body
                out[#out + 1] = tostring(#h)
                out[#out + 1] = table.concat(h:get_all('x-dup'), ',')
                out[#out + 1] = table.concat(flow.tags, ',')
                out[#out + 1] = flow.note
                return out",
            )
            .eval()
            .expect("eval");
        assert_eq!(
            seen,
            [
                "Host=app.example.test",
                "X-Dup=one",
                "Content-Type=application/json",
                "x-dup=two",
                "Content-Length=3",
                "X-Dup=three",
                "/v2/items?page=3",
                "http://app.example.test/v2/items?page=3",
                "abc",
                "6",
                "one,two,three",
                "seen",
                "n",
            ]
        );
    }

    #[test]
    fn edits_are_an_ordered_log() {
        let (lua, flow) = hook(Access::Request, snapshot());
        lua.load(
            "flow.request.method = 'PUT'; flow.request.headers:remove('X-Dup'); flow:tag('a')",
        )
        .exec()
        .expect("edits");
        assert_eq!(
            edits_of(&flow).expect("edits"),
            [
                Edit::Method(b"PUT".to_vec()),
                Edit::RemoveHeader {
                    side: Side::Request,
                    name: b"X-Dup".to_vec(),
                },
                Edit::Tag("a".to_owned()),
            ]
        );
        let change = change_of(&flow).expect("change");
        let out = change.request.expect("change");
        assert_eq!(out.request.method(), Some(&b"PUT"[..]));
        assert_eq!(out.request.headers.count(b"x-dup"), 0);
        assert_eq!(change.tags, ["a"]);
    }

    #[test]
    fn bodies_are_bytes() {
        let change = run(Access::Request, r#"flow.request:set_body("\0\255\r\n")"#);
        assert_eq!(
            change.request.expect("change").body.as_deref(),
            Some(&b"\0\xff\r\n"[..])
        );
    }

    #[test]
    fn a_response_edit_drops_the_content_coding_and_keeps_received_intact() {
        let (lua, flow) = hook(Access::Response, snapshot());
        lua.load("flow.response:set_body('plain'); flow.response.status = 201; flow.response.reason = 'Created'")
            .exec()
            .expect("edit");
        let change = change_of(&flow).expect("change");
        assert!(change.request.is_none());
        let out = change.response.expect("a response change");
        assert_eq!(out.body.as_deref(), Some(&b"plain"[..]));
        assert_eq!(out.response.status(), Some(201));
        assert_eq!(
            header_list(&out.response.headers),
            [
                ("Content-Type", "text/plain"),
                ("Content-Length", "5"),
                ("Set-Cookie", "a=1"),
                ("set-cookie", "b=2"),
            ]
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
        );
        let f = flow.borrow::<FlowObject>().expect("flow");
        let view = f.view.borrow();
        assert_eq!(view.received(), &snapshot(), "received is never changed");
        // A header-only edit keeps the wire bytes (still gzip).
        let change = run(Access::Response, "flow.response.headers:add('X-A', '1')");
        assert_eq!(
            change.response.expect("change").body.as_deref(),
            Some(&b"GZIP"[..])
        );
    }

    #[test]
    fn a_hook_edits_only_its_own_message() {
        let e = raises(Access::Request, "flow.response.headers:set('X', '1')");
        assert!(
            e.contains("flow.response cannot be edited in a request hook"),
            "{e}"
        );
        let e = raises(Access::Response, "flow.request.method = 'GET'");
        assert!(
            e.contains("flow.request cannot be edited in a response hook"),
            "{e}"
        );
        for code in ["flow:tag('x')", "flow.request:set_body('x')", "flow:drop()"] {
            let e = raises(Access::ReadOnly, code);
            assert!(e.contains("read-only"), "{code}: {e}");
        }
        let change = run(Access::TagOnly, "flow:tag('tls-old'); flow.note = 'seen'");
        assert_eq!(change.tags, ["tls-old"]);
        assert_eq!(change.note.as_deref(), Some("seen"));
        assert!(raises(Access::TagOnly, "flow:respond{}").contains("read-only"));
        assert!(
            raises(Access::TagOnly, "flow.request.headers:add('a', 'b')").contains("read-only")
        );
        assert_eq!(Access::of(HookEvent::Request), Access::Request);
        assert_eq!(Access::of(HookEvent::ResponseHeaders), Access::Response);
        assert_eq!(Access::of(HookEvent::FlowError), Access::ReadOnly);
        assert_eq!(Access::of(HookEvent::TlsConnect), Access::TagOnly);
    }

    #[test]
    fn values_the_wire_cannot_carry_are_refused_and_pcall_catches_them() {
        for code in [
            "flow.request.headers:set('X', 'a\\r\\nInjected: 1')",
            "flow.request.headers:add('Bad Name', 'v')",
            "flow.request.headers:add('', 'v')",
            "flow.request.headers:set('X\\n', 'v')",
            "flow.request.method = 'GE T'",
            "flow.request.target = '/a b'",
            "flow.request.path = 'no-slash'",
            "flow.request.path = '/a?b'",
            "flow.request.query = 'a#b'",
            "flow.request.host = 'h:81'",
            "flow.request.host = 'bad host'",
            "flow.request.port = 0",
            "flow.request.port = 70000",
            "flow.request.scheme = 'ftp'",
            "flow.request.url = 'ftp://x/'",
            "flow.request.status = 200",
            "flow:tag('-flag')",
            "flow:tag('has space')",
            "flow:tag(string.rep('a', 65))",
            "flow.note = string.rep('a', 65537)",
            "flow:respond{status = 99}",
            "flow:respond{statsu = 200}",
            "flow:respond{headers = {['X'] = 'a\\nb'}}",
        ] {
            let (lua, flow) = hook(Access::Request, snapshot());
            let (ok, message): (bool, String) = lua
                .load(format!(
                    "local ok, e = pcall(function() {code} end); return ok, tostring(e)"
                ))
                .eval()
                .expect("pcall runs");
            assert!(!ok, "{code} was accepted");
            assert!(message.contains("flow"), "{code}: {message}");
            assert!(change_of(&flow).expect("change").is_empty(), "{code}");
        }
    }

    #[test]
    fn trailers_are_read_only() {
        let mut snap = snapshot();
        snap.flow.request.trailers = Some(std::iter::once(("X-T", "v")).collect());
        let (lua, flow) = hook(Access::Request, snap);
        let e = lua
            .load("flow.request.trailers:set('X-T', 'w')")
            .exec()
            .expect_err("refused")
            .to_string();
        assert!(e.contains("trailers are read-only"), "{e}");
        assert!(change_of(&flow).expect("change").is_empty());
    }

    #[test]
    fn a_body_that_is_not_buffered_cannot_be_set() {
        for state in [BodyState::Streamed, BodyState::TooLarge] {
            let mut snap = snapshot();
            snap.request_body = state;
            let (lua, _flow) = hook(Access::Request, snap);
            let e = lua
                .load("flow.request:set_body('x')")
                .exec()
                .expect_err("refused")
                .to_string();
            assert!(e.contains("the body cannot be set: it is"), "{e}");
        }
        // A headers hook: not read yet (bn-s57n), the documented text.
        let mut snap = snapshot();
        snap.request_body = BodyState::NotRead;
        let (lua, _flow) = hook(Access::Request, snap);
        let e = lua
            .load("flow.request:set_body('x')")
            .exec()
            .expect_err("refused")
            .to_string();
        assert!(
            e.contains(&crate::error::body_not_read("flow.request:set_body", false)),
            "{e}"
        );
        // No body section: one can be added.
        let mut snap = snapshot();
        snap.request_body = BodyState::None;
        let (lua, flow) = hook(Access::Request, snap);
        lua.load("flow.request:set_body('new')")
            .exec()
            .expect("set");
        assert_eq!(
            change_of(&flow)
                .expect("change")
                .request
                .expect("change")
                .body
                .as_deref(),
            Some(&b"new"[..])
        );
    }

    #[test]
    fn a_headers_phase_change_leaves_the_body_to_the_engine() {
        let mut snap = snapshot();
        snap.request_body = BodyState::NotRead;
        let (lua, flow) = hook(Access::Request, snap);
        lua.load("flow.request.headers:add('X-A', '1')")
            .exec()
            .expect("edit");
        let out = change_of(&flow).expect("change").request.expect("change");
        assert_eq!(out.body, None, "not read: the engine keeps the body it has");
    }

    fn headers_hook(event: HookEvent, snap: FlowSnapshot) -> (Lua, AnyUserData) {
        let lua = Lua::new();
        let flow = hook_flow_object_for(&lua, snap, event).expect("flow");
        lua.globals().set("flow", flow.clone()).expect("flow");
        (lua, flow)
    }

    #[test]
    fn stream_is_a_headers_hook_action_and_intercept_is_not() {
        // bn-s57n: a headers hook may stream; the last action wins.
        for event in [HookEvent::RequestHeaders, HookEvent::ResponseHeaders] {
            let (lua, flow) = headers_hook(event, snapshot());
            lua.load("flow:stream()").exec().expect("stream");
            assert_eq!(
                change_of(&flow).expect("change").action,
                Some(FlowAction::Stream)
            );
            let e = lua
                .load("flow:intercept()")
                .exec()
                .expect_err("refused")
                .to_string();
            assert!(
                e.contains("flow:intercept: the intercept queue holds whole messages"),
                "{e}"
            );
            assert_eq!(
                change_of(&flow).expect("change").action,
                Some(FlowAction::Stream),
                "a refused action changes nothing"
            );
            lua.load("flow:drop()").exec().expect("drop");
            assert_eq!(
                change_of(&flow).expect("change").action,
                Some(FlowAction::Drop)
            );
        }
        for event in [HookEvent::Request, HookEvent::Response] {
            let (lua, flow) = headers_hook(event, snapshot());
            let e = lua
                .load("flow:stream()")
                .exec()
                .expect_err("refused")
                .to_string();
            assert!(
                e.contains("flow:stream: only a request_headers or response_headers hook"),
                "{e}"
            );
            assert!(change_of(&flow).expect("change").is_empty());
        }
        // Read-only and notification flows refuse it as every action.
        let (lua, _flow) = headers_hook(HookEvent::FlowError, snapshot());
        let e = lua
            .load("flow:stream()")
            .exec()
            .expect_err("refused")
            .to_string();
        assert!(e.contains("read-only"), "{e}");
    }

    #[test]
    fn a_headers_hook_edit_is_a_change_without_a_body() {
        let mut snap = snapshot();
        snap.request_body = BodyState::NotRead;
        let (lua, flow) = headers_hook(HookEvent::RequestHeaders, snap);
        lua.load("flow.request.headers:set('X-H', '1'); flow:stream()")
            .exec()
            .expect("edit");
        let change = change_of(&flow).expect("change");
        let out = change.request.expect("request");
        assert_eq!(out.request.headers.get(b"x-h"), Some(&b"1"[..]));
        assert_eq!(out.body, None, "the engine keeps the body");
        assert_eq!(change.action, Some(FlowAction::Stream));
    }

    #[test]
    fn url_parts_edit_the_target() {
        let target = |code: &str, from: &str| -> (String, Option<Destination>) {
            let mut snap = snapshot();
            snap.flow.request.line.as_mut().expect("line").target = from.into();
            let (lua, flow) = hook(Access::Request, snap);
            lua.load(code)
                .exec()
                .unwrap_or_else(|e| panic!("{code}: {e}"));
            let out = change_of(&flow).expect("change").request.expect("change");
            let line = out.request.line.expect("line");
            (
                String::from_utf8_lossy(line.target.as_bytes()).into_owned(),
                out.destination,
            )
        };
        assert_eq!(target("flow.request.path = '/x'", "/a?b=1").0, "/x?b=1");
        assert_eq!(target("flow.request.query = 'c=2'", "/a?b=1").0, "/a?c=2");
        assert_eq!(target("flow.request.query = nil", "/a?b=1").0, "/a");
        assert_eq!(target("flow.request.query = ''", "/a").0, "/a?");
        assert_eq!(
            target("flow.request.path = '/x'", "http://app.example.test/a?b").0,
            "http://app.example.test/x?b"
        );
        let (t, d) = target(
            "flow.request.url = 'https://n.example.test:8443/p?q#frag'",
            "/a?b",
        );
        assert_eq!(t, "/p?q", "origin-form stays origin-form, no fragment");
        assert_eq!(
            d,
            Some(Destination {
                scheme: Scheme::Https,
                host: "n.example.test".to_owned(),
                port: 8443,
            })
        );
        let (t, _) = target(
            "flow.request.url = 'http://n.example.test'",
            "http://app.example.test/a",
        );
        assert_eq!(t, "http://n.example.test/");
        // An IPv6 host gets brackets in Host and none in .host.
        let (lua, flow) = hook(Access::Request, snapshot());
        let host: String = lua
            .load("flow.request.host = '::1'; return flow.request.host")
            .eval()
            .expect("eval");
        assert_eq!(host, "::1");
        let out = change_of(&flow).expect("change").request.expect("change");
        assert_eq!(out.request.headers.get(b"host"), Some(&b"[::1]"[..]));
    }

    #[test]
    fn respond_drop_and_intercept_are_actions() {
        let change = run(
            Access::Request,
            "flow:respond{status = 404, headers = {{'X-B', '2'}, {name = 'X-A', value = '1'}}, body = 'gone'}",
        );
        let Some(FlowAction::Respond(out)) = change.action else {
            panic!("{change:?}");
        };
        assert_eq!(out.response.status(), Some(404));
        assert_eq!(
            out.response
                .line
                .as_ref()
                .map(|l| l.reason.as_bytes().to_vec()),
            Some(b"Not Found".to_vec())
        );
        assert_eq!(
            header_list(&out.response.headers),
            [("X-B", "2"), ("X-A", "1")].map(|(a, b)| (a.to_owned(), b.to_owned()))
        );
        assert_eq!(out.body.as_deref(), Some(&b"gone"[..]));
        assert!(
            change.request.is_none(),
            "respond is not an edit of the request"
        );

        let change = run(Access::Request, "flow:respond()");
        let Some(FlowAction::Respond(out)) = change.action else {
            panic!("{change:?}");
        };
        assert_eq!(out.response.status(), Some(200));
        assert_eq!(out.body.as_deref(), Some(&b""[..]));

        let change = run(
            Access::Request,
            "flow:respond{headers = {B = '2', A = {'1', '0'}}}",
        );
        let Some(FlowAction::Respond(out)) = change.action else {
            panic!("{change:?}");
        };
        assert_eq!(
            header_list(&out.response.headers),
            [("A", "1"), ("A", "0"), ("B", "2")].map(|(a, b)| (a.to_owned(), b.to_owned())),
            "a map is sorted by name"
        );

        assert_eq!(
            run(Access::Request, "flow:drop()").action,
            Some(FlowAction::Drop)
        );
        assert_eq!(
            run(Access::Response, "flow:intercept()").action,
            Some(FlowAction::Intercept)
        );
        assert_eq!(
            run(Access::Request, "flow:drop(); flow:intercept()").action,
            Some(FlowAction::Intercept),
            "the last one wins"
        );
    }

    #[test]
    fn set_form_encodes_in_order() {
        let change = run(
            Access::Request,
            "flow.request:set_form({{'a', 'x y'}, {'a', '&='}, {name = 'b', value = '\\255'}})",
        );
        let out = change.request.expect("change");
        assert_eq!(out.body.as_deref(), Some(&b"a=x+y&a=%26%3D&b=%FF"[..]));
        assert_eq!(
            out.request.headers.get(b"content-type"),
            Some(&b"application/json"[..]),
            "an existing Content-Type is the script's to change"
        );
        let (lua, _flow) = hook(Access::Request, snapshot());
        let back: String = lua
            .load("flow.request.headers:set('Content-Type', 'application/x-www-form-urlencoded'); flow.request:set_form({z = '1', a = '2'}); local f = flow.request:form(); return f[1].name .. f[1].value .. f[2].name .. f[2].value")
            .eval()
            .expect("eval");
        assert_eq!(back, "a2z1", "what set_form writes, form() reads");
    }

    #[test]
    fn tags_are_folded_and_bounded() {
        let change = run(
            Access::Request,
            "flow:tag('b'); flow:tag('a'); flow:tag('b')",
        );
        assert_eq!(change.tags, ["b", "a"], "in order, without repeats");
        let (lua, flow) = hook(Access::Request, snapshot());
        let e: String = lua
            .load(
                "for i = 1, 32 do flow:tag('t' .. i) end
                 local _, e = pcall(flow.tag, flow, 'one-more')
                 flow:tag('t1') -- a repeat is not a new tag
                 return tostring(e)",
            )
            .eval()
            .expect("eval");
        assert!(e.contains("at most 32 tags"), "{e}");
        assert_eq!(change_of(&flow).expect("change").tags.len(), 32);
    }

    #[test]
    fn run_once_runs_a_chunk_against_a_flow() {
        let change = run_once(
            "t",
            "local f = ...; f.request.headers:add('X-A', '1'); flow:tag('x')",
            snapshot(),
            Access::Request,
        )
        .expect("runs");
        assert_eq!(change.tags, ["x"]);
        assert!(change.request.is_some());
        let e = run_once("t", "error('boom')", snapshot(), Access::Request).expect_err("raises");
        assert_eq!((e.script.as_str(), e.kind), ("t", ErrorKind::Runtime));
        assert!(e.message.contains("boom"), "{e}");
    }

    #[test]
    fn json_null_is_one_sentinel() {
        let (lua, _flow) = hook(Access::Request, {
            let mut snap = snapshot();
            snap.request_body = BodyState::Buffered {
                decoded: br#"{"a":null,"b":[null]}"#.to_vec(),
                raw: None,
            };
            snap
        });
        let r: (bool, bool, bool, String) = lua
            .load(
                r"local j = flow.request:json()
                  return j.a == t.util.json.null, j.b[1] == t.util.json.null,
                         rawequal(j.a, t.util.json.decode('null')),
                         t.util.json.encode(j)",
            )
            .eval()
            .expect("eval");
        assert!(r.0 && r.1 && r.2, "{r:?}");
        let back: serde_json::Value = serde_json::from_str(&r.3).expect("json");
        assert_eq!(back, serde_json::json!({"a": null, "b": [null]}));
    }

    #[test]
    fn every_edit_in_the_reference_exists_on_a_hook_flow() {
        let rows: Vec<_> = REFERENCE
            .iter()
            .filter(|e| e.availability == Availability::HookOnly && e.name.starts_with("flow"))
            .collect();
        assert!(rows.len() >= 16, "{}", rows.len());
        let (lua, _flow) = hook(Access::Request, snapshot());
        for row in rows {
            let (object, member) = row.name.rsplit_once(':').expect("a method");
            let ok: bool = lua
                .load(format!(
                    "local o = {object}; return o ~= nil and o.{member} ~= nil"
                ))
                .eval()
                .unwrap_or_else(|e| panic!("{}: {e}", row.name));
            assert!(ok, "{} is documented but missing", row.name);
        }
        for field in [
            "method", "target", "path", "query", "url", "host", "port", "scheme",
        ] {
            let summary = crate::api::reference::entry(&format!("flow.request.{field}"))
                .expect("row")
                .summary;
            assert!(summary.contains("Assignable"), "{field}");
        }
    }

    proptest::proptest! {
        #[test]
        fn hostile_bytes_never_panic_and_never_reach_the_wire_unchecked(
            name in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..16),
            value in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..32),
        ) {
            let (lua, flow) = hook(Access::Request, snapshot());
            lua.globals().set("n", lua.create_string(&name).expect("s")).expect("n");
            lua.globals().set("v", lua.create_string(&value).expect("s")).expect("v");
            for code in [
                "flow.request.headers:set(n, v)",
                "flow.request.headers:add(n, v)",
                "flow.request.headers:remove(n)",
                "flow.request.method = v",
                "flow.request.target = v",
                "flow.request.path = v",
                "flow.request.query = v",
                "flow.request.url = v",
                "flow.request.host = v",
                "flow.request:set_body(v)",
                "flow:tag(v)",
                "flow:respond{headers = {{n, v}}, body = v}",
            ] {
                let _ = lua.load(format!("pcall(function() {code} end)")).exec();
            }
            let change = change_of(&flow).expect("change");
            if let Some(out) = change.request {
                for h in &out.request.headers {
                    proptest::prop_assert!(!h.name().is_empty() && h.name().iter().copied().all(is_tchar));
                    proptest::prop_assert!(!h.value().iter().any(|b| matches!(b, b'\r' | b'\n' | 0)));
                }
                let line = out.request.line.expect("line");
                proptest::prop_assert!(!line.target.as_bytes().iter().any(|&b| b <= b' '));
            }
        }
    }
}
