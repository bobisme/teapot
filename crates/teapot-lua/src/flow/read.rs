//! Read access to flow objects (plan 8.2; bn-1px3).
//!
//! A hook (or a check, through `t.flows.get`) gets a
//! [`FlowSnapshot`] (owned data) turned into userdata by [`flow_object`]:
//!
//! - `flow`: id, origin, state, parent, tags, note, session, `in_scope`,
//!   `noise` (bn-39op), error, timing, `request`, `response`.
//! - `flow.request`: method, target, version, URL parts (scheme, host, port,
//!   path, query), `url`, ordered `headers` and `trailers`, the body,
//!   `:text()`, `:json()`, `:form()`, `:query_pairs()`, timing.
//! - `flow.response`: status, reason, version, `headers`, `trailers`, the
//!   body and its readers, timing. `nil` when no response has arrived.
//! - `headers`: `:get`, `:get_all`, `:has`, `:count`, `:names`, `:iter()`,
//!   `pairs()` and `#`; parsed names and values are byte strings in wire
//!   order, with casing and duplicates kept. HTTP/1 parsing removes edge
//!   spaces and tabs from the values.
//!
//! Every byte string is a Lua string: binary safe, never converted lossily.
//! Nothing here interprets captured data as anything but data: bodies and
//! headers are copied into Lua strings, never into code, and every error text
//! is static or a `serde_json` message about syntax (it does not quote the
//! input).
//!
//! A body that is not there says why (`body_state`, from [`BodyState`]) and
//! reads as `nil`, never as an empty string; `:text()`, `:json()` and
//! `:form()` then return `nil` and a reason. In a headers hook the body has
//! not arrived yet: every body reader raises
//! [`crate::error::BODY_NOT_READ`], naming the body hook to use (bn-s57n). The body is the decoded one
//! (content-coding removed); `raw_body` is the wire bytes.
//!
//! A passive check may be given a flow that has not ended (bn-3k31k). Every
//! read whose answer may still change goes through [`View::may_change`], which
//! ends the call: the runner then knows that the call judged nothing, whatever
//! the script did with it, and makes it again when the flow has ended. The
//! test `every_member_is_known_to_be_fixed_or_to_change` lists every member
//! with what settles it; one that is not in its table fails there.
//!
//! The objects are views on one shared [`View`] (bn-1plx): the snapshot as
//! received and a copy-on-write working copy. Building them copies nothing,
//! a body is copied into Lua once, when a script reads it, and until a hook
//! edits the flow the working copy is the received snapshot itself. Every
//! reader reads the working copy, so a read after an edit sees the edit. A
//! JSON `null` read by `:json()` is the same sentinel as `t.util.json.null`.
//! The objects live on the hook (or check) thread only, like the `Lua` that
//! owns them. The write side (bn-1plx, `edit.rs`) adds its methods to these
//! types: mlua allows one `UserData` implementation per type, so each impl
//! here calls into `edit.rs` with one line.
//!
//! Owner: bn-1px3; the shared view and the edit hooks: bn-1plx.

use std::cell::RefCell;
use std::rc::Rc;

use mlua::{
    AnyUserData, Lua, LuaSerdeExt, MetaMethod, UserData, UserDataFields, UserDataMethods, Value,
};
use teapot_core::codec::head::TargetForm;
use teapot_core::flow::{BodyPresence, Headers, Request, Response, Timing};

use super::edit::{self, Access, View};
use crate::api::reference::{ApiEntry, Availability};
use crate::handoff::{BodyState, FlowSnapshot};

/// Which message of the flow an object reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// `flow.request`.
    Request,
    /// `flow.response`.
    Response,
}

impl Side {
    /// `request` or `response`, as a script names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// Turns a snapshot into a read-only `flow` userdata (`t.flows.get`,
/// `flow_error`). Cheap: nothing is copied until a script reads it. A hook
/// that may edit gets [`edit::hook_flow_object`] instead.
///
/// # Errors
///
/// Only when Lua cannot allocate the userdata (the memory limit).
pub fn flow_object(lua: &Lua, snapshot: FlowSnapshot) -> mlua::Result<AnyUserData> {
    edit::hook_flow_object(lua, snapshot, Access::ReadOnly)
}

/// A reference-table row for a field that works in both states. Used by
/// [`crate::api::reference::REFERENCE`] so the rows stay one line each.
#[must_use]
pub const fn entry(name: &'static str, signature: &'static str, summary: &'static str) -> ApiEntry {
    ApiEntry {
        name,
        availability: Availability::Both,
        signature,
        summary,
    }
}

/// The shared view every object of one flow reads and edits.
pub type SharedView = Rc<RefCell<View>>;

/// `flow`.
#[derive(Debug, Clone)]
pub struct FlowObject {
    /// The view, shared with the message objects made from it.
    pub view: SharedView,
}

impl FlowObject {
    /// The working copy as it stands.
    #[must_use]
    pub fn snap(&self) -> Rc<FlowSnapshot> {
        self.view.borrow().current()
    }
}

/// `flow.request` or `flow.response`.
#[derive(Debug, Clone)]
pub struct MessageObject {
    /// The view.
    pub view: SharedView,
    /// Which message.
    pub side: Side,
}

/// A header list: `headers` or `trailers` of one message.
#[derive(Debug, Clone)]
pub struct HeadersObject {
    /// The view.
    pub view: SharedView,
    /// Which message.
    pub side: Side,
    /// Trailers instead of headers.
    pub trailers: bool,
}

impl HeadersObject {
    /// The working copy as it stands.
    #[must_use]
    pub fn snap(&self) -> Rc<FlowSnapshot> {
        self.view.borrow().current()
    }

    fn list<'a>(&self, snap: &'a FlowSnapshot) -> &'a Headers {
        static EMPTY: Headers = Headers::new();
        let flow = &snap.flow;
        let found = match (self.side, self.trailers) {
            (Side::Request, false) => Some(&flow.request.headers),
            (Side::Request, true) => flow.request.trailers.as_ref(),
            (Side::Response, false) => flow.response.as_ref().map(|r| &r.headers),
            (Side::Response, true) => flow.response.as_ref().and_then(|r| r.trailers.as_ref()),
        };
        found.unwrap_or(&EMPTY)
    }
}

impl MessageObject {
    /// The message as it stands, for reading.
    pub(super) fn msg(&self) -> Msg {
        Msg {
            snap: self.view.borrow().current(),
            side: self.side,
        }
    }

    /// The message, for a member whose answer rests on the message's body.
    /// On a flow in progress whose message has not ended, the call ends here
    /// ([`View::may_change`], bn-3k31k). Every such member starts here.
    fn ended(&self) -> mlua::Result<Msg> {
        let m = self.msg();
        let view = self.view.borrow();
        if view.is_open() && m.presence() == BodyPresence::Open {
            view.may_change()?;
        }
        Ok(m)
    }

    /// The message, for a member that says where the request goes
    /// ([`View::may_be_moved`]).
    fn placed(&self) -> mlua::Result<Msg> {
        self.view.borrow().may_be_moved()?;
        Ok(self.msg())
    }

    /// The message, for a body reader called `member`: raises
    /// [`crate::error::BODY_NOT_READ`] in a headers hook (bn-s57n), where
    /// the body has not arrived yet. Every other absent body reads as `nil`
    /// (a `t.flows.list` item's `not_read` body too).
    fn body_reader(&self, member: &str) -> mlua::Result<Msg> {
        let m = self.ended()?;
        if matches!(m.state(), BodyState::NotRead) && self.view.borrow().headers_phase() {
            let api = format!("flow.{}{member}", self.side.as_str());
            return Err(crate::error::raised(
                crate::error::Reason::BodyNotRead.error(
                    crate::error::body_not_read(&api, self.side == Side::Response),
                    None,
                ),
            ));
        }
        Ok(m)
    }
}

/// One message of the working copy, held for the length of one read.
pub(super) struct Msg {
    snap: Rc<FlowSnapshot>,
    side: Side,
}

impl Msg {
    fn request(&self) -> &Request {
        &self.snap.flow.request
    }

    fn response(&self) -> Option<&Response> {
        self.snap.flow.response.as_ref()
    }

    fn state(&self) -> &BodyState {
        match self.side {
            Side::Request => &self.snap.request_body,
            Side::Response => &self.snap.response_body,
        }
    }

    /// What the record can say of the body.
    fn presence(&self) -> BodyPresence {
        match self.side {
            Side::Request => self.snap.flow.request_body_presence(),
            Side::Response => self.snap.flow.response_body_presence(),
        }
    }

    fn timing(&self) -> Option<&Timing> {
        match self.side {
            Side::Request => Some(&self.request().timing),
            Side::Response => self.response().map(|r| &r.timing),
        }
    }

    pub(super) fn headers(&self) -> &Headers {
        match self.side {
            Side::Request => &self.request().headers,
            Side::Response => self.response().map_or_else(
                || {
                    static EMPTY: Headers = Headers::new();
                    &EMPTY
                },
                |r| &r.headers,
            ),
        }
    }

    pub(super) fn target(&self) -> Option<&[u8]> {
        self.request()
            .line
            .as_ref()
            .map(|l| l.target.as_bytes())
            .filter(|_| self.side == Side::Request)
    }

    fn method(&self) -> Option<&[u8]> {
        self.request()
            .method()
            .filter(|_| self.side == Side::Request)
    }

    fn url_parts(&self) -> Option<UrlParts<'_>> {
        split_target(self.target()?, self.method()?)
    }

    fn completeness(&self) -> Option<&'static str> {
        let body = match self.side {
            Side::Request => self.request().body.as_ref(),
            Side::Response => self.response().and_then(|r| r.body.as_ref()),
        };
        body.map(|b| b.completeness.as_str())
    }

    /// The decoded body, or why there is none.
    fn decoded(&self) -> Result<&[u8], String> {
        match self.state() {
            BodyState::Buffered { decoded, .. } => Ok(decoded),
            other => Err(format!("body is not available: {}", state_name(other))),
        }
    }

    fn content_type(&self) -> Option<&[u8]> {
        self.headers().get(b"content-type")
    }
}

/// The `body_state` spelling.
pub(super) const fn state_name(state: &BodyState) -> &'static str {
    match state {
        BodyState::None => "none",
        BodyState::Buffered { .. } => "buffered",
        BodyState::NotRead => "not_read",
        BodyState::Streamed => "streamed",
        BodyState::TooLarge => "too_large",
        BodyState::Pending => "pending",
    }
}

/// The parts of a request target.
#[derive(Debug, PartialEq, Eq)]
struct UrlParts<'a> {
    path: &'a [u8],
    query: Option<&'a [u8]>,
}

/// Splits a request target into path and query. Origin-form (`/a?b`),
/// absolute-form (`http://h/a?b`, authority dropped) and `*` have a path; an
/// authority-form target (`CONNECT`) has none. A fragment is not part of
/// either.
fn split_target<'a>(target: &'a [u8], method: &[u8]) -> Option<UrlParts<'a>> {
    if method.eq_ignore_ascii_case(b"CONNECT") {
        return None;
    }
    let after_authority = absolute_rest(target).map(|after_scheme| {
        let end = after_scheme
            .iter()
            .position(|&b| matches!(b, b'/' | b'?' | b'#'))
            .unwrap_or(after_scheme.len());
        &after_scheme[end..]
    });
    let rest = after_authority.unwrap_or(target);
    let rest = rest
        .iter()
        .position(|&b| b == b'#')
        .map_or(rest, |hash| &rest[..hash]);
    let (path, query) = rest
        .iter()
        .position(|&b| b == b'?')
        .map_or((rest, None), |q| (&rest[..q], Some(&rest[q + 1..])));
    // `http://host` has no path here; the path is then the one the origin is
    // sent: `/`, or `*` for OPTIONS (bn-sqkk7). Decided on all that follows
    // the authority, as the serializer does: with a fragment there it is `/`.
    let path: &[u8] = match after_authority {
        Some(all) if path.is_empty() => match &*TargetForm::for_origin(method, all) {
            b"*" => b"*",
            _ => b"/",
        },
        _ => path,
    };
    Some(UrlParts { path, query })
}

/// What follows `scheme://` in an absolute-form target.
pub(super) fn absolute_rest(target: &[u8]) -> Option<&[u8]> {
    let at = target.windows(3).position(|w| w == b"://")?;
    let scheme = &target[..at];
    let valid = !scheme.is_empty()
        && scheme[0].is_ascii_alphabetic()
        && scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    valid.then(|| &target[at + 3..])
}

/// `scheme://host[:port]path[?query]`, bytes; the port is left out when it
/// is the scheme's default. `None` without a destination or a path.
fn full_url(msg: &Msg) -> Option<Vec<u8>> {
    let dest = msg.snap.flow.destination.as_ref()?;
    let parts = msg.url_parts()?;
    let mut url = Vec::with_capacity(32 + parts.path.len());
    url.extend_from_slice(dest.scheme.as_str().as_bytes());
    url.extend_from_slice(b"://");
    if dest.host.contains(':') {
        url.push(b'[');
        url.extend_from_slice(dest.host.as_bytes());
        url.push(b']');
    } else {
        url.extend_from_slice(dest.host.as_bytes());
    }
    let default = if dest.scheme.as_str() == "https" {
        443
    } else {
        80
    };
    if dest.port != default {
        url.push(b':');
        url.extend_from_slice(dest.port.to_string().as_bytes());
    }
    url.extend_from_slice(parts.path);
    if let Some(query) = parts.query {
        url.push(b'?');
        url.extend_from_slice(query);
    }
    Some(url)
}

/// Decodes `application/x-www-form-urlencoded` (or a query string) into
/// ordered name and value bytes. `+` is a space; a `%` that is not followed
/// by two hex digits stays as it is. Empty segments are skipped; a segment
/// without `=` has an empty value.
fn parse_pairs(input: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    input
        .split(|&b| b == b'&')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let (name, value) = segment
                .iter()
                .position(|&b| b == b'=')
                .map_or((segment, &b""[..]), |eq| {
                    (&segment[..eq], &segment[eq + 1..])
                });
            (percent_decode(name), percent_decode(value))
        })
        .collect()
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    fn hex(b: u8) -> Option<u8> {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let decoded = input
                    .get(i + 1)
                    .zip(input.get(i + 2))
                    .and_then(|(&h, &l)| Some(hex(h)? << 4 | hex(l)?));
                if let Some(byte) = decoded {
                    out.push(byte);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            other => out.push(other),
        }
        i += 1;
    }
    out
}

/// A pair list as a Lua array of `{name = ..., value = ...}` tables.
fn pairs_table(lua: &Lua, pairs: &[(Vec<u8>, Vec<u8>)]) -> mlua::Result<mlua::Table> {
    let list = lua.create_table_with_capacity(pairs.len(), 0)?;
    for (i, (name, value)) in pairs.iter().enumerate() {
        let item = lua.create_table_with_capacity(0, 2)?;
        item.set("name", lua.create_string(name)?)?;
        item.set("value", lua.create_string(value)?)?;
        list.raw_set(i + 1, item)?;
    }
    Ok(list)
}

/// The charset parameter of a `Content-Type`, when it is a plain token.
fn charset(content_type: Option<&[u8]>) -> Option<String> {
    let value = content_type?;
    let lower = value.to_ascii_lowercase();
    let at = lower.windows(8).position(|w| w == b"charset=")?;
    let rest = &lower[at + 8..];
    let rest = rest.strip_prefix(b"\"").unwrap_or(rest);
    let end = rest
        .iter()
        .position(|&b| matches!(b, b';' | b'"' | b' ' | b'\t'))
        .unwrap_or(rest.len());
    String::from_utf8(rest[..end].to_vec()).ok()
}

/// The body as text: UTF-8 (a leading byte-order mark dropped) or, when the
/// `Content-Type` says so, Latin-1. Anything else is not guessed.
fn body_text(bytes: &[u8], content_type: Option<&[u8]>) -> Result<String, String> {
    match charset(content_type).as_deref() {
        None | Some("utf-8" | "utf8" | "us-ascii" | "ascii") => {
            let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|e| format!("body is not valid UTF-8 (at byte {})", e.valid_up_to()))
        }
        Some("iso-8859-1" | "latin1" | "latin-1") => {
            Ok(bytes.iter().map(|&b| char::from(b)).collect())
        }
        Some(_) => Err("body has a charset :text() does not decode; read .body".to_owned()),
    }
}

/// The error pair of a reader: `nil, reason`.
fn failure(reason: impl Into<String>) -> (Value, Option<String>) {
    (Value::Nil, Some(reason.into()))
}

fn timing_table(lua: &Lua, timing: &Timing) -> mlua::Result<mlua::Table> {
    let table = lua.create_table_with_capacity(0, 3)?;
    // Timing's serde form is RFC 3339 text; reuse it so Lua sees the same
    // strings as `--json`.
    if let Ok(serde_json::Value::Object(map)) = serde_json::to_value(timing) {
        for (key, value) in map {
            if let serde_json::Value::String(text) = value {
                table.set(key, text)?;
            }
        }
    }
    Ok(table)
}

/// `timing` of a message of `view`. The table is a copy, so what it lacks
/// cannot be noted when a script looks for it: on a flow in progress a message
/// with no end time yet is a read that may change, whichever time is wanted.
/// The one a check needs before the end has a member of its own
/// (`flow.response.headers_done`).
fn message_timing(
    lua: &Lua,
    view: &SharedView,
    timing: Option<&Timing>,
) -> mlua::Result<Option<mlua::Table>> {
    if timing.is_none_or(|t| t.body_done.is_none()) {
        view.borrow().may_change()?;
    }
    timing.map(|t| timing_table(lua, t)).transpose()
}

impl UserData for FlowObject {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        fields.add_field_method_get("id", |_, this| Ok(this.snap().flow.id.0));
        fields.add_field_method_get("origin", |_, this| Ok(this.snap().flow.origin.as_str()));
        // A flow in progress ends in another state (bn-3k31k).
        fields.add_field_method_get("state", |_, this| {
            this.view.borrow().may_change()?;
            Ok(this.snap().flow.state.as_str())
        });
        fields.add_field_method_get("parent", |_, this| Ok(this.snap().flow.parent.map(|p| p.0)));
        // A stage or the end of the flow may add a tag or set the note.
        fields.add_field_method_get("tags", |lua, this| {
            this.view.borrow().may_change()?;
            // The flow's tags and the ones hooks added (bn-1plx), sorted.
            let tags = this.view.borrow().tags_now();
            let table = lua.create_table_with_capacity(tags.len(), 0)?;
            for (i, tag) in tags.iter().enumerate() {
                table.raw_set(i + 1, tag.as_str())?;
            }
            Ok(table)
        });
        fields.add_field_method_get("note", |_, this| {
            this.view.borrow().may_change()?;
            Ok(this.view.borrow().note_now())
        });
        fields.add_field_method_get("session", |_, this| {
            this.view.borrow().may_be_moved()?;
            Ok(this.snap().flow.annotations.session.clone())
        });
        fields.add_field_method_get("in_scope", |_, this| {
            this.view.borrow().may_be_moved()?;
            Ok(this.snap().in_scope)
        });
        // bn-39op: the noise class (bn-272e), as `noise:` reads it.
        fields.add_field_method_get("noise", |_, this| {
            this.view.borrow().may_be_moved()?;
            Ok(this.snap().flow.annotations.noise.as_str())
        });
        fields.add_field_method_get("error", |_, this| {
            this.view.borrow().may_change()?;
            Ok(this.snap().flow.error.clone())
        });
        fields.add_field_method_get("timing", |lua, this| {
            let snap = this.snap();
            let table = lua.create_table_with_capacity(0, 2)?;
            let of = |timing| message_timing(lua, &this.view, timing);
            table.set("request", of(Some(&snap.flow.request.timing))?)?;
            table.set(
                "response",
                of(snap.flow.response.as_ref().map(|r| &r.timing))?,
            )?;
            Ok(table)
        });
        fields.add_field_method_get("request", |lua, this| {
            lua.create_userdata(MessageObject {
                view: Rc::clone(&this.view),
                side: Side::Request,
            })
        });
        fields.add_field_method_get("response", |lua, this| {
            if this.snap().flow.response.is_none() {
                // None yet, on a flow in progress (bn-3k31k).
                this.view.borrow().may_change()?;
            }
            this.snap()
                .flow
                .response
                .as_ref()
                .map(|_| {
                    lua.create_userdata(MessageObject {
                        view: Rc::clone(&this.view),
                        side: Side::Response,
                    })
                })
                .transpose()
        });
        // bn-1plx: flow.note = text.
        edit::flow_fields(fields);
        // bn-2nel: `flow.message` in a `websocket_message` hook.
        super::message::flow_field(fields);
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| {
            Ok(format!("flow {}", this.snap().flow.id.0))
        });
        // bn-1plx: flow:tag, :drop, :respond, :intercept.
        edit::flow_methods(methods);
    }
}

impl UserData for MessageObject {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        // Request line.
        fields.add_field_method_get("method", |lua, this| {
            this.msg()
                .method()
                .map(|m| lua.create_string(m))
                .transpose()
        });
        fields.add_field_method_get("target", |lua, this| {
            this.msg()
                .target()
                .map(|t| lua.create_string(t))
                .transpose()
        });
        fields.add_field_method_get("scheme", |_, this| {
            Ok(this
                .placed()?
                .snap
                .flow
                .destination
                .as_ref()
                .filter(|_| this.side == Side::Request)
                .map(|d| d.scheme.as_str()))
        });
        fields.add_field_method_get("host", |_, this| {
            Ok(this
                .placed()?
                .snap
                .flow
                .destination
                .as_ref()
                .filter(|_| this.side == Side::Request)
                .map(|d| d.host.clone()))
        });
        fields.add_field_method_get("port", |_, this| {
            Ok(this
                .placed()?
                .snap
                .flow
                .destination
                .as_ref()
                .filter(|_| this.side == Side::Request)
                .map(|d| d.port))
        });
        fields.add_field_method_get("path", |lua, this| {
            this.msg()
                .url_parts()
                .map(|p| lua.create_string(p.path))
                .transpose()
        });
        fields.add_field_method_get("query", |lua, this| {
            this.msg()
                .url_parts()
                .and_then(|p| p.query)
                .map(|q| lua.create_string(q))
                .transpose()
        });
        fields.add_field_method_get("url", |lua, this| {
            full_url(&this.placed()?)
                .map(|u| lua.create_string(u))
                .transpose()
        });
        // Status line.
        fields.add_field_method_get("status", |_, this| {
            Ok(this
                .msg()
                .response()
                .filter(|_| this.side == Side::Response)
                .and_then(Response::status))
        });
        fields.add_field_method_get("reason", |lua, this| {
            this.msg()
                .response()
                .filter(|_| this.side == Side::Response)
                .and_then(|r| r.line.as_ref())
                .map(|l| lua.create_string(l.reason.as_bytes()))
                .transpose()
        });
        // bn-3k31k: known as soon as there is a response, unlike `timing`.
        fields.add_field_method_get("headers_done", |lua, this| {
            let m = this.msg();
            let timing = m.timing().filter(|_| this.side == Side::Response);
            timing
                .map(|t| timing_table(lua, t)?.get::<Option<String>>("headers_done"))
                .transpose()
                .map(Option::flatten)
        });
        shared_fields(fields);
        // bn-1plx: assignable request line, URL parts and status line.
        edit::message_fields(fields);
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("text", |lua, this, ()| {
            let m = this.body_reader(":text")?;
            match m.decoded().and_then(|b| body_text(b, m.content_type())) {
                Ok(text) => Ok((Value::String(lua.create_string(text)?), None)),
                Err(reason) => Ok(failure(reason)),
            }
        });
        methods.add_method("json", |lua, this, ()| {
            let m = this.body_reader(":json")?;
            let bytes = match m.decoded() {
                Ok(b) => b,
                Err(reason) => return Ok(failure(reason)),
            };
            match serde_json::from_slice::<serde_json::Value>(bytes) {
                // `to_value` writes JSON null as `lua.null()`, the value
                // `t.util.json.null` holds: one sentinel (bn-1plx test).
                Ok(value) => Ok((lua.to_value(&value)?, None)),
                Err(e) => Ok(failure(format!("invalid JSON: {e}"))),
            }
        });
        methods.add_method("form", |lua, this, ()| {
            let m = this.body_reader(":form")?;
            let bytes = match m.decoded() {
                Ok(b) => b,
                Err(reason) => return Ok(failure(reason)),
            };
            if let Some(kind) = m.content_type() {
                let kind = kind.to_ascii_lowercase();
                if kind.starts_with(b"multipart/") {
                    return Ok(failure("multipart bodies are not supported by :form()"));
                }
                if !kind.is_empty() && !kind.starts_with(b"application/x-www-form-urlencoded") {
                    return Ok(failure(
                        "content-type is not application/x-www-form-urlencoded",
                    ));
                }
            }
            Ok((Value::Table(pairs_table(lua, &parse_pairs(bytes))?), None))
        });
        methods.add_method("query_pairs", |lua, this, ()| {
            let m = this.msg();
            let query = m.url_parts().and_then(|p| p.query).unwrap_or_default();
            pairs_table(lua, &parse_pairs(query))
        });
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| {
            Ok(match this.side {
                Side::Request => "flow.request",
                Side::Response => "flow.response",
            })
        });
        // bn-1plx: set_body, set_json, set_form.
        edit::message_methods(methods);
    }
}

/// Fields both messages have: version, headers, bodies, timing.
fn shared_fields<F: UserDataFields<MessageObject>>(fields: &mut F) {
    fields.add_field_method_get("version", |lua, this| {
        let m = this.msg();
        let version = match this.side {
            Side::Request => m.request().line.as_ref().map(|l| l.version.as_bytes()),
            Side::Response => m
                .response()
                .and_then(|r| r.line.as_ref())
                .map(|l| l.version.as_bytes()),
        };
        version.map(|v| lua.create_string(v)).transpose()
    });
    fields.add_field_method_get("headers", |lua, this| {
        lua.create_userdata(HeadersObject {
            view: Rc::clone(&this.view),
            side: this.side,
            trailers: false,
        })
    });
    fields.add_field_method_get("trailers", |lua, this| {
        let m = this.ended()?;
        let has = match this.side {
            Side::Request => m.request().trailers.is_some(),
            Side::Response => m.response().is_some_and(|r| r.trailers.is_some()),
        };
        has.then(|| {
            lua.create_userdata(HeadersObject {
                view: Rc::clone(&this.view),
                side: this.side,
                trailers: true,
            })
        })
        .transpose()
    });
    fields.add_field_method_get("body", |lua, this| {
        match this.body_reader(".body")?.state() {
            BodyState::Buffered { decoded, .. } => lua.create_string(decoded).map(Some),
            _ => Ok(None),
        }
    });
    fields.add_field_method_get("raw_body", |lua, this| {
        match this.body_reader(".raw_body")?.state() {
            BodyState::Buffered { decoded, raw } => lua
                .create_string(raw.as_deref().unwrap_or(decoded))
                .map(Some),
            _ => Ok(None),
        }
    });
    fields.add_field_method_get("body_state", |_, this| {
        Ok(state_name(this.ended()?.state()))
    });
    fields.add_field_method_get("body_complete", |_, this| {
        let m = this.ended()?;
        Ok(matches!(m.state(), BodyState::Buffered { .. })
            .then(|| m.completeness().is_none_or(|c| c == "complete")))
    });
    fields.add_field_method_get("timing", |lua, this| {
        message_timing(lua, &this.view, this.msg().timing())
    });
}

impl UserData for HeadersObject {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("get", |lua, this, name: mlua::LuaString| {
            let snap = this.snap();
            this.list(&snap)
                .get(&name.as_bytes())
                .map(|v| lua.create_string(v))
                .transpose()
        });
        methods.add_method("get_all", |lua, this, name: mlua::LuaString| {
            let snap = this.snap();
            let list = lua.create_table()?;
            for (i, value) in this.list(&snap).get_all(&name.as_bytes()).enumerate() {
                list.raw_set(i + 1, lua.create_string(value)?)?;
            }
            Ok(list)
        });
        methods.add_method("has", |_, this, name: mlua::LuaString| {
            Ok(this.list(&this.snap()).contains(&name.as_bytes()))
        });
        methods.add_method("count", |_, this, name: mlua::LuaString| {
            Ok(this.list(&this.snap()).count(&name.as_bytes()))
        });
        methods.add_method("names", |lua, this, ()| {
            // Distinct names (ASCII case-insensitive), first spelling, first
            // position.
            let snap = this.snap();
            let mut seen: Vec<&[u8]> = Vec::new();
            let list = lua.create_table()?;
            for header in this.list(&snap) {
                let name = header.name();
                if !seen.iter().any(|s| s.eq_ignore_ascii_case(name)) {
                    seen.push(name);
                    list.raw_set(seen.len(), lua.create_string(name)?)?;
                }
            }
            Ok(list)
        });
        methods.add_method("iter", |lua, this, ()| iterator(lua, this));
        methods.add_meta_method(MetaMethod::Pairs, |lua, this, ()| {
            Ok((iterator(lua, this)?, Value::Nil, Value::Nil))
        });
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| {
            Ok(this.list(&this.snap()).len())
        });
        // bn-1plx: set, add, remove.
        edit::headers_methods(methods);
    }
}

/// `for name, value in headers:iter()`: every header, in wire order,
/// duplicates included. Each step reads the list as it stands then.
fn iterator(lua: &Lua, this: &HeadersObject) -> mlua::Result<mlua::Function> {
    let this = this.clone();
    let mut next = 0_usize;
    lua.create_function_mut(move |lua, _: mlua::MultiValue| {
        let snap = this.snap();
        let Some(header) = this.list(&snap).as_slice().get(next) else {
            return Ok((Value::Nil, Value::Nil));
        };
        next += 1;
        Ok((
            Value::String(lua.create_string(header.name())?),
            Value::String(lua.create_string(header.value())?),
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_core::flow::connection::Scheme;
    use teapot_core::flow::{
        Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, HttpVersion,
        Origin, Provenance, RequestLine, StatusLine, WireBytes,
    };

    fn timing(json: &str) -> Timing {
        serde_json::from_str(json).expect("timing")
    }

    fn snapshot(target: &str) -> FlowSnapshot {
        let request = Request {
            line: Some(RequestLine {
                method: "POST".into(),
                target: target.into(),
                version: HttpVersion::Http11,
            }),
            headers: [
                (&b"Host"[..], &b"api.example.com"[..]),
                (b"Cookie", b"a=1"),
                (b"X-Dup", b"one"),
                (b"x-dup", b"two"),
                (b"X-Bin", b"\xff\xfe\x00z"),
                (b"Cookie", b"b=2"),
            ]
            .into_iter()
            .collect(),
            body: Some(Body::complete_bytes(b"{}".to_vec())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: timing(
                r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
            ),
        };
        let response = Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 404,
                reason: "Not Found".into(),
            }),
            headers: std::iter::once(("Content-Type", "text/plain")).collect(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: timing(
                r#"{"start":"2026-11-19T10:00:01Z","headers_done":"2026-11-19T10:00:02Z","body_done":null}"#,
            ),
        };
        let mut annotations = Annotations::default();
        annotations.tags.insert("zeta".to_owned());
        annotations.tags.insert("alpha".to_owned());
        annotations.note = Some("n".to_owned());
        FlowSnapshot {
            flow: Flow {
                http_version: None,
                h2_stream: None,
                id: FlowId(7),
                state: FlowState::Complete,
                origin: Origin::Replay,
                parent: Some(FlowId(3)),
                provenance: Provenance::Relayed,
                destination: Some(Destination {
                    scheme: Scheme::Https,
                    host: "api.example.com".to_owned(),
                    port: 8443,
                }),
                connection: ConnectionFacts::default(),
                request,
                request_sent: None,
                response: Some(response),
                response_sent: None,
                tunnel: None,
                websocket: None,
                error: None,
                annotations,
            },
            request_body: BodyState::Buffered {
                decoded: b"{}".to_vec(),
                raw: None,
            },
            response_body: BodyState::Streamed,
            in_scope: true,
        }
    }

    fn with_flow<R: mlua::FromLuaMulti>(snap: FlowSnapshot, code: &str) -> R {
        let lua = Lua::new();
        lua.globals()
            .set("flow", flow_object(&lua, snap).expect("object"))
            .expect("global");
        lua.load(code).eval::<R>().unwrap_or_else(|e| panic!("{e}"))
    }

    /// Runs `code` and returns every result as bytes (nil as `None`), so
    /// non-UTF-8 values can be compared exactly.
    fn bytes_of(snap: FlowSnapshot, code: &str) -> Vec<Option<Vec<u8>>> {
        let lua = Lua::new();
        lua.globals()
            .set("flow", flow_object(&lua, snap).expect("object"))
            .expect("global");
        let values: mlua::MultiValue = lua.load(code).eval().expect("eval");
        values
            .iter()
            .map(|v| match v {
                Value::String(s) => Some(s.as_bytes().to_vec()),
                Value::Nil => None,
                Value::Integer(n) => Some(n.to_string().into_bytes()),
                Value::Boolean(b) => Some(b.to_string().into_bytes()),
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    fn run<R: mlua::FromLuaMulti>(code: &str) -> R {
        with_flow(snapshot("/a/b?x=1&y=%41+b"), code)
    }

    /// What settles the answer of a member on a flow in progress.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Settles {
        /// Nothing changes it.
        Start,
        /// The response head: where the request goes, and what follows from
        /// that and from the heads.
        Head,
        /// The end of its message.
        Message(Side),
        /// Only the end of the flow.
        End,
    }

    /// Every member a check can read, with what settles it. A new one is
    /// listed here, or the test below fails.
    const MEMBERS: &[(Settles, &[&str])] = &[
        (
            Settles::Start,
            &[
                "flow.id",
                "flow.origin",
                "flow.parent",
                // Only in a `websocket_message` hook.
                "flow.message",
                "flow.request",
                "flow.request.method",
                "flow.request.target",
                "flow.request.path",
                "flow.request.query",
                "flow.request:query_pairs",
                "flow.request.version",
                "flow.request.headers",
                "flow.request.headers:get",
                "flow.request.headers:get_all",
                "flow.request.headers:has",
                "flow.request.headers:count",
                "flow.request.headers:names",
                "flow.request.headers:iter",
            ],
        ),
        (
            Settles::Head,
            &[
                "flow.session",
                "flow.in_scope",
                "flow.noise",
                "flow.request.scheme",
                "flow.request.host",
                "flow.request.port",
                "flow.request.url",
                "flow.response",
                "flow.response.status",
                "flow.response.reason",
                "flow.response.version",
                "flow.response.headers_done",
                "flow.response.headers",
                "flow.response.headers:get",
                "flow.response.headers:get_all",
                "flow.response.headers:has",
                "flow.response.headers:count",
                "flow.response.headers:names",
                "flow.response.headers:iter",
            ],
        ),
        (
            Settles::Message(Side::Request),
            &[
                "flow.request.trailers",
                "flow.request.body",
                "flow.request.raw_body",
                "flow.request.body_state",
                "flow.request.body_complete",
                "flow.request.timing",
                "flow.request:text",
                "flow.request:json",
                "flow.request:form",
            ],
        ),
        (
            Settles::Message(Side::Response),
            &[
                "flow.response.trailers",
                "flow.response.body",
                "flow.response.raw_body",
                "flow.response.body_state",
                "flow.response.body_complete",
                "flow.response.timing",
                "flow.response:text",
                "flow.response:json",
                "flow.response:form",
                // Both messages; the response ends last.
                "flow.timing",
            ],
        ),
        (
            Settles::End,
            &["flow.state", "flow.tags", "flow.note", "flow.error"],
        ),
    ];

    /// The methods of a hook's flow, which a read-only object refuses.
    const EDITS: &[&str] = &[
        "flow:tag",
        "flow:drop",
        "flow:respond",
        "flow:intercept",
        "flow:stream",
    ];

    /// One flow as it goes: held with no response; its response head in; its
    /// request ended; its response ended; ended. Everything that can change
    /// between two of them does.
    fn stages() -> [FlowSnapshot; 5] {
        let body = || BodyState::Buffered {
            decoded: b"{}".to_vec(),
            raw: None,
        };
        let trailers = || Some(std::iter::once(("T", "1")).collect());
        let mut held = snapshot("/a?q=1");
        held.flow.state = FlowState::Intercepted;
        held.flow.request.headers.push("Content-Length", "2");
        held.flow.request.body = None;
        held.request_body = BodyState::Pending;
        held.response_body = BodyState::Pending;
        let response = held.flow.response.take();
        // Sent elsewhere than it was going, as a session.
        let mut headed = held.clone();
        headed.flow.state = FlowState::Live;
        headed.flow.response = response;
        let to = headed.flow.destination.as_mut().expect("destination");
        (to.scheme, to.port) = (Scheme::Http, 81);
        to.host = "other.example.com".to_owned();
        headed.in_scope = !held.in_scope;
        headed.flow.annotations.session = Some("admin".to_owned());
        headed.flow.annotations.noise = teapot_core::noise::NoiseClass::Static;
        let mut sent = headed.clone();
        let request = &mut sent.flow.request;
        request.trailers = trailers();
        request.body = Some(Body::complete_bytes(b"{}".to_vec()));
        request.timing.body_done = Some(request.timing.start);
        sent.request_body = body();
        let mut answered = sent.clone();
        let response = answered.flow.response.as_mut().expect("response");
        response.trailers = trailers();
        response.body = Some(Body::complete_bytes(b"{}".to_vec()));
        response.timing.body_done = Some(response.timing.start);
        answered.response_body = body();
        let mut ended = answered.clone();
        ended.flow.state = FlowState::Interrupted;
        ended.flow.error = Some("cut".to_owned());
        ended.flow.annotations.tags.insert("late".to_owned());
        ended.flow.annotations.note = Some("late".to_owned());
        [held, headed, sent, answered, ended]
    }

    /// bn-3k31k: a check is stopped at a read whose answer may still change,
    /// for every member there is, and at no other: one that does not stop it
    /// answers the same when the flow has ended.
    #[test]
    fn every_member_is_known_to_be_fixed_or_to_change() {
        const SHOW: &str = r#"
            local function show(v)
              if type(v) == "userdata" then
                local parts = {}
                if pcall(function()
                  for name, value in v:iter() do parts[#parts + 1] = name .. "=" .. value end
                end) then return table.concat(parts, ";") end
                return tostring(v)
              end
              if type(v) == "function" then return "function" end
              if type(v) ~= "table" then return tostring(v) end
              local parts = {}
              for key, value in pairs(v) do parts[#parts + 1] = tostring(key) .. "=" .. show(value) end
              table.sort(parts)
              return "{" .. table.concat(parts, ",") .. "}"
            end
            return function(f) return show({ pcall(f) }) end
        "#;
        let mut listed: Vec<&str> = MEMBERS.iter().flat_map(|(_, m)| *m).copied().collect();
        let mut members: Vec<&str> = crate::api::reference::REFERENCE
            .iter()
            .map(|entry| entry.name)
            .filter(|name| name.starts_with("flow.") || name.starts_with("flow:"))
            .filter(|name| {
                let last = name.rsplit([':', '.']).next().unwrap_or_default();
                !(last.starts_with("set") || matches!(last, "add" | "remove"))
            })
            .filter(|name| !EDITS.contains(name))
            .collect();
        listed.sort_unstable();
        members.sort_unstable();
        assert_eq!(listed, members, "a member not in MEMBERS, or gone");
        // Nor is there one the reference does not have.
        let code = include_str!("read.rs");
        let code = &code[..code.find("mod tests {").expect("tests")];
        for call in ["add_field_method_get(\"", "add_method(\""] {
            for name in code.split(call).skip(1).filter_map(|c| c.split('"').next()) {
                let ends = |m: &&str| m.rsplit([':', '.']).next() == Some(name);
                assert!(listed.iter().any(ends), "{name} is not in MEMBERS");
            }
        }

        let lua = Lua::new();
        let show: mlua::Function = lua.load(SHOW).eval().expect("show");
        // The answer, and whether it asked for what may change.
        let read = |snap: &FlowSnapshot, member: &str| {
            let asked = (!snap.flow.state.is_final()).then(crate::handoff::Asked::default);
            let flow = edit::open_flow_object(&lua, snap.clone(), asked.clone()).expect("flow");
            lua.globals().set("flow", flow).expect("global");
            let call = match member.rsplit_once(':') {
                Some((_, "get" | "get_all" | "has" | "count")) => format!("{member}('X-Dup')"),
                Some(_) => format!("{member}()"),
                None => member.to_owned(),
            };
            let read: mlua::Function = lua
                .load(format!("return function() return {call} end"))
                .eval()
                .expect(&call);
            let answer: mlua::LuaString = show.call(read).expect(&call);
            let answer = String::from_utf8_lossy(&answer.as_bytes()).into_owned();
            (answer, asked.is_some_and(|asked| asked.get()))
        };
        let [held, headed, sent, answered, ended] = stages();
        for (settles, members) in MEMBERS {
            let settled_from = match settles {
                Settles::Start => 0,
                Settles::Head => 1,
                Settles::Message(Side::Request) => 2,
                Settles::Message(Side::Response) => 3,
                Settles::End => 4,
            };
            for member in *members {
                let (last, _) = read(&ended, member);
                assert!(!last.contains(edit::STOPPED), "{member}: {last}");
                for (stage, snap) in [&held, &headed, &sent, &answered].into_iter().enumerate() {
                    let (answer, asked) = read(snap, member);
                    if stage < settled_from {
                        assert!(asked, "{member} may change after stage {stage}: {answer}");
                        assert!(answer.contains(edit::STOPPED), "{member}: {answer}");
                    } else {
                        assert!(!asked, "{member} is settled at stage {stage}");
                        assert_eq!(answer, last, "{member} changed after stage {stage}");
                    }
                }
            }
        }
        // A script that catches it does not take the ask back.
        assert!(
            read(
                &headed,
                "(function() pcall(function() return flow.tags end) end)()"
            )
            .1
        );
        // The time of the head is the one `timing` has.
        assert_eq!(
            read(&headed, "flow.response.headers_done").0,
            read(&ended, "flow.response.timing.headers_done").0
        );
    }

    #[test]
    fn flow_fields() {
        let (id, origin, state, parent, note, scope): (u64, String, String, u64, String, bool) =
            run("return flow.id, flow.origin, flow.state, flow.parent, flow.note, flow.in_scope");
        assert_eq!(
            (
                id,
                origin.as_str(),
                state.as_str(),
                parent,
                note.as_str(),
                scope
            ),
            (7, "replay", "complete", 3, "n", true)
        );
        let tags: Vec<String> = run("return flow.tags");
        assert_eq!(tags, ["alpha", "zeta"]);
        let unset: (Option<String>, Option<String>) = run("return flow.session, flow.error");
        assert_eq!(unset, (None, None));
        let noise: String = run("return flow.noise");
        assert_eq!(noise, "none");
        let mut browser_flow = snapshot("/");
        browser_flow.flow.annotations.noise = teapot_core::noise::NoiseClass::Browser;
        let noise: String = with_flow(browser_flow, "return flow.noise");
        assert_eq!(noise, "browser");
        let (a, b, c): (String, String, Option<String>) = run(
            "return flow.timing.request.start, flow.timing.response.headers_done, flow.timing.response.body_done",
        );
        assert_eq!(a, "2026-11-19T10:00:00Z");
        assert_eq!(b, "2026-11-19T10:00:02Z");
        assert_eq!(c, None);
    }

    #[test]
    fn request_line_and_url_parts() {
        let r: (String, String, String, u16, String, String, String, String) = run(
            "local r = flow.request; return r.method, r.scheme, r.host, r.port, r.path, r.query, r.target, r.url",
        );
        assert_eq!(r.0, "POST");
        assert_eq!(r.1, "https");
        assert_eq!(r.2, "api.example.com");
        assert_eq!(r.3, 8443);
        assert_eq!(r.4, "/a/b");
        assert_eq!(r.5, "x=1&y=%41+b");
        assert_eq!(r.6, "/a/b?x=1&y=%41+b");
        assert_eq!(r.7, "https://api.example.com:8443/a/b?x=1&y=%41+b");
        let version: String = run("return flow.request.version");
        assert_eq!(version, "HTTP/1.1");
    }

    /// bn-sqkk7: the path is the one the origin is sent.
    #[test]
    fn options_for_a_whole_server_has_the_path_star() {
        for (method, target, path, query) in [
            ("OPTIONS", "http://h", "*", None),
            ("OPTIONS", "http://h#f", "/", None),
            ("OPTIONS", "http://h#", "/", None),
            ("OPTIONS", "http://h#f?x", "/", None),
            ("OPTIONS", "http://h?x", "/", Some("x")),
            ("OPTIONS", "http://h?x#f", "/", Some("x")),
            ("OPTIONS", "*", "*", None),
            ("GET", "http://h", "/", None),
            ("GET", "http://h#f", "/", None),
            ("GET", "http://h#", "/", None),
            ("GET", "http://h?x", "/", Some("x")),
            ("GET", "http://h/a#f", "/a", None),
            ("GET", "/a?x#f", "/a", Some("x")),
        ] {
            let parts = split_target(target.as_bytes(), method.as_bytes()).expect("a path");
            assert_eq!(
                (parts.path, parts.query),
                (path.as_bytes(), query.map(str::as_bytes)),
                "{method} {target}"
            );
            // The filters read the same.
            assert_eq!(
                TargetForm::path_and_query(method.as_bytes(), target),
                (Some(path), query),
                "{method} {target}"
            );
        }
        // Bytes that are not UTF-8 keep their path.
        let raw = split_target(b"http://h/\xff#f", b"GET").expect("a path");
        assert_eq!(raw.path, b"/\xff");
    }

    #[test]
    fn target_forms() {
        let get = |target: &str, field: &str| -> Option<String> {
            with_flow(snapshot(target), &format!("return flow.request.{field}"))
        };
        assert_eq!(get("/p", "query"), None, "no ? is nil, not empty");
        assert_eq!(get("/p?", "query").as_deref(), Some(""));
        assert_eq!(get("/p?a#frag", "query").as_deref(), Some("a"));
        assert_eq!(get("http://h.example/p?q=1", "path").as_deref(), Some("/p"));
        assert_eq!(get("http://h.example?q=1", "path").as_deref(), Some("/"));
        assert_eq!(get("http://h.example", "path").as_deref(), Some("/"));
        assert_eq!(get("*", "path").as_deref(), Some("*"));
        assert_eq!(get("/a?b?c", "query").as_deref(), Some("b?c"));
        // The first colon-slash-slash of a path is not a scheme.
        assert_eq!(
            get("/redirect?u=http://x/y", "path").as_deref(),
            Some("/redirect")
        );
        // The default port is left out of the URL.
        let mut snap = snapshot("/p");
        snap.flow.destination = Some(Destination {
            scheme: Scheme::Https,
            host: "::1".to_owned(),
            port: 443,
        });
        let url: String = with_flow(snap, "return flow.request.url");
        assert_eq!(url, "https://[::1]/p");
    }

    #[test]
    fn connect_has_no_path() {
        let mut snap = snapshot("h.example:443");
        snap.flow.request.line.as_mut().expect("line").method = "CONNECT".into();
        let (path, query, target): (Option<String>, Option<String>, String) = with_flow(
            snap,
            "return flow.request.path, flow.request.query, flow.request.target",
        );
        assert_eq!((path, query), (None, None));
        assert_eq!(target, "h.example:443");
    }

    #[test]
    fn unparsed_request_line_reads_nil() {
        let mut snap = snapshot("/");
        snap.flow.request.line = None;
        let r: (Option<String>, Option<String>, Option<String>) = with_flow(
            snap,
            "local r = flow.request; return r.method, r.path, r.url",
        );
        assert_eq!(r, (None, None, None));
    }

    #[test]
    fn response_fields() {
        let (status, reason, version, state): (u16, String, String, String) =
            run("local r = flow.response; return r.status, r.reason, r.version, r.body_state");
        assert_eq!(
            (status, reason.as_str(), version.as_str()),
            (404, "Not Found", "HTTP/1.1")
        );
        assert_eq!(state, "streamed");
        let none: (Option<String>, Option<String>) =
            run("return flow.response.method, flow.response.path");
        assert_eq!(none, (None, None));
        let mut snap = snapshot("/");
        snap.flow.response = None;
        let r: Option<String> = with_flow(snap, "return flow.response and 'x'");
        assert_eq!(r, None);
    }

    #[test]
    fn status_fields_are_nil_on_the_request() {
        let r: (Option<u16>, Option<String>, Option<String>) =
            run("return flow.request.status, flow.request.reason, flow.response.host");
        assert_eq!(r, (None, None, None));
    }

    #[test]
    fn headers_keep_order_casing_and_duplicates() {
        let names: Vec<String> = run(
            "local out = {}; for n in flow.request.headers:iter() do out[#out+1] = n end; return out",
        );
        assert_eq!(
            names,
            ["Host", "Cookie", "X-Dup", "x-dup", "X-Bin", "Cookie"]
        );
        let pairs: Vec<String> = run(
            "local out = {}; for n, v in pairs(flow.request.headers) do if n ~= 'X-Bin' then out[#out+1] = n .. '=' .. v end end; return out",
        );
        assert_eq!(
            pairs,
            [
                "Host=api.example.com",
                "Cookie=a=1",
                "X-Dup=one",
                "x-dup=two",
                "Cookie=b=2"
            ]
        );
        let (len, count): (usize, usize) =
            run("return #flow.request.headers, flow.request.headers:count('COOKIE')");
        assert_eq!((len, count), (6, 2));
        // First wins for get; get_all in order; lookups ignore ASCII case.
        let (first, all): (String, Vec<String>) =
            run("local h = flow.request.headers; return h:get('cookie'), h:get_all('X-DUP')");
        assert_eq!(first, "a=1");
        assert_eq!(all, ["one", "two"]);
        let (missing, has, has_not): (Option<String>, bool, bool) = run(
            "local h = flow.request.headers; return h:get('nope'), h:has('HOST'), h:has('nope')",
        );
        assert_eq!((missing, has, has_not), (None, true, false));
        let empty: Vec<String> = run("return flow.request.headers:get_all('nope')");
        assert_eq!(empty.len(), 0);
    }

    #[test]
    fn names_are_distinct_in_first_seen_order() {
        let names: Vec<String> = run("return flow.request.headers:names()");
        assert_eq!(names, ["Host", "Cookie", "X-Dup", "X-Bin"]);
    }

    #[test]
    fn non_utf8_header_values_are_exact_bytes() {
        let r = bytes_of(
            snapshot("/"),
            "local v = flow.request.headers:get('x-bin'); return v, #v",
        );
        assert_eq!(r[0].as_deref(), Some(&b"\xff\xfe\x00z"[..]));
        assert_eq!(r[1].as_deref(), Some(&b"4"[..]));
    }

    #[test]
    fn a_header_name_with_odd_bytes_is_not_interpreted() {
        let mut snap = snapshot("/");
        snap.flow
            .request
            .headers
            .push(&b"X-\xff\r\nEvil"[..], &b"a\r\nB: c"[..]);
        let r = bytes_of(
            snap,
            "local out = {}; for k, v in flow.request.headers:iter() do out[#out+1] = {k, v} end; local last = out[#out]; return last[1], last[2], #out",
        );
        assert_eq!(r[0].as_deref(), Some(&b"X-\xff\r\nEvil"[..]));
        assert_eq!(r[1].as_deref(), Some(&b"a\r\nB: c"[..]));
        assert_eq!(
            r[2].as_deref(),
            Some(&b"7"[..]),
            "one header, whatever its bytes look like"
        );
    }

    #[test]
    fn trailers_are_nil_without_a_trailer_section() {
        let none: Option<String> = run("return flow.request.trailers and 'x'");
        assert_eq!(none, None);
        let mut snap = snapshot("/");
        snap.flow.request.trailers = Some(std::iter::once(("X-T", "v")).collect());
        let v: String = with_flow(snap, "return flow.request.trailers:get('x-t')");
        assert_eq!(v, "v");
    }

    #[test]
    fn body_is_a_binary_safe_string() {
        let mut snap = snapshot("/");
        snap.request_body = BodyState::Buffered {
            decoded: b"\x00\xff\xfeabc\r\n".to_vec(),
            raw: Some(b"WIRE".to_vec()),
        };
        let r = bytes_of(
            snap,
            "local r = flow.request; return r.body, r.raw_body, r.body_state, r.body_complete",
        );
        assert_eq!(r[0].as_deref(), Some(&b"\x00\xff\xfeabc\r\n"[..]));
        assert_eq!(r[1].as_deref(), Some(&b"WIRE"[..]));
        assert_eq!(r[2].as_deref(), Some(&b"buffered"[..]));
        assert_eq!(r[3].as_deref(), Some(&b"true"[..]));
    }

    #[test]
    fn raw_body_is_the_decoded_one_without_a_content_coding() {
        let r = bytes_of(snapshot("/"), "return flow.request.raw_body");
        assert_eq!(r[0].as_deref(), Some(&b"{}"[..]));
    }

    #[test]
    fn absent_bodies_say_why_and_never_read_as_empty() {
        for (state, name) in [
            (BodyState::None, "none"),
            (BodyState::Streamed, "streamed"),
            (BodyState::TooLarge, "too_large"),
        ] {
            let mut snap = snapshot("/");
            snap.request_body = state;
            let r: (Option<String>, Option<String>, String, Option<bool>) = with_flow(
                snap,
                "local r = flow.request; return r.body, r.raw_body, r.body_state, r.body_complete",
            );
            assert_eq!((r.0, r.1, r.2.as_str(), r.3), (None, None, name, None));
        }
        let mut snap = snapshot("/");
        snap.request_body = BodyState::TooLarge;
        let r: (
            Option<String>,
            String,
            Option<String>,
            String,
            Option<String>,
            String,
        ) = with_flow(
            snap,
            "local r = flow.request; local a, ae = r:text(); local b, be = r:json(); local c, ce = r:form(); return a, ae, b, be, c, ce",
        );
        assert_eq!(r.0, None);
        assert_eq!(r.1, "body is not available: too_large");
        assert_eq!(r.2, None);
        assert_eq!(r.3, "body is not available: too_large");
        assert_eq!(r.4, None);
        assert_eq!(r.5, "body is not available: too_large");
    }

    #[test]
    fn a_body_not_read_yet_raises_the_documented_error_naming_the_body_hook() {
        // bn-s57n: a headers hook runs before the body arrives.
        for (side, response) in [("request", false), ("response", true)] {
            let mut snap = snapshot("/");
            if response {
                snap.response_body = BodyState::NotRead;
            } else {
                snap.request_body = BodyState::NotRead;
            }
            let lua = Lua::new();
            let event = if response {
                crate::handoff::HookEvent::ResponseHeaders
            } else {
                crate::handoff::HookEvent::RequestHeaders
            };
            lua.globals()
                .set(
                    "flow",
                    edit::hook_flow_object_for(&lua, snap, event).expect("object"),
                )
                .expect("global");
            for member in [".body", ".raw_body", ":text()", ":json()", ":form()"] {
                let code = format!("return flow.{side}{member}");
                let e = lua.load(&code).exec().expect_err("raises").to_string();
                let api = format!("flow.{side}{}", member.trim_end_matches("()"));
                assert!(
                    e.contains(&crate::error::body_not_read(&api, response)),
                    "{code}: {e}"
                );
            }
            // The state and the headers stay readable; pcall catches it.
            let (state, caught, n): (String, bool, usize) = lua
                .load(format!(
                    "local m = flow.{side}; return m.body_state, not pcall(function() return m.body end), #m.headers"
                ))
                .eval()
                .expect("eval");
            assert_eq!((state.as_str(), caught), ("not_read", true));
            assert!(n > 0);
            // bn-kmq3: the caught value is the one error shape.
            crate::error::install_raised(&lua).expect("install");
            let (code, reason, message, fix, text): (i64, String, String, Option<String>, String) =
                lua.load(format!(
                    "local ok, e = pcall(function() return flow.{side}.body end)
                     return e.code, e.reason, e.message, e.fix, tostring(e)"
                ))
                .eval()
                .expect("eval");
            let api = format!("flow.{side}.body");
            assert_eq!((code, reason.as_str(), fix), (1, "body-not-read", None));
            assert_eq!(message, crate::error::body_not_read(&api, response));
            assert_eq!(text, message);
        }
        let text = crate::error::body_not_read("flow.request.body", false);
        assert!(text.contains("request_headers hook"), "{text}");
        assert!(text.contains("t.on(\"request\""), "{text}");
    }

    #[test]
    fn a_truncated_body_is_buffered_but_not_complete() {
        use teapot_core::flow::Completeness;
        let mut snap = snapshot("/");
        let mut body = Body::complete_bytes(b"{\"a\":".to_vec());
        body.completeness = Completeness::Truncated;
        body.observed_len = Some(1_000_000);
        snap.flow.request.body = Some(body);
        snap.request_body = BodyState::Buffered {
            decoded: b"{\"a\":".to_vec(),
            raw: None,
        };
        let r: (bool, Option<String>, String) = with_flow(
            snap,
            "local j, e = flow.request:json(); return flow.request.body_complete, j, e",
        );
        assert!(!r.0);
        assert_eq!(r.1, None);
        assert!(r.2.starts_with("invalid JSON: "), "{}", r.2);
    }

    #[test]
    fn text_decodes_utf8_and_latin1_and_refuses_the_rest() {
        let mut snap = snapshot("/");
        snap.request_body = BodyState::Buffered {
            decoded: "\u{feff}h\u{e9}llo".as_bytes().to_vec(),
            raw: None,
        };
        let t: String = with_flow(snap, "return flow.request:text()");
        assert_eq!(t, "h\u{e9}llo");

        let mut snap = snapshot("/");
        snap.request_body = BodyState::Buffered {
            decoded: b"caf\xe9".to_vec(),
            raw: None,
        };
        let (none, err): (Option<String>, String) =
            with_flow(snap.clone(), "return flow.request:text()");
        assert_eq!(none, None);
        assert!(err.contains("not valid UTF-8 (at byte 3)"), "{err}");
        snap.flow
            .request
            .headers
            .set(b"content-type", "text/html; charset=\"ISO-8859-1\"");
        let t: String = with_flow(snap.clone(), "return flow.request:text()");
        assert_eq!(t, "caf\u{e9}");
        snap.flow
            .request
            .headers
            .set(b"content-type", "text/html; charset=shift_jis");
        let (none, err): (Option<String>, String) = with_flow(snap, "return flow.request:text()");
        assert_eq!(none, None);
        assert!(err.contains("charset"), "{err}");
    }

    fn with_body(body: &[u8], content_type: Option<&str>, code: &str) -> (Value, Option<String>) {
        let lua = Lua::new();
        let mut snap = snapshot("/");
        snap.request_body = BodyState::Buffered {
            decoded: body.to_vec(),
            raw: None,
        };
        if let Some(ct) = content_type {
            snap.flow.request.headers.set(b"content-type", ct);
        }
        lua.globals()
            .set("flow", flow_object(&lua, snap).expect("object"))
            .expect("global");
        let (a, b): (Value, Option<String>) = lua.load(code).eval().expect("eval");
        // Values borrow the Lua; stringify for the assertion.
        let shown = match a {
            Value::Nil => Value::Nil,
            other => Value::String(
                lua.create_string(format!("{other:?}").as_bytes())
                    .expect("s"),
            ),
        };
        (shown, b)
    }

    #[test]
    fn json_returns_values_or_nil_and_a_reason() {
        let lua = Lua::new();
        let mut snap = snapshot("/");
        snap.request_body = BodyState::Buffered {
            decoded: br#"{"a":[1,2.5,"x",null,true],"b":{"c":"d"}}"#.to_vec(),
            raw: None,
        };
        lua.globals()
            .set("flow", flow_object(&lua, snap).expect("object"))
            .expect("global");
        let (int, float, text, flag, nested, err): (
            i64,
            f64,
            String,
            bool,
            String,
            Option<String>,
        ) = lua
            .load(
                "local j, e = flow.request:json(); return j.a[1], j.a[2], j.a[3], j.a[5], j.b.c, e",
            )
            .eval()
            .expect("eval");
        assert_eq!(
            (int, text.as_str(), flag, nested.as_str(), err),
            (1, "x", true, "d", None)
        );
        assert!((float - 2.5).abs() < f64::EPSILON);

        for bad in [
            &b"{"[..],
            b"",
            b"not json",
            b"{\"a\":1} trailing",
            b"\xff\xfe",
        ] {
            let (value, err) = with_body(bad, None, "return flow.request:json()");
            assert!(matches!(value, Value::Nil), "{bad:?}");
            assert!(err.is_some_and(|e| e.starts_with("invalid JSON: ")));
        }
    }

    #[test]
    fn json_nesting_is_bounded() {
        let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        let (value, err) = with_body(deep.as_bytes(), None, "return flow.request:json()");
        assert!(matches!(value, Value::Nil));
        assert!(err.is_some_and(|e| e.contains("recursion limit")));
    }

    #[test]
    fn form_decodes_ordered_pairs_with_duplicates() {
        let lua = Lua::new();
        let mut snap = snapshot("/");
        snap.request_body = BodyState::Buffered {
            decoded: b"a=1&b=x+y%21&a=2&flag&=v&c=%zz%4&d=%ff&&".to_vec(),
            raw: None,
        };
        snap.flow.request.headers.set(
            b"content-type",
            "Application/X-WWW-Form-Urlencoded; charset=utf-8",
        );
        lua.globals()
            .set("flow", flow_object(&lua, snap).expect("object"))
            .expect("global");
        let raw: Vec<mlua::LuaString> = lua
            .load(
                "local f = flow.request:form(); local out = {}; for i, p in ipairs(f) do out[i] = p.name .. '=' .. p.value end; return out",
            )
            .eval()
            .expect("eval");
        let out: Vec<Vec<u8>> = raw.iter().map(|s| s.as_bytes().to_vec()).collect();
        let expected: [&[u8]; 7] = [
            b"a=1", b"b=x y!", b"a=2", b"flag=", b"=v", b"c=%zz%4", b"d=\xff",
        ];
        assert_eq!(out, expected, "empty segments are skipped, bytes kept");
    }

    #[test]
    fn form_refuses_other_content_types() {
        let (v, err) = with_body(
            b"a=1",
            Some("application/json"),
            "return flow.request:form()",
        );
        assert!(matches!(v, Value::Nil));
        assert!(err.is_some_and(|e| e.contains("x-www-form-urlencoded")));
        let (v, err) = with_body(
            b"--b",
            Some("multipart/form-data; boundary=b"),
            "return flow.request:form()",
        );
        assert!(matches!(v, Value::Nil));
        assert!(err.is_some_and(|e| e.contains("multipart")));
    }

    #[test]
    fn query_pairs_read_the_url_query() {
        let out: Vec<String> = run(
            "local out = {}; for i, p in ipairs(flow.request:query_pairs()) do out[i] = p.name .. '=' .. p.value end; return out",
        );
        assert_eq!(out, ["x=1", "y=A b"]);
        let none: usize = with_flow(snapshot("/p"), "return #flow.request:query_pairs()");
        assert_eq!(none, 0);
    }

    #[test]
    fn hostile_content_stays_data() {
        let mut snap = snapshot("/\"]]; os.exit(1) --");
        snap.request_body = BodyState::Buffered {
            decoded: b"]]; os.exit(1) --\"".to_vec(),
            raw: None,
        };
        let r = bytes_of(snap, "return flow.request.path, flow.request.body");
        assert_eq!(r[0].as_deref(), Some(&b"/\"]]; os.exit(1) --"[..]));
        assert_eq!(r[1].as_deref(), Some(&b"]]; os.exit(1) --\""[..]));
    }

    #[test]
    fn reference_covers_every_flow_field() {
        // The edit verbs exist on every flow object (bn-1plx; they raise
        // when the flow is read-only), `flow:stream` included (bn-s57n).
        use crate::api::reference::REFERENCE;
        let flow_rows: Vec<_> = REFERENCE
            .iter()
            .filter(|e| {
                e.name == "flow" || e.name.starts_with("flow.") || e.name.starts_with("flow:")
            })
            .collect();
        assert!(flow_rows.len() > 40);
        let lua = Lua::new();
        let mut snap = snapshot("/p?q");
        snap.flow.request.trailers = Some(Headers::new());
        snap.flow.response.as_mut().expect("response").trailers = Some(Headers::new());
        lua.globals()
            .set("flow", flow_object(&lua, snap).expect("object"))
            .expect("global");
        for row in flow_rows {
            if row.name == "flow" {
                continue;
            }
            let (object, member, is_method) = row.name.rsplit_once(':').map_or_else(
                || {
                    let (object, member) = row.name.rsplit_once('.').expect("dotted");
                    (object, member, false)
                },
                |(object, member)| (object, member, true),
            );
            let code = if is_method {
                format!("local o = {object}; return o ~= nil and o.{member} ~= nil")
            } else {
                // `nil` is a valid value for an absent field; a typo would
                // raise, because userdata fields that do not exist raise.
                format!("local _ = {object}.{member}; return true")
            };
            let ok: bool = lua
                .load(&code)
                .eval()
                .unwrap_or_else(|e| panic!("{}: {e}", row.name));
            assert!(ok, "{} is documented but missing", row.name);
        }
    }

    proptest::proptest! {
        #[test]
        fn hostile_bytes_never_panic(
            target in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
            name in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..16),
        ) {
            for method in [&b"GET"[..], b"CONNECT"] {
                let _ = split_target(&target, method);
            }
            let _ = parse_pairs(&body);
            let _ = body_text(&body, Some(&target));
            let _ = charset(Some(&target));

            let lua = Lua::new();
            let mut snap = snapshot("/");
            snap.flow.request.line.as_mut().expect("line").target = WireBytes::from(target);
            snap.request_body = BodyState::Buffered { decoded: body, raw: None };
            lua.globals().set("flow", flow_object(&lua, snap).expect("object")).expect("global");
            lua.globals().set("name", lua.create_string(&name).expect("string")).expect("global");
            lua.load(
                "local r = flow.request; local _ = r.path, r.query, r.url, r:text(), r:json(), r:form(), r:query_pairs(), r.headers:get(name), r.headers:get_all(name)",
            )
            .exec()
            .expect("readers never raise on hostile bytes");
        }
    }

    /// Bench (bn-1px3): a 256 KiB flow is cloned (what the engine does to
    /// make an owned snapshot), sent over a bounded std channel, turned into
    /// `flow`, and its headers and body are read in Lua. Run with
    /// `cargo test -p teapot-lua --release -- --ignored --nocapture flow_crossing`.
    /// A wall-clock number, so it asserts nothing. Recorded 2026-11-20 on the
    /// dev machine (release): p50 16 us, p95 79 us, p99 89 us, max 243 us.
    #[test]
    #[ignore = "bench: prints percentiles, asserts nothing"]
    fn bench_flow_crossing_256_kib() {
        use std::time::Instant;
        let mut snap = snapshot("/a?b=c");
        let body = vec![b'x'; 256 * 1024];
        snap.flow.request.body = Some(Body::complete_bytes(body.clone()));
        snap.request_body = BodyState::Buffered {
            decoded: body,
            raw: None,
        };
        let (tx, rx) = std::sync::mpsc::sync_channel::<Box<FlowSnapshot>>(4);
        let lua = Lua::new();
        let reader = lua
            .load(
                "local flow = ...; local r = flow.request; return #r.body + #r.headers:get('host') + #r.path + flow.id",
            )
            .into_function()
            .expect("compile");
        let mut micros: Vec<u128> = Vec::new();
        for _ in 0..2000 {
            let started = Instant::now();
            tx.try_send(Box::new(snap.clone())).expect("send");
            let got = rx.recv().expect("recv");
            let object = flow_object(&lua, *got).expect("object");
            let n: usize = reader.call(object).expect("read");
            assert!(n > 256 * 1024);
            micros.push(started.elapsed().as_micros());
        }
        micros.sort_unstable();
        let at = |p: usize| micros[micros.len() * p / 100 - 1];
        println!(
            "256 KiB flow: clone+send+object+read p50 {} us, p95 {} us, p99 {} us, max {} us",
            at(50),
            at(95),
            at(99),
            micros[micros.len() - 1]
        );
    }
}
