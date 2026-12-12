//! Applying an edit list to a request on decoded content (bn-3tf).
//!
//! A gzip JSON body is decoded, edited and re-sent uncompressed with
//! `Content-Encoding` removed.
//!
//! Untouched headers keep order, casing and duplicates. No edits gives the
//! original bytes. Also the whole-request form the TUI editor sends
//! (`--request`), parsed with the M1 codec.
//!
//! # Semantics
//!
//! - Edits apply in list order to one working copy of the request line,
//!   headers and body. The first edit that needs the body decodes it (once);
//!   a request whose edits only touch the head never decodes or copies its
//!   body, and keeps `Content-Encoding`.
//! - `json:` edits splice the new value into the original text (see
//!   [`super::json_path`]); the rest of the body is byte-identical.
//! - `--body` replaces the body without reading the old one. If the request
//!   had `Content-Encoding` it is removed, since the new body goes as given;
//!   a later `--header` can put one back.
//! - A failed edit stops the list; nothing is half applied (the request given
//!   in is never changed).
//! - [`Edited::to_wire`] writes the head and body with the next-hop
//!   serializer: header order, casing and duplicates survive, `Content-Length`
//!   is the body's real length, and `Transfer-Encoding` gives way to it. With
//!   an empty edit list and an unchanged capture it returns the captured bytes
//!   exactly instead.
//!
//! Owner: bn-29j.

mod fields;

/// Most names listed in an error about a field that is not there.
const NAMES_SCANNED: usize = 4096;
const NAMES_LISTED: usize = 8;

use super::json_path;
use super::parse::{
    check_cookie, check_header_name, check_header_value, check_method, check_path, check_text,
};
use super::{
    ApplyError, ApplyErrorKind, Edit, EditList, FieldProblem, Location, MAX_BODY_BYTES, Note,
    WholeRequest, WireError,
};
use crate::codec::raw::exact_request;
use crate::codec::serialize::{Message, NextHop, Persistence, Start, WrittenHead, write_buffered};
use crate::decode::{Limits, decode_body};
use crate::flow::{Body, BodyRef, Headers, Request, RequestLine, WireBytes};

/// Limits for one apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyOptions {
    /// Limits for decoding a coded body (bn-3tf): output cap, ratio cap,
    /// depth.
    pub decode: Limits,
    /// The most bytes the body may have while it is edited.
    pub max_body: usize,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            decode: Limits::default(),
            max_body: MAX_BODY_BYTES,
        }
    }
}

/// A request after its edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edited {
    /// The edited request. `raw_head` is still the original's; the engine
    /// replaces it with the head that was written ([`Wire::head`]). When the
    /// body changed, `body.content` holds the new bytes.
    pub request: Request,
    /// What the flow must say: decoding, `Content-Encoding` removal and
    /// fields that were added.
    pub notes: Vec<Note>,
    /// True when the list had any edit.
    changed: bool,
    /// The supplied body bytes, kept when the body was not changed and the
    /// request refers to it by hash.
    stored: Option<Vec<u8>>,
}

/// An edited request as written for the next hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wire {
    /// The bytes to send.
    pub bytes: Vec<u8>,
    /// True when these are the original captured bytes (no edits). False when
    /// the request was re-serialised.
    pub exact: bool,
    /// The head as written: the target and headers the flow records as sent.
    /// `None` when `exact`.
    pub head: Option<WrittenHead>,
}

impl EditList {
    /// Applies the edits to `request`, whose body bytes are `body`.
    ///
    /// `body` is the captured body, loaded by the caller when the request
    /// refers to it by hash; `None` when the request has no body or holds it
    /// inline. The request given is not changed.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] naming the first edit that cannot be applied: a JSON
    /// path that is not there (with the nearest key), a body that is not JSON
    /// or cannot be decoded, a value that cannot be written, a body that is
    /// only partly captured.
    pub fn apply(
        &self,
        request: &Request,
        body: Option<&[u8]>,
        options: &ApplyOptions,
    ) -> Result<Edited, ApplyError> {
        let mut state = State::new(request, body, options);
        for (index, edit) in self.as_slice().iter().enumerate() {
            state.step(index, edit).map_err(|kind| ApplyError {
                index,
                edit: edit.to_string(),
                kind,
            })?;
        }
        Ok(state.finish(!self.is_empty()))
    }
}

impl Edited {
    /// A request changed by something other than an [`EditList`]: the point
    /// writer (`crate::points::write`, bn-3ig5), the single M5 editor. It
    /// builds the new line, headers and (decoded) body itself and gets the
    /// same [`Edited`] every edit gets, so [`Edited::to_wire`] corrects
    /// `Content-Length` and writes the head one way.
    ///
    /// `body` is the new decoded body when it changed (or when the request
    /// was coded and its decoded body goes instead); `None` leaves the
    /// request's body as it was, `supplied` being the caller's copy of it
    /// when the request does not hold it inline. A body that changed removes
    /// `Content-Encoding` and says so in the notes, as every edit does.
    pub(crate) fn rebuilt(
        original: &Request,
        supplied: Option<&[u8]>,
        line: Option<RequestLine>,
        headers: Headers,
        body: Option<Vec<u8>>,
    ) -> Self {
        let options = ApplyOptions::default();
        let mut state = State::new(original, supplied, &options);
        state.line = line;
        state.set_headers(headers);
        if let Some(bytes) = body {
            state.body = BodyState::Working(bytes);
            state.remove_content_encoding();
        }
        state.finish(true)
    }

    /// The body bytes, when the request has a body section and they are known.
    #[must_use]
    pub fn body(&self) -> Option<&[u8]> {
        let body = self.request.body.as_ref()?;
        match &body.content {
            BodyRef::Bytes(held) => Some(held.as_bytes()),
            _ => self.stored.as_deref(),
        }
    }

    /// True when the edit list had any edit.
    #[must_use]
    pub const fn is_edited(&self) -> bool {
        self.changed
    }

    /// Writes the request for the next hop.
    ///
    /// With no edits, and a capture that still matches its raw head, the
    /// result is the original bytes (`exact`). Otherwise the head is written
    /// by the next-hop serializer (bn-2u3): headers in order with their
    /// casing and duplicates, `Content-Length` set from the body, hop-by-hop
    /// headers and an absolute-form target dealt with as for any forwarded
    /// request.
    ///
    /// # Errors
    ///
    /// [`WireError`] when the request has no request line, its body is only
    /// partly captured or missing, or the serializer refuses a header or the
    /// start line.
    pub fn to_wire(&self, next_hop: NextHop, persistence: Persistence) -> Result<Wire, WireError> {
        if !self.changed
            && let Ok(bytes) = exact_request(&self.request, self.body())
        {
            return Ok(Wire {
                bytes,
                exact: true,
                head: None,
            });
        }
        if let Some(body) = &self.request.body {
            body.require_complete()?;
        }
        let line = self.request.line.as_ref().ok_or(WireError::NoRequestLine)?;
        let body = match &self.request.body {
            None => None,
            Some(_) => Some(self.body().ok_or(WireError::BodyMissing)?),
        };
        let message = Message {
            start: Start::Request(line),
            headers: &self.request.headers,
            anomalies: &self.request.anomalies,
        };
        let mut bytes = Vec::new();
        let head = write_buffered(&message, body, next_hop, persistence, &mut bytes)?;
        Ok(Wire {
            bytes,
            exact: false,
            head: Some(head),
        })
    }
}

/// The body while edits run.
enum BodyState {
    /// Not read or changed.
    Untouched,
    /// A working copy, decoded when the request was coded.
    Working(Vec<u8>),
}

struct State<'a> {
    original: &'a Request,
    supplied: Option<&'a [u8]>,
    options: &'a ApplyOptions,
    line: Option<RequestLine>,
    headers: Headers,
    body: BodyState,
    notes: Vec<Note>,
    headers_changed: bool,
}

impl<'a> State<'a> {
    fn new(original: &'a Request, supplied: Option<&'a [u8]>, options: &'a ApplyOptions) -> Self {
        Self {
            original,
            supplied,
            options,
            line: original.line.clone(),
            headers: original.headers.clone(),
            body: BodyState::Untouched,
            notes: Vec::new(),
            headers_changed: false,
        }
    }

    fn finish(self, edited: bool) -> Edited {
        let State {
            original,
            supplied,
            line,
            headers,
            body,
            notes,
            headers_changed,
            ..
        } = self;
        let mut anomalies = original.anomalies.clone();
        if headers_changed {
            // Header indexes of the capture's anomalies no longer apply.
            anomalies.retain(|a| a.header.is_none());
        }
        let (body, stored) = match body {
            BodyState::Working(bytes) => (Some(Body::complete_bytes(bytes)), None),
            BodyState::Untouched => {
                let held = original
                    .body
                    .as_ref()
                    .is_some_and(|b| matches!(b.content, BodyRef::Bytes(_)));
                (
                    original.body.clone(),
                    if held {
                        None
                    } else {
                        supplied.map(<[u8]>::to_vec)
                    },
                )
            }
        };
        Edited {
            request: Request {
                line,
                headers,
                body,
                trailers: original.trailers.clone(),
                raw_head: original.raw_head.clone(),
                anomalies,
                timing: original.timing.clone(),
            },
            notes,
            changed: edited,
            stored,
        }
    }

    fn line_mut(&mut self) -> Result<&mut RequestLine, ApplyErrorKind> {
        self.line.as_mut().ok_or(ApplyErrorKind::NoRequestLine)
    }

    /// The working body: read, checked and decoded on first use.
    fn working(&mut self) -> Result<&mut Vec<u8>, ApplyErrorKind> {
        if matches!(self.body, BodyState::Untouched) {
            let bytes = self.load()?;
            self.body = BodyState::Working(bytes);
        }
        match &mut self.body {
            BodyState::Working(bytes) => Ok(bytes),
            BodyState::Untouched => Err(ApplyErrorKind::BodyMissing),
        }
    }

    fn load(&mut self) -> Result<Vec<u8>, ApplyErrorKind> {
        let source: &[u8] = match &self.original.body {
            None => &[],
            Some(meta) => {
                meta.require_complete()?;
                match (self.supplied, &meta.content) {
                    (Some(bytes), _) => bytes,
                    (None, BodyRef::Bytes(held)) => held.as_bytes(),
                    _ => return Err(ApplyErrorKind::BodyMissing),
                }
            }
        };
        self.check_size(source.len())?;
        if !self.headers.contains(b"content-encoding") {
            return Ok(source.to_vec());
        }
        let decoded = decode_body(&self.headers, source, &self.options.decode)
            .map_err(|e| ApplyErrorKind::Decode(e.to_string()))?;
        if decoded.codings.is_empty() {
            return Ok(source.to_vec());
        }
        if !decoded.is_complete() {
            return Err(ApplyErrorKind::DecodeIncomplete(
                serde_json::to_string(&decoded.status).unwrap_or_default(),
            ));
        }
        self.notes.push(Note::DecodedBody {
            codings: decoded
                .codings
                .iter()
                .map(|c| coding_name(*c).to_owned())
                .collect(),
        });
        self.remove_content_encoding();
        Ok(decoded.data)
    }

    fn remove_content_encoding(&mut self) {
        if self.headers.remove_all(b"content-encoding") > 0 {
            self.headers_changed = true;
            self.notes.push(Note::ContentEncodingRemoved);
        }
    }

    const fn check_size(&self, len: usize) -> Result<(), ApplyErrorKind> {
        if len > self.options.max_body {
            Err(ApplyErrorKind::TooLarge {
                limit: self.options.max_body,
            })
        } else {
            Ok(())
        }
    }

    fn put_body(&mut self, bytes: Vec<u8>) -> Result<(), ApplyErrorKind> {
        self.check_size(bytes.len())?;
        self.body = BodyState::Working(bytes);
        Ok(())
    }

    fn set_headers(&mut self, headers: Headers) {
        self.headers = headers;
        self.headers_changed = true;
    }

    #[allow(clippy::too_many_lines)] // one arm per edit kind
    fn step(&mut self, index: usize, edit: &Edit) -> Result<(), ApplyErrorKind> {
        match edit {
            Edit::Json { path, value } => {
                let value = serde_json::to_vec(value)
                    .map_err(|e| json_path::LocateError::NotJson(e.to_string()))?;
                let bytes = self.working()?;
                if bytes.is_empty() {
                    return Err(ApplyErrorKind::EmptyBody);
                }
                let out = json_path::replace(bytes, path, &value)?;
                self.put_body(out)
            }
            Edit::JsonAdd { path, value } => {
                let value = serde_json::to_vec(value)
                    .map_err(|e| json_path::LocateError::NotJson(e.to_string()))?;
                let bytes = self.working()?;
                if bytes.is_empty() {
                    return Err(ApplyErrorKind::EmptyBody);
                }
                let out = json_path::add(bytes, path, &value)?;
                self.put_body(out)
            }
            Edit::JsonRemove { path } => {
                let bytes = self.working()?;
                if bytes.is_empty() {
                    return Err(ApplyErrorKind::EmptyBody);
                }
                let out = json_path::remove(bytes, path)?;
                self.put_body(out)
            }
            Edit::FormRemove { name } => {
                check_name(name)?;
                let types = self.content_types();
                let bytes = self.working()?;
                check_form_content_type(&types, bytes)?;
                let out = fields::remove_pair(bytes, name)
                    .ok_or_else(|| no_such_field("form field", name, fields::pair_names(bytes)))?;
                self.put_body(out)
            }
            Edit::QueryRemove { name } => {
                check_name(name)?;
                let line = self.line_mut()?;
                let target = line.target.as_bytes();
                let parts =
                    fields::Target::split(target).ok_or_else(|| target_error("query", target))?;
                let query = parts.query.unwrap_or_default();
                let out = fields::remove_pair(query, name).ok_or_else(|| {
                    no_such_field("query parameter", name, fields::pair_names(query))
                })?;
                let joined = parts.join(parts.path, (!out.is_empty()).then_some(&out[..]));
                line.target = WireBytes(joined);
                Ok(())
            }
            Edit::CookieRemove { name } => {
                check_name(name)?;
                let headers = fields::remove_cookie(&self.headers, name).ok_or_else(|| {
                    no_such_field("cookie", name, fields::cookie_names(&self.headers))
                })?;
                self.set_headers(headers);
                Ok(())
            }
            Edit::Form { name, value } => {
                check_name(name)?;
                let types = self.content_types();
                let bytes = self.working()?;
                check_form_content_type(&types, bytes)?;
                let (out, added) = fields::set_pair(bytes, name, value);
                self.put_body(out)?;
                self.note_added(added, index, Location::Form, name);
                Ok(())
            }
            Edit::Query { name, value } => {
                check_name(name)?;
                let line = self.line_mut()?;
                let target = line.target.as_bytes();
                let parts =
                    fields::Target::split(target).ok_or_else(|| target_error("query", target))?;
                let (query, added) = fields::set_pair(parts.query.unwrap_or_default(), name, value);
                let joined = parts.join(parts.path, Some(&query));
                line.target = WireBytes(joined);
                self.note_added(added, index, Location::Query, name);
                Ok(())
            }
            Edit::FormNth { name, nth, value } => {
                check_name(name)?;
                let types = self.content_types();
                let bytes = self.working()?;
                check_form_content_type(&types, bytes)?;
                let out = fields::set_nth_pair(bytes, name, nth_index(*nth), value)
                    .map_err(|found| no_such_occurrence("form field", name, *nth, found))?;
                self.put_body(out)
            }
            Edit::QueryNth { name, nth, value } => {
                check_name(name)?;
                let line = self.line_mut()?;
                let target = line.target.as_bytes();
                let parts =
                    fields::Target::split(target).ok_or_else(|| target_error("query", target))?;
                let query = parts.query.unwrap_or_default();
                let out = fields::set_nth_pair(query, name, nth_index(*nth), value)
                    .map_err(|found| no_such_occurrence("query parameter", name, *nth, found))?;
                let joined = parts.join(parts.path, Some(&out));
                line.target = WireBytes(joined);
                Ok(())
            }
            Edit::Cookie { name, value } => {
                check_cookie(name, value)?;
                let (headers, added) = fields::set_cookie(&self.headers, name, value);
                self.set_headers(headers);
                self.note_added(added, index, Location::Cookie, name);
                Ok(())
            }
            Edit::Path { value } => {
                check_path(value)?;
                let line = self.line_mut()?;
                let target = line.target.as_bytes();
                let parts =
                    fields::Target::split(target).ok_or_else(|| target_error("path", target))?;
                let joined = parts.join(value.as_bytes(), parts.query);
                line.target = WireBytes(joined);
                Ok(())
            }
            Edit::Method { value } => {
                check_method(value)?;
                self.line_mut()?.method = WireBytes::from(value.as_str());
                Ok(())
            }
            Edit::Header { name, value } => {
                check_header_name(name)?;
                if let Some(value) = value {
                    check_header_value(value)?;
                }
                let headers = fields::set_header(&self.headers, name, value.as_deref());
                self.set_headers(headers);
                Ok(())
            }
            Edit::Body { content } => {
                self.put_body(content.as_bytes().to_vec())?;
                self.remove_content_encoding();
                Ok(())
            }
            Edit::Request { request } => self.whole(request),
        }
    }

    fn note_added(&mut self, added: bool, edit: usize, location: Location, name: &str) {
        if added {
            self.notes.push(Note::FieldAdded {
                edit,
                location,
                name: name.to_owned(),
            });
        }
    }

    /// Every `Content-Type` field of the working request.
    fn content_types(&self) -> Vec<Vec<u8>> {
        self.headers
            .get_all(b"content-type")
            .map(<[u8]>::to_vec)
            .collect()
    }

    /// The TUI's whole request: its line, headers and (decoded) body replace
    /// the working ones. A `Content-Encoding` the editor left as it was is
    /// dropped, because the body it shows is not coded.
    fn whole(&mut self, whole: &WholeRequest) -> Result<(), ApplyErrorKind> {
        for header in &whole.headers {
            check_header_name(&String::from_utf8_lossy(header.name()))?;
            check_text("header value", header.value())?;
        }
        let untouched_encoding = {
            let before: Vec<&[u8]> = self.original.headers.get_all(b"content-encoding").collect();
            !before.is_empty()
                && before
                    == whole
                        .headers
                        .get_all(b"content-encoding")
                        .collect::<Vec<_>>()
        };
        self.line = Some(whole.line.clone());
        self.set_headers(whole.headers.clone());
        self.put_body(whole.body.as_bytes().to_vec())?;
        if untouched_encoding {
            self.remove_content_encoding();
        }
        Ok(())
    }
}

const fn check_name(name: &str) -> Result<(), FieldProblem> {
    if name.is_empty() {
        Err(FieldProblem::Empty { what: "name" })
    } else {
        Ok(())
    }
}

fn no_such_field(what: &'static str, name: &str, mut present: Vec<String>) -> ApplyErrorKind {
    let nearest = json_path::nearest(name, present.iter().map(String::as_str)).map(str::to_owned);
    present.truncate(NAMES_LISTED);
    ApplyErrorKind::NoSuchField {
        what,
        name: name.to_owned(),
        nearest,
        present,
    }
}

fn nth_index(nth: std::num::NonZeroU32) -> usize {
    usize::try_from(nth.get()).unwrap_or(usize::MAX)
}

fn no_such_occurrence(
    what: &'static str,
    name: &str,
    nth: std::num::NonZeroU32,
    found: usize,
) -> ApplyErrorKind {
    ApplyErrorKind::NoSuchOccurrence {
        what,
        name: name.to_owned(),
        nth,
        found,
    }
}

fn target_error(part: &'static str, target: &[u8]) -> ApplyErrorKind {
    ApplyErrorKind::TargetForm {
        part,
        target: clip_lossy(target, 60),
    }
}

fn clip_lossy(bytes: &[u8], max: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    match text.char_indices().nth(max) {
        Some((end, _)) => super::cut_or_withheld(&text, end),
        None => text.into_owned(),
    }
}

const fn coding_name(coding: crate::decode::Coding) -> &'static str {
    match coding {
        crate::decode::Coding::Gzip => "gzip",
        crate::decode::Coding::Deflate => "deflate",
        crate::decode::Coding::Brotli => "br",
        crate::decode::Coding::Zstd => "zstd",
    }
}

/// The one gate (bn-26rd, reviews th-cvsov5, th-35gk5r): a form edit needs a
/// body that is exactly urlencoded (or has no `Content-Type`) and readable as
/// such.
fn check_form_content_type(types: &[Vec<u8>], body: &[u8]) -> Result<(), ApplyErrorKind> {
    let fields: Vec<&[u8]> = types.iter().map(Vec::as_slice).collect();
    match crate::sniff::readable_body(&fields, body) {
        Ok(crate::sniff::Readable::Form | crate::sniff::Readable::Absent) => Ok(()),
        _ => Err(ApplyErrorKind::NotAForm {
            found: clip_lossy(fields.first().copied().unwrap_or_default(), 60),
        }),
    }
}

#[cfg(test)]
mod tests;
