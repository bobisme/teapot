//! Writing a payload at an insertion point: the one M5 editor.
//!
//! `scan` (through `ctx:send`), `fuzz`, the probe stage and every active
//! check turn "this request, this point, this payload" into the edited
//! request through [`write`] (or [`write_selected`] for several points), and
//! send nothing themselves: this module is sans-io, opens no socket and
//! reads no clock. The result is an [`Edited`] (`crate::edit`), the same type
//! `flows replay --set` makes, so [`Edited::to_wire`] writes it with the
//! next-hop serializer and `Content-Length` is the body's real length.
//!
//! | Module | What |
//! |---|---|
//! | `write.rs` | [`write`], [`write_selected`], [`Outcome`], [`Report`] |
//! | `write/direct.rs` | where each location's bytes are, what is spliced |
//! | `write/encode.rs` | the escaping each location needs |
//! | `write/marker.rs` | [`Markers`], [`MarkerTable`]: tokens and lookup |
//!
//! # What is written
//!
//! A payload is bytes (`&[u8]`) and goes in as given. The only change is the
//! minimal escaping that keeps the request valid and the point a single
//! value, counted in [`WriteNote::Escaped`]:
//!
//! | Point | Escaped | Why |
//! |---|---|---|
//! | query value | bytes `<= 0x20` and `>= 0x7F`, `&`, `#` | the target stays one line, one parameter, no fragment |
//! | form value | the same bytes but `#` | the same, in a body |
//! | path segment | the same but `&`; `?`, `#` instead | `/` is **not** escaped: a payload may traverse, and later points then move |
//! | JSON | a string value: `"`, `\`, controls; a non-string value takes a payload that is a JSON number, `true`, `false` or `null` as is, else a string ([`WriteNote::JsonString`]) | the document stays valid |
//! | XML | `& < > " '` become entities | the document stays well formed |
//! | multipart value | nothing; a payload holding the boundary is refused | it would end the part |
//! | multipart file name | `"` and `\` get a backslash | stays in its quotes |
//! | cookie | `;` becomes `%3B` | it would start another cookie |
//! | header | nothing | |
//!
//! `%` and `+` are never touched in a query, form or path payload: the
//! check chooses its own encoding (`%27` is written `%27`, not `%2527`).
//! A value a nested rewrite computed is decoded text, so it is fully
//! percent-encoded where it lands in a query, form or path.
//!
//! # After the captured value
//!
//! A check that tests the point's own value with something after it
//! (`value'`, `value AND 1=1`) cannot join the two into one payload and
//! keep the value: the value is decoded text, and a query or form `%2B`
//! written back as `+` reads as a space, a path segment's `%2F` written as
//! `/` splits the route, a `%25` written as `%` starts an escape.
//! [`write_appended`] (bn-10kc) takes only the tail. In a query, form or
//! path the value's bytes go exactly as captured, then the tail escaped as
//! a payload is (the table above); the one change is a `%` at the very end
//! of the captured bytes that the tail would complete into an escape
//! (`50%` then `41`), written `%25`. Everywhere else (JSON, XML, multipart,
//! cookie, header, a nested point) the value and the tail are joined and
//! written as one payload: those writers keep a value as it reads. An empty
//! tail writes the request as captured. Where value and tail are joined, a
//! value read lossily (bytes that were not UTF-8 hold U+FFFD) would not go
//! as captured: an appended write at a point whose value, or for a nested
//! point whose outermost point's value, holds U+FFFD is refused
//! ([`SkipReason::StalePoint`], review cr-wbzw8t rounds 2 to 4). A path point whose segment crosses
//! the extraction's path limit holds only the segment's start; an appended
//! write there is refused ([`SkipReason::StalePoint`], review cr-wbzw8t),
//! since the tail would land inside the segment.
//!
//! # Raw payload mode
//!
//! The escapes and refusals of bn-26rd keep a written request one that
//! teapot's own readers (`sniff::readable_body`, `multipart::frame`,
//! `shape`) read exactly one way: a `;` in a query or form payload is
//! written `%3B`; a file name holding `"`, `\`, `'`, `;` or a byte that is
//! not printable ASCII is refused; a quote or backslash is never escaped
//! in; and a query, form or multipart write whose result reads cut or
//! doubtful is refused. That also refuses real tests: file-name injection
//! (`a".php`), parameter pollution through `;`, multipart parser
//! differentials.
//!
//! [`Options::raw`] (bn-1iab) drops exactly those: the `;` goes as it is,
//! the file name goes as it is between its quotes (nothing escaped), and
//! the result is not read again. Everything else stays: CR, LF or NUL in a
//! file name, the boundary in a value or file name, a boundary read from
//! the body that would no longer be found, a stale point, the size limits.
//! The readers are not changed: they read such a request as ambiguous, so
//! redaction masks it and the crawl's `StateBoundary` refuses it. The
//! report says [`WriteNote::RawPayload`]; the fuzzer tags each flow it
//! sends this way `raw-payload` ([`crate::flow::RAW_PAYLOAD_TAG`]). Off by
//! default; nothing turns it on but a person's explicit choice.
//!
//! A payload that cannot be written at a point is **skipped, not changed**:
//! CR, LF or NUL in a header, cookie or file name (a raw send writes those),
//! bytes that are not UTF-8 in JSON, XML or a nested value, the boundary in
//! a multipart value, bytes that would make a body whose boundary was read
//! from the body itself (the `Content-Type` did not parse) stop reading as
//! multipart, an empty XML element `<a/>` (nothing to replace). The
//! [`Report`] says which, with a [`SkipReason`] code.
//!
//! A request the next hop would get another `Host` for is **skipped at
//! every point** ([`SkipReason::HostFromTarget`], bn-2j4o): an absolute-form
//! target (`GET http://example.com/api`) whose request has not exactly one
//! `Host` holding its authority (it disagrees, `Host: shop.example`; there is
//! none; there are two). [`Edited::to_wire`] sends an edited request with
//! the next-hop serializer, which takes `Host` from the target (RFC 9112
//! 3.2.2, plan 6.2: the host teapot checked is the host the next hop routes
//! by), so any write there would also change `Host`: the request sent would
//! not be the original with one point changed. The request line is never
//! changed to make the two agree, and the bytes as captured go out only
//! through raw send. Extraction says so up front with
//! [`super::Note::HostFromTarget`]. A write at the `Host` point of a request
//! that agrees asks for another Host: it is written (the request line as
//! captured), and the engine's gate refuses to send a Host that disagrees
//! with the target (`host-disagrees`); [`Edited::to_wire`] would give the
//! target's authority there instead.
//!
//! A payload equal to the point's current value writes the original bytes
//! (the request comes out exactly as captured), so `write(p, p.value)` is the
//! identity, escapes such as JSON `\/` or XML `&#65;` included.
//!
//! A configured header the request does not carry ([`Point::present`] false)
//! is added at the end of the head, with its name in `Title-Case`
//! ([`WriteNote::HeaderAdded`]); an empty payload there is "the original" and
//! adds nothing.
//!
//! # Nested points and encodings
//!
//! A nested point ([`Point::location`] `Nested`) is written through
//! [`nested::rewrite`]: the payload is re-encoded outwards through the
//! chain's encodings (`base64`, `text`, `jwt`, in the style of the original)
//! and the result is written at the outermost point of the request like
//! any point. [`Report::encoding`] names the chain, outermost first. A point
//! inside a JWT payload is read-only: [`SkipReason::ReadOnly`] unless
//! [`Options::jwt`], which changes the payload segment only (the signature
//! then no longer matches: that is the test), with [`WriteNote::JwtSignatureStale`].
//!
//! # Independent writes
//!
//! Every write starts from the original request: writing one point never
//! changes another point's id, value or position in the same plan, whatever
//! the payload ([`write_selected`] makes one request per point, none built
//! on another). Re-extracting an *edited* request keeps every other point's
//! id unless the payload changed the structure the id names (a `/` in a
//! path segment, a rewritten JSON array); the escaping above is what stops
//! the other payloads doing so. A nested write that would change how its
//! container is read (the last `%XX` of a URL-encoded form or XML taken
//! away, so the next extraction reads plain text and the points beside it
//! are gone) is skipped with [`SkipReason::ContainerChanges`] (bn-34au;
//! `nested.rs`, "Siblings kept").
//!
//! # Markers
//!
//! With a [`Markers`] set, each write allocates a token ([`marker`]), weaves
//! it into the payload ([`Weave`]) and records `token -> {point, payload,
//! encoding}` in the set's [`MarkerTable`] once the write succeeded. A
//! skipped write records nothing.
//!
//! # For the bones that build on this
//!
//! * bn-1hcj (`fuzz`): per payload and selected point call
//!   `write(&src, point, payload, &Options::default(), Some(&mut markers))`;
//!   send `outcome.edited` through `ctx.sessions`; keep `outcome.report` as
//!   the row's point columns; scan each response with `markers.table().scan(
//!   body)` to attribute reflections. A `§marker§` raw template is
//!   `spec::Template`, written exactly, not through this module.
//! * bn-2x8g (probe-first): `Weave::Alone` markers over `select(...)` of
//!   `class:query,body`, then `table().scan(...)` on each response.
//! * active checks (`ctx:send(point:with(payload))`, bn-2hj1): one `write`
//!   per payload, `Options { jwt }` only when the check tests the token.
//! * bn-2b2e (content discovery): path writes: `write` at a path point, or
//!   `spec::Template` for a whole-path wordlist.
//!
//! Owner: bn-3ig5 (M5, notes/m5-layout.md).

mod direct;
mod encode;
pub mod marker;
#[cfg(test)]
mod tests;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use marker::{MarkerRecord, MarkerTable, Markers, Ordinals, Reflection, TOKEN_LEN, Weave};

use super::nested::{self, WriteError};
use super::{Address, Location, MAX_POINT_VALUE, Point, PointClass, PointId};
use crate::codec::serialize::host_rewrite;
use crate::edit::{ApplyOptions, EditList, Edited, MAX_VALUE_BYTES};
use crate::flow::{Request, WireBytes};

/// Longest payload written, in bytes: [`MAX_VALUE_BYTES`], the edit
/// language's own bound.
pub const MAX_PAYLOAD: usize = MAX_VALUE_BYTES;

/// Most body bytes [`write_selected`] makes edited requests of in one call;
/// points past it are skipped with [`SkipReason::ResultTooLarge`], so one
/// call over a large body cannot hold hundreds of copies.
pub const MAX_TOTAL_BODY_BYTES: usize = 128 * 1024 * 1024;

/// One request to write into: what extraction read, so the points'
/// positions are valid.
#[derive(Debug, Clone, Copy)]
pub struct Source<'a> {
    /// The captured request.
    pub request: &'a Request,
    /// Its body after content decoding: exactly the `body` the points were
    /// extracted from ([`super::points`]).
    pub body: &'a [u8],
    /// The body as captured (still coded), when the request does not hold
    /// it inline and it is coded; `None` otherwise (the request holds it, or
    /// it is not coded and `body` is it).
    pub raw_body: Option<&'a [u8]>,
    /// The points of this request ([`super::Extraction::points`]): a nested
    /// point needs the points that hold it.
    pub points: &'a [Point],
}

impl<'a> Source<'a> {
    /// A request, its content-decoded body and its extracted points.
    #[must_use]
    pub const fn new(request: &'a Request, body: &'a [u8], points: &'a [Point]) -> Self {
        Self {
            request,
            body,
            raw_body: None,
            points,
        }
    }

    /// With the captured, still coded, body bytes (a request whose body is
    /// stored by hash and is `Content-Encoding` coded).
    #[must_use]
    pub const fn with_raw_body(mut self, raw: &'a [u8]) -> Self {
        self.raw_body = Some(raw);
        self
    }

    /// The bytes the unchanged body is supplied as.
    fn supplied(&self) -> Option<&'a [u8]> {
        self.raw_body.or_else(|| {
            let coded = self.request.headers.contains(b"content-encoding");
            (!coded && !self.body.is_empty()).then_some(self.body)
        })
    }
}

/// What a write may do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// Write inside a JWT payload (off by default: [`SkipReason::ReadOnly`]).
    pub jwt: bool,
    /// Raw payload mode (bn-1iab; module docs, "Raw payload mode"): write
    /// the payload's bytes at a query, form or multipart point even where
    /// they make the request ambiguous to teapot's own readers. Off by
    /// default; only a person's explicit choice turns it on (`fuzz start
    /// --raw-payloads`).
    pub raw: bool,
}

/// Why a point was not written. Codes are stable: JSON and help use
/// [`SkipReason::as_str`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SkipReason {
    /// A point inside a JWT payload, and [`Options::jwt`] is off.
    ReadOnly,
    /// The payload is not UTF-8 and the point's value is text.
    PayloadNotUtf8,
    /// The payload has a CR, LF or NUL a header, cookie or file name cannot
    /// carry.
    UnwritableBytes,
    /// The payload would end its multipart part, or (with a boundary read
    /// from the body) stop the body reading as multipart.
    BreaksFraming,
    /// The point is not in this request (its points are of another request,
    /// or the body changed): nothing was written.
    StalePoint,
    /// The point has nothing to replace (an empty XML element).
    NoPlace,
    /// A nested chain over [`nested::MAX_NESTED_DEPTH`].
    TooDeep,
    /// The chain names an encoding this build does not write.
    UnknownEncoding,
    /// The payload is over [`MAX_PAYLOAD`].
    PayloadTooLarge,
    /// The edited body would pass the edit language's limit, or the
    /// call's [`MAX_TOTAL_BODY_BYTES`].
    ResultTooLarge,
    /// The request line did not parse: there is no target to edit.
    NoRequestLine,
    /// The marker could not be made: the placeholder weave found no
    /// placeholder, or no token was free.
    NoMarker,
    /// The request's target is in absolute form and its `Host` headers are
    /// not exactly one holding the target's authority: the next-hop
    /// serializer would replace `Host`, so the write would change it too
    /// (bn-2j4o; module docs).
    HostFromTarget,
    /// A nested write would change how its container is read (its
    /// encoding no longer found, or a point beside the written one lost):
    /// the request sent would not be the original with one point changed
    /// (bn-34au; `nested.rs`, "Siblings kept").
    ContainerChanges,
    /// bn-1899: the point was carried to a request built again (a macro
    /// step), and that request's point of the same id is not proved the
    /// same field (another endpoint, a point missing, or another raw name,
    /// occurrence or position): nothing was written.
    PointChanged,
}

impl SkipReason {
    /// The code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::PayloadNotUtf8 => "payload-not-utf8",
            Self::UnwritableBytes => "unwritable-bytes",
            Self::BreaksFraming => "breaks-framing",
            Self::StalePoint => "stale-point",
            Self::NoPlace => "no-place",
            Self::TooDeep => "too-deep",
            Self::UnknownEncoding => "unknown-encoding",
            Self::PayloadTooLarge => "payload-too-large",
            Self::ResultTooLarge => "result-too-large",
            Self::NoRequestLine => "no-request-line",
            Self::NoMarker => "no-marker",
            Self::HostFromTarget => "host-from-target",
            Self::ContainerChanges => "container-changes",
            Self::PointChanged => "point-changed",
        }
    }
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Something about how a write went that a person reading the result
/// should know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "note", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum WriteNote {
    /// This many payload bytes were escaped for the location.
    Escaped {
        /// How many.
        bytes: usize,
    },
    /// The point was not a string and the payload is not a JSON number,
    /// boolean or `null`: it was written as a JSON string.
    JsonString,
    /// The payload equals the point's value: the request is as captured.
    UnchangedOriginal,
    /// The request had no such header: it was added.
    HeaderAdded,
    /// The write changed a JWT payload: the signature no longer matches.
    JwtSignatureStale,
    /// The body was coded: it is sent uncompressed with `Content-Encoding`
    /// removed, as every edit does.
    ContentEncodingRemoved,
    /// Written in raw payload mode ([`Options::raw`], bn-1iab): the request
    /// may be deliberately ambiguous.
    RawPayload,
}

/// Written or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// An edited request was made.
    Written,
    /// Nothing was written; see [`Report::skip`].
    Skipped,
}

/// What happened at one point: JSON-ready, and free of every value (the
/// payload and the point's value never appear; a marker token is not a
/// secret and does).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Report {
    /// The point.
    pub point: PointId,
    /// Its location.
    pub location: Location,
    /// Its class.
    pub class: PointClass,
    /// The nested encodings from the outermost point inwards (`base64`,
    /// `text`, `jwt`); empty for a point of the request itself.
    pub encoding: Vec<String>,
    /// Written or skipped.
    pub status: Status,
    /// Why not, for a skipped point.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip: Option<SkipReason>,
    /// Words for people for a skipped point (never a value).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The marker token woven in, when a [`Markers`] set was given and the
    /// point was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marker: Option<String>,
    /// How the write went.
    pub notes: Vec<WriteNote>,
    /// The payload's length as given (not counting a marker).
    pub payload_len: usize,
}

/// One point's result: its [`Report`] and, when written, the edited
/// request.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// What happened.
    pub report: Report,
    /// The request, `Some` exactly when `report.status` is
    /// [`Status::Written`]. [`Edited::to_wire`] gives the bytes.
    pub edited: Option<Edited>,
}

impl Outcome {
    fn skipped(
        point: &Point,
        payload_len: usize,
        reason: SkipReason,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            report: Report {
                point: point.id.clone(),
                location: point.location,
                class: point.class,
                encoding: encoding_chain(&point.address),
                status: Status::Skipped,
                skip: Some(reason),
                detail: Some(detail.into()),
                marker: None,
                notes: Vec::new(),
                payload_len,
            },
            edited: None,
        }
    }

    /// True when a request was made.
    #[must_use]
    pub const fn written(&self) -> bool {
        self.edited.is_some()
    }
}

/// The encodings of a nested chain, outermost first.
fn encoding_chain(address: &Address) -> Vec<String> {
    let mut chain = Vec::new();
    let mut at = address;
    while let Address::Nested {
        outer, encoding, ..
    } = at
    {
        chain.push(encoding.clone());
        at = &outer.address;
    }
    chain.reverse();
    chain
}

/// Writes `payload` at `point` of `src` and returns the edited request, or
/// why none was made. Never panics, on any bytes; bounded by
/// [`MAX_PAYLOAD`] and the edit language's body limit.
///
/// With `markers`, a token is allocated, woven into the payload by
/// `markers.weave` and recorded once the write succeeded; the written bytes
/// are the woven ones.
#[must_use]
pub fn write(
    src: &Source<'_>,
    point: &Point,
    payload: &[u8],
    options: &Options,
    markers: Option<&mut Markers>,
) -> Outcome {
    write_at(src, point, payload, *options, markers, false)
}

/// Writes `tail` after the point's captured value (bn-10kc).
///
/// The value goes exactly as captured, and `tail` is escaped as [`write`]
/// escapes a payload (module docs, "After the captured value"). An empty
/// `tail` writes the request as captured. Otherwise as [`write`]; the
/// report's `payload_len` is the tail's.
#[must_use]
pub fn write_appended(
    src: &Source<'_>,
    point: &Point,
    tail: &[u8],
    options: &Options,
    markers: Option<&mut Markers>,
) -> Outcome {
    write_at(src, point, tail, *options, markers, true)
}

fn write_at(
    src: &Source<'_>,
    point: &Point,
    payload: &[u8],
    options: Options,
    markers: Option<&mut Markers>,
    append: bool,
) -> Outcome {
    if payload.len() > MAX_PAYLOAD {
        return Outcome::skipped(
            point,
            payload.len(),
            SkipReason::PayloadTooLarge,
            format!(
                "the payload is {} bytes (limit {MAX_PAYLOAD})",
                payload.len()
            ),
        );
    }
    let mut token = None;
    let woven;
    let sent: &[u8] = if let Some(markers) = markers {
        let Some(made) = markers.allocate(&[payload, point.value.as_bytes()]) else {
            return Outcome::skipped(
                point,
                payload.len(),
                SkipReason::NoMarker,
                "no marker token was free",
            );
        };
        let Some(bytes) = markers.weave.apply(payload, &made) else {
            return Outcome::skipped(
                point,
                payload.len(),
                SkipReason::NoMarker,
                format!(
                    "the placeholder weave needs {} in the payload",
                    String::from_utf8_lossy(marker::PLACEHOLDER)
                ),
            );
        };
        woven = bytes;
        token = Some((made, markers));
        &woven
    } else {
        payload
    };
    if append && !captured_whole(src, point) {
        return Outcome::skipped(
            point,
            payload.len(),
            SkipReason::StalePoint,
            "the point holds the captured value cut or read lossily (bytes that are not UTF-8), \
             so a payload after it would not follow the value the check read",
        );
    }
    let joined;
    let (sent, append) = if append && !url_encoded(point.location) {
        match joined_value(point, sent) {
            Ok(value) => {
                joined = value;
                (&joined[..], false)
            }
            Err((reason, detail)) => {
                return Outcome::skipped(point, payload.len(), reason, detail);
            }
        }
    } else {
        (sent, append)
    };
    let mut outcome = write_bytes(src, point, sent, options, append);
    outcome.report.payload_len = payload.len();
    if let Some((token, markers)) = token
        && outcome.written()
    {
        markers.record(MarkerRecord {
            point: point.id.clone(),
            location: point.location,
            class: point.class,
            encoding: outcome.report.encoding.clone(),
            weave: markers.weave,
            payload: (payload.len() <= marker::MAX_KEPT_PAYLOAD)
                .then(|| WireBytes::new(payload.to_vec())),
            sent: (sent.len() <= marker::MAX_KEPT_PAYLOAD).then(|| WireBytes::new(sent.to_vec())),
            payload_len: payload.len(),
            payload_digest: marker::digest(payload),
            token: token.clone(),
        });
        outcome.report.marker = Some(token);
    }
    outcome
}

/// [`SkipReason::HostFromTarget`] when the captured request's absolute-form
/// target and `Host` disagree (bn-2j4o). The captured request, not the
/// edited one: a write at `Host` asks to change Host, and whether a Host
/// other than the target's may be sent is the gate's decision
/// (`host-disagrees`), not the writer's.
fn host_refusal(src: &Source<'_>, point: &Point, payload_len: usize) -> Option<Outcome> {
    let line = src.request.line.as_ref()?;
    let authority = host_rewrite(
        line.method.as_bytes(),
        line.target.as_bytes(),
        &src.request.headers,
    )?;
    Some(Outcome::skipped(
        point,
        payload_len,
        SkipReason::HostFromTarget,
        format!(
            "the request line names {} and Host does not say exactly that: sent, Host would be \
             replaced by the target's authority, so the write would change Host too (send the \
             bytes as they are with raw send, or make the request line and Host agree)",
            String::from_utf8_lossy(authority)
        ),
    ))
}

/// bn-10kc (review cr-wbzw8t rounds 2 to 5): false when the point may hold
/// its captured value changed or cut, so a check that read the value
/// cannot know what its tail follows. A value cut at [`MAX_POINT_VALUE`]
/// is refused. Every extractor that reads bytes into a point's text does
/// it with `String::from_utf8_lossy` (multipart values and file names,
/// cookies, headers, XML leaves and attributes, the query, form and path
/// decoders), and JSON and the nested decoders read strictly (bytes that
/// are not UTF-8 make no point). So a value that was not UTF-8 always holds
/// U+FFFD, and any value holding U+FFFD is refused: the point's own (in a
/// query, form or path too, round 5: `%FF` and `%FE` both read U+FFFD, so
/// the engine's equality check could not tell them apart) and, for a nested point, its
/// outermost point's, which the rewrite rebuilds the request from (a
/// query, form or path outer value included). A capture with a real
/// U+FFFD is refused too; that is the price of one rule for every reader.
fn captured_whole(src: &Source<'_>, point: &Point) -> bool {
    const LOSSY: char = '\u{FFFD}';
    if point.value.contains(LOSSY) || point.value.len() + 4 >= MAX_POINT_VALUE {
        return false;
    }
    let Address::Nested { outer, .. } = &point.address else {
        return true;
    };
    let mut step: &super::Step = outer;
    while let Address::Nested { outer, .. } = &step.address {
        step = outer;
    }
    // The outermost point of this request; not found, the rewrite refuses.
    src.points
        .iter()
        .find(|p| p.location == step.location && p.address == step.address)
        .is_none_or(|outermost| !outermost.value.contains(LOSSY))
}

/// bn-10kc: an appended write where the value is not percent-decoded text
/// (JSON, XML, multipart, cookie, header, nested) is the value and the tail
/// joined: those writers already keep a value as it reads.
fn joined_value(point: &Point, tail: &[u8]) -> Result<Vec<u8>, (SkipReason, String)> {
    if point.value.len() + 4 >= MAX_POINT_VALUE {
        return Err((
            SkipReason::ResultTooLarge,
            "the point's value was cut, so it cannot be written in full before the payload"
                .to_owned(),
        ));
    }
    let joined = [point.value.as_bytes(), tail].concat();
    if joined.len() > MAX_PAYLOAD {
        return Err((
            SkipReason::PayloadTooLarge,
            format!("the value and the payload are over {MAX_PAYLOAD} bytes"),
        ));
    }
    Ok(joined)
}

/// True for a location whose captured value is percent-decoded text: an
/// appended write splices the captured bytes there (bn-10kc).
const fn url_encoded(location: Location) -> bool {
    matches!(location, Location::Query | Location::Form | Location::Path)
}

/// The write of exactly `bytes` (after the captured value when `append`),
/// with no marker.
fn write_bytes(
    src: &Source<'_>,
    point: &Point,
    bytes: &[u8],
    options: Options,
    append: bool,
) -> Outcome {
    let skip = |reason, detail: String| Outcome::skipped(point, bytes.len(), reason, detail);
    // A request with no line cannot be serialised, whatever the point: a
    // header or cookie write would be a request that is never sendable
    // (found by the bn-2iui properties).
    if src.request.line.is_none() {
        return skip(
            SkipReason::NoRequestLine,
            "the request line did not parse, so the request cannot be sent".into(),
        );
    }
    if let Some(refused) = host_refusal(src, point, bytes.len()) {
        return refused;
    }
    let mut notes = Vec::new();
    // Where it really goes: a nested point is written at its outermost one
    // with the value the rewrite computed.
    let nested_value;
    let (target, value, mode) = if matches!(point.address, Address::Nested { .. }) {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return skip(
                SkipReason::PayloadNotUtf8,
                "a nested value is text: a payload that is not UTF-8 cannot be written there"
                    .into(),
            );
        };
        let rewrite = match nested::rewrite(
            src.points,
            point,
            text,
            nested::WriteOptions { jwt: options.jwt },
        ) {
            Ok(rewrite) => rewrite,
            Err(e) => return skip(nested_reason(&e), e.to_string()),
        };
        if nested::read_only(point) {
            notes.push(WriteNote::JwtSignatureStale);
        }
        nested_value = rewrite.value;
        (
            rewrite.outermost,
            nested_value.as_bytes(),
            direct::Mode::Decoded,
        )
    } else if append {
        (point, bytes, direct::Mode::After)
    } else {
        (point, bytes, direct::Mode::Payload)
    };

    let unchanged = (mode == direct::Mode::After && value.is_empty())
        || (mode != direct::Mode::After
            && target.value.as_bytes() == value
            && target.value.len() + 4 < MAX_POINT_VALUE);
    let (line, headers, body, mut direct_notes) = if unchanged {
        notes.push(WriteNote::UnchangedOriginal);
        (None, None, None, Vec::new())
    } else {
        // Raw payload mode is for the payload's own bytes: a nested value is
        // decoded text, fully encoded where it lands, so it changes nothing.
        let raw = options.raw && mode != direct::Mode::Decoded;
        match direct::write(src, target, value, mode, raw) {
            Ok(changes) => (changes.line, changes.headers, changes.body, changes.notes),
            Err(refused) => return skip(refused.reason, refused.detail),
        }
    };
    notes.append(&mut direct_notes);

    let edited = if unchanged {
        EditList::new().apply(src.request, src.supplied(), &ApplyOptions::default())
    } else {
        Ok(Edited::rebuilt(
            src.request,
            src.supplied(),
            line.or_else(|| src.request.line.clone()),
            headers.unwrap_or_else(|| src.request.headers.clone()),
            body,
        ))
    };
    let Ok(edited) = edited else {
        return skip(
            SkipReason::StalePoint,
            "the request's body is not available to write".into(),
        );
    };
    if edited
        .notes
        .iter()
        .any(|n| matches!(n, crate::edit::Note::ContentEncodingRemoved))
    {
        notes.push(WriteNote::ContentEncodingRemoved);
    }
    if options.raw {
        notes.push(WriteNote::RawPayload);
    }
    Outcome {
        report: Report {
            point: point.id.clone(),
            location: point.location,
            class: point.class,
            encoding: encoding_chain(&point.address),
            status: Status::Written,
            skip: None,
            detail: None,
            marker: None,
            notes,
            payload_len: bytes.len(),
        },
        edited: Some(edited),
    }
}

const fn nested_reason(error: &WriteError) -> SkipReason {
    match error {
        WriteError::ReadOnly { .. } => SkipReason::ReadOnly,
        WriteError::UnknownEncoding { .. } => SkipReason::UnknownEncoding,
        WriteError::TooDeep { .. } => SkipReason::TooDeep,
        WriteError::ContainerChanges { .. } => SkipReason::ContainerChanges,
        _ => SkipReason::StalePoint,
    }
}

/// One request per point, the same payload at each: the outcomes in the
/// order of `points`.
///
/// Each is built from the original request alone, so no outcome depends on
/// another (module doc, "Independent writes"). The edited bodies of one call
/// are bounded by [`MAX_TOTAL_BODY_BYTES`].
#[must_use]
pub fn write_selected(
    src: &Source<'_>,
    points: &[&Point],
    payload: &[u8],
    options: &Options,
    mut markers: Option<&mut Markers>,
) -> Vec<Outcome> {
    let mut total = 0usize;
    let mut out = Vec::with_capacity(points.len());
    for point in points {
        let outcome = if total > MAX_TOTAL_BODY_BYTES {
            Outcome::skipped(
                point,
                payload.len(),
                SkipReason::ResultTooLarge,
                format!("this call already holds {total} bytes of edited bodies"),
            )
        } else {
            write(src, point, payload, options, markers.as_deref_mut())
        };
        if let Some(edited) = &outcome.edited {
            total = total.saturating_add(edited.body().map_or(0, <[u8]>::len));
        }
        out.push(outcome);
    }
    out
}
