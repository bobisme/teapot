//! Templates: text with references, the one place the reference syntax is
//! defined.
//!
//! A template is UTF-8 text in which `{{...}}` marks a reference. The
//! syntax is closed: these five forms and nothing else.
//!
//! | Form | Resolves to | Checked |
//! |---|---|---|
//! | `{{name}}` | a macro variable: set by an earlier step's `extract` or by this or an earlier step's `compute` | on load: the variable must be defined before the step that uses it |
//! | `{{secret:<session>.<name>}}` | a credential value from `project.db` (`session_secrets`) | at check (`macros check`), and at run time |
//! | `{{session.cookie.<name>}}` | the cookie of that name in the jar of the session the macro runs as | at run time |
//! | `{{session.header.<name>}}` | the extra header of that name of the session the macro runs as | at run time |
//! | `{{open}}` | the literal text `{{` | always valid |
//!
//! Names: a variable is 1 to 64 of ASCII letters, digits, `_` and `-`,
//! starting with a letter or `_`, and is not `open`, `secret` or `session`.
//! A session or secret name is 1 to 64 of ASCII letters, digits, `_` and
//! `-`. A cookie or header name is an HTTP token of 1 to 128 bytes. No
//! space is allowed inside the braces.
//!
//! Lexing: a reference starts at the last two of a run of `{` and ends at
//! the first `}}` after it, so `{{{x}}}` is `{`, the variable `x`, then `}`.
//! A reference is at most [`MAX_REFERENCE_BYTES`] long and cannot contain a
//! `{`, so references never nest: the template depth is 1. A `}` or `}}`
//! outside a reference is literal. [`escape`] turns any text into a template
//! that renders to exactly that text (every run of two or more `{` is
//! written with `{{open}}`).
//!
//! Resolving never yields an empty string for something that is not there:
//! a reference the [`Resolve`] cannot answer is a [`RenderError::Missing`]
//! naming the reference (never its value). Rendering is bounded by
//! [`MAX_RENDERED_BYTES`].
//!
//! Owner: bn-3k9g.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Most bytes in one template's text.
pub const MAX_TEMPLATE_BYTES: usize = 512 * 1024;

/// Most references in one template.
pub const MAX_REFERENCES: usize = 256;

/// Most bytes of one reference, braces included.
pub const MAX_REFERENCE_BYTES: usize = 256;

/// Most bytes a rendered template may have.
pub const MAX_RENDERED_BYTES: usize = crate::edit::MAX_VALUE_BYTES;

/// Longest variable, session or secret name.
pub const MAX_NAME_BYTES: usize = 64;

/// Longest cookie or header name in a reference.
pub const MAX_FIELD_NAME_BYTES: usize = 128;

/// Variable names that a reference cannot use: they name the other forms.
pub const RESERVED: &[&str] = &["open", "secret", "session"];

/// What a reference points at.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reference {
    /// `{{name}}`: a macro variable.
    Var(String),
    /// `{{secret:<session>.<name>}}`: a credential value of a session.
    Secret {
        /// The session.
        session: String,
        /// The secret's name.
        name: String,
    },
    /// `{{session.cookie.<name>}}`: a cookie of the running session.
    SessionCookie(String),
    /// `{{session.header.<name>}}`: an extra header of the running session.
    SessionHeader(String),
}

impl Reference {
    /// Whether the running session supplies the value when the macro runs
    /// (its cookie or its header): such a value is explained, the session
    /// holds the current one (bn-wg0a). A secret is a value stored once.
    #[must_use]
    pub const fn from_session(&self) -> bool {
        matches!(self, Self::SessionCookie(_) | Self::SessionHeader(_))
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Var(name) => write!(f, "{{{{{name}}}}}"),
            Self::Secret { session, name } => write!(f, "{{{{secret:{session}.{name}}}}}"),
            Self::SessionCookie(name) => write!(f, "{{{{session.cookie.{name}}}}}"),
            Self::SessionHeader(name) => write!(f, "{{{{session.header.{name}}}}}"),
        }
    }
}

/// One part of a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// Text sent as is (`{{open}}` is already `{{` here).
    Literal(String),
    /// A reference.
    Ref(Reference),
}

/// A parsed template. Its serialised form is its text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Template {
    text: String,
    pieces: Vec<Piece>,
}

/// Why a template's text is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("at byte {offset}: {kind}")]
pub struct TemplateError {
    /// Where in the text.
    pub offset: usize,
    /// What is wrong.
    pub kind: TemplateErrorKind,
}

/// What is wrong with a template.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TemplateErrorKind {
    /// `{{` with no `}}` within [`MAX_REFERENCE_BYTES`].
    #[error(
        "`{{{{` starts a reference that is not closed with `}}}}`; write a literal `{{{{` as `{{{{open}}}}`"
    )]
    Unclosed,
    /// `{{}}`.
    #[error("empty reference `{{{{}}}}`")]
    Empty,
    /// A `{` inside a reference.
    #[error(
        "references do not nest: `{{` inside a reference; write a literal `{{{{` as `{{{{open}}}}`"
    )]
    Nested,
    /// The text inside the braces is none of the five forms.
    #[error(
        "unknown reference `{{{{{0}}}}}`: use {{{{name}}}}, {{{{secret:<session>.<name>}}}}, {{{{session.cookie.<name>}}}}, {{{{session.header.<name>}}}} or {{{{open}}}} for a literal `{{{{`"
    )]
    Unknown(String),
    /// A name in a reference breaks its rule.
    #[error("bad {what} `{name}` in a reference: {rule}")]
    BadName {
        /// Which name.
        what: &'static str,
        /// The name, clipped and escaped.
        name: String,
        /// The rule.
        rule: &'static str,
    },
    /// More than [`MAX_REFERENCES`].
    #[error("more than {MAX_REFERENCES} references")]
    TooManyReferences,
    /// Longer than [`MAX_TEMPLATE_BYTES`].
    #[error("longer than {MAX_TEMPLATE_BYTES} bytes")]
    TooLong,
}

/// Why a template could not be rendered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RenderError {
    /// The resolver has no value for this reference. The reference is named;
    /// no value is ever shown.
    #[error("{0} has no value: {hint}", hint = missing_hint(.0))]
    Missing(Reference),
    /// The result would be larger than [`MAX_RENDERED_BYTES`].
    #[error("the rendered value would be larger than {MAX_RENDERED_BYTES} bytes")]
    TooLarge,
    /// A resolved value holds a byte that is structural where the template
    /// puts it ([`Guard`]). The reference is named; no value or byte of it is
    /// ever shown.
    #[error(
        "{0} resolves to a value holding a byte that is structural in {context}, so it could \
         change the shape the redactor reads; it was not sent",
        context = .1.context()
    )]
    Structural(Reference, Guard),
}

/// What a resolved value may not hold, by where its template is put
/// (bn-2k90, review th-1s4upd).
///
/// A reference renders raw. In a body the redactor reads by field, a value
/// holding a byte of that body's grammar could move a secret out of its
/// sensitive field: a quote out of an HTML attribute, an end tag out of a
/// `textarea`, an `&` into a new form pair. Such a value is refused at
/// render time and nothing is sent. The body's guard is chosen by the same
/// gate the redactor uses ([`crate::sniff::readable_body`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Guard {
    /// No byte is structural here (a body the redactor masks whole, or a
    /// part checked elsewhere).
    None,
    /// HTML or XML: `<`, `>`, `&`, `"`, `'`, a control byte, or text that is
    /// not UTF-8.
    Markup,
    /// `application/x-www-form-urlencoded`: `&`, `=`, `;`, `#`, a control
    /// byte, or a `%` that does not start a `%XX` escape. A `%XX` escape
    /// and `+` are the form's own encoding (a value recorded from a form
    /// body is stored so): they decode inside the value and cannot end its
    /// pair.
    Form,
    /// `multipart/form-data`: a control byte (CR and LF among them), or the
    /// delimiter `--` followed by this boundary.
    Multipart(String),
    /// JSON, or a body with no type (read as JSON when it is JSON): `"`,
    /// `\`, or a control byte.
    Json,
    /// A `Cookie` header value: `;` or `,`.
    Cookie,
    /// A reference in a request URL (review th-169bmk): atomic, so it
    /// cannot add a delimiter of its own. `/ ? # & ; = + : @`, a space, a
    /// control byte, or a `%` that does not start a `%XX` escape.
    UrlAtom,
}

impl Guard {
    /// The guard of a request body whose `Content-Type` values are
    /// `content_types`; `literal` is its text without the references.
    #[must_use]
    pub fn for_body(content_types: &[&[u8]], literal: &[u8]) -> Self {
        use crate::sniff::Readable;
        match crate::sniff::readable_body(content_types, literal) {
            Ok(Readable::Html | Readable::Xml) => Self::Markup,
            Ok(Readable::Form) => Self::Form,
            Ok(Readable::Multipart(boundary)) => Self::Multipart(boundary),
            Ok(Readable::Json | Readable::Absent) => Self::Json,
            Ok(Readable::Other(_)) | Err(_) => Self::None,
        }
    }

    /// `value` holds a byte this guard refuses.
    #[must_use]
    pub fn refuses(&self, value: &[u8]) -> bool {
        let control = |b: u8| b < 0x20 || b == 0x7f;
        match self {
            Self::None => false,
            Self::Markup => {
                std::str::from_utf8(value).is_err()
                    || value
                        .iter()
                        .any(|&b| control(b) || matches!(b, b'<' | b'>' | b'&' | b'"' | b'\''))
            }
            Self::Form => value.iter().enumerate().any(|(i, &b)| {
                control(b)
                    || matches!(b, b'&' | b'=' | b';' | b'#')
                    || (b == b'%'
                        && !value
                            .get(i + 1..i + 3)
                            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)))
            }),
            Self::Multipart(boundary) => {
                let delimiter = format!("--{boundary}");
                value.iter().any(|&b| control(b))
                    || memchr::memmem::find(value, delimiter.as_bytes()).is_some()
            }
            Self::Json => value
                .iter()
                .any(|&b| control(b) || matches!(b, b'"' | b'\\')),
            Self::Cookie => value.iter().any(|&b| matches!(b, b';' | b',')),
            Self::UrlAtom => value.iter().enumerate().any(|(i, &b)| {
                b <= b' '
                    || b == 0x7f
                    || matches!(
                        b,
                        b'/' | b'?' | b'#' | b'&' | b';' | b'=' | b'+' | b':' | b'@'
                    )
                    || (b == b'%'
                        && !value
                            .get(i + 1..i + 3)
                            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)))
            }),
        }
    }

    /// Where, for people.
    #[must_use]
    pub const fn context(&self) -> &'static str {
        match self {
            Self::None => "this place",
            Self::Markup => "an HTML or XML body",
            Self::Form => "a form body",
            Self::Multipart(_) => "a multipart body",
            Self::Json => "a JSON body",
            Self::Cookie => "a Cookie header",
            Self::UrlAtom => "a request URL",
        }
    }
}

const fn missing_hint(reference: &Reference) -> &'static str {
    match reference {
        Reference::Var(_) => {
            "no earlier step extracted it and no compute command set it in this run"
        }
        Reference::Secret { .. } => {
            "the session has no secret of that name in project.db (session_secrets)"
        }
        Reference::SessionCookie(_) => "the session's cookie jar has no cookie of that name",
        Reference::SessionHeader(_) => "the session has no extra header of that name",
    }
}

/// Answers references at send time.
pub trait Resolve {
    /// The value of `reference`, or `None` when there is none. `None` is an
    /// error for the caller, never an empty value.
    fn resolve(&self, reference: &Reference) -> Option<Vec<u8>>;
}

impl Template {
    /// Parses `text`.
    ///
    /// # Errors
    ///
    /// A [`TemplateError`] with the byte offset.
    pub fn parse(text: &str) -> Result<Self, TemplateError> {
        if text.len() > MAX_TEMPLATE_BYTES {
            return Err(TemplateError {
                offset: MAX_TEMPLATE_BYTES,
                kind: TemplateErrorKind::TooLong,
            });
        }
        let bytes = text.as_bytes();
        let mut pieces = Vec::new();
        let mut literal = String::new();
        let mut refs = 0_usize;
        let mut i = 0;
        let mut from = 0;
        while i + 1 < bytes.len() {
            if bytes[i] != b'{' || bytes[i + 1] != b'{' {
                i += 1;
                continue;
            }
            // The reference starts at the last two of this run of `{`.
            let run = bytes[i..].iter().take_while(|&&b| b == b'{').count();
            let start = i + run - 2;
            literal.push_str(&text[from..start]);
            let inner_start = start + 2;
            let window_end = bytes.len().min(start + MAX_REFERENCE_BYTES);
            let close = bytes[inner_start..window_end]
                .windows(2)
                .position(|w| w == b"}}")
                .map(|p| inner_start + p);
            let Some(close) = close else {
                return Err(TemplateError {
                    offset: start,
                    kind: TemplateErrorKind::Unclosed,
                });
            };
            let inner = &text[inner_start..close];
            if inner.contains('{') {
                return Err(TemplateError {
                    offset: start,
                    kind: TemplateErrorKind::Nested,
                });
            }
            let at = |kind| TemplateError {
                offset: start,
                kind,
            };
            if inner == "open" {
                literal.push_str("{{");
            } else {
                let reference = parse_reference(inner).map_err(at)?;
                refs += 1;
                if refs > MAX_REFERENCES {
                    return Err(at(TemplateErrorKind::TooManyReferences));
                }
                if !literal.is_empty() {
                    pieces.push(Piece::Literal(std::mem::take(&mut literal)));
                }
                pieces.push(Piece::Ref(reference));
            }
            i = close + 2;
            from = i;
        }
        literal.push_str(&text[from..]);
        if !literal.is_empty() {
            pieces.push(Piece::Literal(literal));
        }
        Ok(Self {
            text: text.to_owned(),
            pieces,
        })
    }

    /// A template that renders to exactly `text` (see [`escape`]).
    #[must_use]
    pub fn literal(text: &str) -> Self {
        let pieces = if text.is_empty() {
            Vec::new()
        } else {
            vec![Piece::Literal(text.to_owned())]
        };
        Self {
            text: escape(text),
            pieces,
        }
    }

    /// A template made of `pieces`, written in canonical form.
    #[must_use]
    pub fn from_pieces(pieces: Vec<Piece>) -> Self {
        let mut text = String::new();
        let mut merged: Vec<Piece> = Vec::with_capacity(pieces.len());
        for piece in pieces {
            match piece {
                Piece::Literal(s) if s.is_empty() => {}
                Piece::Literal(s) => {
                    if let Some(Piece::Literal(last)) = merged.last_mut() {
                        last.push_str(&s);
                    } else {
                        merged.push(Piece::Literal(s));
                    }
                }
                r @ Piece::Ref(_) => merged.push(r),
            }
        }
        for piece in &merged {
            match piece {
                Piece::Literal(s) => text.push_str(&escape(s)),
                Piece::Ref(r) => text.push_str(&r.to_string()),
            }
        }
        // A literal ending in `{` before a reference makes a run of `{`
        // longer than two; the run rule reads it back as that `{` then the
        // reference, so the text parses to these pieces again.
        Self {
            text,
            pieces: merged,
        }
    }

    /// The text as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The parts, in order.
    #[must_use]
    pub fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    /// The references, in order.
    pub fn references(&self) -> impl Iterator<Item = &Reference> {
        self.pieces.iter().filter_map(|p| match p {
            Piece::Ref(r) => Some(r),
            Piece::Literal(_) => None,
        })
    }

    /// True when the template has at least one reference.
    #[must_use]
    pub fn has_references(&self) -> bool {
        self.references().next().is_some()
    }

    /// The literal text (with `{{open}}` as `{{`) and every reference
    /// replaced by `mask`: what a check of the literal parts reads.
    #[must_use]
    pub fn masked(&self, mask: &str) -> String {
        let mut out = String::with_capacity(self.text.len());
        for piece in &self.pieces {
            match piece {
                Piece::Literal(s) => out.push_str(s),
                Piece::Ref(_) => out.push_str(mask),
            }
        }
        out
    }

    /// The literal parts only, concatenated.
    #[must_use]
    pub fn literal_text(&self) -> String {
        self.masked("")
    }

    /// Renders with `resolver`.
    ///
    /// # Errors
    ///
    /// [`RenderError::Missing`] for the first reference with no value;
    /// [`RenderError::TooLarge`] past [`MAX_RENDERED_BYTES`].
    pub fn render(&self, resolver: &dyn Resolve) -> Result<Vec<u8>, RenderError> {
        self.render_guarded(resolver, &Guard::None, &[])
    }

    /// Renders with `resolver`, refusing a resolved value that `guard`
    /// refuses (bn-2k90, review th-1s4upd).
    ///
    /// A reference in `rewritten` is one a substitution of the step writes
    /// again, encoded, at its field (what `macros record` and
    /// `sessions capture` make for a form or JSON secret): in a form or JSON
    /// body its value is written here in that encoding, so it cannot change
    /// the body's shape before the substitution runs. Anywhere else it is
    /// refused like any other.
    ///
    /// # Errors
    ///
    /// As [`Template::render`], and [`RenderError::Structural`] naming the
    /// first reference whose value `guard` refuses.
    pub fn render_guarded(
        &self,
        resolver: &dyn Resolve,
        guard: &Guard,
        rewritten: &[Reference],
    ) -> Result<Vec<u8>, RenderError> {
        self.render_by(resolver, &|_| guard.clone(), rewritten)
    }

    /// Renders a request URL with `resolver` (bn-2k90, reviews th-1s4upd
    /// and th-169bmk).
    ///
    /// Every reference is atomic ([`Guard::UrlAtom`]): its value cannot add
    /// a delimiter, so no reference makes a context for another. The one
    /// exception is a variable that is the entire URL (`{{next}}`, how an
    /// extracted `Location` is followed): it has no guard here, and the
    /// caller still refuses a space or control byte in the whole URL. A
    /// secret or session reference as the entire URL is atomic like any
    /// other. A reference in `rewritten` (a `query:` substitution of the
    /// step writes it again) is written percent-encoded instead of being
    /// refused.
    ///
    /// # Errors
    ///
    /// As [`Template::render_guarded`].
    pub fn render_url(
        &self,
        resolver: &dyn Resolve,
        rewritten: &[Reference],
    ) -> Result<Vec<u8>, RenderError> {
        let guard = if matches!(self.pieces.as_slice(), [Piece::Ref(Reference::Var(_))]) {
            Guard::None
        } else {
            Guard::UrlAtom
        };
        self.render_by(resolver, &|_| guard.clone(), rewritten)
    }

    /// Renders with every reference replaced by inert placeholder
    /// `second` (`false` for the first, `true` for the second) of its
    /// value's kind: a JSON number `0` / `1`, `true` or `false` as
    /// `true` / `false`, `null` as `null` / `0`, anything else `x` / `y`.
    /// What [`super::shape`] compares a rendering with (reviews th-zea803,
    /// th-2318ys): the two differ, so a reference that supplies a name
    /// gives two names and is refused, whatever its value; a JSON number
    /// or boolean keeps its kind in a bare JSON value. The resolved bytes
    /// are never copied.
    ///
    /// # Errors
    ///
    /// [`RenderError::Missing`] as [`Template::render`].
    pub fn render_placeholder(
        &self,
        resolver: &dyn Resolve,
        second: bool,
    ) -> Result<Vec<u8>, RenderError> {
        let mut out = Vec::with_capacity(self.text.len());
        for piece in &self.pieces {
            match piece {
                Piece::Literal(s) => out.extend_from_slice(s.as_bytes()),
                Piece::Ref(r) => {
                    let value = resolver
                        .resolve(r)
                        .ok_or_else(|| RenderError::Missing(r.clone()))?;
                    let pair: [&[u8]; 2] = match value.as_slice() {
                        b"true" | b"false" => [b"true", b"false"],
                        b"null" => [b"null", b"0"],
                        v if scalar(v) => [b"0", b"1"],
                        _ => [b"x", b"y"],
                    };
                    out.extend_from_slice(pair[usize::from(second)]);
                }
            }
        }
        Ok(out)
    }

    fn render_by(
        &self,
        resolver: &dyn Resolve,
        guard_at: &dyn Fn(usize) -> Guard,
        rewritten: &[Reference],
    ) -> Result<Vec<u8>, RenderError> {
        let mut out = Vec::with_capacity(self.text.len());
        for (index, piece) in self.pieces.iter().enumerate() {
            match piece {
                Piece::Literal(s) => out.extend_from_slice(s.as_bytes()),
                Piece::Ref(r) => {
                    let value = resolver
                        .resolve(r)
                        .ok_or_else(|| RenderError::Missing(r.clone()))?;
                    let guard = guard_at(index);
                    if guard.refuses(&value) {
                        match guard {
                            Guard::Form | Guard::UrlAtom if rewritten.contains(r) => {
                                out.extend_from_slice(&form_encoded(&value));
                            }
                            Guard::Json if rewritten.contains(r) => {
                                out.extend_from_slice(&json_escaped(&value));
                            }
                            _ => return Err(RenderError::Structural(r.clone(), guard)),
                        }
                    } else {
                        out.extend_from_slice(&value);
                    }
                }
            }
            if out.len() > MAX_RENDERED_BYTES {
                return Err(RenderError::TooLarge);
            }
        }
        Ok(out)
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl TryFrom<String> for Template {
    type Error = TemplateError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<Template> for String {
    fn from(t: Template) -> Self {
        t.text
    }
}

impl Serialize for Template {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for Template {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for Template {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Template".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}

/// `value` is a JSON number, `true`, `false` or `null`.
fn scalar(value: &[u8]) -> bool {
    matches!(value, b"true" | b"false" | b"null")
        || (!value.is_empty()
            && value.len() <= 32
            && value
                .iter()
                .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
            && serde_json::from_slice::<serde_json::Number>(value).is_ok())
}

/// `value` percent-encoded: every byte but `A-Z a-z 0-9 - . _ ~`.
fn form_encoded(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() * 3);
    for &b in value {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

/// `value` as the inside of a JSON string: `"`, `\` and control bytes
/// escaped.
fn json_escaped(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 8);
    for &b in value {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b if b < 0x20 || b == 0x7f => out.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
            b => out.push(b),
        }
    }
    out
}

/// `text` written as a template that renders to exactly `text`.
///
/// Every run of two or more `{` is written as `{{open}}` per pair (an odd
/// one left as a single `{`). Recorded request text goes through this
/// before any reference is put in.
#[must_use]
pub fn escape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'{' {
            i += 1;
            continue;
        }
        let run = bytes[i..].iter().take_while(|&&b| b == b'{').count();
        if run >= 2 {
            out.push_str(&text[from..i]);
            for _ in 0..run / 2 {
                out.push_str("{{open}}");
            }
            if run % 2 == 1 {
                out.push('{');
            }
            from = i + run;
        }
        i += run;
    }
    out.push_str(&text[from..]);
    out
}

fn parse_reference(inner: &str) -> Result<Reference, TemplateErrorKind> {
    if inner.is_empty() {
        return Err(TemplateErrorKind::Empty);
    }
    if let Some(rest) = inner.strip_prefix("secret:") {
        let (session, name) = rest
            .split_once('.')
            .ok_or_else(|| TemplateErrorKind::Unknown(clip(inner)))?;
        check_plain("session name", session)?;
        check_plain("secret name", name)?;
        return Ok(Reference::Secret {
            session: session.to_owned(),
            name: name.to_owned(),
        });
    }
    if let Some(name) = inner.strip_prefix("session.cookie.") {
        check_token("cookie name", name)?;
        return Ok(Reference::SessionCookie(name.to_owned()));
    }
    if let Some(name) = inner.strip_prefix("session.header.") {
        check_token("header name", name)?;
        return Ok(Reference::SessionHeader(name.to_owned()));
    }
    if inner.contains(['.', ':']) || RESERVED.contains(&inner) {
        return Err(TemplateErrorKind::Unknown(clip(inner)));
    }
    check_var(inner)?;
    Ok(Reference::Var(inner.to_owned()))
}

const VAR_RULE: &str = "1 to 64 ASCII letters, digits, `_` and `-`, starting with a letter or `_`, not `open`, `secret` or `session`";
const PLAIN_RULE: &str = "1 to 64 ASCII letters, digits, `_` and `-`";
const TOKEN_RULE: &str = "an HTTP token of 1 to 128 bytes";

/// Checks a variable name (the names `extract` and `compute` set).
///
/// # Errors
///
/// [`TemplateErrorKind::BadName`] with the rule.
pub fn check_var(name: &str) -> Result<(), TemplateErrorKind> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_NAME_BYTES
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        && !RESERVED.contains(&name);
    if ok {
        Ok(())
    } else {
        Err(bad("variable name", name, VAR_RULE))
    }
}

fn check_plain(what: &'static str, name: &str) -> Result<(), TemplateErrorKind> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= MAX_NAME_BYTES
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
    if ok {
        Ok(())
    } else {
        Err(bad(what, name, PLAIN_RULE))
    }
}

fn check_token(what: &'static str, name: &str) -> Result<(), TemplateErrorKind> {
    let ok = !name.is_empty() && name.len() <= MAX_FIELD_NAME_BYTES && name.bytes().all(is_tchar);
    if ok {
        Ok(())
    } else {
        Err(bad(what, name, TOKEN_RULE))
    }
}

/// An HTTP token byte (RFC 9110 `tchar`), except `{` and `}`, which no
/// token has anyway.
pub(crate) const fn is_tchar(b: u8) -> bool {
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

fn bad(what: &'static str, name: &str, rule: &'static str) -> TemplateErrorKind {
    TemplateErrorKind::BadName {
        what,
        name: clip(name),
        rule,
    }
}

/// At most 64 characters, escaped for one line.
pub(crate) fn clip(text: &str) -> String {
    // bn-13yf: never cut before the record: a long text that could hide a
    // credential is withheld whole.
    crate::redact::cut_for_message(text, 64)
        .escape_debug()
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::*;

    struct Map(BTreeMap<Reference, Vec<u8>>);

    impl Resolve for Map {
        fn resolve(&self, reference: &Reference) -> Option<Vec<u8>> {
            self.0.get(reference).cloned()
        }
    }

    fn var(n: &str) -> Reference {
        Reference::Var(n.to_owned())
    }

    #[test]
    fn the_five_forms() {
        let t = Template::parse(
            "a{{x}}b{{secret:alice.password}}{{session.cookie.sid}}{{session.header.Authorization}}{{open}}c",
        )
        .expect("parses");
        assert_eq!(
            t.pieces(),
            &[
                Piece::Literal("a".into()),
                Piece::Ref(var("x")),
                Piece::Literal("b".into()),
                Piece::Ref(Reference::Secret {
                    session: "alice".into(),
                    name: "password".into()
                }),
                Piece::Ref(Reference::SessionCookie("sid".into())),
                Piece::Ref(Reference::SessionHeader("Authorization".into())),
                Piece::Literal("{{c".into()),
            ]
        );
    }

    #[test]
    fn a_run_of_braces_opens_at_its_last_two() {
        let t = Template::parse("{{{x}}}").expect("parses");
        assert_eq!(
            t.pieces(),
            &[
                Piece::Literal("{".into()),
                Piece::Ref(var("x")),
                Piece::Literal("}".into())
            ]
        );
        let t = Template::parse("{ } }} {").expect("parses");
        assert!(!t.has_references());
    }

    #[test]
    fn refusals() {
        let kind = |s: &str| Template::parse(s).expect_err(s).kind;
        assert_eq!(kind("a {{x"), TemplateErrorKind::Unclosed);
        assert_eq!(kind("{{}}"), TemplateErrorKind::Empty);
        assert!(matches!(kind("{{session}}"), TemplateErrorKind::Unknown(_)));
        assert!(matches!(kind("{{secret}}"), TemplateErrorKind::Unknown(_)));
        assert!(matches!(
            kind("{{session.jar.x}}"),
            TemplateErrorKind::Unknown(_)
        ));
        assert!(matches!(
            kind("{{secret:alice}}"),
            TemplateErrorKind::Unknown(_)
        ));
        assert!(matches!(
            kind("{{secret:al ice.pw}}"),
            TemplateErrorKind::BadName { .. }
        ));
        assert!(matches!(kind("{{ x }}"), TemplateErrorKind::BadName { .. }));
        assert!(matches!(kind("{{9x}}"), TemplateErrorKind::BadName { .. }));
        assert!(matches!(
            kind("{{session.cookie.a;b}}"),
            TemplateErrorKind::BadName { .. }
        ));
        let many = "{{x}}".repeat(MAX_REFERENCES + 1);
        assert_eq!(kind(&many), TemplateErrorKind::TooManyReferences);
        let long = "a".repeat(MAX_TEMPLATE_BYTES + 1);
        assert_eq!(kind(&long), TemplateErrorKind::TooLong);
        let far = format!("{{{{{}}}}}", "a".repeat(MAX_REFERENCE_BYTES));
        assert_eq!(kind(&far), TemplateErrorKind::Unclosed);
    }

    #[test]
    fn missing_is_an_error_never_empty() {
        let t = Template::parse("Bearer {{secret:alice.token}}").expect("parses");
        let err = t.render(&Map(BTreeMap::new())).expect_err("missing");
        assert_eq!(
            err,
            RenderError::Missing(Reference::Secret {
                session: "alice".into(),
                name: "token".into()
            })
        );
        assert!(err.to_string().contains("{{secret:alice.token}}"));
    }

    #[test]
    fn rendering_is_bounded() {
        let t = Template::parse("{{x}}{{x}}").expect("parses");
        let big = Map(BTreeMap::from([(var("x"), vec![b'a'; MAX_RENDERED_BYTES])]));
        assert_eq!(t.render(&big), Err(RenderError::TooLarge));
    }

    fn piece() -> impl Strategy<Value = Piece> {
        prop_oneof![
            "[a-z{}]{0,6}".prop_map(Piece::Literal),
            "[a-z_][a-z0-9_-]{0,8}"
                .prop_filter("reserved", |n| !RESERVED.contains(&n.as_str()))
                .prop_map(|n| Piece::Ref(Reference::Var(n))),
            ("[a-z]{1,6}", "[a-z]{1,6}").prop_map(|(s, n)| Piece::Ref(Reference::Secret {
                session: s,
                name: n
            })),
            "[a-z]{1,6}".prop_map(|n| Piece::Ref(Reference::SessionCookie(n))),
            "[A-Za-z-]{1,6}".prop_map(|n| Piece::Ref(Reference::SessionHeader(n))),
        ]
    }

    proptest! {
        #[test]
        fn parse_never_panics(text in "\\PC{0,200}") {
            let _ = Template::parse(&text);
        }

        #[test]
        fn parse_never_panics_on_brace_soup(text in "[{}a:.x ]{0,120}") {
            if let Ok(t) = Template::parse(&text) {
                // What parsed renders without a resolver only when it has no
                // references, and then to its literal text.
                if !t.has_references() {
                    let out = t.render(&Map(BTreeMap::new())).expect("no refs");
                    prop_assert_eq!(out, t.literal_text().into_bytes());
                }
            }
        }

        #[test]
        fn escape_round_trips(text in "[{}a]{0,40}|\\PC{0,80}") {
            let t = Template::parse(&escape(&text)).expect("escaped text parses");
            prop_assert!(!t.has_references());
            prop_assert_eq!(t.render(&Map(BTreeMap::new())).expect("renders"), text.into_bytes());
        }

        #[test]
        fn pieces_round_trip_and_resolve(pieces in proptest::collection::vec(piece(), 0..8)) {
            let t = Template::from_pieces(pieces);
            let again = Template::parse(t.as_str()).expect("canonical text parses");
            prop_assert_eq!(again.pieces(), t.pieces());
            // Every reference resolved: the output is the pieces joined.
            let mut map = BTreeMap::new();
            let mut want = Vec::new();
            for p in t.pieces() {
                match p {
                    Piece::Literal(s) => want.extend_from_slice(s.as_bytes()),
                    Piece::Ref(r) => {
                        let v = format!("<{r}>").into_bytes();
                        map.insert(r.clone(), v.clone());
                        want.extend_from_slice(&v);
                    }
                }
            }
            let resolver = Map(map);
            prop_assert_eq!(again.render(&resolver).expect("all known"), want);
            // Any one reference missing: an error naming it, never output.
            if let Some(first) = t.references().next().cloned() {
                let mut fewer = resolver.0;
                fewer.remove(&first);
                let err = again.render(&Map(fewer)).expect_err("missing");
                prop_assert!(matches!(err, RenderError::Missing(_)));
            }
        }
    }
}
