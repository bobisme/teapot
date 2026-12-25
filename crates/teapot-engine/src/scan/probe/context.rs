//! What the probe stage reads in an answer, sans-io: where a reflected
//! marker sits ([`Context`]), which error texts an answer carries
//! ([`error_signs`]), and the answer with a probe's own reflection put back
//! to the original value ([`mask`]), so a reflection alone is not a change.
//!
//! Every function here takes hostile bytes: one pass, bounded by the input
//! (at most [`super::MAX_PROBE_BODY`] bytes reach it), no recursion, never a
//! panic.

use serde::{Deserialize, Serialize};

/// Where a reflected marker sits in an answer. Stable kebab-case codes
/// ([`Context::as_str`]): `ctx.point`'s probe result carries them as
/// strings.
///
/// The HTML reading is a tokenizer, not a parser: tags, attributes and their
/// quoting, comments, and the raw text of `script`, `style`, `title` and
/// `textarea`, as a browser's tokenizer cuts them. It is what an XSS check
/// needs to choose its breakout, not a judgement that one exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Context {
    /// HTML text between tags (`<p>HERE</p>`).
    HtmlText,
    /// The text of `title` or `textarea` (`</textarea>` ends it).
    HtmlRcdata,
    /// Inside an HTML comment (or `<!...>`, `<?...>`).
    HtmlComment,
    /// Inside a tag but not in an attribute value: a tag or attribute name.
    HtmlTag,
    /// A double-quoted attribute value.
    HtmlAttrDouble,
    /// A single-quoted attribute value.
    HtmlAttrSingle,
    /// An unquoted attribute value.
    HtmlAttrUnquoted,
    /// The start of a URL attribute's value (`href`, `src`, `action`, ...):
    /// the place a scheme goes.
    HtmlAttrUrl,
    /// Script code outside a string (`<script>var a = HERE</script>`).
    Script,
    /// A double-quoted JavaScript string.
    ScriptStringDouble,
    /// A single-quoted JavaScript string.
    ScriptStringSingle,
    /// A JavaScript template literal.
    ScriptTemplate,
    /// The text of a `style` element.
    Style,
    /// A JSON body.
    Json,
    /// Any other body (plain text, an unknown type).
    Text,
    /// A response header value.
    Header,
}

impl Context {
    /// The code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HtmlText => "html-text",
            Self::HtmlRcdata => "html-rcdata",
            Self::HtmlComment => "html-comment",
            Self::HtmlTag => "html-tag",
            Self::HtmlAttrDouble => "html-attr-double",
            Self::HtmlAttrSingle => "html-attr-single",
            Self::HtmlAttrUnquoted => "html-attr-unquoted",
            Self::HtmlAttrUrl => "html-attr-url",
            Self::Script => "script",
            Self::ScriptStringDouble => "script-string-double",
            Self::ScriptStringSingle => "script-string-single",
            Self::ScriptTemplate => "script-template",
            Self::Style => "style",
            Self::Json => "json",
            Self::Text => "text",
            Self::Header => "header",
        }
    }

    /// True for every HTML context.
    #[must_use]
    pub const fn is_html(self) -> bool {
        matches!(
            self,
            Self::HtmlText
                | Self::HtmlRcdata
                | Self::HtmlComment
                | Self::HtmlTag
                | Self::HtmlAttrDouble
                | Self::HtmlAttrSingle
                | Self::HtmlAttrUnquoted
                | Self::HtmlAttrUrl
                | Self::Script
                | Self::ScriptStringDouble
                | Self::ScriptStringSingle
                | Self::ScriptTemplate
                | Self::Style
        )
    }
}

impl std::fmt::Display for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a body is read for contexts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyKind {
    Html,
    Json,
    Text,
}

/// The body's kind from its `Content-Type` fields (`html` or `xml`: markup;
/// `json`: JSON), else from its first visible byte.
///
/// Every field counts: a browser goes by the last it can read, and a body read
/// as text here is never asked about its markup (bn-384g9).
pub(super) fn body_kind(content_types: &[&[u8]], body: &[u8]) -> BodyKind {
    if !content_types.is_empty() {
        let names = |word| {
            let mut types = content_types.iter().map(|ct| ct.to_ascii_lowercase());
            types.any(|ct| contains(&ct, word))
        };
        if names(b"html") || names(b"xml") {
            return BodyKind::Html;
        }
        if names(b"json") {
            return BodyKind::Json;
        }
        return BodyKind::Text;
    }
    match body.iter().find(|b| !b.is_ascii_whitespace()) {
        Some(b'<') => BodyKind::Html,
        Some(b'{' | b'[') => BodyKind::Json,
        _ => BodyKind::Text,
    }
}

/// The context of each offset of `offsets` (sorted ascending) in `body`.
pub(super) fn classify(kind: BodyKind, body: &[u8], offsets: &[usize]) -> Vec<Context> {
    match kind {
        BodyKind::Html => Tokenizer::new(body).contexts(offsets),
        BodyKind::Json => vec![Context::Json; offsets.len()],
        BodyKind::Text => vec![Context::Text; offsets.len()],
    }
}

/// Attributes whose value is a URL.
const URL_ATTRS: &[&[u8]] = &[
    b"href",
    b"src",
    b"action",
    b"formaction",
    b"data",
    b"poster",
    b"cite",
    b"background",
    b"xlink:href",
];

/// Longest tag or attribute name kept (longer names are cut).
const MAX_NAME: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Js {
    Code,
    Double,
    Single,
    Template,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Data,
    Comment,
    Bogus,
    TagName,
    BeforeAttr,
    AttrName,
    AfterAttrName,
    BeforeValue,
    ValueDouble,
    ValueSingle,
    ValueUnquoted,
    /// Raw text of `script` (with the string it is in), `style`, or the
    /// escapable raw text of `title` / `textarea`.
    Script(Js),
    Style,
    Rcdata,
}

/// A one-pass HTML tokenizer that only tracks where it is.
struct Tokenizer<'a> {
    body: &'a [u8],
    state: State,
    tag: Vec<u8>,
    closing: bool,
    attr: Vec<u8>,
    value_start: usize,
}

impl<'a> Tokenizer<'a> {
    const fn new(body: &'a [u8]) -> Self {
        Self {
            body,
            state: State::Data,
            tag: Vec::new(),
            closing: false,
            attr: Vec::new(),
            value_start: 0,
        }
    }

    fn context(&self, at: usize) -> Context {
        // `<a b=HERE`: an unquoted value starts at a byte the next step
        // has not read yet.
        let b = self.at(at);
        if self.state == State::BeforeValue
            && at < self.body.len()
            && !b.is_ascii_whitespace()
            && !matches!(b, b'"' | b'\'' | b'>')
        {
            return if URL_ATTRS.contains(&self.attr.as_slice()) {
                Context::HtmlAttrUrl
            } else {
                Context::HtmlAttrUnquoted
            };
        }
        match self.state {
            State::Data => Context::HtmlText,
            State::Comment | State::Bogus => Context::HtmlComment,
            State::TagName
            | State::BeforeAttr
            | State::AttrName
            | State::AfterAttrName
            | State::BeforeValue => Context::HtmlTag,
            State::ValueDouble | State::ValueSingle | State::ValueUnquoted => {
                let leading = self
                    .body
                    .get(self.value_start..at)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_whitespace));
                if leading && URL_ATTRS.contains(&self.attr.as_slice()) {
                    Context::HtmlAttrUrl
                } else {
                    match self.state {
                        State::ValueDouble => Context::HtmlAttrDouble,
                        State::ValueSingle => Context::HtmlAttrSingle,
                        _ => Context::HtmlAttrUnquoted,
                    }
                }
            }
            State::Script(Js::Code) => Context::Script,
            State::Script(Js::Double) => Context::ScriptStringDouble,
            State::Script(Js::Single) => Context::ScriptStringSingle,
            State::Script(Js::Template) => Context::ScriptTemplate,
            State::Style => Context::Style,
            State::Rcdata => Context::HtmlRcdata,
        }
    }

    fn at(&self, i: usize) -> u8 {
        self.body.get(i).copied().unwrap_or(0)
    }

    fn starts(&self, i: usize, with: &[u8]) -> bool {
        self.body
            .get(i..i + with.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(with))
    }

    /// `</name` for the element whose raw text this is.
    fn closes_raw(&self, i: usize) -> bool {
        self.at(i) == b'<'
            && self.at(i + 1) == b'/'
            && self.starts(i + 2, &self.tag)
            && !self.at(i + 2 + self.tag.len()).is_ascii_alphanumeric()
    }

    fn push_name(name: &mut Vec<u8>, b: u8) {
        if name.len() < MAX_NAME {
            name.push(b.to_ascii_lowercase());
        }
    }

    /// The state after a tag's `>`.
    const fn end_tag(&self) -> State {
        if self.closing {
            return State::Data;
        }
        match self.tag.as_slice() {
            b"script" => State::Script(Js::Code),
            b"style" => State::Style,
            b"title" | b"textarea" => State::Rcdata,
            _ => State::Data,
        }
    }

    /// One step from `i`: the next index.
    fn step(&mut self, i: usize) -> usize {
        match self.state {
            State::Data | State::Comment | State::Bogus => self.text_step(i),
            State::Script(js) => self.script(i, js),
            State::Style | State::Rcdata => {
                if self.closes_raw(i) {
                    self.open_tag(true);
                    return i + 2;
                }
                i + 1
            }
            _ => self.tag_step(i),
        }
    }

    /// A step in text, a comment or a bogus comment.
    fn text_step(&mut self, i: usize) -> usize {
        let b = self.at(i);
        match self.state {
            State::Comment => {
                if self.starts(i, b"-->") {
                    self.state = State::Data;
                    return i + 3;
                }
            }
            State::Bogus => {
                if b == b'>' {
                    self.state = State::Data;
                }
            }
            _ => {
                if self.starts(i, b"<!--") {
                    self.state = State::Comment;
                    return i + 4;
                }
                if b == b'<' {
                    let next = self.at(i + 1);
                    if next.is_ascii_alphabetic() {
                        self.open_tag(false);
                        return i + 1;
                    }
                    if next == b'/' && self.at(i + 2).is_ascii_alphabetic() {
                        self.open_tag(true);
                        return i + 2;
                    }
                    if next == b'!' || next == b'?' {
                        self.state = State::Bogus;
                        return i + 2;
                    }
                }
            }
        }
        i + 1
    }

    /// A step inside a tag.
    fn tag_step(&mut self, i: usize) -> usize {
        let b = self.at(i);
        match self.state {
            State::TagName => {
                match b {
                    b'>' => self.state = self.end_tag(),
                    b'/' => self.state = State::BeforeAttr,
                    _ if b.is_ascii_whitespace() => self.state = State::BeforeAttr,
                    _ => Self::push_name(&mut self.tag, b),
                }
                i + 1
            }
            State::BeforeAttr => {
                match b {
                    b'>' => self.state = self.end_tag(),
                    b'/' => {}
                    _ if b.is_ascii_whitespace() => {}
                    _ => {
                        self.attr.clear();
                        Self::push_name(&mut self.attr, b);
                        self.state = State::AttrName;
                    }
                }
                i + 1
            }
            State::AttrName | State::AfterAttrName => {
                match b {
                    b'=' => self.state = State::BeforeValue,
                    b'>' => self.state = self.end_tag(),
                    b'/' => self.state = State::BeforeAttr,
                    _ if b.is_ascii_whitespace() => self.state = State::AfterAttrName,
                    _ if self.state == State::AfterAttrName => {
                        self.attr.clear();
                        Self::push_name(&mut self.attr, b);
                        self.state = State::AttrName;
                    }
                    _ => Self::push_name(&mut self.attr, b),
                }
                i + 1
            }
            State::BeforeValue => match b {
                b'"' => {
                    self.state = State::ValueDouble;
                    self.value_start = i + 1;
                    i + 1
                }
                b'\'' => {
                    self.state = State::ValueSingle;
                    self.value_start = i + 1;
                    i + 1
                }
                b'>' => {
                    self.state = self.end_tag();
                    i + 1
                }
                _ if b.is_ascii_whitespace() => i + 1,
                _ => {
                    self.state = State::ValueUnquoted;
                    self.value_start = i;
                    i
                }
            },
            State::ValueDouble | State::ValueSingle => {
                let quote = if self.state == State::ValueDouble {
                    b'"'
                } else {
                    b'\''
                };
                if b == quote {
                    self.state = State::BeforeAttr;
                }
                i + 1
            }
            State::ValueUnquoted => {
                if b == b'>' {
                    self.state = self.end_tag();
                } else if b.is_ascii_whitespace() {
                    self.state = State::BeforeAttr;
                }
                i + 1
            }
            // Text states are `text_step`'s and `step`'s.
            _ => i + 1,
        }
    }

    fn open_tag(&mut self, closing: bool) {
        self.tag.clear();
        self.closing = closing;
        self.state = State::TagName;
    }

    fn script(&mut self, i: usize, js: Js) -> usize {
        if self.closes_raw(i) {
            self.open_tag(true);
            return i + 2;
        }
        let b = self.at(i);
        self.state = State::Script(match (js, b) {
            (Js::Code, b'"') => Js::Double,
            (Js::Code, b'\'') => Js::Single,
            (Js::Code, b'`') => Js::Template,
            (Js::Double | Js::Single | Js::Template, b'\\') => return i + 2,
            // A newline ends an unterminated quoted string (a syntax error
            // in JavaScript; the tokenizer goes back to code).
            (Js::Double, b'"')
            | (Js::Single, b'\'')
            | (Js::Template, b'`')
            | (Js::Double | Js::Single, b'\n') => Js::Code,
            (js, _) => js,
        });
        i + 1
    }

    /// The context at each offset (sorted ascending); an offset past the end
    /// gets the context at the end.
    fn contexts(mut self, offsets: &[usize]) -> Vec<Context> {
        let mut out = Vec::with_capacity(offsets.len());
        let mut k = 0;
        let mut i = 0;
        while i < self.body.len() && k < offsets.len() {
            while let Some(&at) = offsets.get(k)
                && at <= i
            {
                out.push(self.context(at));
                k += 1;
            }
            if k >= offsets.len() {
                break;
            }
            // Every step moves forward at least one byte but BeforeValue's
            // unquoted start, which changes state and moves on next time.
            i = self.step(i);
        }
        while out.len() < offsets.len() {
            out.push(self.context(self.body.len()));
        }
        out
    }
}

/// Error texts an answer can carry when a value broke the code behind it.
///
/// Lower case, searched in the lower-cased first [`ERROR_WINDOW`] bytes.
/// Generic: framework and database error pages, not one product's.
pub const ERROR_SIGNS: &[&str] = &[
    "traceback (most recent call last)",
    "stack trace",
    "unhandled exception",
    "exception in thread",
    "fatal error",
    "error in your sql syntax",
    "sqlstate",
    "syntax error",
    "nullpointerexception",
    "numberformatexception",
    "valueerror",
    "typeerror:",
    "undefined index",
    "undefined variable",
    "internal server error",
];

/// How much of a body is searched for [`ERROR_SIGNS`].
pub const ERROR_WINDOW: usize = 256 * 1024;

/// The [`ERROR_SIGNS`] found in `body`, as a bit set (bit `i` for sign
/// `i`).
pub(super) fn error_signs(body: &[u8]) -> u32 {
    let window = body
        .get(..ERROR_WINDOW)
        .unwrap_or(body)
        .to_ascii_lowercase();
    let mut found = 0u32;
    for (i, sign) in ERROR_SIGNS.iter().enumerate() {
        if contains(&window, sign.as_bytes()) {
            found |= 1 << i;
        }
    }
    found
}

/// `needle` in `hay` (exact bytes).
pub(super) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Every start of `needle` in `hay`, without overlaps, at most `max`.
pub(super) fn find_all(hay: &[u8], needle: &[u8], max: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() {
        return out;
    }
    let mut from = 0;
    while out.len() < max {
        let Some(at) = hay
            .get(from..)
            .and_then(|rest| rest.windows(needle.len()).position(|w| w == needle))
        else {
            break;
        };
        out.push(from + at);
        from += at + needle.len();
    }
    out
}

/// `bytes` with each span (`start`, `end`; sorted, not overlapping) replaced
/// by `with`.
pub(super) fn mask(bytes: &[u8], spans: &[(usize, usize)], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut from = 0;
    for &(start, end) in spans {
        if start < from || end > bytes.len() || start > end {
            continue;
        }
        out.extend_from_slice(&bytes[from..start]);
        out.extend_from_slice(with);
        from = end;
    }
    out.extend_from_slice(bytes.get(from..).unwrap_or_default());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(page: &str) -> Context {
        let at = page.find("tp12345678").expect("marker");
        classify(BodyKind::Html, page.as_bytes(), &[at])[0]
    }

    #[test]
    fn html_contexts() {
        assert_eq!(ctx("<p>Results for: tp12345678</p>"), Context::HtmlText);
        assert_eq!(
            ctx("<input value=\"a tp12345678\">"),
            Context::HtmlAttrDouble
        );
        assert_eq!(ctx("<input value='tp12345678'>"), Context::HtmlAttrSingle);
        assert_eq!(ctx("<input value=tp12345678>"), Context::HtmlAttrUnquoted);
        assert_eq!(ctx("<a href=\"tp12345678\">x</a>"), Context::HtmlAttrUrl);
        assert_eq!(
            ctx("<a href=\"/x?tp12345678\">x</a>"),
            Context::HtmlAttrDouble
        );
        assert_eq!(ctx("<a tp12345678=1>"), Context::HtmlTag);
        assert_eq!(ctx("<!-- tp12345678 -->"), Context::HtmlComment);
        assert_eq!(
            ctx("<script>var q = 'tp12345678';</script>"),
            Context::ScriptStringSingle
        );
        assert_eq!(
            ctx("<script>var q = \"a\\\"tp12345678\";</script>"),
            Context::ScriptStringDouble
        );
        assert_eq!(ctx("<script>var q = tp12345678;</script>"), Context::Script);
        assert_eq!(
            ctx("<script>var q = `tp12345678`;</script>"),
            Context::ScriptTemplate
        );
        assert_eq!(ctx("<script>x='</script><p>tp12345678"), Context::HtmlText);
        assert_eq!(ctx("<style>a { b: tp12345678; }</style>"), Context::Style);
        assert_eq!(
            ctx("<textarea><p>tp12345678</textarea>"),
            Context::HtmlRcdata
        );
        assert_eq!(
            ctx("<textarea>x</textarea><b>tp12345678"),
            Context::HtmlText
        );
    }

    #[test]
    fn several_offsets_in_one_pass() {
        let page = "<p>tp00000001</p><input value=\"tp00000002\"><!--tp00000003";
        let offsets: Vec<usize> = ["tp00000001", "tp00000002", "tp00000003"]
            .iter()
            .map(|t| page.find(t).expect("t"))
            .collect();
        assert_eq!(
            classify(BodyKind::Html, page.as_bytes(), &offsets),
            [
                Context::HtmlText,
                Context::HtmlAttrDouble,
                Context::HtmlComment
            ]
        );
        assert_eq!(
            classify(BodyKind::Html, b"", &[0, 5]),
            [Context::HtmlText, Context::HtmlText]
        );
    }

    #[test]
    fn body_kinds() {
        assert_eq!(
            body_kind(&[b"text/html; charset=utf-8"], b"x"),
            BodyKind::Html
        );
        assert_eq!(body_kind(&[b"application/json"], b"<"), BodyKind::Json);
        assert_eq!(body_kind(&[b"text/plain"], b"<p>"), BodyKind::Text);
        assert_eq!(body_kind(&[], b"  <p>"), BodyKind::Html);
        assert_eq!(body_kind(&[], b"{}"), BodyKind::Json);
        assert_eq!(body_kind(&[], b"hi"), BodyKind::Text);
        // th-3j441l: several types, in one field or in fields of their own.
        for types in [
            &[&b"text/plain, text/html"[..]][..],
            &[b"text/plain", b"Text/HTML"],
            &[b"application/json", b"text/html"],
        ] {
            assert_eq!(body_kind(types, b"x"), BodyKind::Html);
        }
    }

    #[test]
    fn hostile_markup_never_panics_and_stays_linear() {
        let mut nasty = Vec::new();
        for _ in 0..20_000 {
            nasty.extend_from_slice(b"<a b='<!--\"`\\</script><script>'");
        }
        nasty.extend_from_slice(b"<scr");
        let offsets = [0, 7, nasty.len() / 2, nasty.len() - 1, nasty.len() + 9];
        assert_eq!(
            classify(BodyKind::Html, &nasty, &offsets).len(),
            offsets.len()
        );
        for cut in [
            b"<".as_slice(),
            b"</",
            b"<a ",
            b"<a b=",
            b"<a b=\"",
            b"<!-",
            b"<script>'\\",
        ] {
            let at = [0, cut.len()];
            assert_eq!(classify(BodyKind::Html, cut, &at).len(), 2);
        }
    }

    #[test]
    fn error_signs_and_masking() {
        assert_eq!(error_signs(b"<p>all good</p>"), 0);
        let mysql = b"You have an error in your SQL syntax; check the manual";
        assert_ne!(error_signs(mysql), 0);
        assert_eq!(find_all(b"aXbXXc", b"X", 8), [1, 3, 4]);
        assert_eq!(find_all(b"aaaa", b"aa", 8), [0, 2]);
        assert_eq!(find_all(b"abc", b"", 8), Vec::<usize>::new());
        assert_eq!(mask(b"hello TOKEN!", &[(6, 11)], b"tea"), b"hello tea!");
        assert_eq!(
            mask(b"ab", &[(1, 9)], b"x"),
            b"ab",
            "a span past the end is ignored"
        );
    }
}
