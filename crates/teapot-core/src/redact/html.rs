//! The HTML reader of [`super::markup`] (bn-2k90): not an HTML5 parser, a
//! strict tokenizer of the subset whose tokens it can prove a browser reads
//! the same way. Anything outside it masks the whole body.
//!
//! The subset: text; comments that close with `-->` and hold no `<!`,
//! `--!>` and no abrupt close; one `<!DOCTYPE html>` before the first tag;
//! start tags named `[A-Za-z][A-Za-z0-9-]*` with attributes named
//! `[A-Za-z0-9_:.@-]+`, separated by white space, each with no value, a
//! quoted value, or an unquoted value of `[A-Za-z0-9_.:-]` only; end tags
//! with no attributes; `script` and `style` (raw text, no `<!--` in a
//! script) and `title` and `textarea` (escapable raw text) closed by their
//! end tag. Character references: decimal and hexadecimal ones to a
//! character that is not a control, a surrogate or a noncharacter, and the
//! named ones of [`NAMED`] with their `;`. An `&` that a browser could read
//! as a reference with no `;` ([`LEGACY`]) masks the body.
//!
//! Masked whole: a NUL or other control character, invalid UTF-8, a
//! `<?`, `<![CDATA[` or any other `<!` declaration, a duplicate attribute,
//! an unterminated tag, comment or raw-text element, a foreign (`svg`,
//! `math`) or other raw-text element (`xmp`, `iframe`, `noembed`,
//! `noframes`, `noscript`, `plaintext`), an element with a sensitive name,
//! a `meta` charset other than UTF-8, and the caps.
//!
//! Forms and selects (review th-2h6dem): only the shape whose form and
//! select scope a browser's tree builder gives as the tokens read is
//! accepted. Masked whole: any `template`; a `<form>` while a form or a
//! select is open; a `</form>` with no form open, inside a select, or with
//! an element opened in the form still open (the tree builder would leave
//! it, and what follows it, in the form); in a form, an end tag that is not
//! the last element opened in it (implied ends, misnested formatting
//! elements and the adoption agency); a `<select>` inside a select; a
//! `</select>` with no select open; in a select, any tag but `option` and
//! `optgroup` (a browser closes the select at `input`, `keygen`,
//! `textarea` and `select`, and drops others); a table element (`table`,
//! `caption`, `colgroup`, `col`, `tbody`, `thead`, `tfoot`, `tr`, `td`,
//! `th`) while a form or a select is open (foster parenting); and a form or
//! select still open at the end of the body. Also masked whole: any
//! element with a `form`, `formaction`, `formmethod`, `formenctype` or
//! `formtarget` attribute (associated with a form by id, or retargeting
//! its submission).
//!
//! Text before the first tag is masked (a body under `text/html` that is
//! some other format with markup after it); the markup after it is read.

use std::ops::Range;

use super::markup::{
    Budget, Hold, MAX_ATTRIBUTES, MAX_DEPTH, MAX_MARKUP, MAX_NAME, MAX_TOKENS, Out, Part,
    attribute_sensitive, attribute_value, contains_ignore_case, control_sensitive, meta_sensitive,
    name_clean, name_sensitive, scrubbed_node,
};
use super::{MASK, Redactor, record};

/// Elements whose content the tokenizer reads in a way this reader does not
/// follow.
const REFUSED: &[&str] = &[
    "svg",
    "math",
    "xmp",
    "iframe",
    "noembed",
    "noframes",
    "noscript",
    "plaintext",
    // Review th-2h6dem: its content is a separate tree, with its own form
    // and select scope.
    "template",
];

/// The table elements: foster parenting and table insertion modes move
/// content in and out of a form or select (review th-2h6dem).
const TABLE: &[&str] = &[
    "table", "caption", "colgroup", "col", "tbody", "thead", "tfoot", "tr", "td", "th",
];

/// The void elements: never open, so never on a form's stack.
const VOID: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "keygen", "link", "meta", "param",
    "source", "track", "wbr",
];

/// An open `select` (review th-2h6dem).
#[derive(Debug, Clone, Copy)]
struct Select {
    /// Its control is sensitive: its content is masked.
    sensitive: bool,
    /// It has content so far (a sensitive one).
    had: bool,
}

/// The named references decoded (with their `;`).
const NAMED: &[(&str, char)] = &[
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("AMP", '&'),
    ("LT", '<'),
    ("GT", '>'),
    ("QUOT", '"'),
    ("nbsp", '\u{a0}'),
    ("copy", '\u{a9}'),
    ("COPY", '\u{a9}'),
    ("reg", '\u{ae}'),
    ("REG", '\u{ae}'),
    ("trade", '\u{2122}'),
    ("hellip", '\u{2026}'),
    ("mdash", '\u{2014}'),
    ("ndash", '\u{2013}'),
    ("laquo", '\u{ab}'),
    ("raquo", '\u{bb}'),
    ("lsquo", '\u{2018}'),
    ("rsquo", '\u{2019}'),
    ("ldquo", '\u{201c}'),
    ("rdquo", '\u{201d}'),
    ("bull", '\u{2022}'),
    ("middot", '\u{b7}'),
    ("times", '\u{d7}'),
    ("divide", '\u{f7}'),
    ("euro", '\u{20ac}'),
    ("pound", '\u{a3}'),
    ("yen", '\u{a5}'),
    ("cent", '\u{a2}'),
    ("sect", '\u{a7}'),
    ("para", '\u{b6}'),
    ("deg", '\u{b0}'),
    ("plusmn", '\u{b1}'),
    ("shy", '\u{ad}'),
];

/// The named references HTML decodes without a `;` (the Latin-1 set and the
/// upper-case `AMP`, `LT`, `GT`, `QUOT`, `COPY`, `REG`), sorted, for a binary
/// search per prefix length ([`legacy_prefix`], review th-39foz6).
const LEGACY: &[&str] = &[
    "AElig", "AMP", "Aacute", "Acirc", "Agrave", "Aring", "Atilde", "Auml", "COPY", "Ccedil",
    "ETH", "Eacute", "Ecirc", "Egrave", "Euml", "GT", "Iacute", "Icirc", "Igrave", "Iuml", "LT",
    "Ntilde", "Oacute", "Ocirc", "Ograve", "Oslash", "Otilde", "Ouml", "QUOT", "REG", "THORN",
    "Uacute", "Ucirc", "Ugrave", "Uuml", "Yacute", "aacute", "acirc", "acute", "aelig", "agrave",
    "amp", "aring", "atilde", "auml", "brvbar", "ccedil", "cedil", "cent", "copy", "curren", "deg",
    "divide", "eacute", "ecirc", "egrave", "eth", "euml", "frac12", "frac14", "frac34", "gt",
    "iacute", "icirc", "iexcl", "igrave", "iquest", "iuml", "laquo", "lt", "macr", "micro",
    "middot", "nbsp", "not", "ntilde", "oacute", "ocirc", "ograve", "ordf", "ordm", "oslash",
    "otilde", "ouml", "para", "plusmn", "pound", "quot", "raquo", "reg", "sect", "shy", "sup1",
    "sup2", "sup3", "szlig", "thorn", "times", "uacute", "ucirc", "ugrave", "uml", "uuml",
    "yacute", "yen", "yuml",
];

/// The longest name a [`LEGACY`] entry has.
const LEGACY_LONGEST: usize = 6;

/// The length of the longest [`LEGACY`] name `run` starts with: at most
/// [`LEGACY_LONGEST`] binary searches, whatever the run's length.
fn legacy_prefix(run: &str) -> Option<usize> {
    (2..=LEGACY_LONGEST.min(run.len()))
        .rev()
        .find(|&n| run.is_char_boundary(n) && LEGACY.binary_search(&&run[..n]).is_ok())
}

/// Reads `body` into `out`; `None` for anything the reader cannot prove.
pub(super) fn redact(r: &Redactor, body: &[u8], out: &mut Out<'_>) -> Option<()> {
    if body.len() > MAX_MARKUP {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\x0C'))
    {
        return None;
    }
    let references = out.budget();
    let mut reader = Reader {
        r,
        s: body,
        i: 0,
        out,
        references,
        started: false,
        form: None,
        select: None,
    };
    reader.run()
}

const fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')
}

const fn is_attribute_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'@' | b'-')
}

const fn is_unquoted_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-')
}

/// One attribute of a start tag.
struct Attr<'b> {
    /// Lower case.
    name: String,
    /// What a new value replaces: the value with its quotes, or the
    /// unquoted value; `None` for an attribute with no value.
    span: Option<Range<usize>>,
    /// The value as written (between its quotes).
    raw: Range<usize>,
    decoded: String,
    /// `decoded`, held against the body's bound while it lives (review
    /// th-3d7k5e).
    _hold: Hold<'b>,
}

/// The elements opened in a form and not yet closed, as ranges of their
/// names in the input (review th-3d7k5e): no allocation, at most
/// [`MAX_DEPTH`]; one more masks the body.
struct FormStack {
    open: [(u32, u32); MAX_DEPTH],
    len: usize,
}

impl FormStack {
    const fn new() -> Self {
        Self {
            open: [(0, 0); MAX_DEPTH],
            len: 0,
        }
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Opens the element named at `name`, or `None` past [`MAX_DEPTH`].
    fn push(&mut self, name: Range<usize>) -> Option<()> {
        let slot = self.open.get_mut(self.len)?;
        *slot = (
            u32::try_from(name.start).ok()?,
            u32::try_from(name.end).ok()?,
        );
        self.len += 1;
        Some(())
    }

    /// Closes the last element opened when `s` names it as `name` (lower
    /// case), else `None`.
    fn pop(&mut self, s: &[u8], name: &str) -> Option<()> {
        let &(a, b) = self.open.get(self.len.checked_sub(1)?)?;
        let open = s.get(usize::try_from(a).ok()?..usize::try_from(b).ok()?)?;
        if !open.eq_ignore_ascii_case(name.as_bytes()) {
            return None;
        }
        self.len -= 1;
        Some(())
    }
}

struct Reader<'a, 'b> {
    r: &'a Redactor,
    s: &'a [u8],
    i: usize,
    out: &'a mut Out<'b>,
    references: &'b Budget,
    /// A start tag was read.
    started: bool,
    /// An open `form`: the elements opened in it and not yet closed
    /// (review th-2h6dem).
    form: Option<FormStack>,
    /// An open `select`.
    select: Option<Select>,
}

impl<'b> Reader<'_, 'b> {
    fn run(&mut self) -> Option<()> {
        if self.s.starts_with(b"\xEF\xBB\xBF") {
            self.out.put(&self.s[..3])?;
            self.i = 3;
        }
        let mut tokens = 0usize;
        while self.i < self.s.len() {
            tokens += 1;
            if tokens > MAX_TOKENS {
                return None;
            }
            if self.markup_at(self.i) {
                match self.s.get(self.i + 1) {
                    Some(b'!') if self.s[self.i..].starts_with(b"<!--") => self.comment()?,
                    Some(b'!') => self.doctype()?,
                    Some(b'/') => self.end_tag()?,
                    Some(c) if c.is_ascii_alphabetic() => self.start_tag()?,
                    // `<?` and `</` followed by no letter: bogus comments.
                    _ => return None,
                }
            } else {
                self.text()?;
            }
        }
        // Review th-2h6dem: a form or select left open is not a shape a
        // browser closes as this reader would.
        (self.form.is_none() && self.select.is_none()).then_some(())
    }

    /// A `<` at `at` that starts a tag, comment or declaration (else it is
    /// text).
    fn markup_at(&self, at: usize) -> bool {
        self.s.get(at) == Some(&b'<')
            && self
                .s
                .get(at + 1)
                .is_some_and(|&b| b.is_ascii_alphabetic() || matches!(b, b'!' | b'/' | b'?'))
    }

    fn find(&self, from: usize, needle: &[u8]) -> Option<usize> {
        memchr::memmem::find(self.s.get(from..)?, needle).map(|p| from + p)
    }

    fn skip_space(&self, mut at: usize) -> usize {
        while self.s.get(at).is_some_and(|&b| is_space(b)) {
            at += 1;
        }
        at
    }

    /// The end of a tag name at `at`: `[A-Za-z][A-Za-z0-9-]*`, at most
    /// [`MAX_NAME`] bytes.
    fn tag_name(&self, at: usize) -> Option<usize> {
        if !self.s.get(at)?.is_ascii_alphabetic() {
            return None;
        }
        let len = self.s[at..]
            .iter()
            .position(|&b| !(b.is_ascii_alphanumeric() || b == b'-'))
            .unwrap_or(self.s.len() - at);
        (len <= MAX_NAME).then_some(at + len)
    }

    fn lower(&self, range: Range<usize>) -> String {
        String::from_utf8_lossy(&self.s[range]).to_ascii_lowercase()
    }

    fn text(&mut self) -> Option<()> {
        let mut end = self.i;
        while end < self.s.len() {
            match memchr::memchr(b'<', &self.s[end..]) {
                Some(p) if self.markup_at(end + p) => {
                    end += p;
                    break;
                }
                Some(p) => end += p + 1,
                None => end = self.s.len(),
            }
        }
        let raw = &self.s[self.i..end];
        self.i = end;
        let _hold = self.out.hold(raw.len())?;
        let decoded = decode(std::str::from_utf8(raw).ok()?, false, self.references)?;
        let withheld = self.out.node(decoded.as_bytes(), Part::Text)?;
        if let Some(select) = self.select.as_mut().filter(|s| s.sensitive) {
            select.had = true;
            return Some(());
        }
        if !self.started {
            // Leading text: whatever it is, it is not this page's markup.
            if raw.iter().all(|&b| is_space(b)) {
                self.out.put(raw)?;
            } else {
                self.out.put(MASK)?;
            }
            return Some(());
        }
        match scrubbed_node(self.r, decoded.as_bytes(), withheld, self.out)? {
            Some(new) => self.out.text(&new),
            None => self.out.put(raw),
        }
    }

    fn comment(&mut self) -> Option<()> {
        let start = self.i + 4;
        let end = self.find(start, b"-->")?;
        let content = &self.s[start..end];
        if content.starts_with(b">")
            || content.starts_with(b"->")
            || memchr::memmem::find(content, b"--!>").is_some()
            || memchr::memmem::find(content, b"<!").is_some()
        {
            return None;
        }
        let raw = &self.s[self.i..end + 3];
        self.i = end + 3;
        record::note(&[b"!--"]);
        let withheld = self.out.node(content, Part::Other)?;
        if let Some(select) = self.select.as_mut().filter(|s| s.sensitive) {
            select.had = true;
            return Some(());
        }
        match scrubbed_node(self.r, content, withheld, self.out)? {
            Some(new) => {
                if memchr::memmem::find(&new, b"--").is_some()
                    || memchr::memmem::find(&new, b"<!").is_some()
                    || new.starts_with(b">")
                    || new.ends_with(b"-")
                {
                    return None;
                }
                self.out.put(b"<!--")?;
                self.out.put(&new)?;
                self.out.put(b"-->")?;
            }
            None => self.out.put(raw)?,
        }
        Some(())
    }

    /// `<!DOCTYPE html>` (any case), before the first tag.
    fn doctype(&mut self) -> Option<()> {
        let head = self.s.get(self.i..self.i + 9)?;
        if self.started || !head.eq_ignore_ascii_case(b"<!doctype") {
            return None;
        }
        let at = self.skip_space(self.i + 9);
        if at == self.i + 9 || !self.s.get(at..at + 4)?.eq_ignore_ascii_case(b"html") {
            return None;
        }
        let close = self.skip_space(at + 4);
        if self.s.get(close) != Some(&b'>') {
            return None;
        }
        self.out.put(&self.s[self.i..=close])?;
        self.i = close + 1;
        record::note(&[b"<!doctype"]);
        Some(())
    }

    fn end_tag(&mut self) -> Option<()> {
        let name_end = self.tag_name(self.i + 2)?;
        let close = self.skip_space(name_end);
        if self.s.get(close) != Some(&b'>') {
            return None;
        }
        let name = self.lower(self.i + 2..name_end);
        let raw = &self.s[self.i..=close];
        self.i = close + 1;
        record::note(&[b"/", name.as_bytes()]);
        if REFUSED.contains(&name.as_str()) {
            return None;
        }
        // Review th-2h6dem: in a select, only its own end tags.
        if let Some(select) = &mut self.select {
            match name.as_str() {
                "select" => {
                    let masked = select.sensitive && select.had;
                    self.select = None;
                    if masked {
                        self.out.put(MASK)?;
                    }
                    return self.out.put(raw);
                }
                "option" | "optgroup" if select.sensitive => {
                    select.had = true;
                    return Some(());
                }
                "option" | "optgroup" => return self.out.put(raw),
                _ => return None,
            }
        }
        match (&mut self.form, name.as_str()) {
            (_, "select") | (None, "form") => return None,
            (Some(_), t) if TABLE.contains(&t) => return None,
            (Some(open), "form") => {
                if !open.is_empty() {
                    return None;
                }
                self.form = None;
            }
            // In a form, only the last element opened in it closes.
            (Some(open), _) => open.pop(self.s, &name)?,
            (None, _) => {}
        }
        self.out.put(raw)
    }

    /// The attributes of the start tag whose name ends at `from`, and the
    /// index just past the tag.
    fn attributes(&self, from: usize) -> Option<(Vec<Attr<'b>>, usize)> {
        let mut attrs: Vec<Attr> = Vec::new();
        let mut names: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut j = from;
        loop {
            let gap = j;
            j = self.skip_space(j);
            match *self.s.get(j)? {
                b'>' => return Some((attrs, j + 1)),
                b'/' => {
                    return (self.s.get(j + 1) == Some(&b'>')).then_some((attrs, j + 2));
                }
                _ => {}
            }
            if j == gap || attrs.len() >= MAX_ATTRIBUTES {
                return None;
            }
            let len = self.s[j..]
                .iter()
                .position(|&b| !is_attribute_char(b))
                .unwrap_or(self.s.len() - j);
            if len == 0 || len > MAX_NAME {
                return None;
            }
            let name = self.lower(j..j + len);
            if !names.insert(name.clone()) {
                return None;
            }
            name_clean(self.r, &self.s[j..j + len], self.out)?;
            let name_end = j + len;
            let eq = self.skip_space(name_end);
            let (span, raw) = if self.s.get(eq) == Some(&b'=') {
                let v = self.skip_space(eq + 1);
                match *self.s.get(v)? {
                    q @ (b'"' | b'\'') => {
                        let close = v + 1 + memchr::memchr(q, self.s.get(v + 1..)?)?;
                        j = close + 1;
                        (Some(v..close + 1), v + 1..close)
                    }
                    b if is_unquoted_char(b) => {
                        let len = self.s[v..]
                            .iter()
                            .position(|&b| !is_unquoted_char(b))
                            .unwrap_or(self.s.len() - v);
                        j = v + len;
                        // A browser reads on to white space or `>`: a `/`,
                        // a quote, a `<`, `=` or a backtick here would be
                        // part of the value.
                        if !self.s.get(j).is_some_and(|&b| is_space(b) || b == b'>') {
                            return None;
                        }
                        (Some(v..j), v..j)
                    }
                    _ => return None,
                }
            } else {
                j = name_end;
                (None, name_end..name_end)
            };
            let hold = self.out.hold(raw.len())?;
            let decoded = decode(
                std::str::from_utf8(&self.s[raw.clone()]).ok()?,
                true,
                self.references,
            )?;
            attrs.push(Attr {
                name,
                span,
                raw,
                decoded,
                _hold: hold,
            });
        }
    }

    #[allow(clippy::too_many_lines)]
    fn start_tag(&mut self) -> Option<()> {
        let start = self.i;
        let name_end = self.tag_name(start + 1)?;
        if !self
            .s
            .get(name_end)
            .is_some_and(|&b| is_space(b) || b == b'/' || b == b'>')
        {
            return None;
        }
        let name = self.lower(start + 1..name_end);
        // A name is written back as it is: one holding a secret format is
        // not.
        if REFUSED.contains(&name.as_str()) || name_sensitive(self.r, &name) {
            return None;
        }
        name_clean(self.r, &self.s[start + 1..name_end], self.out)?;
        let (attrs, end) = self.attributes(name_end)?;
        self.i = end;
        self.started = true;
        record::note(&[b"<", name.as_bytes()]);
        if record::active() {
            for a in &attrs {
                record::note(&[b"@", a.name.as_bytes()]);
            }
        }
        let pairs = || attrs.iter().map(|a| (a.name.as_str(), a.decoded.as_str()));
        if name == "meta" {
            meta_charset_ok(&attrs)?;
        }
        // An element associated with a form by id, or one that retargets
        // its submission, is outside the form scope read here: masked
        // whole, on any element, with no id resolved.
        if attrs.iter().any(|a| {
            matches!(
                a.name.as_str(),
                "form" | "formaction" | "formmethod" | "formenctype" | "formtarget"
            )
        }) {
            return None;
        }
        // bn-207fy: every attribute value is a part of the text read across
        // parts, in document order, whatever is written for it.
        let mut withheld = Vec::with_capacity(attrs.len());
        for a in &attrs {
            withheld.push(self.out.node(a.decoded.as_bytes(), Part::Other)?);
        }
        let raw_text = matches!(name.as_str(), "script" | "style" | "title" | "textarea");
        if let Some(select) = &mut self.select {
            // Review th-2h6dem: in a select, only `option` and `optgroup`
            // (a browser closes the select at some tags and drops others);
            // in a sensitive one they are masked with it.
            if !matches!(name.as_str(), "option" | "optgroup") {
                return None;
            }
            if select.sensitive {
                select.had = true;
                record::note(&[b"!masked"]);
                return Some(());
            }
        } else if name == "form" && self.form.is_some()
            || self.form.is_some() && TABLE.contains(&name.as_str())
        {
            // Review th-2h6dem: a nested form, or a table in a form.
            return None;
        }
        let control = matches!(
            name.as_str(),
            "input" | "button" | "select" | "textarea" | "option"
        ) && control_sensitive(self.r, pairs());
        let meta = name == "meta" && meta_sensitive(self.r, pairs());
        // Review th-3tvs3p: the decisions, made on the decoded values.
        record::decisions(&[b"!"], &[control, meta]);
        let mut last = start;
        for (a, withheld) in attrs.iter().zip(withheld) {
            let mask = attribute_sensitive(self.r, &a.name)
                || (control && a.name == "value")
                || (meta && a.name == "content");
            record::decisions(&[b"@"], &[mask]);
            let Some(span) = a.span.clone() else {
                continue;
            };
            // The value's own quote is kept (only it is escaped); an
            // unquoted value is written in double quotes.
            let quote = match self.s[span.start] {
                q @ (b'"' | b'\'') if span.start != a.raw.start => q,
                _ => b'"',
            };
            // review th-2hos8s: every value, not a list of URL attributes,
            // is read as a URL when it looks like one, then scrubbed.
            let Some(new) =
                attribute_value(self.r, a.decoded.as_bytes(), mask, withheld, self.out)?
            else {
                continue;
            };
            if span.start != a.raw.start && self.s[a.raw.clone()] == new[..] {
                continue;
            }
            self.out.put(&self.s[last..span.start])?;
            self.out.put(&[quote])?;
            self.out.attribute(&new, quote)?;
            self.out.put(&[quote])?;
            last = span.end;
        }
        self.out.put(&self.s[last..end])?;
        match name.as_str() {
            _ if self.select.is_some() => {}
            "form" => self.form = Some(FormStack::new()),
            "select" => {
                self.select = Some(Select {
                    sensitive: control,
                    had: false,
                });
            }
            _ if raw_text => {
                // A raw-text element's content is masked whole inside a form
                // or under a sensitive name or id (or, for a textarea, any
                // sensitive control attribute).
                let named =
                    control_sensitive(self.r, pairs().filter(|(n, _)| matches!(*n, "name" | "id")));
                let masked = self.form.is_some() || named || (name == "textarea" && control);
                record::decisions(&[b"!raw"], &[masked]);
                self.raw_text(&name, masked)?;
            }
            _ if VOID.contains(&name.as_str()) => {}
            _ => {
                if let Some(open) = &mut self.form {
                    open.push(start + 1..name_end)?;
                }
            }
        }
        Some(())
    }

    /// The content of a raw-text element and its end tag.
    fn raw_text(&mut self, name: &str, masked: bool) -> Option<()> {
        let close = self.raw_text_end(name)?;
        let content = &self.s[self.i..close];
        let after = self.skip_space(close + 2 + name.len());
        if self.s.get(after) != Some(&b'>') {
            return None;
        }
        let script = matches!(name, "script" | "style");
        if name == "script" && memchr::memmem::find(content, b"<!--").is_some() {
            return None;
        }
        if masked {
            // Masked whole; its text still counts in the text read across
            // nodes, as written.
            self.out.node(content, Part::Text)?;
            if !content.is_empty() {
                self.out.put(MASK)?;
            }
        } else if script {
            let withheld = self.out.node(content, Part::Text)?;
            match scrubbed_node(self.r, content, withheld, self.out)? {
                Some(new) => {
                    let end_tag = [b"</".as_slice(), name.as_bytes()].concat();
                    if contains_ignore_case(&new, &end_tag)
                        || memchr::memmem::find(&new, b"<!--").is_some()
                    {
                        return None;
                    }
                    self.out.put(&new)?;
                }
                None => self.out.put(content)?,
            }
        } else {
            let _hold = self.out.hold(content.len())?;
            let decoded = decode(std::str::from_utf8(content).ok()?, false, self.references)?;
            let withheld = self.out.node(decoded.as_bytes(), Part::Text)?;
            match scrubbed_node(self.r, decoded.as_bytes(), withheld, self.out)? {
                Some(new) => self.out.text(&new)?,
                None => self.out.put(content)?,
            }
        }
        self.out.put(&self.s[close..=after])?;
        self.i = after + 1;
        Some(())
    }

    /// The `<` of the first `</name` followed by white space, `/` or `>`.
    fn raw_text_end(&self, name: &str) -> Option<usize> {
        let mut at = self.i;
        loop {
            let lt = at + memchr::memchr(b'<', self.s.get(at..)?)?;
            let n = lt + 2 + name.len();
            if self.s.get(lt + 1) == Some(&b'/')
                && self
                    .s
                    .get(lt + 2..n)
                    .is_some_and(|w| w.eq_ignore_ascii_case(name.as_bytes()))
                && self
                    .s
                    .get(n)
                    .is_some_and(|&b| is_space(b) || b == b'/' || b == b'>')
            {
                return Some(lt);
            }
            at = lt + 1;
        }
    }
}

/// A `meta` that declares a charset declares UTF-8.
fn meta_charset_ok(attrs: &[Attr]) -> Option<()> {
    let utf8 = |v: &str| {
        let v = v.trim().trim_matches(['"', '\'']).trim();
        v.eq_ignore_ascii_case("utf-8") || v.eq_ignore_ascii_case("utf8")
    };
    for a in attrs {
        if a.name == "charset" && !utf8(&a.decoded) {
            return None;
        }
    }
    let content_type = attrs
        .iter()
        .any(|a| a.name == "http-equiv" && a.decoded.trim().eq_ignore_ascii_case("content-type"));
    if content_type {
        let content = attrs.iter().find(|a| a.name == "content")?;
        let lower = content.decoded.to_ascii_lowercase();
        if let Some(at) = lower.find("charset") {
            let value = lower[at + 7..].trim_start().strip_prefix('=')?;
            let value = value.split(';').next().unwrap_or_default();
            if !utf8(value) {
                return None;
            }
        }
    }
    Some(())
}

/// `text` with its character references decoded, as a browser decodes them
/// in text (or, with `attribute`, in an attribute value). `None` for a
/// reference this reader does not decode.
fn decode(text: &str, attribute: bool, references: &Budget) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        references.reference()?;
        let after = &rest[at + 1..];
        let first = after.bytes().next();
        if first == Some(b'#') {
            let (digits, radix) = after[1..]
                .strip_prefix(['x', 'X'])
                .map_or((&after[1..], 10), |hex| (hex, 16));
            let len = digits
                .bytes()
                .position(|b| !(b as char).is_digit(radix))
                .unwrap_or(digits.len());
            if len == 0 || len > 8 || digits.as_bytes().get(len) != Some(&b';') {
                return None;
            }
            let code = u32::from_str_radix(&digits[..len], radix).ok()?;
            out.push(reference_char(code)?);
            rest = &digits[len + 1..];
            continue;
        }
        if !first.is_some_and(|b| b.is_ascii_alphanumeric()) {
            // Not a reference: a literal `&`.
            out.push('&');
            rest = after;
            continue;
        }
        let len = after
            .bytes()
            .position(|b| !b.is_ascii_alphanumeric())
            .unwrap_or(after.len());
        let run = &after[..len];
        let next = after.as_bytes().get(len).copied();
        if next == Some(b';') {
            let (_, c) = NAMED.iter().find(|(n, _)| *n == run)?;
            out.push(*c);
            rest = &after[len + 1..];
            continue;
        }
        // No `;`: a browser decodes a legacy name at the start of the run,
        // except in an attribute value where the run goes on (or `=`
        // follows).
        match legacy_prefix(run) {
            None => {}
            Some(n) if attribute && (n < run.len() || next == Some(b'=')) => {}
            Some(_) => return None,
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    Some(out)
}

/// `body` with each character reference [`decode`] reads decoded, wherever
/// it stands (text, attribute value or tag), and where each decoded byte
/// starts in `body`: its reference, or itself (bn-3ds12, the cut rule's
/// view of a markup body, [`super::cut`]). A reference [`decode`] does not
/// decode, or a numeric one to a character it refuses, stays as written:
/// the reader masks a body that holds one whole, so the view need not read
/// it.
pub(super) fn reference_view(body: &[u8]) -> (Vec<u8>, Vec<u32>) {
    let at = |i: usize| u32::try_from(i).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(body.len());
    let mut map = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        let mut push = |bytes: &[u8], from: usize| {
            out.extend_from_slice(bytes);
            map.extend(std::iter::repeat_n(at(from), bytes.len()));
        };
        if body[i] != b'&' {
            push(&body[i..=i], i);
            i += 1;
            continue;
        }
        let after = &body[i + 1..];
        let decoded = if after.first() == Some(&b'#') {
            let (digits, radix, skip) = match after.get(1) {
                Some(b'x' | b'X') => (&after[2..], 16, 2),
                _ => (&after[1..], 10, 1),
            };
            let len = digits
                .iter()
                .position(|b| !char::from(*b).is_digit(radix))
                .unwrap_or(digits.len());
            (len > 0 && len <= 8 && digits.get(len) == Some(&b';'))
                .then(|| std::str::from_utf8(&digits[..len]).ok())
                .flatten()
                .and_then(|d| u32::from_str_radix(d, radix).ok())
                .and_then(reference_char)
                .map(|c| (c, 1 + skip + len + 1))
        } else {
            let len = after
                .iter()
                .position(|b| !b.is_ascii_alphanumeric())
                .unwrap_or(after.len());
            (after.get(len) == Some(&b';'))
                .then(|| NAMED.iter().find(|(n, _)| n.as_bytes() == &after[..len]))
                .flatten()
                .map(|&(_, c)| (c, 1 + len + 1))
        };
        if let Some((c, width)) = decoded {
            push(c.encode_utf8(&mut [0; 4]).as_bytes(), i);
            i += width;
        } else {
            push(b"&", i);
            i += 1;
        }
    }
    (out, map)
}

/// The character a numeric reference stands for, when it is one a browser
/// keeps as it is: not NUL, a surrogate, past Unicode, a C1 code (which
/// browsers map to Windows-1252), another control, or a noncharacter.
fn reference_char(code: u32) -> Option<char> {
    let control = code < 0x20 && !matches!(code, 0x09 | 0x0A | 0x0C | 0x0D);
    let noncharacter = (0xFDD0..=0xFDEF).contains(&code) || code & 0xFFFE == 0xFFFE;
    if code == 0 || control || (0x7F..=0x9F).contains(&code) || noncharacter {
        return None;
    }
    char::from_u32(code)
}

/// [`legacy_prefix`], for the tests of [`super::markup`].
#[cfg(test)]
pub(super) fn legacy_prefix_for_test(run: &str) -> Option<usize> {
    legacy_prefix(run)
}
