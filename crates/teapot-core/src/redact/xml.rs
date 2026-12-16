//! The XML reader of [`super::markup`] (bn-2k90): one bounded strict
//! tokenizer, no DTD, no entity but the five predefined ones and character
//! references, and the namespace rules of XML Namespaces 1.0.
//!
//! `None` (the body is masked whole) at: a DOCTYPE or any other `<!`
//! declaration; a reference to any other entity, or one that does not
//! decode to an XML character; an XML declaration that is not exactly
//! `version="1.0"` with an optional UTF-8 `encoding` and `standalone`; a PI
//! named `xml` elsewhere; invalid UTF-8 or a character XML does not allow;
//! a malformed name (more than one `:`, or one at an end), tag, attribute,
//! comment, CDATA section or PI; a duplicate attribute, by its written or
//! its expanded name; an unbound prefix, a binding of `xmlns`, of `xml` to
//! another name or of another prefix to either reserved name, an empty
//! prefixed binding, an element in the `xml` or `xmlns` prefix, or a
//! declaration whose prefix is sensitive (review th-36l9on); a name that
//! holds a secret format; a mismatched or missing end tag; text outside
//! the root element or a second root; `]]>` in text; a cut body; and the
//! caps of [`super::markup`].

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::markup::{
    Budget, Hold, MAX_ATTRIBUTES, MAX_DEPTH, MAX_MARKUP, MAX_NAME, MAX_TOKENS, Out, Part, Temp,
    attribute_value, control_sensitive, meta_sensitive, name_clean, name_sensitive, scrubbed_node,
};
use super::{MASK, Redactor, record};

/// The namespace the `xml` prefix is bound to.
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
/// The namespace of `xmlns` declarations.
const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";

/// Reads `body` into `out`; `None` for anything the reader cannot prove.
pub(super) fn redact(r: &Redactor, body: &[u8], out: &mut Out<'_>) -> Option<()> {
    if body.len() > MAX_MARKUP {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    if !text.chars().all(is_char) {
        return None;
    }
    let references = out.budget();
    let mut reader = Reader {
        r,
        t: text,
        s: body,
        i: 0,
        out,
        references,
        stack: Vec::new(),
        scopes: Vec::new(),
        bindings: HashMap::new(),
        masking: None,
        had: false,
        root_done: false,
    };
    reader.run()
}

/// An XML 1.0 `Char`.
const fn is_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{FFFE}' && c != '\u{FFFF}')
}

const fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_name_start(c: char) -> bool {
    matches!(c,
        'A'..='Z' | '_' | 'a'..='z'
        | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{2FF}'
        | '\u{370}'..='\u{37D}' | '\u{37F}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}'
        | '\u{2070}'..='\u{218F}' | '\u{2C00}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}'
        | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}' | '\u{10000}'..='\u{EFFFF}')
}

const fn is_name_char(c: char) -> bool {
    is_name_start(c)
        || matches!(c,
            ':' | '-' | '.' | '0'..='9' | '\u{B7}'
            | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}')
}

/// The prefix of a qualified name, if it has one.
fn prefix_of(name: &str) -> Option<&str> {
    name.split_once(':').map(|(p, _)| p)
}

/// The local part of a qualified name.
fn local_of(name: &str) -> &str {
    name.split_once(':').map_or(name, |(_, l)| l)
}

/// One attribute of a start tag.
struct Attr<'b> {
    name: Range<usize>,
    /// The value between its quotes.
    value: Range<usize>,
    quote: u8,
    decoded: String,
    /// `decoded`, held against the body's bound while it lives (review
    /// th-3d7k5e).
    _hold: Hold<'b>,
}

/// The prefixes an open element binds, and the bytes their bindings hold
/// against the body's bound (review th-3d7k5e).
struct Scope<'b> {
    prefixes: Vec<String>,
    _hold: Option<Hold<'b>>,
}

struct Reader<'a, 'b> {
    r: &'a Redactor,
    t: &'a str,
    s: &'a [u8],
    i: usize,
    out: &'a mut Out<'b>,
    references: &'b Budget,
    /// The names of the open elements.
    stack: Vec<Range<usize>>,
    /// The prefixes each open element binds (`""` for the default).
    scopes: Vec<Scope<'b>>,
    /// Each prefix's bindings in scope, innermost last.
    bindings: HashMap<String, Vec<String>>,
    /// The stack height of the sensitive element being masked.
    masking: Option<usize>,
    /// The masked element has content.
    had: bool,
    root_done: bool,
}

impl<'b> Reader<'_, 'b> {
    fn run(&mut self) -> Option<()> {
        if self.s.starts_with(b"\xEF\xBB\xBF") {
            self.out.put(&self.s[..3])?;
            self.i = 3;
        }
        if self.s[self.i..].starts_with(b"<?xml")
            && self.s.get(self.i + 5).is_some_and(|&b| is_space(b))
        {
            self.declaration()?;
        }
        let mut tokens = 0usize;
        while self.i < self.s.len() {
            tokens += 1;
            if tokens > MAX_TOKENS {
                return None;
            }
            let rest = &self.s[self.i..];
            if rest[0] != b'<' {
                self.text()?;
            } else if rest.starts_with(b"<!--") {
                self.comment()?;
            } else if rest.starts_with(b"<![CDATA[") {
                self.cdata()?;
            } else if rest.starts_with(b"<!") {
                // DOCTYPE, ENTITY and every other declaration.
                return None;
            } else if rest.starts_with(b"<?") {
                self.pi()?;
            } else if rest.starts_with(b"</") {
                self.end_tag()?;
            } else {
                self.start_tag()?;
            }
        }
        // A cut body: an element left open, or no root at all.
        (self.stack.is_empty() && self.root_done).then_some(())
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

    /// The end of the name at `at`: a namespace-well-formed XML name
    /// (at most one `:`, not at either end) of at most [`MAX_NAME`] bytes,
    /// that holds no secret format (a name is written back as it is).
    fn name(&self, at: usize) -> Option<usize> {
        let rest = self.t.get(at..)?;
        let mut chars = rest.char_indices();
        let (_, first) = chars.next()?;
        if !is_name_start(first) {
            return None;
        }
        let len = chars
            .find(|&(_, c)| !is_name_char(c))
            .map_or(rest.len(), |(p, _)| p);
        let name = &rest[..len];
        if len > MAX_NAME || name.matches(':').count() > 1 || name.ends_with(':') {
            return None;
        }
        name_clean(self.r, name.as_bytes(), self.out)?;
        Some(at + len)
    }

    fn str_of(&self, range: Range<usize>) -> &str {
        self.t.get(range).unwrap_or_default()
    }

    /// `<?xml version="1.0" [encoding="UTF-8"] [standalone="yes|no"]?>`.
    fn declaration(&mut self) -> Option<()> {
        let end = self.find(self.i, b"?>")?;
        let mut at = self.i + 5;
        let mut seen: Vec<&str> = Vec::new();
        loop {
            let after = self.skip_space(at);
            if after == end {
                break;
            }
            if after == at {
                return None;
            }
            let name_end = self.s[after..end]
                .iter()
                .position(|b| !b.is_ascii_lowercase())
                .map_or(end, |p| after + p);
            let name = self.str_of(after..name_end);
            let eq = self.skip_space(name_end);
            if self.s.get(eq) != Some(&b'=') {
                return None;
            }
            let q = self.skip_space(eq + 1);
            let quote = *self.s.get(q).filter(|&&b| b == b'"' || b == b'\'')?;
            let close = q + 1 + memchr::memchr(quote, self.s.get(q + 1..end)?)?;
            let value = self.str_of(q + 1..close);
            let order = ["version", "encoding", "standalone"];
            let rank = order.iter().position(|o| *o == name)?;
            if seen
                .iter()
                .any(|s| order.iter().position(|o| o == s) >= Some(rank))
            {
                return None;
            }
            let ok = match name {
                "version" => value == "1.0",
                "encoding" => value.eq_ignore_ascii_case("utf-8"),
                _ => value == "yes" || value == "no",
            };
            if !ok {
                return None;
            }
            seen.push(name);
            at = close + 1;
        }
        if seen.first() != Some(&"version") {
            return None;
        }
        self.out.put(&self.s[self.i..end + 2])?;
        self.i = end + 2;
        record::note(&[b"<?xml"]);
        Some(())
    }

    fn comment(&mut self) -> Option<()> {
        let start = self.i + 4;
        let end = self.find(start, b"-->")?;
        let content = &self.s[start..end];
        if memchr::memmem::find(content, b"--").is_some() || content.ends_with(b"-") {
            return None;
        }
        let raw = &self.s[self.i..end + 3];
        self.i = end + 3;
        record::note(&[b"!--"]);
        let withheld = self.out.node(content, Part::Other)?;
        if self.masking.is_some() {
            self.had = true;
            return Some(());
        }
        match scrubbed_node(self.r, content, withheld, self.out)? {
            Some(new) => {
                if memchr::memmem::find(&new, b"--").is_some() || new.ends_with(b"-") {
                    return None;
                }
                self.out.put(b"<!--")?;
                self.out.put(&new)?;
                self.out.put(b"-->")
            }
            None => self.out.put(raw),
        }
    }

    fn cdata(&mut self) -> Option<()> {
        if self.stack.is_empty() {
            return None;
        }
        let start = self.i + 9;
        let end = self.find(start, b"]]>")?;
        let content = &self.s[start..end];
        let raw = &self.s[self.i..end + 3];
        self.i = end + 3;
        record::note(&[b"<![CDATA["]);
        let withheld = self.out.node(content, Part::Text)?;
        if self.masking.is_some() {
            self.had = true;
            return Some(());
        }
        match scrubbed_node(self.r, content, withheld, self.out)? {
            Some(new) => {
                if memchr::memmem::find(&new, b"]]>").is_some() {
                    return None;
                }
                self.out.put(b"<![CDATA[")?;
                self.out.put(&new)?;
                self.out.put(b"]]>")
            }
            None => self.out.put(raw),
        }
    }

    fn pi(&mut self) -> Option<()> {
        let target_end = self.name(self.i + 2)?;
        let target = self.str_of(self.i + 2..target_end);
        if target.eq_ignore_ascii_case("xml") || target.contains(':') {
            return None;
        }
        let end = self.find(target_end, b"?>")?;
        let data_start = if end == target_end {
            end
        } else if is_space(self.s[target_end]) {
            self.skip_space(target_end)
        } else {
            return None;
        };
        let data = &self.s[data_start..end];
        let raw = &self.s[self.i..end + 2];
        record::note(&[b"<?", target.as_bytes()]);
        let head = &self.s[self.i..data_start];
        self.i = end + 2;
        let withheld = self.out.node(data, Part::Other)?;
        if self.masking.is_some() {
            self.had = true;
            return Some(());
        }
        match scrubbed_node(self.r, data, withheld, self.out)? {
            Some(new) => {
                if memchr::memmem::find(&new, b"?>").is_some() {
                    return None;
                }
                self.out.put(head)?;
                self.out.put(&new)?;
                self.out.put(b"?>")
            }
            None => self.out.put(raw),
        }
    }

    fn end_tag(&mut self) -> Option<()> {
        let name_end = self.name(self.i + 2)?;
        let close = self.skip_space(name_end);
        if self.s.get(close) != Some(&b'>') {
            return None;
        }
        let open = self.stack.last()?.clone();
        if self.s[open] != self.s[self.i + 2..name_end] {
            return None;
        }
        record::note(&[b"/", &self.s[self.i + 2..name_end]]);
        let raw = &self.s[self.i..=close];
        self.i = close + 1;
        if self.masking == Some(self.stack.len()) {
            self.masking = None;
            if self.had {
                self.out.put(MASK)?;
            }
            self.out.put(raw)?;
        } else if self.masking.is_some() {
            self.had = true;
        } else {
            self.out.put(raw)?;
        }
        self.stack.pop();
        if let Some(scope) = self.scopes.pop() {
            self.unbind(&scope.prefixes);
        }
        if self.stack.is_empty() {
            self.root_done = true;
        }
        Some(())
    }

    fn unbind(&mut self, prefixes: &[String]) {
        for p in prefixes {
            if let Some(list) = self.bindings.get_mut(p) {
                list.pop();
            }
        }
    }

    /// The namespace `prefix` is bound to in scope.
    fn lookup(&self, prefix: &str) -> Option<&str> {
        if prefix == "xml" {
            return Some(XML_NS);
        }
        self.bindings.get(prefix)?.last().map(String::as_str)
    }

    /// Binds this tag's declarations and checks every prefix and expanded
    /// attribute name (review th-36l9on); the prefixes bound, or `None`.
    fn namespaces(&mut self, name: Range<usize>, attrs: &[Attr<'_>]) -> Option<Scope<'b>> {
        // Review th-1ogd94: the declarations are checked and their bytes
        // counted, then held against the body's bound, before anything is
        // copied.
        let t = self.t;
        let declared = |a: &Attr<'_>| -> Option<&str> {
            match t.get(a.name.clone())? {
                "xmlns" => Some(""),
                q => q.strip_prefix("xmlns:"),
            }
        };
        let mut bytes = 0usize;
        for a in attrs {
            let Some(prefix) = declared(a) else {
                continue;
            };
            let uri = a.decoded.as_str();
            if prefix == "xmlns" {
                return None;
            }
            if prefix == "xml" {
                if uri != XML_NS {
                    return None;
                }
                continue;
            }
            if uri == XML_NS || uri == XMLNS_NS || (!prefix.is_empty() && uri.is_empty()) {
                return None;
            }
            if !prefix.is_empty() && name_sensitive(self.r, prefix) {
                return None;
            }
            bytes = bytes.checked_add(2 * prefix.len() + uri.len() + 64)?;
        }
        // The bindings take effect for the tag itself; while they are in
        // scope they are held against the body's bound.
        let hold = if bytes == 0 {
            None
        } else {
            Some(self.out.hold(bytes)?)
        };
        let mut bound = Vec::new();
        for a in attrs {
            let Some(prefix) = declared(a) else {
                continue;
            };
            if prefix == "xml" {
                continue;
            }
            let (prefix, uri) = (prefix.to_owned(), a.decoded.clone());
            self.bindings.entry(prefix.clone()).or_default().push(uri);
            bound.push(prefix);
        }
        if let Some(p) = prefix_of(self.str_of(name))
            && (p == "xml" || p == "xmlns" || self.lookup(p).is_none())
        {
            self.unbind(&bound);
            return None;
        }
        // Expanded names are compared as borrowed slices: no URI is copied
        // (review th-1ogd94).
        let duplicate = {
            let mut expanded: Vec<(&str, &str)> = Vec::with_capacity(attrs.len());
            let mut duplicate = false;
            for a in attrs {
                let qname = self.str_of(a.name.clone());
                if qname == "xmlns" || qname.starts_with("xmlns:") {
                    continue;
                }
                let Some(uri) = prefix_of(qname).map_or(Some(""), |p| self.lookup(p)) else {
                    duplicate = true;
                    break;
                };
                let local = local_of(qname);
                if expanded.iter().any(|&(u, l)| u == uri && l == local) {
                    duplicate = true;
                    break;
                }
                expanded.push((uri, local));
            }
            duplicate
        };
        if duplicate {
            self.unbind(&bound);
            return None;
        }
        Some(Scope {
            prefixes: bound,
            _hold: hold,
        })
    }

    fn start_tag(&mut self) -> Option<()> {
        if self.root_done {
            return None;
        }
        let start = self.i;
        let name_end = self.name(start + 1)?;
        let mut attrs: Vec<Attr<'b>> = Vec::new();
        let mut names: HashSet<&[u8]> = HashSet::new();
        let mut j = name_end;
        let self_closing = loop {
            let gap = j;
            j = self.skip_space(j);
            match *self.s.get(j)? {
                b'>' => {
                    j += 1;
                    break false;
                }
                b'/' => {
                    if self.s.get(j + 1) != Some(&b'>') {
                        return None;
                    }
                    j += 2;
                    break true;
                }
                _ => {
                    if j == gap || attrs.len() >= MAX_ATTRIBUTES {
                        return None;
                    }
                    let attr_end = self.name(j)?;
                    let name = j..attr_end;
                    let eq = self.skip_space(attr_end);
                    if self.s.get(eq) != Some(&b'=') {
                        return None;
                    }
                    let q = self.skip_space(eq + 1);
                    let quote = *self.s.get(q).filter(|&&b| b == b'"' || b == b'\'')?;
                    let close = q + 1 + memchr::memchr(quote, self.s.get(q + 1..)?)?;
                    if self.s[q + 1..close].contains(&b'<') {
                        return None;
                    }
                    if !names.insert(&self.s[name.clone()]) {
                        return None;
                    }
                    let hold = self.out.hold(close - q - 1)?;
                    let decoded = decode(self.str_of(q + 1..close), self.references)?;
                    attrs.push(Attr {
                        name,
                        value: q + 1..close,
                        quote,
                        decoded,
                        _hold: hold,
                    });
                    j = close + 1;
                }
            }
        };
        let bound = self.namespaces(start + 1..name_end, &attrs)?;
        self.i = j;
        let masked = self.masking.is_some();
        let by_name = !masked && name_sensitive(self.r, self.str_of(start + 1..name_end));
        let element = by_name || (!masked && self.element_sensitive(start + 1..name_end, &attrs));
        // Review th-3tvs3p: the element and the decisions, made on the
        // decoded values.
        record::note(&[b"<", &self.s[start + 1..name_end]]);
        if record::active() {
            for a in &attrs {
                record::note(&[b"@", &self.s[a.name.clone()]]);
            }
        }
        record::decisions(&[b"!"], &[masked, by_name, element]);
        // bn-207fy: every attribute value is a part of the text read across
        // parts, in document order, whatever is written for it.
        let mut withheld = Vec::with_capacity(attrs.len());
        for a in &attrs {
            withheld.push(self.out.node(a.decoded.as_bytes(), Part::Other)?);
        }
        if masked {
            self.had = true;
        } else {
            self.write_start(start..j, name_end, &attrs, withheld, by_name, element)?;
        }
        if self_closing {
            self.unbind(&bound.prefixes);
            if self.stack.is_empty() {
                self.root_done = true;
            }
        } else {
            // Review th-3d7k5e: the depth is checked before the push.
            if self.stack.len() >= MAX_DEPTH {
                return None;
            }
            self.stack.push(start + 1..name_end);
            self.scopes.push(bound);
            if element {
                self.masking = Some(self.stack.len());
                self.had = false;
            }
        }
        Some(())
    }

    fn local(&self, name: Range<usize>) -> String {
        local_of(self.str_of(name)).to_ascii_lowercase()
    }

    fn pairs<'x>(&self, attrs: &'x [Attr<'_>]) -> Vec<(String, &'x str)> {
        attrs
            .iter()
            .map(|a| (self.local(a.name.clone()), a.decoded.as_str()))
            .collect()
    }

    /// A sensitive element: by its name; named by a sensitive `name`,
    /// `key`, `id`, `field` or `property` attribute (key and value XML:
    /// `<field name="password">x</field>`); or a `textarea` or `select`
    /// whose control attributes are sensitive (XHTML inside another XML
    /// type).
    fn element_sensitive(&self, name: Range<usize>, attrs: &[Attr]) -> bool {
        if name_sensitive(self.r, self.str_of(name.clone())) {
            return true;
        }
        let local = self.local(name);
        let pairs = self.pairs(attrs);
        let keyed = pairs.iter().any(|(n, v)| {
            matches!(n.as_str(), "name" | "key" | "id" | "field" | "property")
                && name_sensitive(self.r, v)
        });
        keyed
            || (matches!(local.as_str(), "textarea" | "select")
                && control_sensitive(self.r, pairs.iter().map(|(n, v)| (n.as_str(), *v))))
    }

    /// Writes the start tag `tag` with its attribute values redacted: every
    /// attribute value of an element with a sensitive name (`by_name`),
    /// namespace declarations included (review th-36l9on), and the `value`
    /// of a sensitive element (`element`) or control, are masked; every
    /// other value is read as a URL when it looks like one, then scrubbed.
    fn write_start(
        &mut self,
        tag: Range<usize>,
        name_end: usize,
        attrs: &[Attr],
        withheld: Vec<Option<Temp<'b>>>,
        by_name: bool,
        element: bool,
    ) -> Option<()> {
        let local = self.local(tag.start + 1..name_end);
        let (control, meta) = {
            let pairs = self.pairs(attrs);
            let pairs = || pairs.iter().map(|(n, v)| (n.as_str(), *v));
            (
                matches!(local.as_str(), "input" | "button" | "option" | "param")
                    && control_sensitive(self.r, pairs()),
                local == "meta" && meta_sensitive(self.r, pairs()),
            )
        };
        record::decisions(&[b"!control"], &[control, meta]);
        let mut last = tag.start;
        for (a, withheld) in attrs.iter().zip(withheld) {
            let attr = self.str_of(a.name.clone());
            let attr_local = self.local(a.name.clone());
            let mask = by_name
                || name_sensitive(self.r, attr)
                || ((control || element) && attr_local == "value")
                || (meta && attr_local == "content");
            record::decisions(&[b"@"], &[mask]);
            let Some(new) =
                attribute_value(self.r, a.decoded.as_bytes(), mask, withheld, self.out)?
            else {
                continue;
            };
            self.out.put(&self.s[last..a.value.start])?;
            self.out.attribute(&new, a.quote)?;
            last = a.value.end;
        }
        self.out.put(&self.s[last..tag.end])
    }

    fn text(&mut self) -> Option<()> {
        let end = memchr::memchr(b'<', &self.s[self.i..]).map_or(self.s.len(), |p| self.i + p);
        let raw = &self.s[self.i..end];
        self.i = end;
        if self.stack.is_empty() {
            // Only white space outside the root element.
            if !raw.iter().all(|&b| is_space(b)) {
                return None;
            }
            return self.out.put(raw);
        }
        if memchr::memmem::find(raw, b"]]>").is_some() {
            return None;
        }
        let _hold = self.out.hold(raw.len())?;
        let decoded = decode(std::str::from_utf8(raw).ok()?, self.references)?;
        let withheld = self.out.node(decoded.as_bytes(), Part::Text)?;
        if self.masking.is_some() {
            self.had = true;
            return Some(());
        }
        match scrubbed_node(self.r, decoded.as_bytes(), withheld, self.out)? {
            Some(new) => self.out.text(&new),
            None => self.out.put(raw),
        }
    }
}

/// `text` with its references decoded: the five predefined entities and
/// character references to XML characters, each charged to `references`
/// ([`super::markup::MAX_REFERENCES`]). `None` for any other.
fn decode(text: &str, references: &Budget) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        references.reference()?;
        let after = &rest[at + 1..];
        let semi = after.get(..after.len().min(12))?.find(';')?;
        let name = &after[..semi];
        let c = match name {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let (digits, radix) = match name.strip_prefix("#x") {
                    Some(hex) => (hex, 16),
                    None => (name.strip_prefix('#')?, 10),
                };
                if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                    return None;
                }
                let c = char::from_u32(u32::from_str_radix(digits, radix).ok()?)?;
                if !is_char(c) {
                    return None;
                }
                c
            }
        };
        out.push(c);
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Some(out)
}
