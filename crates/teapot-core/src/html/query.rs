//! Selector queries over a parsed page, bounded by steps (bn-hpz2).
//!
//! [`Document::select`] hands the whole selector to `scraper` and
//! materialises every match. That is fine for the proxy's own lookups
//! (one short selector, 1,000 results) but not for a script: a selector of
//! sixteen descendant combinators on a page nested 256 deep makes a
//! backtracking matcher walk every ancestor chain of every ancestor chain.
//! This module is the engine behind `t.html`. It reads the same tree, and
//! its work is counted:
//!
//! - A selector is compiled first ([`Query::parse`]). The grammar is a
//!   subset, and a construct outside it is refused with its position and
//!   its name, never read as something else (below).
//! - Matching goes right to left and memoises (compound, element) pairs,
//!   plus "some ancestor matches" and "some earlier sibling matches" for
//!   the descendant and general-sibling combinators, so each pair is decided
//!   once: the work is at most the selector's compounds times the page's
//!   nodes, whatever the nesting.
//! - Every unit of work (an element visited, a memo entry made, a sibling or
//!   ancestor stepped over, a node written out) is one step. A query stops
//!   at [`MAX_QUERY_STEPS`] and says so ([`Found::work_cut`]); a document
//!   refuses all work past [`MAX_DOCUMENT_STEPS`] ([`WorkExhausted`]).
//!   Memory is bounded by the same count, because every memo entry costs a
//!   step. Nothing recurses over the tree.
//!
//! Nodes are handles ([`NodeHandle`], an index into a table the document
//! keeps), so a query that finds 10,000 elements copies nothing: the text
//! and the markup of an element are read on demand, each at most
//! [`MAX_TEXT_BYTES`] and [`MAX_HTML_BYTES`].
//!
//! # Grammar
//!
//! | Construct | Example |
//! |---|---|
//! | type, universal | `a`, `*` (type names compare ASCII case-insensitively) |
//! | id, class | `#login`, `.row.odd` |
//! | attribute presence | `[href]` |
//! | attribute value | `[type=hidden]`, `[name="csrf"]`, `[lang\|=en]`, `[class~=row]`, `[href^=/api]`, `[src$=.js]`, `[href*=admin]`, with a trailing ` i` (ignore case) or ` s` |
//! | structural pseudo-classes | `:first-child`, `:last-child`, `:only-child` |
//! | combinators | descendant (space), child `>`, next sibling `+`, later sibling `~` |
//! | list | `a, area` |
//!
//! Not supported, and refused by name: `:not()`, `:is()`, `:has()`,
//! `:nth-child()` and every other pseudo-class, pseudo-elements, backslash
//! escapes, namespaces (`svg|a`), and `&`. Caps: [`MAX_SELECTOR_BYTES`]
//! (1,024), [`MAX_COMPOUNDS`] (16) per selector, [`MAX_SELECTORS`] (32)
//! per list, [`MAX_PARTS`] (16) per compound.

use std::collections::HashMap;

use scraper::Node;
use thiserror::Error;

use super::sink::Handle;
use super::{Document, MAX_SELECTOR_BYTES, MAX_TEXT_BYTES};

/// Steps one query may take before it stops and says it was cut.
pub const MAX_QUERY_STEPS: u64 = 1_000_000;
/// Steps all the queries and reads of one document may take; past it every
/// call fails with [`WorkExhausted`].
pub const MAX_DOCUMENT_STEPS: u64 = 4_000_000;
/// Compound selectors in one complex selector (`a b > c` has three).
pub const MAX_COMPOUNDS: usize = 16;
/// Complex selectors in one comma list.
pub const MAX_SELECTORS: usize = 32;
/// Simple selectors (id, classes, attribute tests, pseudo-classes) in one
/// compound.
pub const MAX_PARTS: usize = 16;
/// Markup returned for one element by [`Document::node_html`].
pub const MAX_HTML_BYTES: usize = 256 * 1024;

/// A selector the engine refuses, and where.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message} (at byte {at})")]
pub struct SelectorError {
    /// Byte offset in the selector of the construct.
    pub at: usize,
    /// What is wrong, naming the construct.
    pub message: String,
}

/// The document's step budget is spent ([`MAX_DOCUMENT_STEPS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("this document's work budget ({MAX_DOCUMENT_STEPS} steps) is spent")]
pub struct WorkExhausted;

/// One element of a [`Document`], valid for that document only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeHandle(u32);

/// The result of [`Document::query`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// The matching elements in document order.
    pub nodes: Vec<NodeHandle>,
    /// More matched than the `max` asked for.
    pub truncated: bool,
    /// The query hit [`MAX_QUERY_STEPS`] (or the document's last steps): the
    /// nodes are the matches among the elements read until then.
    pub work_cut: bool,
}

/// The handles a document has given out.
#[derive(Debug, Default)]
pub(super) struct Registry {
    ids: Vec<Handle>,
    index: HashMap<Handle, u32>,
}

impl Registry {
    fn handle(&mut self, id: Handle) -> NodeHandle {
        if let Some(&n) = self.index.get(&id) {
            return NodeHandle(n);
        }
        // At most one entry per node, and a page has at most 250,000.
        let n = u32::try_from(self.ids.len()).unwrap_or(u32::MAX);
        self.ids.push(id);
        self.index.insert(id, n);
        NodeHandle(n)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Combinator {
    Descendant,
    Child,
    Next,
    Later,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrOp {
    Exists,
    Equals,
    Includes,
    Dash,
    Prefix,
    Suffix,
    Substring,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AttrTest {
    name: String,
    op: AttrOp,
    value: String,
    ignore_case: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pseudo {
    First,
    Last,
    Only,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Compound {
    tag: Option<String>,
    id: Option<String>,
    classes: Vec<String>,
    attrs: Vec<AttrTest>,
    pseudos: Vec<Pseudo>,
}

/// One complex selector: `compounds[i]` is joined to `compounds[i - 1]` by
/// `combinators[i - 1]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Complex {
    compounds: Vec<Compound>,
    combinators: Vec<Combinator>,
}

/// A compiled selector list (module docs: the grammar).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    list: Vec<Complex>,
}

impl Query {
    /// Compiles `css`.
    ///
    /// # Errors
    ///
    /// [`SelectorError`] for a selector past a cap, outside the grammar or
    /// malformed, with the byte offset and the construct named.
    pub fn parse(css: &str) -> Result<Self, SelectorError> {
        if css.len() > MAX_SELECTOR_BYTES {
            return Err(SelectorError {
                at: MAX_SELECTOR_BYTES,
                message: format!(
                    "selector is {} bytes; at most {MAX_SELECTOR_BYTES} are accepted",
                    css.len()
                ),
            });
        }
        Parser { s: css, at: 0 }.list()
    }

    /// How many complex selectors the list has.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.list.len()
    }

    /// Never empty: a list has at least one selector.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.list.is_empty()
    }
}

struct Parser<'a> {
    s: &'a str,
    at: usize,
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'-' || b >= 0x80
}

const fn is_ident(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit()
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.at).copied()
    }

    fn err<T>(at: usize, message: impl Into<String>) -> Result<T, SelectorError> {
        Err(SelectorError {
            at,
            message: message.into(),
        })
    }

    fn skip_space(&mut self) -> bool {
        let start = self.at;
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0C)) {
            self.at += 1;
        }
        self.at > start
    }

    /// The text of the construct at `at`, for a message (one character).
    fn shown(&self, at: usize) -> String {
        self.s
            .get(at..)
            .and_then(|r| r.chars().next())
            .map_or_else(|| "the end".to_owned(), |c| format!("`{c}`"))
    }

    fn ident(&mut self) -> Result<String, SelectorError> {
        let start = self.at;
        match self.peek() {
            Some(b'\\') => return Self::err(start, "backslash escapes are not supported"),
            Some(b) if is_ident_start(b) => {}
            _ => {
                let shown = self.shown(start);
                return Self::err(start, format!("expected a name, found {shown}"));
            }
        }
        while let Some(b) = self.peek() {
            if b == b'\\' {
                return Self::err(self.at, "backslash escapes are not supported");
            }
            if !is_ident(b) {
                break;
            }
            self.at += 1;
        }
        Ok(self.s[start..self.at].to_owned())
    }

    fn list(mut self) -> Result<Query, SelectorError> {
        let mut list = Vec::new();
        loop {
            self.skip_space();
            if list.len() == MAX_SELECTORS {
                return Self::err(
                    self.at,
                    format!("more than {MAX_SELECTORS} selectors in one list"),
                );
            }
            list.push(self.complex()?);
            self.skip_space();
            match self.peek() {
                None => return Ok(Query { list }),
                Some(b',') => self.at += 1,
                Some(_) => {
                    let shown = self.shown(self.at);
                    return Self::err(self.at, format!("unexpected {shown}"));
                }
            }
        }
    }

    fn complex(&mut self) -> Result<Complex, SelectorError> {
        let mut compounds = vec![self.compound()?];
        let mut combinators = Vec::new();
        loop {
            let spaced = self.skip_space();
            let combinator = match self.peek() {
                None | Some(b',') => break,
                Some(b'>') => Combinator::Child,
                Some(b'+') => Combinator::Next,
                Some(b'~') => Combinator::Later,
                Some(_) if spaced => Combinator::Descendant,
                Some(_) => {
                    let shown = self.shown(self.at);
                    return Self::err(self.at, format!("unexpected {shown}"));
                }
            };
            if combinator != Combinator::Descendant {
                self.at += 1;
                self.skip_space();
            }
            if compounds.len() == MAX_COMPOUNDS {
                return Self::err(
                    self.at,
                    format!("more than {MAX_COMPOUNDS} parts joined by combinators"),
                );
            }
            combinators.push(combinator);
            compounds.push(self.compound()?);
        }
        Ok(Complex {
            compounds,
            combinators,
        })
    }

    fn compound(&mut self) -> Result<Compound, SelectorError> {
        let start = self.at;
        let mut c = Compound::default();
        match self.peek() {
            Some(b'*') => self.at += 1,
            Some(b) if is_ident_start(b) || b == b'\\' => {
                c.tag = Some(self.ident()?.to_ascii_lowercase());
                if self.peek() == Some(b'|') {
                    return Self::err(self.at, "namespaces (`a|b`) are not supported");
                }
            }
            _ => {}
        }
        let mut parts = 0;
        loop {
            let at = self.at;
            match self.peek() {
                Some(b'#') => {
                    self.at += 1;
                    let id = self.ident()?;
                    if c.id.is_some() {
                        return Self::err(at, "two ids in one selector can never match");
                    }
                    c.id = Some(id);
                }
                Some(b'.') => {
                    self.at += 1;
                    c.classes.push(self.ident()?);
                }
                Some(b'[') => c.attrs.push(self.attribute()?),
                Some(b':') => c.pseudos.push(self.pseudo()?),
                Some(b'&') => return Self::err(at, "`&` (nesting) is not supported"),
                _ => break,
            }
            parts += 1;
            if parts > MAX_PARTS {
                return Self::err(at, format!("more than {MAX_PARTS} parts in one compound"));
            }
        }
        if self.at == start {
            let shown = self.shown(start);
            return Self::err(start, format!("expected a selector, found {shown}"));
        }
        Ok(c)
    }

    fn pseudo(&mut self) -> Result<Pseudo, SelectorError> {
        let at = self.at;
        self.at += 1;
        if self.peek() == Some(b':') {
            return Self::err(at, "pseudo-elements (`::name`) are not supported");
        }
        let name = self.ident()?.to_ascii_lowercase();
        if self.peek() == Some(b'(') {
            return Self::err(
                at,
                format!(
                    "`:{name}(...)` is not supported (pseudo-classes: first-child, last-child, only-child)"
                ),
            );
        }
        match name.as_str() {
            "first-child" => Ok(Pseudo::First),
            "last-child" => Ok(Pseudo::Last),
            "only-child" => Ok(Pseudo::Only),
            _ => Self::err(
                at,
                format!(
                    "`:{name}` is not supported (pseudo-classes: first-child, last-child, only-child)"
                ),
            ),
        }
    }

    fn attribute(&mut self) -> Result<AttrTest, SelectorError> {
        let open = self.at;
        self.at += 1;
        self.skip_space();
        let name = self.ident()?.to_ascii_lowercase();
        self.skip_space();
        let op = match self.peek() {
            Some(b']') => {
                self.at += 1;
                return Ok(AttrTest {
                    name,
                    op: AttrOp::Exists,
                    value: String::new(),
                    ignore_case: false,
                });
            }
            Some(b'=') => AttrOp::Equals,
            Some(b'~') => AttrOp::Includes,
            Some(b'|') => AttrOp::Dash,
            Some(b'^') => AttrOp::Prefix,
            Some(b'$') => AttrOp::Suffix,
            Some(b'*') => AttrOp::Substring,
            None => return Self::err(open, "the `[` is never closed"),
            Some(_) => {
                let shown = self.shown(self.at);
                return Self::err(self.at, format!("unexpected {shown} in an attribute test"));
            }
        };
        self.at += if op == AttrOp::Equals { 1 } else { 2 };
        if op != AttrOp::Equals && self.s.as_bytes().get(self.at - 1) != Some(&b'=') {
            return Self::err(self.at - 1, "expected `=` after the attribute operator");
        }
        self.skip_space();
        let value = self.value(open)?;
        let spaced = self.skip_space();
        let mut ignore_case = false;
        if let Some(flag @ (b'i' | b'I' | b's' | b'S')) = self.peek() {
            if !spaced {
                return Self::err(self.at, "put a space before the `i` or `s` flag");
            }
            ignore_case = flag.eq_ignore_ascii_case(&b'i');
            self.at += 1;
            self.skip_space();
        }
        match self.peek() {
            Some(b']') => {
                self.at += 1;
                Ok(AttrTest {
                    name,
                    op,
                    value,
                    ignore_case,
                })
            }
            None => Self::err(open, "the `[` is never closed"),
            Some(_) => {
                let shown = self.shown(self.at);
                Self::err(self.at, format!("unexpected {shown} in an attribute test"))
            }
        }
    }

    fn value(&mut self, open: usize) -> Result<String, SelectorError> {
        let start = self.at;
        match self.peek() {
            Some(q @ (b'"' | b'\'')) => {
                self.at += 1;
                let from = self.at;
                loop {
                    match self.peek() {
                        None => return Self::err(start, "the quoted value is never closed"),
                        Some(b'\\') => {
                            return Self::err(self.at, "backslash escapes are not supported");
                        }
                        Some(b) if b == q => break,
                        Some(_) => self.at += 1,
                    }
                }
                let value = self.s[from..self.at].to_owned();
                self.at += 1;
                Ok(value)
            }
            Some(b']') | None => {
                Self::err(open, "an attribute test needs a value after the operator")
            }
            Some(_) => {
                while let Some(b) = self.peek() {
                    if b == b'\\' {
                        return Self::err(self.at, "backslash escapes are not supported");
                    }
                    if !is_ident(b) {
                        break;
                    }
                    self.at += 1;
                }
                if self.at == start {
                    let shown = self.shown(start);
                    return Self::err(
                        start,
                        format!("{shown} cannot start an unquoted value; put the value in quotes"),
                    );
                }
                Ok(self.s[start..self.at].to_owned())
            }
        }
    }
}

/// Out of steps (a query's own or the document's).
#[derive(Debug, Clone, Copy)]
struct OutOfSteps;

/// One query's counter.
struct Meter {
    used: u64,
    limit: u64,
}

impl Meter {
    const fn charge(&mut self, n: u64) -> Result<(), OutOfSteps> {
        self.used = self.used.saturating_add(n);
        if self.used > self.limit {
            Err(OutOfSteps)
        } else {
            Ok(())
        }
    }
}

/// Memo of one complex selector over one query.
#[derive(Default)]
struct Memo {
    /// Compound `i` (and all before it) matches the element.
    matches: HashMap<(usize, Handle), bool>,
    /// Compound `i` matches the element or one of its ancestors.
    up: HashMap<(usize, Handle), bool>,
    /// Compound `i` matches the element or an earlier sibling.
    before: HashMap<(usize, Handle), bool>,
}

struct Run<'a> {
    doc: &'a Document,
    meter: Meter,
}

impl Run<'_> {
    fn is_element(&self, id: Handle) -> bool {
        self.doc
            .html
            .tree
            .get(id)
            .is_some_and(|n| matches!(n.value(), Node::Element(_)))
    }

    fn parent_element(&mut self, id: Handle) -> Result<Option<Handle>, OutOfSteps> {
        self.meter.charge(1)?;
        let parent = self.doc.html.tree.get(id).and_then(|n| n.parent());
        Ok(parent.map(|p| p.id()).filter(|&p| self.is_element(p)))
    }

    fn prev_element(&mut self, id: Handle) -> Result<Option<Handle>, OutOfSteps> {
        let mut cur = self.doc.html.tree.get(id).and_then(|n| n.prev_sibling());
        while let Some(n) = cur {
            self.meter.charge(1)?;
            if matches!(n.value(), Node::Element(_)) {
                return Ok(Some(n.id()));
            }
            cur = n.prev_sibling();
        }
        Ok(None)
    }

    fn next_element(&mut self, id: Handle) -> Result<Option<Handle>, OutOfSteps> {
        let mut cur = self.doc.html.tree.get(id).and_then(|n| n.next_sibling());
        while let Some(n) = cur {
            self.meter.charge(1)?;
            if matches!(n.value(), Node::Element(_)) {
                return Ok(Some(n.id()));
            }
            cur = n.next_sibling();
        }
        Ok(None)
    }

    fn compound_matches(&mut self, c: &Compound, id: Handle) -> Result<bool, OutOfSteps> {
        self.meter.charge(1)?;
        let Some(node) = self.doc.html.tree.get(id) else {
            return Ok(false);
        };
        let Node::Element(e) = node.value() else {
            return Ok(false);
        };
        if let Some(tag) = &c.tag
            && !e.name().eq_ignore_ascii_case(tag)
        {
            return Ok(false);
        }
        if let Some(want) = &c.id
            && e.attr("id") != Some(want.as_str())
        {
            return Ok(false);
        }
        for class in &c.classes {
            let has = e
                .attr("class")
                .is_some_and(|v| v.split_ascii_whitespace().any(|w| w == class));
            if !has {
                return Ok(false);
            }
        }
        for test in &c.attrs {
            if !attr_matches(test, e.attr(&test.name)) {
                return Ok(false);
            }
        }
        for pseudo in &c.pseudos {
            let first = matches!(pseudo, Pseudo::First | Pseudo::Only);
            let last = matches!(pseudo, Pseudo::Last | Pseudo::Only);
            if first && self.prev_element(id)?.is_some() {
                return Ok(false);
            }
            if last && self.next_element(id)?.is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Compounds `0..=i` of `complex` match with compound `i` at `id`.
    fn matches(
        &mut self,
        complex: &Complex,
        memo: &mut Memo,
        i: usize,
        id: Handle,
    ) -> Result<bool, OutOfSteps> {
        if let Some(&v) = memo.matches.get(&(i, id)) {
            return Ok(v);
        }
        self.meter.charge(1)?;
        let mut ok = self.compound_matches(&complex.compounds[i], id)?;
        if ok && i > 0 {
            ok = match complex.combinators[i - 1] {
                Combinator::Child => match self.parent_element(id)? {
                    Some(p) => self.matches(complex, memo, i - 1, p)?,
                    None => false,
                },
                Combinator::Descendant => match self.parent_element(id)? {
                    Some(p) => self.up(complex, memo, i - 1, p)?,
                    None => false,
                },
                Combinator::Next => match self.prev_element(id)? {
                    Some(p) => self.matches(complex, memo, i - 1, p)?,
                    None => false,
                },
                Combinator::Later => match self.prev_element(id)? {
                    Some(p) => self.before(complex, memo, i - 1, p)?,
                    None => false,
                },
            };
        }
        memo.matches.insert((i, id), ok);
        Ok(ok)
    }

    /// Compound `i` matches `id` or an ancestor of it (iterative: the
    /// chain is at most the document's depth, but never recursed).
    fn up(
        &mut self,
        complex: &Complex,
        memo: &mut Memo,
        i: usize,
        id: Handle,
    ) -> Result<bool, OutOfSteps> {
        let mut chain = Vec::new();
        let mut cur = Some(id);
        let mut result = false;
        while let Some(n) = cur {
            if let Some(&v) = memo.up.get(&(i, n)) {
                result = v;
                break;
            }
            self.meter.charge(1)?;
            chain.push(n);
            cur = self.parent_element(n)?;
        }
        for &n in chain.iter().rev() {
            result = result || self.matches(complex, memo, i, n)?;
            memo.up.insert((i, n), result);
        }
        Ok(result)
    }

    /// Compound `i` matches `id` or an earlier sibling of it.
    fn before(
        &mut self,
        complex: &Complex,
        memo: &mut Memo,
        i: usize,
        id: Handle,
    ) -> Result<bool, OutOfSteps> {
        let mut chain = Vec::new();
        let mut cur = Some(id);
        let mut result = false;
        while let Some(n) = cur {
            if let Some(&v) = memo.before.get(&(i, n)) {
                result = v;
                break;
            }
            self.meter.charge(1)?;
            chain.push(n);
            cur = self.prev_element(n)?;
        }
        for &n in chain.iter().rev() {
            result = result || self.matches(complex, memo, i, n)?;
            memo.before.insert((i, n), result);
        }
        Ok(result)
    }
}

fn attr_matches(test: &AttrTest, actual: Option<&str>) -> bool {
    let Some(actual) = actual else {
        return false;
    };
    if test.op == AttrOp::Exists {
        return true;
    }
    let (a, v) = if test.ignore_case {
        (actual.to_ascii_lowercase(), test.value.to_ascii_lowercase())
    } else {
        (actual.to_owned(), test.value.clone())
    };
    match test.op {
        AttrOp::Exists => true,
        AttrOp::Equals => a == v,
        AttrOp::Includes => !v.is_empty() && a.split_ascii_whitespace().any(|w| w == v),
        AttrOp::Dash => {
            a == v
                || a.strip_prefix(v.as_str())
                    .is_some_and(|r| r.starts_with('-'))
        }
        AttrOp::Prefix => !v.is_empty() && a.starts_with(&v),
        AttrOp::Suffix => !v.is_empty() && a.ends_with(&v),
        AttrOp::Substring => !v.is_empty() && a.contains(&v),
    }
}

const VOID: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];
const RAW_TEXT: &[&str] = &["script", "style", "xmp", "iframe", "noembed", "noframes"];

fn escape_into(out: &mut String, text: &str, attribute: bool) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
}

enum Edge {
    Open(Handle),
    Close(Handle),
}

impl Document {
    fn spend(&self, steps: u64) {
        self.work.set(self.work.get().saturating_add(steps));
    }

    const fn remaining_work(&self) -> u64 {
        MAX_DOCUMENT_STEPS.saturating_sub(self.work.get())
    }

    fn resolve(&self, h: NodeHandle) -> Option<Handle> {
        self.handles.borrow().ids.get(h.0 as usize).copied()
    }

    /// Steps spent so far by queries and reads on this document: the
    /// measure the work caps are tested with, never a clock.
    #[must_use]
    pub const fn work_steps(&self) -> u64 {
        self.work.get()
    }

    /// Charges `steps` of work to the document's budget, for a reader that
    /// walks results itself (the links and forms a script asks for).
    ///
    /// # Errors
    ///
    /// [`WorkExhausted`] when that spends more than [`MAX_DOCUMENT_STEPS`].
    pub fn charge_work(&self, steps: u64) -> Result<(), WorkExhausted> {
        if steps > self.remaining_work() {
            self.work.set(MAX_DOCUMENT_STEPS);
            return Err(WorkExhausted);
        }
        self.spend(steps);
        Ok(())
    }

    /// The elements matching `query` below `scope` (the whole page when
    /// `None`; the scope itself is not a candidate; the scope's ancestors
    /// still count for combinators, as in `querySelectorAll`), in document
    /// order, at most `max` of them.
    ///
    /// # Errors
    ///
    /// [`WorkExhausted`] when the document's budget was already spent. A
    /// query that spends its own [`MAX_QUERY_STEPS`] is not an error: the
    /// result says [`Found::work_cut`].
    pub fn query(
        &self,
        query: &Query,
        scope: Option<NodeHandle>,
        max: usize,
    ) -> Result<Found, WorkExhausted> {
        let limit = self.remaining_work().min(MAX_QUERY_STEPS);
        if limit == 0 {
            return Err(WorkExhausted);
        }
        let start = scope.map_or_else(|| Some(self.html.tree.root().id()), |h| self.resolve(h));
        let mut found = Found::default();
        let Some(start) = start else {
            return Ok(found);
        };
        let mut run = Run {
            doc: self,
            meter: Meter { used: 0, limit },
        };
        let mut memos: Vec<Memo> = query.list.iter().map(|_| Memo::default()).collect();
        let outcome = self.scan_candidates(&mut run, query, &mut memos, start, max, &mut found);
        if outcome.is_err() {
            found.work_cut = true;
        }
        self.spend(run.meter.used.min(limit));
        Ok(found)
    }

    fn scan_candidates(
        &self,
        run: &mut Run<'_>,
        query: &Query,
        memos: &mut [Memo],
        start: Handle,
        max: usize,
        found: &mut Found,
    ) -> Result<(), OutOfSteps> {
        let Some(scope) = self.html.tree.get(start) else {
            return Ok(());
        };
        for node in scope.descendants().skip(1) {
            run.meter.charge(1)?;
            if !matches!(node.value(), Node::Element(_)) {
                continue;
            }
            let id = node.id();
            let mut hit = false;
            for (complex, memo) in query.list.iter().zip(memos.iter_mut()) {
                let last = complex.compounds.len() - 1;
                // A tag the last compound names and this element lacks can
                // never match: skipped without a charge (one comparison per
                // list entry, at most 32 per element), so a list of N
                // selectors costs one scan, not N.
                if let Some(tag) = &complex.compounds[last].tag
                    && let Some(Node::Element(e)) = self.html.tree.get(id).map(|n| n.value())
                    && !e.name().eq_ignore_ascii_case(tag)
                {
                    continue;
                }
                if run.matches(complex, memo, last, id)? {
                    hit = true;
                    break;
                }
            }
            if hit {
                if found.nodes.len() == max {
                    found.truncated = true;
                    return Ok(());
                }
                found.nodes.push(self.handles.borrow_mut().handle(id));
            }
        }
        Ok(())
    }

    /// The tag name (lower case) of a node's parent element, if it has one.
    #[must_use]
    pub fn node_parent_tag(&self, h: NodeHandle) -> Option<String> {
        let id = self.resolve(h)?;
        match self.html.tree.get(id)?.parent()?.value() {
            Node::Element(e) => Some(e.name().to_owned()),
            _ => None,
        }
    }

    /// The tag name (lower case) of a node.
    #[must_use]
    pub fn node_tag(&self, h: NodeHandle) -> Option<String> {
        let id = self.resolve(h)?;
        match self.html.tree.get(id)?.value() {
            Node::Element(e) => Some(e.name().to_owned()),
            _ => None,
        }
    }

    /// The value of attribute `name` (compared lower case) of a node.
    #[must_use]
    pub fn node_attr(&self, h: NodeHandle, name: &str) -> Option<String> {
        let id = self.resolve(h)?;
        match self.html.tree.get(id)?.value() {
            Node::Element(e) => e.attr(&name.to_ascii_lowercase()).map(str::to_owned),
            _ => None,
        }
    }

    /// The disabled and form-owner facts of every element, one tree pass.
    ///
    /// Charged once, in proportion to the tree (nodes in the tree plus one);
    /// every later lookup is a table read charged 1.
    fn control_facts(&self) -> Result<&HashMap<Handle, (bool, bool)>, WorkExhausted> {
        if let Some(facts) = self.control_facts.get() {
            self.charge_work(1)?;
            return Ok(facts);
        }
        self.charge_work(self.stats().nodes_in_tree as u64 + 1)?;
        let tree = &self.html.tree;
        // HTML: `form=X` names the FIRST element in tree order with id X, and
        // only if that element is a form.
        // The walk is the real document in TREE order (not the arena's
        // creation order), and it never enters a template's content
        // fragment: that content is inert and no `form=` reaches it.
        let mut first_id: HashMap<&str, bool> = HashMap::new();
        let mut walk = vec![tree.root().id()];
        while let Some(id) = walk.pop() {
            let Some(n) = tree.get(id) else { continue };
            match n.value() {
                Node::Fragment => continue,
                Node::Element(e) => {
                    if let Some(x) = e.attr("id") {
                        first_id.entry(x).or_insert_with(|| e.name() == "form");
                    }
                }
                _ => {}
            }
            let kids: Vec<Handle> = n.children().map(|c| c.id()).collect();
            walk.extend(kids.into_iter().rev());
        }
        let mut facts = HashMap::new();
        // (node, disabled by an enclosing fieldset, inside a form element).
        let mut stack = vec![(tree.root().id(), false, false)];
        while let Some((id, fieldset_off, in_form)) = stack.pop() {
            let Some(node) = tree.get(id) else { continue };
            let mut child_off = fieldset_off;
            let mut child_form = in_form;
            let mut exempt = None;
            if let Node::Element(e) = node.value() {
                let owned = e.attr("form").map_or_else(
                    // The parser's form pointer, else an ancestor form.
                    || self.owners.contains_key(&id) || in_form,
                    |x| first_id.get(x).copied().unwrap_or(false),
                );
                facts.insert(id, (e.attr("disabled").is_some() || fieldset_off, owned));
                if e.name() == "form" {
                    child_form = true;
                }
                if e.name() == "fieldset" && e.attr("disabled").is_some() {
                    child_off = true;
                    exempt = node
                        .children()
                        .find(|c| matches!(c.value(), Node::Element(ce) if ce.name() == "legend"))
                        .map(|c| c.id());
                }
            }
            for c in node.children() {
                let off = if exempt == Some(c.id()) {
                    fieldset_off
                } else {
                    child_off
                };
                stack.push((c.id(), off, child_form));
            }
        }
        Ok(self.control_facts.get_or_init(|| facts))
    }

    /// Whether a form control is actually disabled (HTML "actually disabled"):
    /// it has the `disabled` attribute, or it is a descendant of a fieldset
    /// that has one and is not inside that fieldset's first `legend` element
    /// child (whatever comes before the legend). A nested disabled fieldset
    /// inside the exempting legend still disables.
    ///
    /// The first lookup (of this or [`Document::node_has_form_owner`]) makes
    /// one pass over the tree and charges it once; each later call costs 1.
    ///
    /// # Errors
    ///
    /// [`WorkExhausted`] when the document's budget is spent.
    pub fn node_disabled(&self, h: NodeHandle) -> Result<bool, WorkExhausted> {
        let Some(id) = self.resolve(h) else {
            return Ok(false);
        };
        Ok(self.control_facts()?.get(&id).is_some_and(|f| f.0))
    }

    /// Whether a form control has a form owner, as a browser decides it: a
    /// `form` attribute names the FIRST element of the document with that id,
    /// and it owns only if that element is a form; with no `form` attribute
    /// the parser's form association (a misnested control outside the form's
    /// subtree is still owned) or a form ancestor.
    ///
    /// Same one-pass cost model as [`Document::node_disabled`].
    ///
    /// # Errors
    ///
    /// [`WorkExhausted`] when the document's budget is spent.
    pub fn node_has_form_owner(&self, h: NodeHandle) -> Result<bool, WorkExhausted> {
        let Some(id) = self.resolve(h) else {
            return Ok(false);
        };
        Ok(self.control_facts()?.get(&id).is_some_and(|f| f.1))
    }

    /// Every attribute of a node, in source order (at most the parser's
    /// attribute cap).
    #[must_use]
    pub fn node_attrs(&self, h: NodeHandle) -> Vec<(String, String)> {
        let Some(id) = self.resolve(h) else {
            return Vec::new();
        };
        match self.html.tree.get(id).map(|n| n.value()) {
            Some(Node::Element(e)) => e
                .attrs()
                .map(|(n, v)| (n.to_owned(), v.to_owned()))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The text of a node and everything below it, at most
    /// [`MAX_TEXT_BYTES`] (cut on a character boundary), and whether it was
    /// cut.
    ///
    /// # Errors
    ///
    /// [`WorkExhausted`] when the document's budget is spent.
    pub fn node_text(&self, h: NodeHandle) -> Result<(String, bool), WorkExhausted> {
        let Some(id) = self.resolve(h) else {
            return Ok((String::new(), false));
        };
        let limit = self.remaining_work();
        let mut meter = Meter { used: 0, limit };
        let mut out = String::new();
        let mut cut = false;
        let mut spent = false;
        if let Some(node) = self.html.tree.get(id) {
            for n in node.descendants() {
                if meter.charge(1).is_err() {
                    spent = true;
                    break;
                }
                if let Node::Text(t) = n.value() {
                    let t: &str = t;
                    let room = MAX_TEXT_BYTES - out.len();
                    if t.len() > room {
                        out.push_str(&t[..t.floor_char_boundary(room)]);
                        cut = true;
                        break;
                    }
                    out.push_str(t);
                }
            }
        }
        self.spend(meter.used.min(limit));
        if spent {
            Err(WorkExhausted)
        } else {
            Ok((out, cut))
        }
    }

    /// The markup of a node (its tag, attributes and everything below it),
    /// at most [`MAX_HTML_BYTES`], and whether it was cut. Re-serialised from
    /// the tree, so it is the parser's reading of the page, not the source
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`WorkExhausted`] when the document's budget is spent.
    pub fn node_html(&self, h: NodeHandle) -> Result<(String, bool), WorkExhausted> {
        let Some(id) = self.resolve(h) else {
            return Ok((String::new(), false));
        };
        let limit = self.remaining_work();
        let mut meter = Meter { used: 0, limit };
        let result = self.serialize(id, &mut meter);
        self.spend(meter.used.min(limit));
        result
    }

    fn serialize(&self, id: Handle, meter: &mut Meter) -> Result<(String, bool), WorkExhausted> {
        let mut out = String::new();
        let mut stack = vec![Edge::Open(id)];
        while let Some(edge) = stack.pop() {
            meter.charge(1).map_err(|OutOfSteps| WorkExhausted)?;
            if out.len() >= MAX_HTML_BYTES {
                out.truncate(out.floor_char_boundary(MAX_HTML_BYTES));
                return Ok((out, true));
            }
            match edge {
                Edge::Close(id) => {
                    if let Some(Node::Element(e)) = self.html.tree.get(id).map(|n| n.value())
                        && !VOID.contains(&e.name())
                    {
                        out.push_str("</");
                        out.push_str(e.name());
                        out.push('>');
                    }
                }
                Edge::Open(id) => {
                    let Some(node) = self.html.tree.get(id) else {
                        continue;
                    };
                    match node.value() {
                        Node::Element(e) => {
                            out.push('<');
                            out.push_str(e.name());
                            for (name, value) in e.attrs() {
                                out.push(' ');
                                out.push_str(name);
                                out.push_str("=\"");
                                escape_into(&mut out, value, true);
                                out.push('"');
                            }
                            out.push('>');
                            stack.push(Edge::Close(id));
                            let children: Vec<Handle> = node.children().map(|c| c.id()).collect();
                            meter
                                .charge(children.len() as u64)
                                .map_err(|OutOfSteps| WorkExhausted)?;
                            stack.extend(children.into_iter().rev().map(Edge::Open));
                        }
                        Node::Text(t) => {
                            let raw = node
                                .parent()
                                .and_then(|p| match p.value() {
                                    Node::Element(e) => Some(RAW_TEXT.contains(&e.name())),
                                    _ => None,
                                })
                                .unwrap_or(false);
                            let t: &str = t;
                            if raw {
                                out.push_str(t);
                            } else {
                                escape_into(&mut out, t, false);
                            }
                        }
                        Node::Comment(c) => {
                            out.push_str("<!--");
                            let c: &str = c;
                            out.push_str(c);
                            out.push_str("-->");
                        }
                        _ => {}
                    }
                }
            }
        }
        if out.len() > MAX_HTML_BYTES {
            out.truncate(out.floor_char_boundary(MAX_HTML_BYTES));
            return Ok((out, true));
        }
        Ok((out, false))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Limits, Url};
    use super::*;

    fn doc(html: &str) -> Document {
        let url = Url::parse("http://t.test/").expect("url");
        Document::parse(html.as_bytes(), &url, &Limits::default())
    }

    fn q(css: &str) -> Query {
        Query::parse(css).expect("selector")
    }

    fn ids(d: &Document, css: &str) -> Vec<String> {
        let found = d.query(&q(css), None, 10_000).expect("budget");
        found
            .nodes
            .iter()
            .map(|&h| d.node_attr(h, "id").unwrap_or_else(|| "?".to_owned()))
            .collect()
    }

    fn disabled_ids(html: &str) -> Vec<String> {
        let d = doc(html);
        let found = d.query(&q("button"), None, 10_000).expect("budget");
        found
            .nodes
            .iter()
            .filter(|&&h| d.node_disabled(h).expect("budget"))
            .map(|&h| d.node_attr(h, "id").unwrap_or_default())
            .collect()
    }

    #[test]
    fn disabled_follows_the_fieldset_and_its_first_legend_child() {
        // The attribute on the control itself.
        assert_eq!(
            disabled_ids("<form><button id=a disabled></button><button id=b></button></form>"),
            ["a"]
        );
        // A disabled fieldset disables what is in it; its first legend is exempt.
        assert_eq!(
            disabled_ids("<fieldset disabled><button id=a></button></fieldset>"),
            ["a"]
        );
        assert_eq!(
            disabled_ids(
                "<fieldset disabled><legend><button id=a></button></legend><button id=b></button></fieldset>"
            ),
            ["b"]
        );
        // Whatever comes before the first legend does not matter.
        assert_eq!(
            disabled_ids(
                "<fieldset disabled><span></span><legend><button id=a></button></legend></fieldset>"
            ),
            Vec::<String>::new()
        );
        // A second legend is not exempt.
        assert_eq!(
            disabled_ids(
                "<fieldset disabled><legend>x</legend><legend><button id=a></button></legend></fieldset>"
            ),
            ["a"]
        );
        // A nested legend (not a child of the fieldset) is not exempt.
        assert_eq!(
            disabled_ids(
                "<fieldset disabled><div><legend><button id=a></button></legend></div></fieldset>"
            ),
            ["a"]
        );
        // An inner disabled fieldset inside the exempting legend still disables.
        assert_eq!(
            disabled_ids(
                "<fieldset disabled><legend><fieldset disabled><button id=a></button></fieldset><button id=b></button></legend></fieldset>"
            ),
            ["a"]
        );
        // An enabled fieldset does nothing; an unrelated disabled one beside it too.
        assert_eq!(
            disabled_ids(
                "<fieldset disabled><input></fieldset><fieldset><button id=a></button></fieldset>"
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn an_ownership_or_disabled_lookup_charges_its_own_walk_never_the_tree() {
        // The per-call charge is the same on a tiny and on a huge tree.
        let per_call = |filler: usize| -> u64 {
            let html = format!(
                "<form id=f></form>{}<button id=x form=f></button><button id=y></button>",
                "<p></p>".repeat(filler)
            );
            let d = doc(&html);
            let found = d.query(&q("button"), None, 10_000).expect("budget");
            // The first form= lookup builds the id set (charged once).
            assert!(d.node_has_form_owner(found.nodes[0]).expect("budget"));
            let before = d.work_steps();
            for _ in 0..50 {
                assert!(d.node_has_form_owner(found.nodes[0]).expect("budget"));
                assert!(!d.node_has_form_owner(found.nodes[1]).expect("budget"));
                assert!(!d.node_disabled(found.nodes[1]).expect("budget"));
            }
            d.work_steps() - before
        };
        assert_eq!(per_call(10), per_call(20_000));
        assert_eq!(per_call(10), 150, "each later lookup costs exactly 1");
        // The one-time build is charged once.
        let d = doc(&format!(
            "<form id=f></form>{}<button form=f></button>",
            "<p></p>".repeat(1000)
        ));
        let b = d.query(&q("button"), None, 10).expect("budget").nodes[0];
        let w0 = d.work_steps();
        d.node_has_form_owner(b).expect("budget");
        let first = d.work_steps() - w0;
        let w1 = d.work_steps();
        d.node_has_form_owner(b).expect("budget");
        assert!(first >= 1000 && d.work_steps() == w1 + 1, "{first}");
    }

    #[test]
    fn a_deep_chain_costs_nothing_per_candidate() {
        let html = format!(
            "<form></form>{}{}{}",
            "<div>".repeat(100),
            "<button></button>".repeat(500),
            "</div>".repeat(100)
        );
        let d = doc(&html);
        let found = d.query(&q("button"), None, 10_000).expect("budget");
        d.node_has_form_owner(found.nodes[0]).expect("budget");
        let before = d.work_steps();
        for &h in &found.nodes {
            assert!(!d.node_has_form_owner(h).expect("budget"));
            assert!(!d.node_disabled(h).expect("budget"));
        }
        assert_eq!(d.work_steps() - before, 1000);
    }

    #[test]
    fn the_parsers_association_and_the_first_id_decide_ownership() {
        // A misnested control outside the form's subtree is parser-owned.
        let d = doc(
            "<div><form id=f action=/m></div><button id=late></button></form><button id=out></button>",
        );
        let b = d.query(&q("button"), None, 10).expect("budget").nodes;
        let owned: Vec<bool> = b
            .iter()
            .map(|&h| d.node_has_form_owner(h).expect("budget"))
            .collect();
        assert_eq!(owned, [true, false]);
        // An earlier non-form element with the id defeats `form=`; the first
        // form with the id wins when it comes first.
        let d = doc(
            "<div id=f></div><form id=f></form><button id=a form=f></button>\
             <form id=g></form><div id=g></div><button id=b form=g></button>",
        );
        let b = d.query(&q("button"), None, 10).expect("budget").nodes;
        let owned: Vec<bool> = b
            .iter()
            .map(|&h| d.node_has_form_owner(h).expect("budget"))
            .collect();
        assert_eq!(owned, [false, true]);
    }

    #[test]
    fn a_template_decoy_never_decides_which_element_owns_the_id() {
        // The inert div inside the template comes first in the arena, but the
        // browser resolves `f` to the real form.
        let d = doc(
            "<template><div id=f></div></template><form id=f></form><button form=f id=a></button>",
        );
        let b = d.query(&q("button"), None, 10).expect("budget").nodes;
        assert!(d.node_has_form_owner(b[0]).expect("budget"));
        // An id that exists only inside a template names nothing.
        let d = doc("<template><form id=f></form></template><button form=f id=a></button>");
        let b = d.query(&q("button"), None, 10).expect("budget").nodes;
        assert!(!d.node_has_form_owner(b[0]).expect("budget"));
    }

    #[test]
    fn a_form_owner_is_an_ancestor_form_or_a_form_attribute_naming_a_form() {
        let d = doc(
            "<form id=f><button id=a></button><button id=b form=nowhere></button></form>\
             <button id=c></button><button id=d form=f></button><div id=f2></div><button id=e form=f2></button>",
        );
        let found = d.query(&q("button"), None, 10_000).expect("budget");
        let owned: Vec<String> = found
            .nodes
            .iter()
            .filter(|&&h| d.node_has_form_owner(h).expect("budget"))
            .map(|&h| d.node_attr(h, "id").unwrap_or_default())
            .collect();
        assert_eq!(owned, ["a", "d"]);
    }

    const PAGE: &str = r#"<!doctype html><html><body>
<div id="a" class="row odd" lang="en-GB"><p id="p1">one</p><p id="p2" class="x">two <b id="b1">bold</b></p><span id="s1"></span></div>
<div id="b" class="row"><p id="p3">three</p><a id="l1" href="/api/x.js">x</a><a id="l2" href="http://e.test/admin">y</a></div>
<ul id="u"><li id="i1">1</li><li id="i2">2</li><li id="i3">3</li></ul>
<input id="h" type="HIDDEN" name="csrf" value="tok">
</body></html>"#;

    #[test]
    fn the_subset_agrees_with_scraper_where_both_speak() {
        let d = doc(PAGE);
        for css in [
            "p",
            "div p",
            "div > p",
            "div > p, li",
            "#a p.x",
            ".row",
            ".row.odd",
            "p + span",
            "p ~ span",
            "li + li",
            "li ~ li",
            "li:first-child",
            "li:last-child",
            "div > *:first-child",
            "[href]",
            "[href^='/api']",
            "[href$=\".js\"]",
            "[href*=admin]",
            "[lang|=en]",
            "[class~=row]",
            "input[type=hidden i]",
            "input[name=csrf]",
            "body div p b",
            "div div",
            "div > p > b",
            "ul > li + li + li",
        ] {
            let mine = ids(&d, css);
            let theirs: Vec<String> = d
                .select(css)
                .expect("scraper")
                .items
                .iter()
                .map(|s| s.attr("id").unwrap_or("?").to_owned())
                .collect();
            assert_eq!(mine, theirs, "{css}");
        }
        assert_eq!(ids(&d, "li:only-child"), Vec::<String>::new());
    }

    #[test]
    fn a_scope_limits_candidates_but_not_the_context() {
        let d = doc(PAGE);
        let divs = d.query(&q("div.row"), None, 10).expect("q");
        let first = divs.nodes[0];
        let inside = d.query(&q("p"), Some(first), 10).expect("q");
        assert_eq!(inside.nodes.len(), 2);
        // `body p` still sees the body above the scope.
        let inside = d.query(&q("body p"), Some(first), 10).expect("q");
        assert_eq!(inside.nodes.len(), 2);
        // The scope itself is not a candidate.
        let own = d.query(&q("div"), Some(first), 10).expect("q");
        assert_eq!(own.nodes.len(), 0);
    }

    #[test]
    fn what_is_outside_the_subset_is_refused_by_name_and_position() {
        for (css, at, word) in [
            ("p:not(.x)", 1, ":not("),
            ("li:nth-child(2)", 2, ":nth-child("),
            ("a:hover", 1, ":hover"),
            ("p::before", 1, "pseudo-elements"),
            ("a\\:b", 1, "escapes"),
            ("svg|a", 3, "namespaces"),
            ("a >", 3, "expected a selector"),
            ("", 0, "expected a selector"),
            ("a,", 2, "expected a selector"),
            ("[href", 0, "never closed"),
            ("[href=]", 0, "needs a value"),
            ("a[x=\"y]", 4, "never closed"),
            ("a[x=y z]", 6, "unexpected"),
            ("a[x=!]", 4, "quotes"),
            ("#1", 1, "expected a name"),
            ("a & b", 2, "nesting"),
        ] {
            let e = Query::parse(css).expect_err(css);
            assert!(e.message.contains(word), "{css}: {e}");
            assert_eq!(e.at, at, "{css}: {e}");
        }
    }

    #[test]
    fn selector_caps_are_named() {
        assert!(Query::parse(&"a".repeat(MAX_SELECTOR_BYTES + 1)).is_err());
        let ok = vec!["a"; MAX_COMPOUNDS].join(" ");
        assert!(Query::parse(&ok).is_ok());
        let bad = vec!["a"; MAX_COMPOUNDS + 1].join(" ");
        assert!(
            Query::parse(&bad)
                .expect_err("cap")
                .message
                .contains("combinators")
        );
        let list = vec!["a"; MAX_SELECTORS + 1].join(",");
        assert!(
            Query::parse(&list)
                .expect_err("cap")
                .message
                .contains("selectors")
        );
        let parts = format!("a{}", ".c".repeat(MAX_PARTS + 1));
        assert!(
            Query::parse(&parts)
                .expect_err("cap")
                .message
                .contains("compound")
        );
    }

    #[test]
    fn text_and_html_are_read_on_demand_and_bounded() {
        let d = doc(PAGE);
        let p2 = d.query(&q("#p2"), None, 5).expect("q").nodes[0];
        assert_eq!(d.node_text(p2).expect("t").0, "two bold");
        assert_eq!(
            d.node_html(p2).expect("h").0,
            r#"<p id="p2" class="x">two <b id="b1">bold</b></p>"#
        );
        let h = d.query(&q("#h"), None, 5).expect("q").nodes[0];
        assert_eq!(
            d.node_html(h).expect("h").0,
            r#"<input id="h" type="HIDDEN" name="csrf" value="tok">"#
        );
        assert_eq!(d.node_tag(h).as_deref(), Some("input"));
        assert_eq!(d.node_attr(h, "NAME").as_deref(), Some("csrf"));
        assert_eq!(d.node_attrs(h).len(), 4);

        let big = format!("<div id=big>{}</div>", "x".repeat(MAX_HTML_BYTES * 2));
        let d = doc(&big);
        let n = d.query(&q("#big"), None, 5).expect("q").nodes[0];
        let (text, cut) = d.node_text(n).expect("t");
        assert_eq!((text.len(), cut), (MAX_TEXT_BYTES, true));
        let (html, cut) = d.node_html(n).expect("h");
        assert!(cut && html.len() <= MAX_HTML_BYTES);
    }

    #[test]
    fn markup_escapes_text_and_attributes_and_keeps_script_raw() {
        let d = doc(
            "<div id=d title='a&quot;b&amp;c'>1 &lt; 2 &amp; 3<script>if (a<b && c) {}</script><br></div>",
        );
        let n = d.query(&q("#d"), None, 5).expect("q").nodes[0];
        assert_eq!(
            d.node_html(n).expect("h").0,
            "<div id=\"d\" title=\"a&quot;b&amp;c\">1 &lt; 2 &amp; 3<script>if (a<b && c) {}</script><br></div>"
        );
    }

    /// The hostile page: nested to the depth cap, with a wide row at the
    /// bottom, and the worst selectors. Measured in steps, not time.
    fn deep_page() -> String {
        let mut page = String::new();
        for _ in 0..300 {
            page.push_str("<div class=d>");
        }
        for _ in 0..20_000 {
            page.push_str("<span class=s>x</span>");
        }
        page
    }

    #[test]
    fn a_pathological_selector_on_a_deep_page_stays_inside_the_step_bounds() {
        let d = doc(&deep_page());
        assert!(d.stats().max_depth <= 256);
        let hostile = [
            vec!["div"; 15].join(" ") + " .nope",
            vec!["div"; 13].join(" ") + " > span.s ~ .nope",
            "div div div div div div div div div div div div div div div span".to_owned(),
            "* * * * * * * * * * * * * * * *".to_owned(),
            "div ~ div ~ div ~ div ~ span + .nope".to_owned(),
        ];
        let mut before = d.work_steps();
        for css in &hostile {
            let found = d.query(&q(css), None, 10_000).expect("budget");
            let spent = d.work_steps() - before;
            before = d.work_steps();
            // Every query is bounded by its own cap whatever it matches.
            assert!(spent <= MAX_QUERY_STEPS, "{css}: {spent} steps");
            assert!(found.nodes.len() <= 10_000);
        }
        // The memo makes this linear: the full-page `*` chain finishes
        // inside the cap instead of being cut, on a page of 20,000 rows.
        let found = d
            .query(&q(&vec!["div"; 16].join(" ")), None, 10_000)
            .expect("budget");
        assert!(!found.work_cut, "{} steps", d.work_steps());
        assert!(d.work_steps() <= MAX_DOCUMENT_STEPS);
    }

    #[test]
    fn a_query_past_its_step_cap_says_it_was_cut_and_a_spent_document_refuses() {
        let d = doc(&deep_page());
        let all = q("*");
        let mut queries = 0_u32;
        while d.query(&all, None, usize::MAX).is_ok() {
            queries += 1;
            assert!(queries < 100_000, "the document never ran out of work");
        }
        assert!(d.work_steps() <= MAX_DOCUMENT_STEPS);
        assert_eq!(d.query(&all, None, 5), Err(WorkExhausted));
        let any = NodeHandle(0);
        assert_eq!(d.node_text(any), Err(WorkExhausted));
        assert_eq!(d.node_html(any), Err(WorkExhausted));
    }

    #[test]
    fn one_query_over_a_huge_flat_page_is_cut_at_its_own_cap() {
        let d = doc(&"<i></i>".repeat(200_000));
        let found = d
            .query(&q("i ~ i ~ i ~ i ~ i ~ i"), None, usize::MAX)
            .expect("budget");
        assert!(found.work_cut, "{} steps", d.work_steps());
        assert!(d.work_steps() <= MAX_QUERY_STEPS);
        assert!(found.nodes.len() < 200_000);
    }

    #[test]
    fn reads_of_one_node_over_and_over_are_charged_to_the_document() {
        let d = doc(&deep_page());
        let top = d.query(&q("div"), None, 1).expect("q").nodes[0];
        let mut reads = 0_u32;
        while d.node_html(top).is_ok() {
            reads += 1;
            assert!(reads < 100_000);
        }
        assert!(d.work_steps() <= MAX_DOCUMENT_STEPS);
        assert!(reads > 0);
    }

    #[test]
    fn matches_are_cut_at_max_and_say_so() {
        let page = "<p>x</p>".repeat(30);
        let d = doc(&page);
        let found = d.query(&q("p"), None, 10).expect("q");
        assert_eq!((found.nodes.len(), found.truncated), (10, true));
        let found = d.query(&q("p"), None, 30).expect("q");
        assert_eq!((found.nodes.len(), found.truncated), (30, false));
    }

    proptest::proptest! {
        /// Any text is accepted or refused with an offset inside it, and
        /// whatever is accepted runs within its step cap on a nested page.
        #[test]
        fn arbitrary_selectors_never_panic_and_stay_bounded(css in "\\PC{0,200}") {
            match Query::parse(&css) {
                Ok(query) => {
                    let d = doc(&format!("{}<p class=a id=b>x</p><p>y</p>", "<div>".repeat(40)));
                    let found = d.query(&query, None, 100).expect("budget");
                    proptest::prop_assert!(found.nodes.len() <= 100);
                    proptest::prop_assert!(d.work_steps() <= MAX_QUERY_STEPS);
                }
                Err(e) => proptest::prop_assert!(e.at <= css.len().max(MAX_SELECTOR_BYTES)),
            }
        }

        #[test]
        fn selector_shaped_text_never_panics(css in "[a-z.#\\[\\]=~|^$*:>+, \"'()-]{0,120}") {
            let _ = Query::parse(&css);
        }
    }
}
