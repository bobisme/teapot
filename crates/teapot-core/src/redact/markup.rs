//! The structure-aware redaction of declared XML and HTML bodies (bn-2k90).
//!
//! [`Redactor::body_bytes`] sends a body here only when the one body gate
//! ([`crate::sniff::readable_body`]) says, with no doubt, that it is XML
//! (`application/xml`, `text/xml`, a `+xml` type other than XHTML) or HTML
//! (`text/html`), and its charset is UTF-8 (or an ASCII charset over an
//! ASCII body). Each reader is a strict tokenizer of its own
//! ([`super::xml`], [`super::html`]): at the first thing it cannot prove
//! (malformed or unbalanced markup, a cut body, a DTD, an entity it cannot
//! decode, an encoding other than UTF-8, a cap) the whole body is masked, as
//! every other body that is not proven is.
//!
//! What the readers mask:
//!
//! - the whole content of a sensitive XML element (by its prefixed and its
//!   local name, through [`Redactor::is_sensitive_name`], so
//!   [`Redactor::with_names`] counts), children, CDATA, comments and PIs
//!   included, its start and end tags kept; an XML element named by a
//!   sensitive `name`, `key`, `id`, `field` or `property` attribute
//!   (`<field name="password">`) is masked the same way, with its `value`;
//! - every attribute with a sensitive name;
//! - the `value` of a form control (`input`, `button`, `option`) and the
//!   content of a `textarea` or `select` whose `name`, `id` or
//!   `autocomplete` is sensitive or doubtful, or whose `type` is `password`
//!   or `hidden` ([`control_sensitive`]);
//! - the `content` of a `meta` whose `name`, `property`, `itemprop` or
//!   `http-equiv` is sensitive (`csrf-token`, `Set-Cookie`).
//!
//! Every other text node, attribute value, comment and PI is decoded and run
//! through the generic scanner ([`Redactor::scrub`], the one headers get),
//! which judges a `name=value` or `name: value` name percent-decoded
//! ([`Redactor::is_sensitive_encoded_name`], review th-2hos8s); an
//! attribute value that holds `?` or `://` is read as a URL first
//! ([`Redactor::url`]). A changed value is written back escaped for its
//! context only ([`Out::text`], [`Out::attribute`]). An element or
//! attribute name holding a secret format masks the body whole, since a
//! name is written back as it is.
//!
//! A private key (PEM, PGP armor, SSH2 or `PuTTY` file, bn-1lrko) is read
//! across parts too (bn-207fy, review cr-1pv26f): a read before the one that writes collects the text of every
//! text node, CDATA section, raw text, comment, PI and attribute value, in
//! document order ([`Redactor::across_nodes`]), and the read that writes
//! masks what a key found there covers in each of them ([`Out::node`]). A
//! key runs from its opening line to a whole closing line of its own kind
//! (a `PuTTY` file's to the end of its `Private-MAC:` value), or to the end
//! of the body, quotes included. So a key whose lines markup splits keeps no
//! line, wherever it opens or closes, and the markup between them is kept.
//!
//! Both readers are one pass with a token cap and one body-wide [`Budget`],
//! shared by both reads and charged before the work: [`MAX_REFERENCES`]
//! character references (review th-39foz6) and URL tokens of at most
//! [`MAX_URL_TOKEN`] bytes. Their work, the scrub's and the URL grammar's
//! inner work included, is the redactor's one work meter
//! ([`super::work`], reviews th-2dm4fr and th-1qvux3), which the body's
//! [`Redactor::body_bytes`] runs both reads under. They
//! write through one bounded writer ([`Out`]), and the worst output of each
//! scrub and URL call ([`growth`]) is held against its bound before the
//! call, so no temporary is built past it (review th-3gewrw). Classifier
//! values longer than [`MAX_CLASSIFIED`] are doubtful. Their output is
//! checked to be a fixed point ([`Redactor::markup`]): read again, it
//! gives itself, or the body is masked whole. So redacting twice changes
//! nothing, and a mask that would change how the output is read is never
//! kept.

use std::cell::Cell;
use std::ops::Range;

use super::{MASK, Redactor};

/// The largest body the markup readers read; a longer one is masked whole.
pub const MAX_MARKUP: usize = 16 << 20;
/// Most open elements.
pub const MAX_DEPTH: usize = 256;
/// Most tokens (tags, text runs, comments, PIs).
pub const MAX_TOKENS: usize = 1 << 20;
/// Longest element or attribute name, in bytes.
pub const MAX_NAME: usize = 256;
/// Most attributes on one tag.
pub const MAX_ATTRIBUTES: usize = 256;
/// Most character references (every `&`) read in one body, over both
/// reads of [`Redactor::markup`] (review th-39foz6); past it the body is
/// masked whole.
pub const MAX_REFERENCES: usize = 65_536;
/// The longest token read by the URL grammar; a longer one masks the body
/// whole (review th-2dm4fr).
pub const MAX_URL_TOKEN: usize = 64 << 10;
/// The longest value a classifier reads (review th-2dm4fr).
///
/// A longer `name`, `id`, `autocomplete`, `type`, `property`, `itemprop`,
/// `http-equiv` or XML key is doubtful, so its control, `meta` or element
/// is sensitive.
pub const MAX_CLASSIFIED: usize = 256;
/// The most an [`Out`] allocates before its first write (review
/// th-chj60z): it grows from there through its bounded writes.
pub const MAX_PREALLOCATED: usize = 64 << 10;
/// The fixed allowance temporaries may hold past an [`Out`]'s bound.
///
/// It is what the scrub of a small node may build ([`Out::hold`]),
/// whatever the body's size (a node of `n` bytes is held at [`growth`],
/// about `7n`). The writer's own bytes never pass the bound.
pub const HOLD_SLACK: usize = 1 << 20;
/// Most pieces a name is split into ([`name_sensitive`]); more is doubtful.
pub const MAX_NAME_PIECES: usize = 32;
/// Most `autocomplete` tokens read; more is sensitive.
pub const MAX_AUTOCOMPLETE_TOKENS: usize = 16;

/// The reader a declared markup body goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Markup {
    /// `application/xml`, `text/xml`, `+xml` (not XHTML).
    Xml,
    /// `text/html`.
    Html,
}

impl Redactor {
    /// A declared XML or HTML body, redacted by its reader, or the mask
    /// (fail closed).
    ///
    /// The output is written through one bounded writer ([`Out`], review
    /// th-3gewrw): it never holds more than twice the input and 64 bytes,
    /// and the first write past that masks the body. It must then read back
    /// as itself (a second read bounded by its own length); otherwise the
    /// whole body is masked. Both reads share one budget of
    /// [`MAX_REFERENCES`] references (review th-39foz6).
    #[must_use]
    pub(super) fn markup(&self, bytes: &[u8], kind: Markup) -> Vec<u8> {
        // Review th-chj60z: past the cap the mask, before anything is
        // allocated for the body (and the second read's input, the first
        // read's output, is capped the same way).
        if bytes.len() > MAX_MARKUP {
            return MASK.to_vec();
        }
        let budget = Budget::default();
        let read = |b: &[u8]| {
            if b.len() > MAX_MARKUP {
                return None;
            }
            let spans = self.across_nodes(b, kind)?;
            let limit = b.len().checked_mul(2)?.checked_add(64)?;
            let mut out = Out::new(limit, b.len(), &budget);
            out.across = Across::Mask {
                spans,
                next: 0,
                at: 0,
            };
            let ok = match kind {
                Markup::Xml => super::xml::redact(self, b, &mut out),
                Markup::Html => super::html::redact(self, b, &mut out),
            };
            ok.map(|()| out.into_inner())
        };
        let result = (|| {
            let once = read(bytes)?;
            // The mask is its own fixed point; any other output must read
            // back as itself, under the same budget and a bound of its own.
            if once != MASK && read(&once).as_deref() != Some(once.as_slice()) {
                return None;
            }
            Some(once)
        })();
        #[cfg(test)]
        STEPS.with(|s| s.set(budget.references.get()));
        result.unwrap_or_else(|| MASK.to_vec())
    }
}

impl Redactor {
    /// Where a private key (PEM, PGP, SSH2 or `PuTTY`) stands across the parts of `bytes`
    /// (bn-207fy, review cr-1pv26f), in the places of the text of every part
    /// end to end ([`Out::node`]: text nodes, CDATA sections, raw text,
    /// comments, PIs and attribute values, in document order, decoded as
    /// the reader decodes them). A read of its own, that scrubs and writes
    /// nothing; `None` when the reader does not read the body whole (the
    /// read that writes would not either), or past the meter.
    ///
    /// An opening line is looked for in two views: every part, so a key
    /// may open in any of them; and the text a reader sees (text nodes,
    /// CDATA, raw text) alone, so a comment or tag inside an opening line
    /// splits nothing (a line found there starts where its first byte
    /// stands among every part). Where each key closes is judged once, in
    /// the view of every part, by the one rule of [`super::pem_spans`]:
    /// every opening line starts its own key, inside another or not, which
    /// runs to the first whole closing line of its own kind after it (the
    /// same armor name; the same SSH2 name; a `PuTTY` file's
    /// `Private-MAC:` or `Private-Hash:` line and its value), in any part,
    /// or with none to `usize::MAX`, past the last part; the union is
    /// masked. Past [`super::MAX_PEM_LABELS`] kinds of key, `None`.
    fn across_nodes(&self, bytes: &[u8], kind: Markup) -> Option<Vec<Range<usize>>> {
        let budget = Budget::default();
        let limit = bytes.len().checked_mul(2)?.checked_add(64)?;
        let mut out = Out::new(limit, 0, &budget);
        out.across = Across::Collect(Collected::default());
        match kind {
            Markup::Xml => super::xml::redact(self, bytes, &mut out)?,
            Markup::Html => super::html::redact(self, bytes, &mut out)?,
        }
        let Across::Collect(c) = out.across else {
            return None;
        };
        if !super::work::charge(2 * super::work::SCAN + c.all.len() + c.text.len()) {
            return None;
        }
        // A place in the text view, as a place in the view of every part.
        let place = |k: usize| {
            let i = c.starts.partition_point(|&(t, _)| t <= k) - 1;
            let (t, a) = c.starts[i];
            a + (k - t)
        };
        let mut heads = super::pem_openings(&c.all);
        heads.extend(
            super::pem_openings(&c.text)
                .into_iter()
                .map(|(r, end)| (place(r.start)..place(r.end - 1) + 1, end)),
        );
        super::pem_spans(&c.all, &c.all_bounds, &heads)
    }

    /// One read of a declared markup body, as the first read of
    /// [`Redactor::markup`] does it, with its output dropped: whether it
    /// was whole. With a recording on ([`super::record`], review
    /// th-3tvs3p), the reader notes what it reads.
    pub(super) fn markup_read(&self, bytes: &[u8], kind: Markup) -> bool {
        if bytes.len() > MAX_MARKUP {
            return false;
        }
        super::record::note(&[match kind {
            Markup::Xml => b"xml",
            Markup::Html => b"html",
        }]);
        let budget = Budget::default();
        let Some(limit) = bytes.len().checked_mul(2).and_then(|n| n.checked_add(64)) else {
            return false;
        };
        let mut out = Out::new(limit, bytes.len(), &budget);
        match kind {
            Markup::Xml => super::xml::redact(self, bytes, &mut out),
            Markup::Html => super::html::redact(self, bytes, &mut out),
        }
        .is_some()
    }
}

/// The work and memory budget of one body.
///
/// Reviews th-39foz6 and th-3gewrw: one budget, shared by both reads of
/// [`Redactor::markup`], of references and of held temporaries; the work is
/// the redactor's meter ([`super::work`], review th-1qvux3). Every helper
/// charges before it does the work; past any part the body is masked
/// whole.
#[derive(Debug, Default)]
pub struct Budget {
    references: Cell<usize>,
    /// Bytes held by temporaries ([`Hold`]) now, counted against the
    /// bound of the [`Out`] being written.
    held: Cell<usize>,
}

impl Budget {
    /// Charges one character reference ([`MAX_REFERENCES`]).
    pub fn reference(&self) -> Option<()> {
        let n = self.references.get() + 1;
        self.references.set(n);
        (n <= MAX_REFERENCES).then_some(())
    }

    /// Whether the meter has work left for a scrub or URL call ([`super::work`]):
    /// a reader stops at the first `None` rather than read on for a body
    /// that will be masked.
    #[allow(clippy::unused_self)]
    pub fn work(&self) -> Option<()> {
        super::work::charge(0).then_some(())
    }

    /// A token for the URL grammar: at most [`MAX_URL_TOKEN`] bytes, and
    /// work left.
    pub fn url_call(&self, len: usize) -> Option<()> {
        if len > MAX_URL_TOKEN {
            return None;
        }
        self.work()
    }
}

#[cfg(test)]
thread_local! {
    /// The references the last [`Redactor::markup`] of this thread read.
    static STEPS: Cell<usize> = const { Cell::new(0) };
}

/// The references the last [`Redactor::markup`] of this thread read, over
/// both reads.
#[cfg(test)]
#[must_use]
pub fn take_steps() -> usize {
    STEPS.with(|s| s.replace(0))
}

/// Bytes held against an [`Out`]'s bound by a temporary, released when it
/// is dropped.
#[derive(Debug)]
pub struct Hold<'b> {
    budget: &'b Budget,
    n: usize,
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        self.budget.held.set(self.budget.held.get() - self.n);
    }
}

/// A value the scrub or the URL grammar built, held against the bound
/// while it lives.
#[derive(Debug)]
pub struct Temp<'b> {
    bytes: Vec<u8>,
    hold: Hold<'b>,
}

impl std::ops::Deref for Temp<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<'b> Temp<'b> {
    /// `bytes`, now held whole (its capacity), or `None` past the bound.
    fn held(bytes: Vec<u8>, out: &Out<'b>) -> Option<Self> {
        let hold = out.hold(bytes.capacity())?;
        Some(Self { bytes, hold })
    }

    /// An empty buffer with room for `n` bytes, held.
    fn with_capacity(n: usize, out: &Out<'b>) -> Option<Self> {
        let hold = out.hold(n)?;
        Some(Self {
            bytes: Vec::with_capacity(n),
            hold,
        })
    }

    /// Appends `bytes`, holding any growth first (doubling, at most what is
    /// needed past the bound).
    fn push(&mut self, bytes: &[u8], out: &Out<'b>) -> Option<()> {
        let need = self.bytes.len().checked_add(bytes.len())?;
        if need > self.bytes.capacity() {
            let want = self.bytes.capacity().saturating_mul(2).max(need);
            let more = match out.hold(want - self.bytes.capacity()) {
                Some(more) => more,
                None => out.hold(need - self.bytes.capacity())?,
            };
            self.bytes
                .reserve_exact(self.bytes.capacity() + more.n - self.bytes.len());
            self.hold.n += more.n;
            std::mem::forget(more);
            out.peak();
        }
        self.bytes.extend_from_slice(bytes);
        Some(())
    }
}

/// The one writer of a markup reader (review th-3gewrw).
///
/// Every byte of the output goes through it, and a write that would take it
/// past its limit fails (the body is masked) before anything is allocated
/// for it. Its capacity never passes the limit.
pub struct Out<'b> {
    buf: Vec<u8>,
    limit: usize,
    budget: &'b Budget,
    /// The text read across nodes ([`Out::node`], bn-207fy).
    across: Across,
}

/// What a read does with the text of its parts (bn-207fy).
#[derive(Debug)]
enum Across {
    /// It collects it, end to end, and writes nothing
    /// ([`Redactor::across_nodes`]).
    Collect(Collected),
    /// It masks in each part what these ranges of the text of every part
    /// cover: `next` is the first range that may still reach the next
    /// part, `at` where the next part starts.
    Mask {
        spans: Vec<Range<usize>>,
        next: usize,
        at: usize,
    },
}

/// The text of the parts of a body, collected ([`Redactor::across_nodes`]).
#[derive(Debug, Default)]
struct Collected {
    /// Every part, end to end.
    all: Vec<u8>,
    /// The text parts alone ([`Part::Text`]), end to end.
    text: Vec<u8>,
    /// Where each text part starts in `text` and in `all`, in order (empty
    /// parts left out).
    starts: Vec<(usize, usize)>,
    /// Where each part starts and ends in `all`, in order.
    all_bounds: Vec<usize>,
}

/// What kind of part [`Out::node`] is given (bn-207fy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// Text a reader sees: a text node, a CDATA section, raw text.
    Text,
    /// A comment, a PI or an attribute value.
    Other,
}

#[cfg(test)]
thread_local! {
    /// The most bytes any [`Out`] of this thread and the temporaries held
    /// against it ([`Hold`]) have had at once.
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

/// The most bytes an [`Out`] of this thread and its held temporaries (the
/// scrub's and the URL grammar's outputs, the URL pass's buffer) have had at
/// once since the last call, which resets it.
#[cfg(test)]
#[must_use]
pub fn take_peak() -> usize {
    PEAK.with(|p| p.replace(0))
}

impl<'b> Out<'b> {
    /// A writer of at most `limit` bytes, sized for `hint`, whose
    /// temporaries are held in `budget`.
    ///
    /// Review th-chj60z: at most [`MAX_PREALLOCATED`] bytes are allocated
    /// up front; the rest grows through [`Out::put`], within the bound.
    #[must_use]
    pub fn new(limit: usize, hint: usize, budget: &'b Budget) -> Self {
        let out = Self {
            buf: Vec::with_capacity(hint.min(limit).min(MAX_PREALLOCATED)),
            limit,
            budget,
            across: Across::Mask {
                spans: Vec::new(),
                next: 0,
                at: 0,
            },
        };
        out.peak();
        out
    }

    /// The read collects the text of its nodes and writes nothing
    /// ([`Redactor::across_nodes`]): no scrub, URL or name check runs.
    const fn collecting(&self) -> bool {
        matches!(self.across, Across::Collect(_))
    }

    /// A part of the body that holds text, as the reader reads it
    /// (bn-207fy, review cr-1pv26f): a text node, CDATA section or raw text
    /// ([`Part::Text`]), or a comment, PI or attribute value
    /// ([`Part::Other`]). Every reader gives every one here, in document
    /// order, before it decides anything else about it, in each read, so
    /// the read that collects and the read that writes see the same parts.
    ///
    /// Collecting, the text is added to the text of the parts. Else it is
    /// `text` with what a key covers in it masked: each piece covered that
    /// is not all white space is the mask, the white space around it kept.
    /// `Some(None)` when nothing is covered; `None` past the bound.
    pub fn node(&mut self, text: &[u8], part: Part) -> Option<Option<Temp<'b>>> {
        let (spans, next, at) = match &mut self.across {
            Across::Collect(c) => {
                if part == Part::Text && !text.is_empty() {
                    c.starts.push((c.text.len(), c.all.len()));
                    c.text.extend_from_slice(text);
                }
                c.all_bounds.push(c.all.len());
                c.all.extend_from_slice(text);
                c.all_bounds.push(c.all.len());
                return Some(None);
            }
            Across::Mask { spans, next, at } => (spans, next, at),
        };
        let start = *at;
        let end = start + text.len();
        *at = end;
        while spans.get(*next).is_some_and(|s| s.end < start) {
            *next += 1;
        }
        let covered: Vec<Range<usize>> = spans[*next..]
            .iter()
            .take_while(|s| s.start < end)
            .map(|s| s.start.max(start) - start..s.end.min(end) - start)
            .collect();
        self.masked(text, covered)
    }

    /// `text` with each of `covered` that is not all white space masked,
    /// the white space around it kept; `Some(None)` when none is.
    #[allow(clippy::option_option)] // Past the bound, unchanged, or changed.
    fn masked(
        &self,
        text: &[u8],
        covered: impl IntoIterator<Item = Range<usize>>,
    ) -> Option<Option<Temp<'b>>> {
        let covered: Vec<Range<usize>> = covered
            .into_iter()
            .filter(|r| !text[r.clone()].iter().all(u8::is_ascii_whitespace))
            .collect();
        if covered.is_empty() {
            return Some(None);
        }
        let mut new = Temp::with_capacity(text.len() + covered.len() * MASK.len(), self)?;
        let mut last = 0;
        for r in covered {
            let piece = &text[r.clone()];
            let lead = piece.len() - piece.trim_ascii_start().len();
            let trail = piece.len() - piece.trim_ascii_end().len();
            new.push(&text[last..r.start + lead], self)?;
            new.push(MASK, self)?;
            last = r.end - trail;
        }
        new.push(&text[last..], self)?;
        Some(Some(new))
    }

    /// The body's budget.
    #[must_use]
    pub const fn budget(&self) -> &'b Budget {
        self.budget
    }

    /// Records the bytes live now for the tests' peak.
    #[allow(clippy::unused_self)]
    #[cfg_attr(not(test), allow(clippy::missing_const_for_fn))]
    fn peak(&self) {
        #[cfg(test)]
        PEAK.with(|p| {
            p.set(p.get().max(self.buf.capacity() + self.budget.held.get()));
        });
    }

    /// Holds `n` bytes for a temporary, or `None` (the body is masked)
    /// when the writer's capacity, what is held and `n` pass the bound and
    /// [`HOLD_SLACK`]: asked before the temporary is built.
    #[must_use]
    pub fn hold(&self, n: usize) -> Option<Hold<'b>> {
        let total = self
            .buf
            .capacity()
            .checked_add(self.budget.held.get())?
            .checked_add(n)?;
        if total > self.limit + HOLD_SLACK {
            return None;
        }
        self.budget.held.set(self.budget.held.get() + n);
        self.peak();
        Some(Hold {
            budget: self.budget,
            n,
        })
    }

    /// What was written.
    #[must_use]
    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    /// Whether `n` more bytes fit: the output within the bound, and with
    /// what is held within the bound and [`HOLD_SLACK`].
    #[must_use]
    pub fn room(&self, n: usize) -> Option<()> {
        let len = self.buf.len().checked_add(n)?;
        (len <= self.limit && len.checked_add(self.budget.held.get())? <= self.limit + HOLD_SLACK)
            .then_some(())
    }

    /// Writes `bytes`, or fails past the limit.
    pub fn put(&mut self, bytes: &[u8]) -> Option<()> {
        if self.collecting() {
            return Some(());
        }
        self.room(bytes.len())?;
        let need = self.buf.len() + bytes.len();
        if need > self.buf.capacity() {
            let want = self
                .buf
                .capacity()
                .saturating_mul(2)
                .max(need)
                .min(self.limit)
                .min(self.limit + HOLD_SLACK - self.budget.held.get());
            self.buf.reserve_exact(want - self.buf.len());
            self.peak();
        }
        self.buf.extend_from_slice(bytes);
        Some(())
    }

    /// Writes `bytes`, each byte `escape` names as its reference.
    fn escaped(
        &mut self,
        bytes: &[u8],
        escape: impl Fn(&[u8], usize) -> Option<&'static [u8]>,
    ) -> Option<()> {
        let mut last = 0;
        for i in 0..bytes.len() {
            if let Some(reference) = escape(bytes, i) {
                self.put(&bytes[last..i])?;
                self.put(reference)?;
                last = i + 1;
            }
        }
        self.put(&bytes[last..])
    }

    /// Text content: `&` and `<` as references, and `>` after `]]` (so no
    /// `]]>` is written). Quotes are not escaped.
    pub fn text(&mut self, bytes: &[u8]) -> Option<()> {
        self.escaped(bytes, |b, i| match b[i] {
            b'&' => Some(b"&amp;"),
            b'<' => Some(b"&lt;"),
            b'>' if i >= 2 && &b[i - 2..i] == b"]]" => Some(b"&gt;"),
            _ => None,
        })
    }

    /// An attribute value delimited by `quote`: `&`, `<` and that quote as
    /// references.
    pub fn attribute(&mut self, bytes: &[u8], quote: u8) -> Option<()> {
        self.escaped(bytes, |b, i| match b[i] {
            b'&' => Some(b"&amp;"),
            b'<' => Some(b"&lt;"),
            b'"' if quote == b'"' => Some(b"&quot;"),
            b'\'' if quote == b'\'' => Some(b"&#39;"),
            _ => None,
        })
    }
}

/// The most bytes [`Redactor::scrub`] or [`Redactor::url`] can give for
/// `len` bytes (review th-3gewrw): every mask ([`MASK`], or quoted, 12
/// bytes) is written for a value after a name and a separator, so for at
/// least two bytes of input, and replaces what it masks. An added pattern
/// can match one byte (never none, [`Redactor::with_pattern`]), and all
/// patterns are one pass over the text (review th-1scs3c): then at most one
/// mask per byte and one more.
const fn growth(r: &Redactor, len: usize) -> usize {
    const QUOTED: usize = MASK.len() + 2;
    let masks = if r.patterns.is_empty() {
        len / 2 + 1
    } else {
        len + 1
    };
    len.saturating_add(masks.saturating_mul(QUOTED))
        .saturating_add(64)
}

/// Where a value read for URLs stands ([`read_urls`], review th-13b31a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// A text node, comment, CDATA section, PI or raw text.
    Text,
    /// An attribute value.
    Attribute,
}

impl Context {
    /// Whether `b` ends a URL token here: never a byte the URL grammar
    /// reads as part of a URL (`'`, `(`, `)` and the other RFC 3986
    /// sub-delims). In text, ASCII space, `<`, `>`, `"`, tab, CR and LF. In
    /// an attribute, ASCII space only (tab, CR and LF are removed first): a
    /// quote or angle bracket there was written as a reference and is part
    /// of the value a browser reads, so a token cut at it would hide a
    /// nested pair (`next=&#39;token%3D...&#39;`).
    const fn ends_token(self, b: u8) -> bool {
        match self {
            Self::Text => matches!(b, b' ' | b'<' | b'>' | b'"' | b'\t' | b'\r' | b'\n'),
            Self::Attribute => b == b' ',
        }
    }

    /// Whether `token` is read by the URL grammar here: it holds `?` or
    /// `://`, or in an attribute `=` too (a value a browser may take for a
    /// URL, review th-13b31a).
    fn candidate(self, token: &[u8]) -> bool {
        memchr::memchr(b'?', token).is_some()
            || memchr::memmem::find(token, b"://").is_some()
            || (matches!(self, Self::Attribute) && memchr::memchr(b'=', token).is_some())
    }
}

/// `text` with every URL token read by the URL grammar ([`Redactor::url`],
/// reviews th-2hos8s and th-13b31a): a URL in a text node, a comment, a
/// script, or a list of them in one attribute (`srcset`), each read apart
/// ([`Context::ends_token`], [`Context::candidate`]). Each token's length is
/// checked ([`Budget::url_call`]) and its worst output held against the
/// bound before it is read, and so is every growth of the buffer (review
/// th-3gewrw); the work is the meter's ([`super::work`]). `None` when no
/// token changed.
#[allow(clippy::option_option)] // Masked whole, unchanged, or changed.
fn read_urls<'b>(
    r: &Redactor,
    text: &[u8],
    context: Context,
    out: &Out<'b>,
) -> Option<Option<Temp<'b>>> {
    let budget = out.budget();
    let mut read = Temp::with_capacity(text.len(), out)?;
    let mut changed = false;
    let mut i = 0;
    while i < text.len() {
        let end = if context.ends_token(text[i]) {
            i + 1
        } else {
            text[i..]
                .iter()
                .position(|&b| context.ends_token(b))
                .map_or(text.len(), |p| i + p)
        };
        let token = &text[i..end];
        if !context.ends_token(text[i]) && context.candidate(token) {
            budget.url_call(token.len())?;
            let bound = growth(r, token.len());
            let held = out.hold(bound)?;
            let url = r.url(token);
            drop(held);
            if url.len() > bound {
                return None;
            }
            let url = Temp::held(url, out)?;
            changed |= *url != *token;
            read.push(&url, out)?;
        } else {
            read.push(token, out)?;
        }
        i = end;
    }
    Some(changed.then_some(read))
}

/// An attribute value as written back (reviews th-2hos8s, th-13b31a).
///
/// Masked when `mask`; else read as [`scrubbed`] does in
/// [`Context::Attribute`]; `None` when it is unchanged. `withheld` is what
/// [`Out::node`] gave for the value (bn-207fy): with a key masked in it,
/// that is read, and always written.
#[must_use]
pub fn attribute_value<'b>(
    r: &Redactor,
    decoded: &[u8],
    mask: bool,
    withheld: Option<Temp<'b>>,
    out: &Out<'b>,
) -> Option<Option<Temp<'b>>> {
    if out.collecting() {
        return Some(None);
    }
    if mask {
        if decoded.is_empty() {
            return Some(None);
        }
        return Temp::held(MASK.to_vec(), out).map(Some);
    }
    let Some(withheld) = withheld else {
        return scrubbed(r, decoded, Context::Attribute, out);
    };
    Some(Some(
        scrubbed(r, &withheld, Context::Attribute, out)?.unwrap_or(withheld),
    ))
}

/// A text node, comment, CDATA section, PI, script or attribute value, read.
///
/// It is scrubbed (names judged percent-decoded), then its URL tokens are
/// read by the URL grammar ([`read_urls`]). In an attribute, tab, CR and LF
/// are removed first, as a browser removes them from a URL (review
/// th-13b31a): the value is written back without them only when a URL in
/// it changed. `None` when nothing changed. The scrub's worst output
/// ([`growth`]) is held against the bound before the scrub runs (review
/// th-3gewrw): past it, or past the meter, the body is masked whole and
/// nothing is built.
#[must_use]
pub fn scrubbed<'b>(
    r: &Redactor,
    text: &[u8],
    context: Context,
    out: &Out<'b>,
) -> Option<Option<Temp<'b>>> {
    if out.collecting() {
        return Some(None);
    }
    out.budget().work()?;
    let bound = growth(r, text.len());
    let held = out.hold(bound)?;
    let scrubbed = r.scrub(text);
    drop(held);
    if scrubbed.len() > bound {
        return None;
    }
    let scrubbed = Temp::held(scrubbed, out)?;
    let stripped = match context {
        Context::Attribute if scrubbed.iter().any(|b| matches!(b, b'\t' | b'\r' | b'\n')) => {
            let mut s = Temp::with_capacity(scrubbed.len(), out)?;
            for piece in scrubbed.split(|b| matches!(b, b'\t' | b'\r' | b'\n')) {
                s.push(piece, out)?;
            }
            Some(s)
        }
        _ => None,
    };
    let urls = read_urls(r, stripped.as_deref().unwrap_or(&scrubbed), context, out)?;
    let read = urls.unwrap_or(scrubbed);
    drop(stripped);
    Some((*read != *text).then_some(read))
}

/// A text node, comment, CDATA section, PI or raw text, read (bn-207fy).
///
/// [`scrubbed`] over what [`Out::node`] gave for it. `withheld` is that
/// text with a multi-line secret masked, when one covers part of it: then
/// it is always written, scrubbed or not.
#[must_use]
pub fn scrubbed_node<'b>(
    r: &Redactor,
    text: &[u8],
    withheld: Option<Temp<'b>>,
    out: &Out<'b>,
) -> Option<Option<Temp<'b>>> {
    let Some(withheld) = withheld else {
        return scrubbed(r, text, Context::Text, out);
    };
    Some(Some(
        scrubbed(r, &withheld, Context::Text, out)?.unwrap_or(withheld),
    ))
}

/// Whether `name`, written back as it is, holds no secret format: the
/// scrub leaves it as it is. Charged to the budget ([`Budget::scrub`]).
#[must_use]
pub fn name_clean(r: &Redactor, name: &[u8], out: &Out<'_>) -> Option<()> {
    if out.collecting() {
        return Some(());
    }
    out.budget().work()?;
    (r.scrub(name) == name).then_some(())
}

/// Whether an element or attribute name is sensitive: the name itself, and
/// each piece of it split at `:` (a prefix, the local name), `[`, `]` and
/// `.` (`user[pin]`, `form.otp`), through the one name rule.
///
/// A name longer than [`MAX_CLASSIFIED`], or of more than
/// [`MAX_NAME_PIECES`] pieces, is doubtful: sensitive (review th-2dm4fr).
#[must_use]
pub fn name_sensitive(r: &Redactor, name: &str) -> bool {
    if name.len() > MAX_CLASSIFIED || r.is_sensitive_name(name.as_bytes()) {
        return true;
    }
    let mut pieces = 0;
    for piece in name.split([':', '[', ']', '.']) {
        if piece.is_empty() || piece == name {
            continue;
        }
        pieces += 1;
        if pieces > MAX_NAME_PIECES || r.is_sensitive_name(piece.as_bytes()) {
            return true;
        }
    }
    false
}

/// An HTML attribute name: [`name_sensitive`], or its `data-` suffix
/// (`data-csrf`).
#[must_use]
pub fn attribute_sensitive(r: &Redactor, name: &str) -> bool {
    name_sensitive(r, name)
        || name
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("data-"))
            .then(|| &name[5..])
            .is_some_and(|rest| !rest.is_empty() && name_sensitive(r, rest))
}

/// A classifier value the rules cannot judge: longer than
/// [`MAX_CLASSIFIED`] (review th-2dm4fr), or anything but printable ASCII.
fn doubtful(value: &str) -> bool {
    value.len() > MAX_CLASSIFIED || !value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

/// `autocomplete` tokens that name no secret. Any other token (`cc-number`,
/// `one-time-code`, `current-password`, `new-password`, an unknown one) is
/// sensitive.
const SAFE_AUTOCOMPLETE: &[&str] = &[
    "on",
    "off",
    "shipping",
    "billing",
    "home",
    "work",
    "mobile",
    "fax",
    "pager",
    "name",
    "honorific-prefix",
    "given-name",
    "additional-name",
    "family-name",
    "honorific-suffix",
    "nickname",
    "username",
    "organization-title",
    "organization",
    "street-address",
    "address-line1",
    "address-line2",
    "address-line3",
    "address-level1",
    "address-level2",
    "address-level3",
    "address-level4",
    "country",
    "country-name",
    "postal-code",
    "language",
    "bday",
    "bday-day",
    "bday-month",
    "bday-year",
    "sex",
    "url",
    "photo",
    "tel",
    "tel-country-code",
    "tel-national",
    "tel-area-code",
    "tel-local",
    "tel-extension",
    "email",
    "impp",
    "webauthn",
];

/// `type` values of an `input` or `button` that hold no secret by
/// themselves. `password` and `hidden` are sensitive, and so is any value
/// not listed.
const SAFE_TYPES: &[&str] = &[
    "",
    "text",
    "search",
    "email",
    "url",
    "tel",
    "number",
    "range",
    "date",
    "month",
    "week",
    "time",
    "datetime-local",
    "color",
    "checkbox",
    "radio",
    "file",
    "submit",
    "image",
    "reset",
    "button",
];

/// Whether an `autocomplete` value names a secret: longer than
/// [`MAX_CLASSIFIED`], more than [`MAX_AUTOCOMPLETE_TOKENS`] tokens, or a
/// token not known to be harmless (compared without allocating).
fn autocomplete_sensitive(r: &Redactor, value: &str) -> bool {
    if value.len() > MAX_CLASSIFIED {
        return true;
    }
    for (i, token) in value.split_ascii_whitespace().enumerate() {
        if i >= MAX_AUTOCOMPLETE_TOKENS {
            return true;
        }
        // A section name is free text: judged as a name.
        let section = token
            .as_bytes()
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"section-"));
        let sensitive = if section {
            let name = &token[8..];
            doubtful(name) || name_sensitive(r, name)
        } else {
            !SAFE_AUTOCOMPLETE
                .iter()
                .any(|s| token.eq_ignore_ascii_case(s))
                || name_sensitive(r, token)
        };
        if sensitive {
            return true;
        }
    }
    false
}

/// Whether a form control's value is a secret (bn-2k90).
///
/// It is when its `name` or `id` is sensitive or doubtful, its
/// `autocomplete` holds a token that is not known to be harmless, or its
/// `type` is `password`, `hidden` or one not known. `attributes` are (lower-case name, decoded value) pairs, in any
/// order. A value longer than [`MAX_CLASSIFIED`] is doubtful.
pub fn control_sensitive<'a, I>(r: &Redactor, attributes: I) -> bool
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    attributes.into_iter().any(|(name, value)| match name {
        "name" | "id" => doubtful(value) || name_sensitive(r, value),
        "autocomplete" => autocomplete_sensitive(r, value),
        "type" => {
            let t = value.trim_matches(|c: char| c.is_ascii_whitespace());
            value.len() > MAX_CLASSIFIED || !SAFE_TYPES.iter().any(|s| t.eq_ignore_ascii_case(s))
        }
        _ => false,
    })
}

/// Whether a `meta` element's `content` is a secret: its `name`,
/// `property`, `itemprop` or `http-equiv` is sensitive (`csrf-token`,
/// `Set-Cookie`) or doubtful (longer than [`MAX_CLASSIFIED`] included).
pub fn meta_sensitive<'a, I>(r: &Redactor, attributes: I) -> bool
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    attributes.into_iter().any(|(name, value)| {
        matches!(name, "name" | "property" | "itemprop" | "http-equiv")
            && (doubtful(value) || name_sensitive(r, value))
    })
}

/// Whether `haystack` holds `needle`, ASCII case ignored.
#[must_use]
pub fn contains_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

/// The charset a markup reader accepts: none, UTF-8, or an ASCII charset
/// over a body that is all ASCII.
#[must_use]
pub fn charset_readable(charset: Option<&str>, body: &[u8]) -> bool {
    match charset.map(|c| c.trim().to_ascii_lowercase()) {
        None => true,
        Some(c) if c == "utf-8" || c == "utf8" => true,
        Some(c) if matches!(c.as_str(), "us-ascii" | "ascii" | "iso-8859-1") => body.is_ascii(),
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests;
