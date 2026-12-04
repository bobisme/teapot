//! The lexical soundness of the windows a body is judged in.
//!
//! The parsed head and each window of the tail (`judge_tail`) are read by a
//! parser that starts in the tokenizer's Data state. A chain of such reads is
//! sound only if every start is a place where the true tokenization was in
//! the Data state (between tokens, outside any comment, raw text, tag or
//! foreign content). This module answers the two questions that induction
//! needs, with html5ever's own tokenizer and the raw-text switches the tree
//! builder makes (scripting off, as the parser runs): no second hand-written
//! lexer to diverge from it.
//!
//! - [`unsettled_at_end`]: does a read from a Data-state start end in the
//!   Data state with no `form`, `a` or `button` open? If so the byte after it
//!   is a Data-state start (the first window's), else the page's link
//!   evidence is incomplete.
//! - [`next_edge`]: where may the next window start, a place proved to be in
//!   the Data state, and is an element that began before it still open at
//!   this window's end?

use std::cell::{Cell, RefCell};

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

/// A start tag the scan feeds last: if the tokenizer emits it as a start tag,
/// every lexical context of the read closed.
const SENTINEL: &str = "teapot-edge-sentinel";
/// Bytes fed at a time.
const CHUNK: usize = 4096;
/// Labels open at once that are followed; more fail the read closed.
const MAX_LABELS: usize = 256;
/// Probes of one window before it gives up: a window with more places to
/// look than this is a hostile one.
const MAX_PROBES: usize = 4096;

/// What the tokenizer's tokens say, element by element.
struct Sink<'a> {
    /// Index of the feed being made.
    chunk: &'a Cell<usize>,
    /// Feeds from this index on begin at the edge, in the Data state: a tag
    /// emitted in one began at or after it. `usize::MAX`: no edge yet.
    edge: Cell<usize>,
    /// Count of character tokens: a plain byte fed in the Data state is
    /// emitted at once, in a comment, tag or quoted value it is not.
    texts: Cell<usize>,
    /// In raw text, RCDATA or plaintext (set when a start tag switches the
    /// tokenizer, cleared by the end tag the tokenizer emits to leave it).
    raw: Cell<bool>,
    plaintext: Cell<bool>,
    /// Each open element of interest: did it maybe start before the edge?
    form: Cell<Option<bool>>,
    anchor: Cell<Option<bool>>,
    button: Cell<Option<bool>>,
    /// A `label` is one too: its text names the control it labels, which a
    /// later window would no longer see it with. Labels nest (the parser
    /// keeps them as ordinary elements), so each open one is on a stack,
    /// with whether it maybe began before the edge.
    labels: RefCell<Vec<bool>>,
    sentinel: Cell<bool>,
    /// Depth of `svg`/`math` the tokenizer is in (foreign content: CDATA is
    /// text there and the raw-text switches of HTML do not apply).
    foreign: Cell<usize>,
    /// Foreign content met while a relevant element was open, or one opened
    /// inside it, that may lie before the edge: the tree builder's rules
    /// there (integration points, breakouts) are not followed here, so the
    /// read fails closed.
    tainted: Cell<bool>,
}

impl Sink<'_> {
    const fn maybe_before(&self) -> bool {
        self.chunk.get() < self.edge.get()
    }

    /// Whether an element that may have begun before the edge is open.
    fn open_before(&self) -> bool {
        [self.form.get(), self.anchor.get(), self.button.get()]
            .into_iter()
            .flatten()
            .any(|maybe_before| maybe_before)
            || self.labels.borrow().iter().any(|&before| before)
    }
}

impl TokenSink for Sink<'_> {
    type Handle = ();

    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        let tag = match token {
            Token::CharacterTokens(_) | Token::NullCharacterToken => {
                self.texts.set(self.texts.get() + 1);
                return TokenSinkResult::Continue;
            }
            Token::TagToken(tag) => tag,
            _ => return TokenSinkResult::Continue,
        };
        let name: &str = &tag.name;
        if tag.kind == TagKind::EndTag {
            if !self.plaintext.get() {
                self.raw.set(false);
            }
            if matches!(name, "svg" | "math") {
                self.foreign.set(self.foreign.get().saturating_sub(1));
            }
            match name {
                "form" => self.form.set(None),
                "a" => self.anchor.set(None),
                "button" => self.button.set(None),
                "label" => {
                    self.labels.borrow_mut().pop();
                }
                _ => {}
            }
            return TokenSinkResult::Continue;
        }
        let maybe_before = self.maybe_before();
        let foreign = self.foreign.get() > 0;
        let relevant = matches!(name, "form" | "a" | "button" | "label");
        if relevant && foreign && maybe_before {
            self.tainted.set(true);
        }
        if matches!(name, "svg" | "math") {
            if self.open_before() && maybe_before {
                self.tainted.set(true);
            }
            if !tag.self_closing {
                self.foreign.set(self.foreign.get() + 1);
            }
            return TokenSinkResult::Continue;
        }
        if foreign && !relevant && name != SENTINEL {
            // No raw-text switches inside foreign content.
            return TokenSinkResult::Continue;
        }
        let switch = match name {
            SENTINEL => {
                self.sentinel.set(true);
                None
            }
            "form" => {
                if self.form.get().is_none() {
                    self.form.set(Some(maybe_before));
                }
                None
            }
            // The parser closes an open `a` or `button` when another starts,
            // so only the later one can be open at the end.
            "a" => {
                self.anchor.set(Some(maybe_before));
                None
            }
            "button" => {
                self.button.set(Some(maybe_before));
                None
            }
            "label" => {
                let mut labels = self.labels.borrow_mut();
                if labels.len() >= MAX_LABELS {
                    // More nested labels than are followed: unknowable.
                    self.tainted.set(true);
                } else {
                    labels.push(maybe_before);
                }
                None
            }
            "plaintext" => {
                self.plaintext.set(true);
                Some(TokenSinkResult::Plaintext)
            }
            "script" => Some(TokenSinkResult::RawData(RawKind::ScriptData)),
            "style" | "xmp" | "iframe" | "noembed" | "noframes" => {
                Some(TokenSinkResult::RawData(RawKind::Rawtext))
            }
            "title" | "textarea" => Some(TokenSinkResult::RawData(RawKind::Rcdata)),
            _ => None,
        };
        switch.map_or(TokenSinkResult::Continue, |result| {
            self.raw.set(true);
            result
        })
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.foreign.get() > 0
    }
}

fn tokenizer(chunk: &Cell<usize>) -> Tokenizer<Sink<'_>> {
    Tokenizer::new(
        Sink {
            chunk,
            edge: Cell::new(usize::MAX),
            texts: Cell::new(0),
            raw: Cell::new(false),
            plaintext: Cell::new(false),
            form: Cell::new(None),
            anchor: Cell::new(None),
            button: Cell::new(None),
            labels: RefCell::new(Vec::new()),
            sentinel: Cell::new(false),
            foreign: Cell::new(0),
            tainted: Cell::new(false),
        },
        TokenizerOpts::default(),
    )
}

/// Feeds `bytes` in chunks, lossy as the parser reads them.
fn feed(tokenizer: &Tokenizer<Sink<'_>>, chunk: &Cell<usize>, bytes: &[u8]) {
    let queue = BufferQueue::default();
    for part in bytes.chunks(CHUNK) {
        chunk.set(chunk.get() + 1);
        queue.push_back(StrTendril::from_slice(&String::from_utf8_lossy(part)));
        let _ = tokenizer.feed(&queue);
    }
}

/// Feeds the sentinel and says whether the read left something unsettled:
/// an element that may have begun before the edge still open, foreign
/// content, or a context the sentinel did not get out of.
fn unsettled(tokenizer: &Tokenizer<Sink<'_>>, chunk: &Cell<usize>, with_foreign: bool) -> bool {
    feed(tokenizer, chunk, format!("<{SENTINEL}>").as_bytes());
    let sink = &tokenizer.sink;
    sink.open_before()
        || sink.tainted.get()
        || (with_foreign && (!sink.sentinel.get() || sink.foreign.get() > 0))
}

/// Whether a read of `head` from a Data-state start leaves the tokenizer
/// anywhere but the Data state outside foreign content, or leaves a `form`,
/// `a` or `button` open: the end is then inside a comment, raw text, tag,
/// quoted value, bogus comment or plaintext, or an element is cut in two, and
/// the link evidence past it is incomplete. When this is false the byte after
/// `head` is itself a Data-state start.
pub(super) fn unsettled_at_end(head: &[u8]) -> bool {
    let chunk = Cell::new(0);
    let tokenizer = tokenizer(&chunk);
    feed(&tokenizer, &chunk, head);
    // A trailing `<` with the sentinel after it reads as text, though the
    // tokenizer was between `<` and the byte after it.
    head.last() == Some(&b'<') || unsettled(&tokenizer, &chunk, true)
}

/// A byte the tokenizer emits as text at once in the Data state.
const fn plain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b' ' | b'\n' | b'\t')
}

/// Where the next window may start, and whether this one leaves an element
/// open that began before that start.
pub(super) struct Edge {
    /// Offset in the window, at least `from`, of a place proved to be in the
    /// Data state, outside foreign content, by a read from the window's own
    /// (Data-state) start: a plain text byte before it was emitted as text.
    pub next: usize,
    /// A `form`, `a` or `button` that may have begun before `next` is open at
    /// the window's end, or foreign content makes that unknowable.
    pub open: bool,
}

/// Reads `window` from its start, which the caller has proved to be in the
/// Data state, and chooses the first place at or after `from` that is too.
/// `None`: no such place in the window (a long comment, raw text or tag
/// covers it), so the next window's start cannot be vouched for.
///
/// What the window leaves unterminated after `next` needs no answer here:
/// `next` is in the Data state, so any such context began after it, and the
/// next window reads it from its start.
pub(super) fn next_edge(window: &[u8], from: usize) -> Option<Edge> {
    let chunk = Cell::new(0);
    let tokenizer = tokenizer(&chunk);
    let mut fed = 0;
    let mut at = from.max(1);
    let mut probes = 0;
    let next = loop {
        // A plain text byte is emitted at once in the Data state (outside
        // raw text, which the sink tracks) and in no other.
        let p = (at..window.len()).find(|&p| plain(window[p - 1]))?;
        probes += 1;
        if probes > MAX_PROBES {
            return None;
        }
        feed(&tokenizer, &chunk, &window[fed..p - 1]);
        let before = tokenizer.sink.texts.get();
        feed(&tokenizer, &chunk, &window[p - 1..p]);
        fed = p;
        let sink = &tokenizer.sink;
        if sink.texts.get() > before && !sink.raw.get() && sink.foreign.get() == 0 {
            break p;
        }
        // Not the Data state: only a `>` takes the tokenizer back to it (a
        // tag, comment, declaration, CDATA or raw-text end), so the next
        // place to look is the first plain byte after the next one.
        let gt = window[p..].iter().position(|b| *b == b'>')?;
        at = p + gt + 2;
    };
    tokenizer.sink.edge.set(chunk.get() + 1);
    feed(&tokenizer, &chunk, &window[next..]);
    Some(Edge {
        next,
        open: unsettled(&tokenizer, &chunk, false),
    })
}

#[cfg(test)]
mod tests {
    use super::{next_edge, unsettled_at_end};

    #[test]
    fn an_element_open_at_the_end_is_found() {
        assert!(unsettled_at_end(b"<p><form action=/x><input>"));
        assert!(unsettled_at_end(b"<a href=/x>text"));
        assert!(unsettled_at_end(b"<div><button>Delete"));
        // A label names its control: open, it is read only in part.
        assert!(unsettled_at_end(b"<p>x</p><label for=x>Delete account"));
        assert!(!unsettled_at_end(b"<label for=x>Delete</label><p>y</p>"));
        // One that began before the next start and is open at the end.
        let w = window(b"<label for=x>", 100, b" more text");
        assert!(next_edge(&w, 50).expect("an edge").open);
    }

    #[test]
    fn the_tokenizers_own_contexts_are_the_ones_read() {
        // `</scriptX>` does not end a script, so the `</a>` stays text.
        assert!(unsettled_at_end(
            b"<a href=/safe>Home<script>x</scriptX></a>"
        ));
        // `--!>` ends a comment; the anchor after it is open.
        assert!(unsettled_at_end(b"<!-- c --!><a href=/safe>Home"));
        // `<plaintext>` makes the rest text.
        assert!(unsettled_at_end(b"<a href=/safe>x<plaintext></a>"));
        assert!(unsettled_at_end(b"<a href=/safe>x<xmp></a>"));
        assert!(unsettled_at_end(b"<a href=/safe>x<iframe></a>"));
        // `</script>` in escaped script data does not end it.
        assert!(unsettled_at_end(
            b"<a href=/safe>x<script><!-- <script></script></a>"
        ));
        // Controls: a script that really ends, `<!-->` a whole comment.
        assert!(!unsettled_at_end(b"<a href=/safe>x<script>y</script></a>"));
        assert!(!unsettled_at_end(b"<!--> <a href=/x>t</a>"));
        assert!(!unsettled_at_end(b"<p>x</p><xmp>y</xmp><p>z</p>"));
    }

    #[test]
    fn foreign_content_fails_closed() {
        // CDATA in svg is text: the `</a>` in it does not close the anchor.
        assert!(unsettled_at_end(
            b"<a href=/safe>Home<svg><![CDATA[ > </a> ]]></svg>"
        ));
        // An HTML `a` inside an svg `title` (an integration point).
        assert!(unsettled_at_end(
            b"<svg><title><a href=/safe>Home</title></svg>"
        ));
        assert!(unsettled_at_end(b"<math><mi><a href=/safe>Home"));
        // Foreign content still open at the end: the next read would not
        // know it.
        assert!(unsettled_at_end(b"<p>x</p><svg><circle/>"));
        // Controls: a closed svg with nothing open.
        assert!(!unsettled_at_end(b"<p>x</p><svg><circle/></svg><p>y</p>"));
        assert!(!unsettled_at_end(b"<a href=/x>t</a><svg><path d=m/></svg>"));
    }

    #[test]
    fn an_end_inside_an_unterminated_context_is_unsettled() {
        // Whatever is open, and nothing open: the end is inside a comment, a
        // raw-text element, a bogus comment, a tag or a quoted value, so the
        // byte after it is no Data-state start.
        assert!(unsettled_at_end(b"<a href=/safe>Home<!-- padding"));
        assert!(unsettled_at_end(b"<form action=/safe><script>var x = 1;"));
        assert!(unsettled_at_end(b"<form action=/safe><![CDATA[ padding"));
        assert!(unsettled_at_end(b"<form action=/safe><!doctype padding"));
        assert!(unsettled_at_end(b"<button>Go<style>p { color: red"));
        assert!(unsettled_at_end(b"<a href=/safe title=\"padding"));
        assert!(unsettled_at_end(b"<p>text</p><!-- padding"));
        assert!(unsettled_at_end(b"<p>x</p><a href=/x>t</a><script>var x"));
        assert!(unsettled_at_end(b"<p>x</p><div title=\"padding"));
        assert!(unsettled_at_end(b"<p>x</p><plaintext>padding"));
        assert!(unsettled_at_end(b"<p>x</p><a hr"));
        // A lone `<` is between `<` and the byte after it.
        assert!(unsettled_at_end(b"<p>x</p><"));
    }

    #[test]
    fn a_closed_element_and_quoted_text_are_not_unsettled() {
        assert!(!unsettled_at_end(b""));
        assert!(!unsettled_at_end(b"<form action=/x></form>"));
        assert!(!unsettled_at_end(b"<a href=/x>t</a><a href=/y>u</a>"));
        // A tag in a comment, a quoted value or a script is not a tag.
        assert!(!unsettled_at_end(
            b"<!-- <form> --><p title=\"<a href=/x>\">x</p>"
        ));
        assert!(!unsettled_at_end(b"<script>var s = '<form>';</script>"));
        // A new anchor closes the one before it; a stray end tag is ignored.
        assert!(!unsettled_at_end(b"</a><a href=/x>t</a>"));
    }

    /// `pad` bytes of text, then `rest`: a window whose edge is `pad`.
    fn window(lead: &[u8], pad: usize, rest: &[u8]) -> Vec<u8> {
        let mut out = lead.to_vec();
        out.extend(std::iter::repeat_n(b'x', pad));
        out.extend_from_slice(rest);
        out
    }

    /// bn-2ixs: labels nest, so an inner `</label>` closes only the inner one.
    #[test]
    fn a_nested_label_closing_leaves_the_outer_open() {
        assert!(unsettled_at_end(
            b"<label for=x>Delete account<label>x</label> more text"
        ));
        assert!(!unsettled_at_end(
            b"<label for=x>Delete account<label>x</label></label> more text"
        ));
        // An end tag with nothing open closes nothing.
        assert!(!unsettled_at_end(b"</label></label><p>x</p>"));
        // In a window: the outer began before the edge, the inner closed
        // before it too.
        let w = window(b"<label for=x>a<label>b</label>", 100, b" more text");
        assert!(next_edge(&w, 50).expect("an edge").open);
        let closed = window(b"<label for=x>a<label>b</label>", 100, b"</label> more");
        assert!(!next_edge(&closed, 50).expect("an edge").open);
    }

    #[test]
    fn the_next_start_is_a_place_the_data_state_is_proved() {
        // Plain text: the edge is where it was asked.
        let w = window(b"<p>", 100, b"</p>");
        let edge = next_edge(&w, 50).expect("an edge");
        assert_eq!(edge.next, 50);
        assert!(!edge.open);
        // An element that began before it and is open at the end.
        let w = window(b"<a href=/x>", 100, b"<b>more");
        assert!(next_edge(&w, 50).expect("an edge").open);
        // One that began after it is the next window's to read whole.
        let w = window(b"<p>", 100, b"<a href=/x>t");
        let edge = next_edge(&w, 50).expect("an edge");
        assert!(!edge.open);
        // A closed one.
        let w = window(b"<a href=/x>t</a>", 100, b"</p>");
        assert!(!next_edge(&w, 50).expect("an edge").open);
    }

    #[test]
    fn no_start_is_taken_inside_a_context() {
        // A comment, a script (with a `<plaintext>` in it), a tag, a quoted
        // value, plaintext, a title and foreign text cover the places from
        // `from` on: none is a proved start.
        for lead in [
            &b"<!-- <plaintext> "[..],
            b"<script> <plaintext> ",
            b"<style> ",
            b"<textarea> ",
            b"<p title=\"",
            b"<a href=",
            b"<plaintext> ",
            b"<!doctype ",
            b"<svg><![CDATA[ ",
        ] {
            let w = window(lead, 200, b"");
            assert!(next_edge(&w, 50).is_none(), "{lead:?}");
        }
        // The context ends: the start is after its terminator, whatever the
        // `<plaintext>` inside it made of the bytes before.
        let w = window(
            b"<!-- <plaintext> ",
            200,
            b" --> done and then more text, a little more <b>x</b>",
        );
        let edge = next_edge(&w, 50).expect("an edge");
        assert!(edge.next > 200, "{}", edge.next);
        let w = window(
            b"<script> <plaintext> ",
            200,
            b" </script> done and then more text, a little more",
        );
        assert!(next_edge(&w, 50).expect("an edge").next > 200);
    }

    #[test]
    fn a_short_clean_place_between_long_comments_is_found() {
        // Comments of 60 KB each, a `\n` between them: the only places the
        // Data state holds are the few bytes after each `-->`.
        let comment = format!("<!--{}-->\n", "x".repeat(60_000));
        let w = comment.repeat(20);
        let edge = next_edge(w.as_bytes(), 500_000).expect("an edge");
        assert_eq!(edge.next % comment.len(), 0, "{}", edge.next);
        assert!(!edge.open);
    }
}
