//! Where the withheld tail of a body that is not whole starts
//! ([`super::Redactor::cut_body_bytes`], bn-3ds12, review cr-2teoo3).
//!
//! A body cut at capture or by a read bound may end inside a secret that
//! the redactor matches only with the bytes past the cut. So the tail is
//! withheld from the earliest place `p` from which some detector of the
//! redactor, started at `p`, could still match if more bytes followed
//! ([`live_start`]), in every view the redactor reads: the bytes as they
//! are; a markup body's text with its character references decoded; a form
//! body percent-decoded with `+` as a space, layer by layer; and every view
//! of the token search (percent, JSON strings, base64, composed). A place in
//! a decoded view is mapped back to the first raw byte the decoders read for
//! it. The detectors, and how each answers:
//!
//! - **The secret formats, the added patterns and `Bearer`/`Basic`**: one
//!   anchored DFA built from the redactor's own patterns ([`Formats`]), its
//!   look-around assertions dropped (a match of the pattern is a match
//!   without them, so the DFA is alive wherever the pattern could be), all
//!   matches kept ([`MatchKind::All`]). A start is live while the DFA from
//!   it is not dead. A PEM key is one of the formats, so an open PEM block is
//!   live from its opening line. Not in what base64 makes: the redactor
//!   reads the formats there neither.
//! - **A token** (the token search, `token::select`): a token is a window
//!   of a run of token characters in some view, base64 ones included, so a
//!   header start in the trailing run whose segments could still open JSON
//!   objects is live (`token::select::token_could_start`).
//! - **User information** (`scan::Reader::userinfo_secrets`, `userinfo`):
//!   a word (bounded only by written white space) is read to its last `@`,
//!   so the trailing word of each text is live. Only ASCII white space ends
//!   it here, which reads more than the reader does.
//! - **An escape cut in two** (`%4`, `\u00`, `&#8`): what it stands for is
//!   past the cut, so it is live from its first byte, and every view is
//!   judged as it was before it.
//! - **A markup tag, comment or raw-text element left open** (HTML and XML):
//!   the reader masks such a body whole, so it is live from its `<`, and
//!   what is kept before it can be read.
//!
//! Every other detector decides before the secret it masks starts, so a
//! secret cut by the end is masked by the bytes it has: a sensitive
//! `name=value` or `name: value` (its value runs to the end), a JSON key, a
//! form or multipart field name, a markup element, attribute, control or
//! `meta` whose name or classifier attributes stand in its own tag. A
//! multipart part with no closing delimiter, a JSON body that is not whole
//! and any body the redactor cannot route are masked whole.
//!
//! The tail then starts at the earliest live place, at least
//! [`super::CUT_WINDOW`] bytes back. What is kept is redacted as a body of
//! its own, so the rule is applied again to it until nothing is live at its
//! end: a secret that ends after the place, matched whole in the cut body,
//! is live at the place in the kept bytes. A body still moving after
//! [`MAX_ROUNDS`] rounds, a pattern set the DFA cannot be built from, or a
//! view the token search cannot read whole is withheld whole (fail closed).

use std::sync::LazyLock;

use regex_automata::dfa::{Automaton as _, StartKind, dense};
use regex_automata::nfa::thompson;
use regex_automata::util::primitives::StateID;
use regex_automata::util::start;
use regex_automata::{Anchored, MatchKind};
use regex_syntax::hir::{Capture, Hir, HirKind, Repetition};

use super::{BodyRoute, CUT_WINDOW, FORMATS, MAX_NESTING, Redactor, SCHEME_CREDENTIAL, route_body};
use crate::flow::Headers;

/// Most rounds of [`tail_start`]; a body still moving after them is
/// withheld whole.
pub const MAX_ROUNDS: usize = 32;

/// The most a [`Formats`] DFA may take to build, and to hold.
const DFA_LIMIT: usize = 16 << 20;

/// The redactor's patterns as one anchored DFA (module docs).
pub(super) struct Formats {
    dfa: dense::DFA<Vec<u32>>,
    start: StateID,
}

/// The DFA of the built-in patterns; `None` when it cannot be built (a bug
/// the tests catch; the rule then withholds every cut body whole).
static BUILT_IN: LazyLock<Option<Formats>> = LazyLock::new(|| Formats::build(&[]));

impl Formats {
    /// The DFA of the built-in formats, `Bearer`/`Basic` and `added`
    /// patterns, or `None` when one does not parse or the DFA is past
    /// [`DFA_LIMIT`].
    fn build(added: &[String]) -> Option<Self> {
        let mut parser = regex_syntax::ParserBuilder::new();
        // As `regex::bytes` reads a pattern.
        parser.utf8(false);
        let hirs = FORMATS
            .iter()
            .copied()
            .chain([SCHEME_CREDENTIAL])
            .chain(added.iter().map(String::as_str))
            .map(|p| parser.build().parse(p).ok().map(|h| without_looks(&h)))
            .collect::<Option<Vec<Hir>>>()?;
        let nfa = thompson::Compiler::new()
            .configure(
                thompson::Config::new()
                    .which_captures(thompson::WhichCaptures::None)
                    .nfa_size_limit(Some(DFA_LIMIT)),
            )
            .build_many_from_hir(&hirs)
            .ok()?;
        let dfa = dense::Builder::new()
            .configure(
                dense::Config::new()
                    .match_kind(MatchKind::All)
                    .start_kind(StartKind::Anchored)
                    .determinize_size_limit(Some(DFA_LIMIT))
                    .dfa_size_limit(Some(DFA_LIMIT)),
            )
            .build_from_nfa(&nfa)
            .ok()?;
        let start = dfa
            .start_state(&start::Config::new().anchored(Anchored::Yes))
            .ok()?;
        Some(Self { dfa, start })
    }

    /// The earliest place in `view` from which the DFA is still alive at
    /// its end.
    fn earliest_alive(&self, view: &[u8]) -> Option<usize> {
        // Each live state once, with the earliest start that reached it
        // (the same state has the same future): at most one entry a state.
        let mut live: Vec<(StateID, usize)> = Vec::new();
        let mut next: Vec<(StateID, usize)> = Vec::new();
        for (i, &b) in view.iter().enumerate() {
            live.push((self.start, i));
            next.clear();
            for &(state, from) in &live {
                let to = self.dfa.next_state(state, b);
                if self.dfa.is_dead_state(to) || next.iter().any(|&(s, _)| s == to) {
                    continue;
                }
                if self.dfa.is_quit_state(to) {
                    // None are configured; were one met, it would be live.
                    return Some(live.first().map_or(from, |&(_, f)| f));
                }
                next.push((to, from));
            }
            std::mem::swap(&mut live, &mut next);
        }
        // Starts are pushed in order and kept in order: the first live one
        // is the earliest.
        live.iter()
            .find(|&&(state, _)| self.goes_on(state))
            .map(|&(_, from)| from)
    }

    /// Whether `state` (not dead) is still alive: a match could still end
    /// past here. The DFA reports a match one byte late, so a match state
    /// whose every next state is dead only says a match ended before the
    /// last byte.
    fn goes_on(&self, state: StateID) -> bool {
        !self.dfa.is_match_state(state)
            || (0..=u8::MAX).any(|b| !self.dfa.is_dead_state(self.dfa.next_state(state, b)))
    }
}

/// `hir` with every look-around assertion (`\b`, `^`, `\z`) read as the
/// empty string: every match of `hir` is a match of what this gives.
fn without_looks(hir: &Hir) -> Hir {
    match hir.kind() {
        HirKind::Look(_) => Hir::empty(),
        HirKind::Repetition(r) => Hir::repetition(Repetition {
            sub: Box::new(without_looks(&r.sub)),
            ..r.clone()
        }),
        HirKind::Capture(c) => Hir::capture(Capture {
            sub: Box::new(without_looks(&c.sub)),
            ..c.clone()
        }),
        HirKind::Concat(subs) => Hir::concat(subs.iter().map(without_looks).collect()),
        HirKind::Alternation(subs) => Hir::alternation(subs.iter().map(without_looks).collect()),
        _ => hir.clone(),
    }
}

/// Where the withheld tail of `bytes`, a body that is not whole under
/// `headers`, starts (module docs): `bytes.len()` when nothing is withheld
/// (an empty body), 0 when all of it is.
pub(super) fn tail_start(r: &Redactor, headers: &Headers, bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let added;
    let formats = if r.patterns.is_empty() {
        BUILT_IN.as_ref()
    } else {
        added = Formats::build(&r.patterns);
        added.as_ref()
    };
    let Some(formats) = formats else {
        return 0;
    };
    let mut end = bytes.len();
    let mut floor = Some(end.saturating_sub(CUT_WINDOW));
    for _ in 0..MAX_ROUNDS {
        let kept = &bytes[..end];
        let Some(live) =
            super::work::metered(kept.len(), || live_start(formats, headers, kept)).flatten()
        else {
            return 0;
        };
        let at = char_start(kept, floor.take().map_or(live, |f| f.min(live)));
        if at == end {
            return end;
        }
        end = at;
        if end == 0 {
            return 0;
        }
    }
    0
}

/// `at`, moved back to the start of the UTF-8 character it is in.
const fn char_start(bytes: &[u8], mut at: usize) -> usize {
    while at > 0 && at < bytes.len() && bytes[at] & 0xc0 == 0x80 {
        at -= 1;
    }
    at
}

/// The earliest place in `bytes` from which a detector could still match
/// past its end (module docs): `bytes.len()` when there is none, `None`
/// when it cannot be told (fail closed).
fn live_start(formats: &Formats, headers: &Headers, bytes: &[u8]) -> Option<usize> {
    let route = route_body(headers, bytes);
    // A body whose last word runs from its start (a form body, a blob) is
    // all live: no view can say less (below), so none is built.
    if route == BodyRoute::Mask || trailing_word(bytes) == 0 {
        return Some(0);
    }
    // The texts the redactor reads, each with where its bytes start in
    // `bytes` (none: the bytes themselves).
    let mut roots: Vec<(Vec<u8>, Option<Vec<u32>>)> = vec![(bytes.to_vec(), None)];
    let mut live = bytes.len();
    match route {
        BodyRoute::Mask => return Some(0),
        BodyRoute::Html | BodyRoute::Xml => {
            live = live.min(open_markup(bytes));
            let (view, map) = super::html::reference_view(bytes);
            if view != bytes {
                roots.push((view, Some(map)));
            }
        }
        BodyRoute::Form => {
            // As a form value is read ([`Redactor::nested`]): a layer at a
            // time, `+` a space.
            let mut layer = bytes.to_vec();
            let mut map: Vec<u32> = (0..bytes.len()).map(offset).collect();
            for _ in 0..=MAX_NESTING {
                let (next, local) = form_round(&layer);
                if next == layer {
                    break;
                }
                map = local.iter().map(|&k| map[k as usize]).collect();
                layer = next;
                roots.push((layer.clone(), Some(map.clone())));
            }
        }
        BodyRoute::Json | BodyRoute::Multipart(_) => {}
    }
    let raw = |root: usize, k: usize| -> usize {
        roots[root].1.as_ref().map_or(k, |map| map[k] as usize)
    };
    // User information: the trailing word of each text.
    for (root, (text, _)) in roots.iter().enumerate() {
        let start = trailing_word(text);
        if start < text.len() {
            live = live.min(raw(root, start));
        }
    }
    // Every view: an escape cut in two, the formats, a token.
    let read_whole = crate::token::select::cut_views(
        roots.iter().map(|(text, _)| text.clone()).collect(),
        |root, view, base64, at| {
            if !super::work::charge(super::work::SCAN + 2 * view.len()) {
                return false;
            }
            let cut = partial_start(view);
            let judged = &view[..cut];
            let first = [
                (cut < view.len()).then_some(cut),
                // The redactor reads the formats in a text as written and
                // through escapes, never in what base64 makes.
                (!base64).then(|| formats.earliest_alive(judged)).flatten(),
                crate::token::select::token_could_start(judged),
            ]
            .into_iter()
            .flatten()
            .min();
            if let Some(k) = first {
                live = live.min(raw(root, at(k)));
            }
            true
        },
    );
    read_whole.then_some(live)
}

/// Where the last word of `text` starts, an escape cut by its end left out
/// ([`partial_start`]), or its length when it ends in white space: a word
/// is ended by ASCII white space only.
fn trailing_word(text: &[u8]) -> usize {
    let text = &text[..partial_start(text)];
    text.len()
        - text
            .iter()
            .rev()
            .take_while(|&&b| !b.is_ascii_whitespace() && b != 0x0b)
            .count()
}

/// A place as a map holds it.
fn offset(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

/// One round of form decoding (`+` a space, `%` and two hex digits a byte),
/// and the place in `text` of each byte made.
fn form_round(text: &[u8]) -> (Vec<u8>, Vec<u32>) {
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut out = Vec::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        map.push(offset(i));
        let escaped = (text[i] == b'%')
            .then(|| Some(hex(*text.get(i + 1)?)? << 4 | hex(*text.get(i + 2)?)?))
            .flatten();
        match (text[i], escaped) {
            (_, Some(byte)) => {
                out.push(u8::try_from(byte).unwrap_or(b'%'));
                i += 3;
            }
            (b'+', None) => {
                out.push(b' ');
                i += 1;
            }
            (b, None) => {
                out.push(b);
                i += 1;
            }
        }
    }
    (out, map)
}

/// Where an escape cut by the end of `view` starts, or its length: a `%`
/// with fewer than two hex digits, a `\` or `\u` with fewer than four (or a
/// high surrogate waiting for its low half), an `&` reference with no `;`.
fn partial_start(view: &[u8]) -> usize {
    static PARTIAL: LazyLock<Option<regex::bytes::Regex>> = LazyLock::new(|| {
        regex::bytes::Regex::new(
            r"(?x)
            (?: %[0-9A-Fa-f]?
              | \\(?:u[0-9A-Fa-f]{0,3})?
              | \\u[dD][89abAB][0-9A-Fa-f]{2}(?:\\(?:u[0-9A-Fa-f]{0,3})?)?
              | &\#?[xX]?[0-9A-Za-z]{0,32}
            )\z",
        )
        .ok()
    });
    // An escape is at most 48 bytes, so only the last ones are read.
    let from = view.len().saturating_sub(48);
    // `None` never: the pattern is a constant (a test builds it).
    PARTIAL.as_ref().map_or(0, |re| {
        re.find(&view[from..])
            .map_or(view.len(), |m| from + m.start())
    })
}

/// Where a tag, comment or raw-text element left open by the end of a
/// markup body starts, or its length: the reader masks a body that ends in
/// one whole, so it is withheld from its `<` and the rest can be read.
fn open_markup(bytes: &[u8]) -> usize {
    let mut at = bytes.len();
    // A tag: the first `<` that starts markup after the last `>`.
    let after = memchr::memrchr(b'>', bytes).map_or(0, |gt| gt + 1);
    if let Some(lt) = memchr::memchr_iter(b'<', &bytes[after..])
        .map(|lt| after + lt)
        .find(|&lt| {
            bytes
                .get(lt + 1)
                .is_none_or(|&b| b.is_ascii_alphabetic() || matches!(b, b'!' | b'/' | b'?'))
        })
    {
        at = lt;
    }
    // A comment or a CDATA section with no end.
    for (open, close) in [(&b"<!--"[..], &b"-->"[..]), (b"<![CDATA[", b"]]>")] {
        if let Some(o) = memchr::memmem::rfind(bytes, open)
            && memchr::memmem::find(&bytes[o..], close).is_none()
        {
            at = at.min(o);
        }
    }
    // A raw-text element with no end tag.
    let lower = bytes.to_ascii_lowercase();
    for name in ["script", "style", "title", "textarea"] {
        let open = format!("<{name}");
        if let Some(o) = memchr::memmem::rfind(&lower, open.as_bytes())
            && memchr::memmem::find(&lower[o..], format!("</{name}").as_bytes()).is_none()
        {
            at = at.min(o);
        }
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_dfa_and_the_escape_pattern_build() {
        assert!(BUILT_IN.is_some());
        assert_eq!(partial_start(b"abc%4"), 3);
        assert_eq!(partial_start(b"abc"), 3);
        assert_eq!(partial_start(b"a\\u00"), 1);
        assert_eq!(partial_start(b"a&#x5"), 1);
    }

    #[test]
    fn a_start_is_live_while_a_format_could_still_match() {
        let f = BUILT_IN.as_ref().expect("built");
        // Half an AWS key, wherever it stands.
        assert_eq!(f.earliest_alive(b"x AKIAQXZJ"), Some(2));
        assert_eq!(f.earliest_alive(b"xAKIAQXZJ"), Some(1));
        // A whole key, then a byte no key holds: dead.
        assert_eq!(f.earliest_alive(b"AKIAQXZJVKQXZJVKQXZJ!"), None);
        // An open PEM block is live from its opening line, over lines.
        let pem = b"<p>-----BEGIN RSA PRIVATE KEY-----\nMIIE\nQXZJ";
        assert_eq!(f.earliest_alive(pem), Some(3));
        // `Bearer` and its white space, before a token.
        assert_eq!(f.earliest_alive(b"say Bearer "), Some(4));
    }

    #[test]
    fn a_token_is_live_only_where_its_shape_could_still_complete() {
        use crate::token::select::token_could_start;
        // A header cut short, or a header and claims cut short.
        assert_eq!(token_could_start(b"see eyJhbGci"), Some(4));
        assert_eq!(
            token_could_start(b"see eyJhbGciOiJIUzI1NiJ9.eyJzZWNy"),
            Some(4)
        );
        // Neither opens a JSON object: no token can start in them.
        assert_eq!(token_could_start(b"see examplx"), None);
        assert_eq!(token_could_start(b"eyJhbGciOiJIUzI1NiJ9.examplx"), None);
        // One character could still be the start of one.
        assert_eq!(token_could_start(b"see example"), Some(10));
    }
}
