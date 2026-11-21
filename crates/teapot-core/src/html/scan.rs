//! The attribute pre-scan: finds every tag that could carry more than the
//! allowed number of attributes, before html5ever sees it, so that its `<`
//! can be fed to the parser as `&lt;` (neutralised) instead.
//!
//! Why: html5ever's tokenizer checks every new attribute of a tag against
//! all the attributes the tag already has, so one tag with `k` attributes
//! costs `k²` comparisons. A 4 MiB tag of distinct short names is hundreds
//! of billions of steps. The sink cannot see a tag before it ends, so the
//! bound has to come first.
//!
//! # The runs
//!
//! A tag the tokenizer reads always starts at a `<` followed by an ASCII
//! letter (or `</` and a letter; such a position is a *seed*), and from
//! there to its `>` the tokenizer's behaviour depends only on the
//! characters (never on the tree builder: raw text, foreign content and the
//! like only decide whether a `<` starts a tag at all). So the scan starts a
//! run of the tokenizer's tag states at **every** seed, whatever the
//! context, and follows all live runs at once. Runs in the same state at the
//! same byte behave the same from then on (same increments, same `>`), so
//! they merge into one entry per state, which keeps the larger count and
//! every seed it stands for: ten entries, linear time (seed lists merge
//! smaller into larger). The count is an upper bound for each of its seeds
//! (it counts duplicates, and "tags" that are really script or comment
//! text).
//!
//! # Neutralising
//!
//! When an entry passes the cap, every seed in it is neutralised and the
//! entry is dropped; the scan goes on. The page loses nothing else: in
//! script or style text that is one character of text nobody runs; in
//! markup a bomb tag becomes text. (A real tag that shares an entry with a
//! bomb, which needs both runs in the same state at the same byte and so
//! the same closing `>`, is neutralised with it.) Past
//! `max_neutralized` seeds the page is cut at the earliest seed of the entry
//! that would pass it.
//!
//! # Why the bound still holds after neutralising
//!
//! The scan runs on the original bytes; html5ever reads them with `&lt;` in
//! place of each neutralised `<`. Two facts make every tag html5ever then
//! reads bounded by its own run:
//!
//! 1. **`&lt;` never starts a tag.** In data and RCDATA `&` starts a
//!    character reference (the text `<`); in raw text, script data,
//!    comments and attribute values the four bytes are plain text with no
//!    `<`, `-` or `>`, so they also cannot end a comment or a script. The
//!    letter (or `/`) after it now follows `;`, so it is no longer a seed.
//!    So every tag html5ever reads starts at a seed that was **not**
//!    neutralised, and that seed's run, as computed, was within the cap
//!    up to its `>` (or the run would have been neutralised).
//! 2. **`&lt;` steps every tag state exactly as `<` does.** In each of the
//!    ten states `<` and `&` take the same transition ("anything else": a
//!    name character, the start of an attribute name, the start of an
//!    unquoted value, or value text, where `&` begins a character
//!    reference that returns to the same value state), and `l`, `t`, `;`
//!    then keep the state they land in. So a run that passes over a
//!    neutralised `<` (a bomb `<` inside an attribute value, a tag name or
//!    an attribute name of an outer tag) ends in the same state with the
//!    same count on the rewritten input as on the original.
//!
//! Hence a seed that was not neutralised behaves on the rewritten input
//! exactly as its run predicted, whether the neutralised `<` sat in a
//! comment, raw text, an attribute value, or a tag of its own, and whether
//! either seed was `<x` or `</x`. A neutralised `</script` or `-->`-free
//! comment can only make raw text or comments longer, which removes tags
//! and adds none.

/// The tokenizer's tag states (WHATWG 13.2.5.8 to 13.2.5.40, the part that
/// counts attributes).
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    TagName = 0,
    BeforeAttrName,
    AttrName,
    AfterAttrName,
    BeforeAttrValue,
    DoubleQuoted,
    SingleQuoted,
    Unquoted,
    AfterQuoted,
    SelfClosing,
}

const STATES: usize = 10;

const ALL: [State; STATES] = [
    State::TagName,
    State::BeforeAttrName,
    State::AttrName,
    State::AfterAttrName,
    State::BeforeAttrValue,
    State::DoubleQuoted,
    State::SingleQuoted,
    State::Unquoted,
    State::AfterQuoted,
    State::SelfClosing,
];

/// The live runs in one state: the largest count among them, and the `<`
/// of every seed they stand for.
struct Entry {
    count: usize,
    seeds: Vec<usize>,
}

impl Entry {
    /// Two entries in one state: the larger count bounds both, and the
    /// seeds join (the smaller list into the larger).
    fn merge(mut self, other: Option<Self>) -> Self {
        if let Some(mut other) = other {
            self.count = self.count.max(other.count);
            if other.seeds.len() > self.seeds.len() {
                std::mem::swap(&mut self.seeds, &mut other.seeds);
            }
            self.seeds.append(&mut other.seeds);
        }
        self
    }
}

/// What the scan found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Scan {
    /// Offsets of the `<` to feed as `&lt;`, ascending (all before `cut`).
    pub neutralize: Vec<usize>,
    /// Cut the input here: more than `max_neutralized` seeds would have
    /// had to be neutralised.
    pub cut: Option<usize>,
}

/// The tokenizer's whitespace (CR too: the input stream turns it into LF).
const fn is_space(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\x0C' | b' ' | b'\r')
}

/// What one byte does to a run in `state`: the next state (`None`: the tag
/// ended) and whether an attribute started.
const fn step(state: State, b: u8) -> (Option<State>, bool) {
    match state {
        State::TagName => match b {
            b'>' => (None, false),
            b'/' => (Some(State::SelfClosing), false),
            _ if is_space(b) => (Some(State::BeforeAttrName), false),
            _ => (Some(State::TagName), false),
        },
        // "After attribute value (quoted)" and "self-closing start tag"
        // reconsume anything but `>`, `/` and space in "before attribute
        // name", so all three step alike.
        State::BeforeAttrName | State::AfterQuoted | State::SelfClosing => match b {
            // `/` and `>` are reconsumed in "after attribute name".
            b'>' => (None, false),
            b'/' => (Some(State::SelfClosing), false),
            _ if is_space(b) => (Some(State::BeforeAttrName), false),
            // Anything else (`=` included) starts an attribute name.
            _ => (Some(State::AttrName), true),
        },
        State::AttrName => match b {
            b'>' => (None, false),
            b'/' => (Some(State::SelfClosing), false),
            b'=' => (Some(State::BeforeAttrValue), false),
            _ if is_space(b) => (Some(State::AfterAttrName), false),
            _ => (Some(State::AttrName), false),
        },
        State::AfterAttrName => match b {
            b'>' => (None, false),
            b'/' => (Some(State::SelfClosing), false),
            b'=' => (Some(State::BeforeAttrValue), false),
            _ if is_space(b) => (Some(State::AfterAttrName), false),
            _ => (Some(State::AttrName), true),
        },
        State::BeforeAttrValue => match b {
            b'>' => (None, false),
            b'"' => (Some(State::DoubleQuoted), false),
            b'\'' => (Some(State::SingleQuoted), false),
            _ if is_space(b) => (Some(State::BeforeAttrValue), false),
            _ => (Some(State::Unquoted), false),
        },
        State::DoubleQuoted => match b {
            b'"' => (Some(State::AfterQuoted), false),
            _ => (Some(State::DoubleQuoted), false),
        },
        State::SingleQuoted => match b {
            b'\'' => (Some(State::AfterQuoted), false),
            _ => (Some(State::SingleQuoted), false),
        },
        State::Unquoted => match b {
            b'>' => (None, false),
            _ if is_space(b) => (Some(State::BeforeAttrName), false),
            _ => (Some(State::Unquoted), false),
        },
    }
}

/// Where the tag that `letter_at` (an ASCII letter) would name starts: the
/// `<` of `<x` or of `</x`.
fn tag_start(text: &[u8], letter_at: usize) -> Option<usize> {
    let before = letter_at.checked_sub(1)?;
    match text[before] {
        b'<' => Some(before),
        b'/' => {
            let lt = before.checked_sub(1)?;
            (text[lt] == b'<').then_some(lt)
        }
        _ => None,
    }
}

/// Every seed whose run may pass `max_attrs` attributes (module docs), or a
/// cut where more than `max_neutralized` would be.
pub(super) fn scan(text: &[u8], max_attrs: usize, max_neutralized: usize) -> Scan {
    let mut out = Scan::default();
    let mut entries: [Option<Entry>; STATES] = std::array::from_fn(|_| None);
    let mut live = false;
    for (i, &b) in text.iter().enumerate() {
        if live {
            let mut next: [Option<Entry>; STATES] = std::array::from_fn(|_| None);
            live = false;
            for state in ALL {
                let Some(mut entry) = entries[state as usize].take() else {
                    continue;
                };
                let (to, starts) = step(state, b);
                let Some(to) = to else { continue };
                entry.count += usize::from(starts);
                if entry.count > max_attrs {
                    if out.neutralize.len() + entry.seeds.len() > max_neutralized {
                        let at = entry.seeds.iter().copied().min().unwrap_or(i);
                        out.neutralize.retain(|&n| n < at);
                        out.neutralize.sort_unstable();
                        out.cut = Some(at);
                        return out;
                    }
                    out.neutralize.append(&mut entry.seeds);
                    continue;
                }
                let slot = to as usize;
                next[slot] = Some(entry.merge(next[slot].take()));
                live = true;
            }
            entries = next;
        }
        // A new run on the letter after every `<` or `</`, in any context:
        // the letter itself is the first character of the tag name.
        if b.is_ascii_alphabetic()
            && let Some(start) = tag_start(text, i)
        {
            let seed = Entry {
                count: 0,
                seeds: vec![start],
            };
            let slot = State::TagName as usize;
            entries[slot] = Some(seed.merge(entries[slot].take()));
            live = true;
        }
    }
    out.neutralize.sort_unstable();
    out
}

/// `text` with `&lt;` in place of the `<` at each offset in `at`
/// (ascending, each a `<`).
pub(super) fn neutralized(text: &[u8], at: &[usize]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 3 * at.len());
    let mut from = 0;
    for &lt in at {
        out.extend_from_slice(&text[from..lt]);
        out.extend_from_slice(b"&lt;");
        from = lt + 1;
    }
    out.extend_from_slice(&text[from..]);
    out
}
