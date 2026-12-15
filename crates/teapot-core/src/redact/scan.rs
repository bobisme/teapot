//! The one key/value tokenizer of redaction (bn-13yf round 14).
//!
//! Every layer that finds a value by the name before it reads text through
//! this module: the core fallback ([`super::Redactor::scrub`],
//! [`super::Redactor::text`]), the recorder in teapot-api
//! (`message_for_record`, line errors, clap errors) and the TUI log view.
//! They keep only their policy (which names, how a value is written); the
//! scanning is here, once:
//!
//! - a **key**, bare (letters, digits, `_`, `-`) or quoted (`"k"`, `'k'`, or
//!   `\"k\"` shown inside a quoted string), its JSON escapes decoded
//!   ([`decode_key`]: `\uXXXX` with surrogate pairs, `\/`, `\\` and the
//!   rest). A quoted key that does not decode, is longer than [`KEY_MOST`]
//!   bytes, holds a raw line break, or decodes to a control or invisible
//!   character has no name ([`Key::name`] is `None`): every caller takes it
//!   for a sensitive one (fail closed);
//! - the **separator**: any white space (and, inside an escaped string, the
//!   escapes `\n`, `\r`, `\t`), `=` or `:`, any white space again
//!   ([`skip_space`]);
//! - the **value**: quoted to its closing quote ([`closing_quote`]: only a
//!   quote with an even run of backslashes before it ends it), escaped-quoted
//!   to its escaped closing quote ([`escaped_closing_quote`]), or bare
//!   ([`End`]); a quote that never closes runs to the end of the text;
//! - the **user information** of a `user:secret@host` token, wherever it
//!   stands, scheme or none ([`Reader::userinfo_secrets`], bn-3jfd), and the
//!   one reading of `user:secret` a URL's authority shares
//!   ([`userinfo_secret`]).

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::iter::Peekable;
use std::ops::Range;

use crate::userinfo;

/// Most bytes of a quoted key read; a longer one has no name (fail closed).
pub const KEY_MOST: usize = 256;

/// The byte where the quote `q` that opened before `from` closes in `text`.
///
/// It is the first `q` with an even run of backslashes before it (`\\"` closes,
/// `\"` and `\\\"` do not). `None` when it never closes: the caller masks to
/// the end of the text (fail closed).
///
/// bn-13yf round 13: the one reader of a quoted value's end.
#[must_use]
pub const fn closing_quote(text: &[u8], from: usize, q: u8) -> Option<usize> {
    let mut i = from;
    while i < text.len() {
        if text[i] == b'\\' {
            i += 2;
        } else if text[i] == q {
            return Some(i);
        } else {
            i += 1;
        }
    }
    None
}

/// Where an escaped quote `\q` closes in `text`, from `from` on.
///
/// One level of escaping down (JSON shown inside a quoted string): the byte
/// of the backslash before the first `q` whose run of backslashes is 1, 5,
/// 9.. long. A quote escaped inside the inner text shows 3, 7.. backslashes.
/// `None` when it never closes (mask to the end).
#[must_use]
pub fn escaped_closing_quote(text: &[u8], from: usize, q: u8) -> Option<usize> {
    let mut run = 0usize;
    for (i, &c) in text.iter().enumerate().skip(from) {
        if c == b'\\' {
            run += 1;
            continue;
        }
        if c == q && run % 4 == 1 {
            return Some(i - 1);
        }
        run = 0;
    }
    None
}

/// The byte at or after `k` past white space: any run of space, tab, CR and
/// LF, across lines, and in an escaped text (`\"key\"`, JSON shown inside a
/// string) the escapes `\n`, `\r` and `\t` too.
#[must_use]
pub fn skip_space(text: &[u8], mut k: usize, escaped: bool) -> usize {
    loop {
        match text.get(k) {
            Some(b' ' | b'\t' | b'\n' | b'\r') => k += 1,
            Some(b'\\') if escaped && matches!(text.get(k + 1), Some(b'n' | b'r' | b't')) => {
                k += 2;
            }
            _ => return k,
        }
    }
}

/// The name a quoted key's text (between its quotes) stands for.
///
/// One level
/// of `\\`, `\"` and `\'` removed first when its quotes are escaped, then its
/// JSON escapes decoded (`\uXXXX` in either case of hex, surrogate pairs,
/// `\/`, `\\`, `\"`, `\b`, `\f`, `\n`, `\r`, `\t`).
///
/// `None` (a name made to hide what it is: the caller takes it for a
/// sensitive one) when it is longer than [`KEY_MOST`], holds a raw line
/// break or invalid UTF-8, has an escape that is not one of those or an
/// unpaired surrogate, or decodes to a control or invisible character
/// (a zero-width space, a soft hyphen, a byte order mark).
#[must_use]
pub fn decode_key(raw: &[u8], escaped: bool) -> Option<String> {
    if raw.len() > KEY_MOST || raw.iter().any(|b| matches!(b, b'\n' | b'\r')) {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let once;
    let text = if escaped {
        once = unescape_once(text)?;
        once.as_str()
    } else {
        text
    };
    let name = decode_json_escapes(text)?;
    let hidden = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}'
            )
    };
    (!name.chars().any(hidden)).then_some(name)
}

/// `text` with one level of `\\`, `\"` and `\'` escapes removed; `None`
/// when it holds any other escape but a JSON one (`\uXXXX`, `\/`, `\n`, ..)
/// written with its backslash escaped (`\\u0070`).
fn unescape_once(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                e @ ('\\' | '"' | '\'') => out.push(e),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// `text` with its JSON string escapes decoded; `None` when an escape is
/// not one of them or a surrogate is unpaired.
fn decode_json_escapes(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    let hex4 = |chars: &mut std::str::Chars<'_>| -> Option<u32> {
        let digits: String = chars.take(4).collect();
        (digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_hexdigit())).then_some(())?;
        u32::from_str_radix(&digits, 16).ok()
    };
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            '\'' => out.push('\''),
            'b' => out.push('\u{8}'),
            'f' => out.push('\u{c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let high = hex4(&mut chars)?;
                let code = if (0xD800..0xDC00).contains(&high) {
                    if chars.next()? != '\\' || chars.next()? != 'u' {
                        return None;
                    }
                    let low = hex4(&mut chars)?;
                    if !(0xDC00..0xE000).contains(&low) {
                        return None;
                    }
                    0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
                } else {
                    high
                };
                out.push(char::from_u32(code)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// One key of a text: a name followed by a separator (`=` or `:`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// Its first byte: the name, its opening quote, or the backslash before
    /// an escaped one.
    pub start: usize,
    /// The byte after it (after its closing quote).
    pub end: usize,
    /// The byte of its separator.
    pub separator: usize,
    /// The name, decoded ([`decode_key`]); `None` for a quoted key that does
    /// not decode cleanly: a sensitive one to every caller (fail closed).
    pub name: Option<String>,
    /// Its quote, when it is a quoted key.
    pub quote: Option<u8>,
    /// Its quotes are escaped (`\"k\"`), or the bare name stands just inside
    /// an escaped quote (`\"k: v\"`).
    pub escaped: bool,
    /// For a bare name: the quote (or backtick) just before it, which the
    /// field it starts stands in (`'Authorization: v'`).
    pub enclosing: Option<u8>,
    /// The contexts open where it starts (th-2vw1tg), read by [`keys`].
    context: Context,
    /// The key a reader out of budget reads the rest of the text as
    /// (th-yscks1): its value is everything from its start.
    rest: bool,
}

impl Key {
    /// Whether `sensitive` calls the name sensitive; a key with no name is
    /// (fail closed).
    #[must_use]
    pub fn is_sensitive(&self, sensitive: impl FnOnce(&str) -> bool) -> bool {
        self.name.as_deref().is_none_or(sensitive)
    }
}

const fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// The length of the bare name character at `i`, 0 when none: an ASCII
/// letter, digit, `_` or `-`, or (bn-13yf round 16) a non-ASCII letter or
/// digit, so a bare lookalike name (`Authorizati\u{43e}n:`, a Cyrillic `о`)
/// is read whole and judged by the name it imitates. A wrapper (`«`, `「`),
/// an emoji or a space is no name character.
fn name_char(text: &[u8], i: usize) -> usize {
    let b = text[i];
    // bn-2k90 (review th-2hos8s): a percent escape is part of a name
    // (`to%6ben`), judged decoded ([`crate::redact::Redactor::is_sensitive_encoded_name`]).
    if b == b'%'
        && text.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
        && text.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
    {
        return 3;
    }
    if b.is_ascii() {
        return usize::from(name_byte(b));
    }
    let len = match b {
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => return 0,
    };
    text.get(i..i + len)
        .and_then(|c| std::str::from_utf8(c).ok())
        .and_then(|c| c.chars().next())
        .filter(|c| c.is_alphanumeric())
        .map_or(0, |_| len)
}

/// Whether a bare name character ends just before `i`.
fn name_char_before(text: &[u8], i: usize) -> bool {
    (1..=4.min(i)).any(|back| {
        let at = i - back;
        (back == 1 || !text[at].is_ascii() || text[at] == b'%') && name_char(text, at) == back
    })
}

/// Every key of `text`, in order of [`Key::start`] ([`Reader::keys`]).
#[must_use]
pub fn keys(text: &[u8]) -> Vec<Key> {
    Reader::new(text).keys().collect()
}

/// The union of the values masked in one text (th-27rme1): no value
/// hides another.
///
/// Each span is a value's `(range, extent)`: the bytes masked, and the
/// bytes it takes with its quotes ([`Value::extent`]). A span whose range
/// lies inside another's range is dropped (the other masks it). Spans whose
/// extents overlap are one group, masked over the union of their extents.
/// Returns each region masked, the index of its first span (the one whose
/// extent starts first) and how many spans it has: one span masks its range
/// as it is written; a group masks its whole region once. It allocates
/// [`UNION_PER_SPAN`] bytes per span (a caller charges them to its
/// [`Reader::hold`]).
#[must_use]
pub fn union(spans: &[(Range<usize>, Range<usize>)]) -> Vec<(Range<usize>, usize, usize)> {
    let mut by_range: Vec<usize> = (0..spans.len()).collect();
    by_range.sort_by_key(|&i| (spans[i].0.start, std::cmp::Reverse(spans[i].0.end)));
    let mut kept = Vec::with_capacity(spans.len());
    let mut reach = 0;
    for i in by_range {
        let range = &spans[i].0;
        if !kept.is_empty() && range.end <= reach {
            continue;
        }
        reach = reach.max(range.end);
        kept.push(i);
    }
    kept.sort_by_key(|&i| (spans[i].1.start, std::cmp::Reverse(spans[i].1.end)));
    // Each region, its first span, how many, and the union of their
    // extents.
    let mut out: Vec<(Range<usize>, usize, usize, Range<usize>)> = Vec::with_capacity(kept.len());
    for i in kept {
        let (range, extent) = &spans[i];
        match out.last_mut() {
            Some((region, _, count, reach)) if extent.start < reach.end => {
                reach.end = reach.end.max(extent.end);
                *region = reach.clone();
                *count += 1;
            }
            _ => out.push((range.clone(), i, 1, extent.clone())),
        }
    }
    out.into_iter()
        .map(|(region, first, count, _)| (region, first, count))
        .collect()
}

/// Which delimiters end a value ([`value`]; th-1p6cny: its parts are read
/// the same way for both).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// A word's: white space (ASCII or not), `,`, `;` or `&`.
    Word,
    /// A header field's: the end of its lines, past continued ones, up to a
    /// line that starts a new `Name:` field or is blank ([`field_end`]); a
    /// field that opens with a quoted string ends as a word does.
    Field,
}

/// A key's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// Its bytes (inside its quotes when it has them).
    pub range: Range<usize>,
    /// The byte after it and its closing quote.
    pub after: usize,
    /// Its quote, when it is quoted (escaped or not).
    pub quote: Option<u8>,
    /// The bytes it takes, its quotes included: from its start to
    /// [`Value::after`] (th-27rme1, [`union`]).
    pub extent: Range<usize>,
    /// It opens with a container (`[..]`, `{..}`) or is read in more than
    /// one part (bn-oex6, th-1p6cny).
    pub container: bool,
}

/// Most brackets a container value nests (bn-oex6); a deeper one runs to
/// the end of the text (fail closed).
pub const CONTAINER_MOST: usize = 64;

/// The byte after the bracket that closes the container opened at `at`.
///
/// The container opens with `[` or `{`; brackets counted by kind, those inside quoted strings
/// skipped ([`closing_quote`]; inside an escaped string, `\"..\"`, by
/// [`escaped_closing_quote`]). `None` when it does not close: a string or
/// bracket never closed, a closing bracket of the other kind, more than
/// [`CONTAINER_MOST`] levels, a backslash outside a quoted string (it
/// escapes nothing there: ambiguous), or, inside an escaped string, a bare
/// `"` (the string that holds it ends there: the text is cut).
///
/// One question of one text; [`Reader::container_end`] answers many of the
/// same text, each once.
#[must_use]
pub fn container_end(text: &[u8], at: usize, escaped: bool) -> Option<usize> {
    Reader::new(text).container_end(at, escaped)
}

/// The byte where the value of `key` starts, its opening quote included.
///
/// Past the separator and any white space after it; for the key a reader
/// out of budget reads the rest of the text as ([`Reader::keys`]), its
/// first byte.
#[must_use]
pub fn value_start(text: &[u8], key: &Key) -> usize {
    if key.rest {
        key.start
    } else {
        skip_space(text, key.separator + 1, key.escaped)
    }
}

/// The value of `key` in `text`, read by the one value-end rule
/// ([`Reader::value`]); `None` when it is empty. One value of one text: a
/// caller that reads every key's value reads them through one [`Reader`].
#[must_use]
pub fn value(text: &[u8], key: &Key, end: End) -> Option<Value> {
    Reader::new(text).value(key, end)
}

/// The contexts open where a key starts (th-2vw1tg).
///
/// Read in the one forward pass over the text that finds the keys
/// ([`Keys`]): the innermost `[`/`{`, `(` and `<` not yet closed, and the
/// last `"`, `'` and backtick after an even run of backslashes and the last
/// `"` and `'` after exactly one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Context {
    bracket: Option<usize>,
    paren: Option<usize>,
    angle: Option<usize>,
    /// `"`, `'`, backtick; escaped `\"`, `\'`.
    quotes: [Option<usize>; 5],
}

/// Most proven closers a key has ([`Reader::proofs`]): its bracket, paren
/// and angle, and its five quotes.
const PROOFS_MOST: usize = 8;

/// A value read on from the end of one of its parts: what decides where it
/// stops ([`Reader::value_end`]). Ordered by `at` first, so that the walks
/// behind the key being read are dropped first ([`Reader::prune`]).
///
/// th-yscks1: the proven closers at or after `at` are kept as two 64-bit
/// hashes of them under the reader's own random keys (24 bytes a walk, not
/// 40): two walks with other closers share an answer only when both
/// hashes collide, which no text can aim at.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Walk {
    at: u32,
    /// Escaped, a field's, opened by a quoted string.
    flags: u8,
    proofs: [u64; 2],
}

impl Walk {
    fn new(hashers: &[RandomState; 2], at: usize, flags: [bool; 3], proofs: &[usize]) -> Self {
        let mut ahead = [u32::MAX; PROOFS_MOST];
        for (slot, &p) in ahead.iter_mut().zip(proofs.iter().filter(|&&p| p >= at)) {
            *slot = pos(p);
        }
        Self {
            at: pos(at),
            flags: u8::from(flags[0]) | u8::from(flags[1]) << 1 | u8::from(flags[2]) << 2,
            proofs: [hashers[0].hash_one(ahead), hashers[1].hash_one(ahead)],
        }
    }
}

/// The bytes a value walk goes on between two answers it keeps
/// ([`Reader::value_end`], th-yscks1): another walk that joins it goes at
/// most this far (and one part) before it finds one.
const WALK_STRIDE: usize = 128;

/// The fewest bytes a word run, a backslash run, a container or a bracket
/// takes for its end to be kept (th-yscks1): a shorter one is read again
/// when asked again, at most this many bytes.
const MEMO_MIN: usize = 32;

/// Most brackets of each kind a key's context keeps open
/// ([`Keys`], th-yscks1); past it the oldest is forgotten: a key then
/// stands in no bracket (it proves nothing, its value runs on).
const STACK_MOST: usize = 4 * CONTAINER_MOST;

/// Work a [`Reader`] may do per byte of its text before it reads every
/// value left to the end of the text (fail closed, th-2vw1tg).
const WORK_PER_BYTE: u64 = 64;

/// The memory a [`Reader`] may hold beside its text, past twice the
/// text's length (th-yscks1): [`memory_budget`].
pub const MEMORY_SLACK: usize = 1 << 20;

/// The bytes of memory a reader of a text of `len` bytes may hold beside it.
///
/// Its callers' spans included (th-yscks1): twice the text and
/// [`MEMORY_SLACK`]. Past it the reader reads the rest of the text as one
/// secret ([`Reader::keys`]), as past its work.
#[must_use]
pub const fn memory_budget(len: usize) -> usize {
    len.saturating_mul(2).saturating_add(MEMORY_SLACK)
}

/// The bytes charged for one entry of a tree or a hash map of `K` to `V`:
/// twice the pair (half-full nodes, a table not yet grown) and a word.
const fn entry<K, V>() -> usize {
    2 * std::mem::size_of::<(K, V)>() + 8
}

/// The bytes [`union`] allocates per span: its two orders of the spans and
/// one region each.
pub const UNION_PER_SPAN: usize = 2 * std::mem::size_of::<usize>()
    + std::mem::size_of::<(Range<usize>, usize, usize, Range<usize>)>();

/// A byte offset as kept in a reader's tables: a reader of a text longer
/// than `u32::MAX` bytes reads none of it ([`Reader::spent`]).
fn pos(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

/// A quote, a bracket or a run that does not close or end, in a reader's
/// tables.
const NONE: u32 = u32::MAX;

/// The answers a [`Reader`] keeps, each found once; every entry is charged
/// to its memory ([`Reader::hold`]), and those behind the key being read
/// are dropped ([`Reader::prune`]).
#[derive(Default)]
struct Memo {
    /// [`Reader::container_end`] by `(at, escaped)`: the byte after the
    /// close ([`NONE`]: none), and the levels nested (with itself).
    containers: HashMap<(u32, bool), (u32, u8)>,
    /// The `)` or `>` that closes the `(` or `<` at a byte ([`NONE`]: none).
    brackets: HashMap<u32, u32>,
    /// The last starts asked whether a string opens there
    /// ([`Reader::opens`]): the quote asked about per kind only moves on.
    opens: [Option<(u32, bool)>; 8],
    /// The next slot of `opens` to write.
    open_slot: usize,
    /// The byte past white space from a byte, escaped or not
    /// ([`Reader::skip_space`]); none behind the byte the keys are read at.
    spaces: BTreeMap<(u32, bool), u32>,
    /// The bytes of the run of backslashes at a byte.
    runs: BTreeMap<u32, u32>,
    /// Word runs read: start to end (the ends only grow with the starts).
    words: BTreeMap<u32, u32>,
    /// The last header field's lines read: a line break and the end of the
    /// field ([`field_end`]) from it.
    field: Option<(usize, usize)>,
    /// Where a value read on from a part end stops, and where its last part
    /// ends ([`Reader::value_end`]).
    walks: BTreeMap<Walk, (u32, u32)>,
    work: u64,
    /// The bytes held ([`Reader::hold`]).
    held: usize,
    /// The bytes held went past the budget once: the reader stays spent.
    over: bool,
}

/// The quote kinds whose closes a [`Quotes`] keeps.
const KINDS: [u8; 3] = *b"\"'`";

/// Where the quotes of one text close (th-2vw1tg, th-yscks1): per kind, the
/// sorted offsets of the quotes that can close a string, found in one
/// forward pass. Its size is four bytes per such quote, never per byte.
struct Quotes {
    /// By kind: the quotes with an even run of backslashes before them
    /// (the ones [`closing_quote`] stops at).
    plain: [Vec<u32>; 3],
    /// By kind: the quotes with a run of 1, 5, 9.. backslashes before them
    /// (the ones [`escaped_closing_quote`] stops at).
    escaped: [Vec<u32>; 3],
}

impl Quotes {
    /// Calls `each(kind, escaped, at)` for every quote of `text` that can
    /// close a string.
    fn each(text: &[u8], mut each: impl FnMut(usize, bool, usize)) {
        let mut run = 0usize;
        for (i, &b) in text.iter().enumerate() {
            if let Some(kind) = KINDS.iter().position(|&q| q == b) {
                if run.is_multiple_of(2) {
                    each(kind, false, i);
                } else if run % 4 == 1 {
                    each(kind, true, i);
                }
            }
            run = if b == b'\\' { run + 1 } else { 0 };
        }
    }
}

/// The reader of one text (bn-oex6, th-2vw1tg): its keys, and their values.
///
/// Every value of every key of `text` read through it shares one answer to
/// each question about the text (where a container, a bracket or a quote
/// closes, where a word ends), so reading the keys and all their values
/// takes work linear in the text. Every byte any of its scans steps over is
/// counted ([`Reader::work`]), and every byte of memory it and its callers
/// keep beside the text ([`Reader::hold`], th-yscks1). A reader that has done
/// [`WORK_PER_BYTE`] work per byte or holds more than [`memory_budget`]
/// reads no key past the byte it is at and every value left to the end of
/// the text (fail closed); one of a text longer than `u32::MAX` bytes reads
/// it all as one secret.
pub struct Reader<'a> {
    text: &'a [u8],
    quotes: OnceCell<Option<Quotes>>,
    memo: RefCell<Memo>,
    /// The keys of the hashes of a walk's proofs ([`Walk`]).
    hashers: [RandomState; 2],
}

impl<'a> Reader<'a> {
    /// A reader of `text`.
    #[must_use]
    pub fn new(text: &'a [u8]) -> Self {
        Self {
            text,
            quotes: OnceCell::new(),
            memo: RefCell::new(Memo::default()),
            hashers: [RandomState::new(), RandomState::new()],
        }
    }

    /// Every key of the text, in order of [`Key::start`], read as the
    /// caller asks for them.
    ///
    /// Quoted keys (a quoted string followed by a separator, whatever its
    /// length) and bare names followed by one, each read on its own over
    /// the whole text: no key hides another (th-27rme1). A bare name inside
    /// a quoted key, a quoted key inside another, a key inside the value of
    /// another: every one is a key, and a caller masks the union of the
    /// values of the sensitive ones ([`union`]).
    ///
    /// th-2vw1tg, th-yscks1: read in one pass, every step counted with the
    /// values' work and every table it keeps with their memory: where a
    /// quote closes is looked up ([`Quotes`]), the white space after a
    /// closing quote read once. A caller reads each key's value before it
    /// asks for the next key: the answers behind it are dropped. A reader
    /// out of work or memory at a byte reads no key there or past it:
    /// everything from it on is the value of one last key with no name
    /// (sensitive to every caller), masked to the end of the text (fail
    /// closed).
    pub fn keys(&self) -> Keys<'_, 'a> {
        let _ = self.quotes();
        Keys {
            reader: self,
            at: 0,
            closers: BTreeSet::new(),
            brackets: VecDeque::new(),
            parens: VecDeque::new(),
            angles: VecDeque::new(),
            quotes: [None; 5],
            run: 0,
            done: false,
        }
    }

    /// The quoted key whose quote is at `i`, when one opens there.
    ///
    /// A quoted string that is no key is still a string: its closing quote
    /// opens a key only when that key's name reads cleanly (`"", ": "`
    /// holds no key; `''token'=v` does), and escaped quoted strings inside
    /// it are read (`"{\"password\": 1}"`). `closers` holds the quotes ahead
    /// that closed a string or a key.
    fn quoted_key(&self, i: usize, closers: &mut BTreeSet<u32>) -> Option<Key> {
        let text = self.text;
        let q = text[i];
        let closer = closers.contains(&pos(i));
        let escaped = i > 0 && text[i - 1] == b'\\';
        let close = self.quote_close(i, escaped)?;
        let end = close + if escaped { 2 } else { 1 };
        let k = self.skip_space(end, escaped);
        // th-29jt70: a closer is kept only when its memory is held; past
        // the budget it is not, and the reader is spent: the keys read the
        // rest of the text as one secret ([`Reader::keys`]).
        let mut close_here = || {
            if !closers.contains(&pos(end - 1)) && self.hold(entry::<u32, ()>()) {
                closers.insert(pos(end - 1));
            }
        };
        if !matches!(text.get(k), Some(b':' | b'=')) {
            close_here();
            return None;
        }
        // decode_key reads a name of at most KEY_MOST bytes; a longer one
        // it refuses unread.
        let raw = close - (i + 1);
        self.charge(if raw > KEY_MOST { 1 } else { raw + 1 });
        let name = decode_key(&text[i + 1..close], escaped);
        // A quote that closed a string opens a key only when the key reads
        // as one (`''k'=v`, a word quoted in a message); never one that
        // hides its name (`"", ": "` is no key).
        if closer && name.is_none() {
            return None;
        }
        // th-27rme1: the key hides nothing: what is inside it is read too,
        // and its closing quote opens a key only as a closer does.
        close_here();
        Some(Key {
            start: if escaped { i - 1 } else { i },
            end,
            separator: k,
            name,
            quote: Some(q),
            escaped,
            enclosing: None,
            context: Context::default(),
            rest: false,
        })
    }

    /// The bare key whose name starts at `start`, when a separator follows
    /// it.
    fn bare_key(&self, start: usize) -> Option<Key> {
        let text = self.text;
        let mut i = start;
        while i < text.len() {
            let n = name_char(text, i);
            if n == 0 {
                break;
            }
            i += n;
        }
        // bn-13yf round 15: a name wrapped in text (`` `password` ``,
        // `**Authorization**`, `[token]`, `«pin»`) closes its wrapper before
        // the separator: a run of at most `WRAP_MOST` wrapper characters.
        // bn-oex6: a longer run is read through to the separator (the
        // name is judged as written: a sensitive one is withheld).
        let wrap = wrapper_run_whole(text, i);
        let opener =
            (start > 0 && matches!(text[start - 1], b'"' | b'\'' | b'`')).then(|| text[start - 1]);
        let escaped = opener.is_some() && start > 1 && text[start - 2] == b'\\';
        // A field stands in its quote (`'Authorization: v'`) only when the
        // quote does not close around the name.
        let enclosing = opener.filter(|_| wrap == 0);
        // The white space after one name is read for no other.
        let k = skip_space(text, i + wrap, escaped);
        self.charge(k - start + 1);
        if !matches!(text.get(k), Some(b'=' | b':')) {
            return None;
        }
        let ident = String::from_utf8_lossy(&text[start..i]);
        // `_name_` (Markdown emphasis): the name inside the underscores.
        let name = if ident.len() > 2 && ident.starts_with('_') && ident.ends_with('_') {
            ident.trim_matches('_').to_owned()
        } else {
            ident.into_owned()
        };
        Some(Key {
            start,
            end: i + wrap,
            separator: k,
            name: Some(name),
            quote: None,
            escaped,
            enclosing,
            context: Context::default(),
            rest: false,
        })
    }

    /// The work done so far: bytes stepped over by every scan, the keys'
    /// and the values'.
    #[must_use]
    pub fn work(&self) -> u64 {
        self.memo.borrow().work
    }

    /// The bytes of memory held so far beside the text ([`Reader::hold`]).
    #[must_use]
    pub fn held(&self) -> usize {
        self.memo.borrow().held
    }

    /// Whether the reader has done all the work it may or holds all the
    /// memory it may ([`memory_budget`]), or its text is too long to read.
    #[must_use]
    pub fn spent(&self) -> bool {
        let memo = self.memo.borrow();
        let len = self.text.len();
        u32::try_from(len).is_err() || memo.over || memo.work > WORK_PER_BYTE * len as u64 + 4096
    }

    /// th-2cwf26: counts `n` bytes compared, apart from the work charged
    /// ([`steps`]).
    // `count_steps` is a no-op without the `count-steps` feature, and then
    // this could be `const`; with it, it cannot (bn-2gse: `cargo clippy -p
    // teapot-oob` builds this crate with the feature off).
    #[allow(clippy::unused_self, clippy::missing_const_for_fn)]
    fn step(&self, n: usize) {
        count_steps(n);
    }

    fn charge(&self, n: usize) {
        self.memo.borrow_mut().work += n as u64;
    }

    /// Charges `bytes` of memory kept for the text to the reader, before
    /// they are allocated: its own tables, and what a caller keeps per
    /// value (its spans, and their [`UNION_PER_SPAN`]). False when that is
    /// past [`memory_budget`]: the caller allocates nothing, and the reader
    /// is [`Reader::spent`] (th-yscks1). th-29jt70: no caller may ignore it.
    #[must_use]
    pub fn hold(&self, bytes: usize) -> bool {
        let mut memo = self.memo.borrow_mut();
        memo.held = memo.held.saturating_add(bytes);
        memo.over |= memo.held > memory_budget(self.text.len());
        !memo.over
    }

    /// The bytes of memory the reader may still hold ([`memory_budget`]).
    #[must_use]
    pub fn headroom(&self) -> usize {
        memory_budget(self.text.len()).saturating_sub(self.memo.borrow().held)
    }

    fn release(&self, bytes: usize) {
        let mut memo = self.memo.borrow_mut();
        memo.held = memo.held.saturating_sub(bytes);
    }

    /// Drops the answers no value read from `start` on asks for: word runs
    /// that end there or before, and the runs and walks before it.
    fn prune(&self, start: usize) {
        let s = pos(start);
        let mut memo = self.memo.borrow_mut();
        let mut freed = 0;
        while memo.words.first_key_value().is_some_and(|(_, &to)| to <= s) {
            memo.words.pop_first();
            freed += entry::<u32, u32>();
        }
        while memo.runs.first_key_value().is_some_and(|(&at, _)| at < s) {
            memo.runs.pop_first();
            freed += entry::<u32, u32>();
        }
        while memo.walks.first_key_value().is_some_and(|(w, _)| w.at < s) {
            memo.walks.pop_first();
            freed += entry::<Walk, (u32, u32)>();
        }
        memo.held = memo.held.saturating_sub(freed);
    }

    /// Drops the white space read from at or before `i`: the keys are read
    /// past it, and every value read starts after its key.
    fn prune_spaces(&self, i: usize) {
        let s = pos(i);
        let mut memo = self.memo.borrow_mut();
        let mut freed = 0;
        while memo
            .spaces
            .first_key_value()
            .is_some_and(|(&(from, _), _)| from <= s)
        {
            memo.spaces.pop_first();
            freed += entry::<(u32, bool), u32>();
        }
        memo.held = memo.held.saturating_sub(freed);
    }

    /// The value of `key`, read by the one value-end rule
    /// ([`Reader::value_end`]); `None` when it is empty.
    #[must_use]
    pub fn value(&self, key: &Key, end: End) -> Option<Value> {
        let k = self.value_start(key);
        let found = self.value_end(key, k, end);
        (!found.range.is_empty()).then_some(found)
    }

    /// [`value_start`] of `key`: keys that share a separator share it,
    /// read once.
    #[must_use]
    pub fn value_start(&self, key: &Key) -> usize {
        if key.rest {
            key.start
        } else {
            self.skip_space(key.separator + 1, key.escaped)
        }
    }

    /// [`skip_space`] from `from`, read once.
    fn skip_space(&self, from: usize, escaped: bool) -> usize {
        let known = self
            .memo
            .borrow()
            .spaces
            .get(&(pos(from), escaped))
            .copied();
        if let Some(k) = known {
            self.charge(1);
            return k as usize;
        }
        let k = skip_space(self.text, from, escaped);
        self.charge(k.saturating_sub(from) + 1);
        if self.hold(entry::<(u32, bool), u32>()) {
            self.memo
                .borrow_mut()
                .spaces
                .insert((pos(from), escaped), pos(k));
        }
        k
    }

    /// Where the quotes of the text close, found the first time it is
    /// asked; `None` when they do not fit in the reader's memory (it is
    /// then [`Reader::spent`]).
    fn quotes(&self) -> Option<&Quotes> {
        self.quotes
            .get_or_init(|| {
                if u32::try_from(self.text.len()).is_err() {
                    return None;
                }
                let mut counts = [[0usize; 3]; 2];
                Quotes::each(self.text, |kind, escaped, _| {
                    counts[usize::from(escaped)][kind] += 1;
                });
                self.charge(self.text.len());
                let total: usize = counts.iter().flatten().sum();
                if !self.hold(total * std::mem::size_of::<u32>()) {
                    return None;
                }
                let mut quotes = Quotes {
                    plain: counts[0].map(Vec::with_capacity),
                    escaped: counts[1].map(Vec::with_capacity),
                };
                Quotes::each(self.text, |kind, escaped, at| {
                    let list = if escaped {
                        &mut quotes.escaped[kind]
                    } else {
                        &mut quotes.plain[kind]
                    };
                    list.push(pos(at));
                });
                self.charge(self.text.len());
                Some(quotes)
            })
            .as_ref()
    }

    /// The bytes of the run of backslashes at `i`, read once.
    fn backslash_run(&self, i: usize) -> usize {
        let known = self.memo.borrow().runs.get(&pos(i)).copied();
        if let Some(run) = known {
            self.charge(1);
            return run as usize;
        }
        let run = self
            .text
            .iter()
            .skip(i)
            .take_while(|&&c| c == b'\\')
            .count();
        self.charge(run + 1);
        if run >= MEMO_MIN && self.hold(entry::<u32, u32>()) {
            self.memo.borrow_mut().runs.insert(pos(i), pos(run));
        }
        run
    }

    /// bn-oex6 (th-1p6cny): the one value-end rule. Every value (bare,
    /// wrapped, under a quoted or an escaped key, a header field's) is read
    /// here: a sequence of parts ([`Reader::part_end`]: a word run, a
    /// container, a quoted string of any kind, a backslash run, a mask),
    /// and after each part the next byte decides. The value ends only at an
    /// explicit delimiter: for [`End::Word`] white space (ASCII or not),
    /// `,`, `;` or `&`; for [`End::Field`] the end of the field's lines
    /// ([`field_end`]) (and, for a field that opens with a quoted string, a
    /// word's delimiters); for both the closer of an enclosing context the
    /// scanner has proven ([`Reader::proofs`]) or the end of the
    /// text. Anything else (a quote, a backtick, a bracket, a letter, a
    /// backslash, a mask) starts another part of the same value. A part
    /// whose own end cannot be proven (a string or a container never
    /// closed) runs the value to the end of the text, and so does every
    /// value read once the reader is [`Reader::spent`].
    ///
    /// A value of one quoted string is read inside its quotes; any other is
    /// read whole from `k`.
    fn value_end(&self, key: &Key, k: usize, end: End) -> Value {
        let text = self.text;
        let rest = Value {
            range: k..text.len(),
            after: text.len(),
            quote: None,
            extent: k..text.len(),
            container: true,
        };
        if key.rest || self.spent() {
            return rest;
        }
        let proofs = self.proofs(key);
        let mut i = k;
        // The first part, and how many there are (no list of them).
        let mut first = None;
        let mut parts = 0usize;
        // The end of the last part (a field's white space after its last
        // part is not taken).
        let mut last = k;
        // The part ends this walk passed and keeps, one at least every
        // WALK_STRIDE bytes: where another walk with the same proofs that
        // reaches one goes on the same way (th-2vw1tg, th-yscks1).
        let mut passed: Vec<Walk> = Vec::new();
        let mut keep_at = k;
        let mut more = false;
        while i < text.len() {
            self.charge(1);
            if self.spent() {
                return rest;
            }
            // A field reads through its white space and separators to its
            // line end, unless it opens with a quoted string: then it ends as
            // a word does.
            let quoted_first = matches!(first, Some(Part::Quoted(..)));
            if i == last && parts > 0 {
                let flags = [key.escaped, end == End::Field, quoted_first];
                let walk = Walk::new(&self.hashers, i, flags, &proofs);
                let known = self.memo.borrow().walks.get(&walk).copied();
                if let Some((stop, end_of_parts)) = known {
                    more = end_of_parts as usize > i;
                    i = stop as usize;
                    last = end_of_parts as usize;
                    break;
                }
                if i >= keep_at {
                    if !self.hold(entry::<Walk, (u32, u32)>()) {
                        return rest;
                    }
                    passed.push(walk);
                    keep_at = i + WALK_STRIDE;
                }
            }
            if self.delimiter(i, end) || proofs.binary_search(&i).is_ok() {
                break;
            }
            if end == End::Field && filler(text[i]) {
                if quoted_first && self.delimiter(i, End::Word) {
                    break;
                }
                i += 1;
                continue;
            }
            let (stop, part) = self.part_end(i, key.escaped);
            first.get_or_insert(part);
            parts += 1;
            i = stop;
            last = stop;
        }
        let mut doubled = 0;
        {
            let mut memo = self.memo.borrow_mut();
            for walk in passed {
                if memo.walks.insert(walk, (pos(i), pos(last))).is_some() {
                    doubled += 1;
                }
            }
        }
        self.release(doubled * entry::<Walk, (u32, u32)>());
        let stop = if end == End::Field { last } else { i };
        match first {
            Some(Part::Quoted(q, from, to)) if parts == 1 && !more => Value {
                range: from..to,
                after: stop,
                quote: Some(q),
                extent: k..stop.max(to),
                container: false,
            },
            _ => Value {
                range: k..stop,
                after: stop,
                quote: None,
                extent: k..stop,
                container: more || parts > 1 || matches!(text.get(k), Some(b'[' | b'{')),
            },
        }
    }

    /// The bytes at which a value of `key` ends by the closer of a context
    /// that encloses the key, proven (th-1p6cny), sorted; each question
    /// answered once (th-2vw1tg). A `]` or `}` that closes, by
    /// [`Reader::container_end`], the innermost container open where the
    /// key starts ([`Context`]); a `)` or `>` that closes the innermost `(`
    /// or `<` open there; a quote (`"`, `'`, backtick, or an escaped
    /// `\"`/`\'`, its backslash) that closes, by its quote reader, the last
    /// one before the key, when that one stands where a string opens
    /// ([`Reader::opens`]; the quote the key's name stands just inside also
    /// after white space). In every case the byte after the closer must be
    /// white space, `,`, `;`, `&`, a closing bracket or the end of the text
    /// (in an escaped context also `"`, the string that shows it): a closer
    /// glued to more text proves nothing.
    fn proofs(&self, key: &Key) -> Vec<usize> {
        let text = self.text;
        let ctx = &key.context;
        let glued = |p: usize, width: usize| {
            !text.get(p + width).is_none_or(|&b| {
                b.is_ascii_whitespace()
                    || matches!(b, b',' | b';' | b'&' | b']' | b'}' | b')' | b'>')
                    || (key.escaped && b == b'"')
            })
        };
        let mut out = Vec::new();
        if let Some(close) = ctx.bracket.and_then(|o| self.container_end(o, key.escaped)) {
            out.push((close - 1, 1));
        }
        for o in [ctx.paren, ctx.angle].into_iter().flatten() {
            if let Some(close) = self.bracket_close(o) {
                out.push((close, 1));
            }
        }
        for (kind, o) in ctx.quotes.iter().enumerate() {
            let Some(o) = *o else {
                continue;
            };
            let escaped = kind >= 3;
            let start = if escaped { o - 1 } else { o };
            // The quote the key's name stands just inside
            // ([`Key::enclosing`]) opens after white space too
            // (`--header 'Authorization: v'`).
            let adjacent = key.enclosing == Some(text[o])
                && o + 1 == key.start
                && start > 0
                && text[start - 1].is_ascii_whitespace();
            if (adjacent || self.opens(start))
                && let Some(close) = self.quote_close(o, escaped)
            {
                out.push((close, if escaped { 2 } else { 1 }));
            }
        }
        let mut out: Vec<usize> = out
            .into_iter()
            .filter(|&(p, width)| !glued(p, width))
            .map(|(p, _)| p)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Whether a value ends at `i` by its delimiters ([`Reader::value_end`]).
    fn delimiter(&self, i: usize, end: End) -> bool {
        let text = self.text;
        match end {
            End::Word => {
                let b = text[i];
                b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'&') || unicode_space(text, i)
            }
            End::Field => matches!(text[i], b'\r' | b'\n') && self.field_end(i) == i,
        }
    }

    /// [`field_end`] from the line break at `i`: every line break inside
    /// one field's lines ends the field at the same byte, found once.
    fn field_end(&self, i: usize) -> usize {
        if let Some((from, to)) = self.memo.borrow().field
            && (from..=to).contains(&i)
        {
            return to;
        }
        let to = field_end(self.text, i);
        self.charge(to - i + 1);
        self.memo.borrow_mut().field = Some((i, to));
        to
    }

    /// The end of the part of a value that starts at `i` (past `i`), and
    /// what it is: a container to its matching bracket
    /// ([`Reader::container_end`], with `escaped` its string grammar); a
    /// `"`, `'` or backtick string to its closing quote ([`closing_quote`]);
    /// a run of backslashes, with an escaped string after an odd one
    /// ([`escaped_closing_quote`]); else a word run, up to a delimiter or
    /// the start of another part. A container or string that does not
    /// close runs to the end of the text (fail closed).
    fn part_end(&self, i: usize, escaped: bool) -> (usize, Part) {
        let text = self.text;
        let len = text.len();
        match text[i] {
            b'[' | b'{' => (self.container_end(i, escaped).unwrap_or(len), Part::Other),
            q @ (b'"' | b'\'') => self
                .quote_close(i, false)
                .map_or((len, Part::Other), |e| (e + 1, Part::Quoted(q, i + 1, e))),
            b'`' => (
                self.quote_close(i, false).map_or(len, |e| e + 1),
                Part::Other,
            ),
            b'\\' => {
                let run = self.backslash_run(i);
                match text.get(i + run) {
                    Some(&q @ (b'"' | b'\'')) if run % 2 == 1 => {
                        let open = i + run + 1;
                        self.quote_close(i + run, true)
                            .map_or((len, Part::Other), |e| {
                                let part = if run == 1 {
                                    Part::Quoted(q, open, e)
                                } else {
                                    Part::Other
                                };
                                (e + 2, part)
                            })
                    }
                    _ => (i + run, Part::Other),
                }
            }
            _ => (self.word_end(i), Part::Other),
        }
    }

    /// The end of the word run at `i`: its first character, then up to a
    /// delimiter or the start of another part. A run read once is not read
    /// again from inside it.
    fn word_end(&self, i: usize) -> usize {
        let text = self.text;
        let len = text.len();
        let at = pos(i);
        let known = self
            .memo
            .borrow()
            .words
            .range(..=at)
            .next_back()
            .map(|(&f, &t)| (f, t));
        if let Some((from, to)) = known
            && from < at
            && at < to
        {
            self.charge(1);
            return to as usize;
        }
        let mut j = i + utf8_len(text[i]).min(len - i);
        while j < len {
            let c = text[j];
            let next_part = matches!(
                c,
                b'[' | b'{' | b'"' | b'\'' | b'`' | b'\\' | b']' | b'}' | b')' | b'>'
            );
            if next_part
                || c.is_ascii_whitespace()
                || matches!(c, b',' | b';' | b'&')
                || unicode_space(text, j)
            {
                break;
            }
            j += utf8_len(c).min(len - j);
        }
        self.charge(j - i);
        if j - i >= MEMO_MIN
            && self.hold(entry::<u32, u32>())
            && self.memo.borrow_mut().words.insert(at, pos(j)).is_some()
        {
            self.release(entry::<u32, u32>());
        }
        j
    }

    /// Where the quote at `o` closes: the byte of its closing quote
    /// ([`closing_quote`]), or escaped (the quote after one backslash) the
    /// byte of the backslash before its closing one
    /// ([`escaped_closing_quote`]); looked up in the sorted closers of its
    /// kind ([`Quotes`]). `None` when it does not close, or the closers did
    /// not fit in the reader's memory.
    fn quote_close(&self, o: usize, escaped: bool) -> Option<usize> {
        self.charge(1);
        let kind = KINDS.iter().position(|&q| q == self.text[o])?;
        let quotes = self.quotes()?;
        let list = if escaped {
            &quotes.escaped[kind]
        } else {
            &quotes.plain[kind]
        };
        let at = pos(o);
        let close = *list.get(list.partition_point(|&c| c <= at))? as usize;
        Some(if escaped { close - 1 } else { close })
    }

    /// The byte after the bracket that closes the container opened at `at`
    /// ([`container_end`]), each container read once: a container nested
    /// in one already read is not read again (th-2vw1tg), and the
    /// containers open are kept on a stack of their own, at most
    /// [`CONTAINER_MOST`] + 1 deep (th-yscks1: past that none of them
    /// closes, fail closed).
    #[must_use]
    pub fn container_end(&self, at: usize, escaped: bool) -> Option<usize> {
        if self.spent() {
            return None;
        }
        let known = |start: usize| {
            self.memo
                .borrow()
                .containers
                .get(&(pos(start), escaped))
                .copied()
        };
        if let Some((close, _)) = known(at) {
            return (close != NONE).then_some(close as usize);
        }
        let text = self.text;
        // A container that closes within MEMO_MIN bytes is read again when
        // asked again; one that does not close is kept.
        let remember = |start: usize, close: Option<usize>, levels: usize| {
            if close.is_none_or(|c| c - start >= MEMO_MIN)
                && self.hold(entry::<(u32, bool), (u32, u8)>())
            {
                let levels = u8::try_from(levels).unwrap_or(u8::MAX);
                let close = close.map_or(NONE, pos);
                self.memo
                    .borrow_mut()
                    .containers
                    .insert((pos(start), escaped), (close, levels));
            }
        };
        // Open containers: start, the byte reached, the most levels below.
        let mut frames: Vec<(usize, usize, usize)> = vec![(at, at + 1, 0)];
        let fail = |frames: &[(usize, usize, usize)]| {
            for &(start, _, _) in frames {
                remember(start, None, 0);
            }
            None
        };
        'frames: while let Some(&(start, mut i, mut below)) = frames.last() {
            let closer = if text[start] == b'[' { b']' } else { b'}' };
            while i < text.len() {
                self.charge(1);
                match text[i] {
                    b'[' | b'{' => match known(i) {
                        Some((close, levels)) if close != NONE => {
                            below = below.max(usize::from(levels));
                            i = close as usize;
                        }
                        Some(_) => return fail(&frames),
                        None => {
                            if frames.len() > CONTAINER_MOST {
                                return fail(&frames);
                            }
                            let top = frames.len() - 1;
                            frames[top] = (start, i, below);
                            frames.push((i, i + 1, 0));
                            continue 'frames;
                        }
                    },
                    c @ (b']' | b'}') => {
                        if c != closer {
                            return fail(&frames);
                        }
                        let levels = below + 1;
                        let close = (levels <= CONTAINER_MOST).then_some(i + 1);
                        remember(start, close, levels);
                        frames.pop();
                        let Some(close) = close else {
                            return fail(&frames);
                        };
                        let Some(parent) = frames.last_mut() else {
                            return Some(close);
                        };
                        parent.1 = close;
                        parent.2 = parent.2.max(levels);
                        continue 'frames;
                    }
                    b'\\' if escaped && matches!(text.get(i + 1), Some(b'"' | b'\'')) => {
                        let Some(close) = self.quote_close(i + 1, true) else {
                            return fail(&frames);
                        };
                        i = close + 2;
                    }
                    // bn-oex6 (th-rvg6ax): a backslash means something only
                    // in a quoted string; outside one the container is
                    // ambiguous (`[\[x]` reads as one level or two): not
                    // closed.
                    b'\\' => return fail(&frames),
                    b'"' if escaped => return fail(&frames),
                    b'"' | b'\'' => {
                        let Some(close) = self.quote_close(i, false) else {
                            return fail(&frames);
                        };
                        i = close + 1;
                    }
                    _ => i += 1,
                }
            }
            return fail(&frames);
        }
        None
    }

    /// The `)` or `>` that closes the `(` or `<` at `o`, its kind counted
    /// from there; each bracket read once, at most [`CONTAINER_MOST`] + 1
    /// open at a time (th-yscks1: past that none of them closes, and
    /// proves nothing).
    fn bracket_close(&self, o: usize) -> Option<usize> {
        let known = |at: usize| self.memo.borrow().brackets.get(&pos(at)).copied();
        if let Some(close) = known(o) {
            return (close != NONE).then_some(close as usize);
        }
        let remember = |start: usize, close: Option<usize>| {
            if close.is_none_or(|c| c - start >= MEMO_MIN) && self.hold(entry::<u32, u32>()) {
                self.memo
                    .borrow_mut()
                    .brackets
                    .insert(pos(start), close.map_or(NONE, pos));
            }
        };
        let text = self.text;
        let open = text[o];
        let closer = if open == b'(' { b')' } else { b'>' };
        let mut frames: Vec<(usize, usize)> = vec![(o, o + 1)];
        'frames: while let Some(&(start, mut i)) = frames.last() {
            while i < text.len() {
                self.charge(1);
                let b = text[i];
                if b == open {
                    match known(i) {
                        Some(close) if close != NONE => {
                            i = close as usize + 1;
                            continue;
                        }
                        Some(_) => break,
                        None if frames.len() > CONTAINER_MOST => break,
                        None => {
                            let top = frames.len() - 1;
                            frames[top] = (start, i);
                            frames.push((i, i + 1));
                            continue 'frames;
                        }
                    }
                }
                if b == closer {
                    remember(start, Some(i));
                    frames.pop();
                    let Some(parent) = frames.last_mut() else {
                        return Some(i);
                    };
                    parent.1 = i + 1;
                    continue 'frames;
                }
                i += 1;
            }
            // Never closed (or too deep): neither is any bracket open
            // around it.
            for &(start, _) in &frames {
                remember(start, None);
            }
            return None;
        }
        None
    }

    /// Whether a string opens at `start` (a quote, or the backslash of an
    /// escaped one): the start of the text, or after `=`, `:`, `,`, `(`,
    /// `[` or `{` and white space. The last starts asked are kept: the
    /// quote of a kind a key stands after only moves on.
    fn opens(&self, start: usize) -> bool {
        let at = pos(start);
        let known = self
            .memo
            .borrow()
            .opens
            .iter()
            .flatten()
            .find(|(s, _)| *s == at)
            .map(|&(_, opens)| opens);
        if let Some(opens) = known {
            return opens;
        }
        let before = self.text.iter().take(start).rev();
        let spaces = before
            .clone()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        self.charge(spaces + 1);
        let opens = before
            .clone()
            .nth(spaces)
            .is_none_or(|b| matches!(b, b'=' | b':' | b',' | b'(' | b'[' | b'{'));
        let mut memo = self.memo.borrow_mut();
        let slot = memo.open_slot;
        memo.opens[slot] = Some((at, opens));
        memo.open_slot = (slot + 1) % memo.opens.len();
        opens
    }
}

/// Where the secret of a URL's user information stands (bn-3jfd): the
/// bytes after its first `:` (`user:secret`, the secret may hold more `:`),
/// to its end. `None` when it has no `:` (a user name alone).
///
/// The one reading of `user:secret` that the URL with a scheme
/// ([`super::Redactor::url`]) and the free-text rule
/// ([`Reader::userinfo_secrets`]) share.
#[must_use]
pub fn userinfo_secret(userinfo: &[u8]) -> Option<Range<usize>> {
    let colon = userinfo.iter().position(|&b| b == b':')?;
    Some(secret_after(colon, userinfo.len()))
}

/// The secret of user information whose first `:` is at `colon`.
///
/// Its `@` is at `at`: the bytes between them ([`userinfo_secret`]'s reading,
/// given the colon; th-2cwf26: the scanner keeps its run's first colon and
/// never reads the run again).
#[must_use]
pub const fn secret_after(colon: usize, at: usize) -> Range<usize> {
    colon + 1..at
}

/// Whether `b` may stand in an RFC 3986 host name.
///
/// `reg-name`: unreserved, `%` of a percent-encoding, sub-delims), or is a non-ASCII
/// byte (an internationalised name; fail closed). bn-3jfd: the one byte
/// class of a host, shared by the free-text rule and the URL grammar.
#[must_use]
pub const fn host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || b >= 0x80
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'%'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        )
}

/// Whether an RFC 3986 host can start with `b`: a [`host_byte`], or the
/// `[` of an IP literal (any bracket counts, closed or not: fail closed).
#[must_use]
pub const fn host_start_byte(b: u8) -> bool {
    host_byte(b) || b == b'['
}

/// Whether `b` may stand in the user information of a `user:secret@host`
/// token (bn-3jfd).
///
/// RFC 3986 `userinfo` (the bytes of a host name and `:`), and any non-ASCII
/// byte (an IRI's user name or password; fail closed). `@` is read apart.
#[must_use]
pub const fn userinfo_byte(b: u8) -> bool {
    host_byte(b) || b == b':'
}

impl Reader<'_> {
    /// The secret of every `user:secret@host` token of the text, in order
    /// and apart (bn-3jfd): the one structural rule of user information in
    /// free text, wherever the token stands (bare, quoted, in brackets,
    /// after `=` or `:`, glued to punctuation, after a URL's `//`).
    ///
    /// A token is a run of user-information bytes ([`userinfo_byte`]; a
    /// raw `@` in it is read through, as a password may hold one) up to an
    /// `@` that a host follows directly ([`Reader::host_at`]: any byte an
    /// RFC 3986 host may start with). After `//` (a URL's authority) any
    /// host will do. The
    /// secret is what follows the run's first `:` up to that `@`
    /// ([`userinfo_secret`]); a run with no `:` (`user@host`, an e-mail
    /// address) has none. A mask written in its place (`[REDACTED]`) holds
    /// no user-information byte, so a second pass finds nothing.
    ///
    /// Linear (th-2vw1tg): every byte is read once by the run and at most
    /// once more by a host (a host holds no `@`, so no two hosts overlap),
    /// all charged to [`Reader::work`]; each span is charged to
    /// [`Reader::hold`] before it is kept. A reader spent, or out of memory
    /// for a span, reads the rest of the text from the secret it is at as
    /// one secret (fail closed).
    ///
    /// th-29jt70: the secrets stream: nothing is kept per secret (the one
    /// read last is held back to join the next when they touch), so a
    /// caller merges them with its other spans as they come ([`merged`]).
    ///
    /// bn-14k3 (th-2j54c8): the token reader sees an `@` and no other
    /// spelling of it. The text is also read through its escapes
    /// ([`userinfo::read`]: decoded to a fixed point, judged, mapped back),
    /// so `alice%3Apw%40host`, a twice-encoded marker and a `/` or `\`
    /// between the user and the marker are found too; the secrets of both
    /// readings are one stream. A text too deep in escapes to judge is one
    /// secret, all of it.
    #[must_use]
    pub fn userinfo_secrets(&self) -> UserinfoSecrets<'_, '_> {
        UserinfoSecrets {
            tokens: Secrets {
                reader: self,
                at: 0,
                run: None,
                pending: None,
                done: false,
            }
            .peekable(),
            percent: DecodedSecrets {
                reader: self,
                state: Decoded::Fresh,
            }
            .peekable(),
        }
    }

    /// Whether a host starts right at `at` (after an `@`): the byte there
    /// can start an RFC 3986 host ([`host_start_byte`]: a name of one label
    /// or more, `%`, a mark or sub-delim, a bracket literal closed or not,
    /// a non-ASCII byte). White space or the end of the text after the `@`
    /// (`12:30@ the meeting`) is no host. One byte, charged to the work.
    fn host_at(&self, at: usize) -> bool {
        self.charge(1);
        self.step(1);
        self.text.get(at).is_some_and(|&b| host_start_byte(b))
    }
}

/// The user-information secrets of a text ([`Reader::userinfo_secrets`]): the
/// token reader's and the decoded reading's ([`userinfo`]), in order and
/// apart.
pub struct UserinfoSecrets<'r, 'a> {
    tokens: Peekable<Secrets<'r, 'a>>,
    percent: Peekable<DecodedSecrets<'r, 'a>>,
}

impl Iterator for UserinfoSecrets<'_, '_> {
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Range<usize>> {
        let (mut region, from_tokens) = match (self.tokens.peek(), self.percent.peek()) {
            (None, None) => return None,
            (Some(_), None) => (self.tokens.next()?, true),
            (Some(t), Some(p)) if t.start <= p.start => (self.tokens.next()?, true),
            (None | Some(_), Some(_)) => (self.percent.next()?, false),
        };
        // What touches or overlaps the region joins it, from the other
        // stream (each stream is apart in itself), and then from the first
        // again once the region grew. A stream is read ahead only when the
        // region reaches it.
        let (mut check_tokens, mut check_percent) = (!from_tokens, from_tokens);
        loop {
            if check_percent {
                check_percent = false;
                while let Some(more) = self.percent.next_if(|r| r.start <= region.end) {
                    region.end = region.end.max(more.end);
                    check_tokens = true;
                }
            } else if check_tokens {
                check_tokens = false;
                while let Some(more) = self.tokens.next_if(|r| r.start <= region.end) {
                    region.end = region.end.max(more.end);
                    check_percent = true;
                }
            } else {
                return Some(region);
            }
        }
    }
}

/// The secrets of the decoded reading ([`Reader::userinfo_secrets`], bn-14k3):
/// what [`userinfo::Reading::secrets`] finds in the text read through its
/// escapes (`%40`, `%3A`, `%2540`, `\` and `%5C`), computed when the first is
/// asked for and charged to the reader.
struct DecodedSecrets<'r, 'a> {
    reader: &'r Reader<'a>,
    state: Decoded<'a>,
}

/// Where [`DecodedSecrets`] is: not started, reading, or done.
enum Decoded<'a> {
    Fresh,
    /// The text read through its escapes, and where the cursor is in it.
    Reading(Box<(userinfo::Reading<'a>, userinfo::Cursor)>),
    /// The whole text is one secret, not yet given.
    Whole(Range<usize>),
    Done,
}

impl<'a> DecodedSecrets<'_, 'a> {
    /// Reads the text through its escapes: what is kept (the decoded copy, the
    /// map of the rounds) is charged to the reader before it is allocated
    /// (th-1hu33k); out of memory, the whole text is one secret (fail closed).
    fn start(&self) -> Decoded<'a> {
        let reader = self.reader;
        let text = reader.text;
        let len = text.len();
        if userinfo::has_escape(text) && !reader.hold(len) {
            return Decoded::Whole(0..len);
        }
        let reading = userinfo::read_within(text, reader.headroom());
        // A round of decoding reads the text once.
        reader.charge(len * reading.rounds());
        reader.step(len * reading.rounds());
        if reading.runaway() || !reader.hold(reading.kept_bytes()) {
            return Decoded::Whole(0..len);
        }
        Decoded::Reading(Box::new((reading, userinfo::Cursor::secrets())))
    }
}

impl Iterator for DecodedSecrets<'_, '_> {
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Range<usize>> {
        if matches!(self.state, Decoded::Fresh) {
            self.state = self.start();
        }
        match &mut self.state {
            Decoded::Fresh | Decoded::Done => None,
            Decoded::Whole(_) => {
                let Decoded::Whole(all) = std::mem::replace(&mut self.state, Decoded::Done) else {
                    return None;
                };
                Some(all)
            }
            Decoded::Reading(both) => {
                let (reading, cursor) = &mut **both;
                let found = cursor.next(reading);
                if found.is_none() {
                    self.state = Decoded::Done;
                }
                found
            }
        }
    }
}

/// The user-information secrets of a text, in order and apart, read as
/// they are asked for ([`Reader::userinfo_secrets`]).
pub struct Secrets<'r, 'a> {
    reader: &'r Reader<'a>,
    /// The next byte to read.
    at: usize,
    /// The run: its first `:`, and whether it starts a URL's authority.
    run: Option<(Option<usize>, bool)>,
    /// The secret read last, held back to join the next when they touch.
    pending: Option<Range<usize>>,
    done: bool,
}

impl Iterator for Secrets<'_, '_> {
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Range<usize>> {
        if self.done {
            return None;
        }
        let reader = self.reader;
        let text = reader.text;
        while self.at < text.len() {
            // A reader spent (its work or memory, by any caller) reads the
            // rest of the text from where it is as one secret (fail closed).
            if reader.spent() {
                self.done = true;
                let start = self.pending.take().map_or(self.at, |p| p.start);
                return Some(start..text.len());
            }
            let i = self.at;
            self.at += 1;
            let b = text[i];
            reader.charge(1);
            reader.step(1);
            if !(userinfo_byte(b) || b == b'@') {
                self.run = None;
                continue;
            }
            // th-2cwf26: the run keeps its first `:` (absolute) and whether
            // a `//` opens it (two bytes, read once per run); no step reads
            // back into it.
            let (colon, authority) = self.run.get_or_insert_with(|| {
                reader.charge(2);
                reader.step(2);
                (None, i >= 2 && &text[i - 2..i] == b"//")
            });
            if b == b':' && colon.is_none() {
                *colon = Some(i);
            }
            if b == b'@'
                && let Some(secret) = colon
                    .map(|colon| secret_after(colon, i))
                    .filter(|r| !r.is_empty())
                && (*authority || reader.host_at(i + 1))
            {
                match &mut self.pending {
                    Some(last) if last.end >= secret.start => last.end = last.end.max(secret.end),
                    _ => {
                        if let Some(out) = self.pending.replace(secret) {
                            return Some(out);
                        }
                    }
                }
            }
        }
        self.done = true;
        self.pending.take()
    }
}

/// The masked regions of a text, from two streams in order (th-29jt70).
///
/// The regions of its values ([`union`]: each with its first span and count)
/// and its user-information secrets ([`Reader::userinfo_secrets`]), merged
/// in one pass, no sort, nothing kept but the region being built.
///
/// A region that lies inside the one being built is masked by it and
/// dropped; one that overlaps it joins it (the count grows). `each` gets
/// each region, the first value span in it (`None`: secrets only) and how
/// many spans it has. Every item read is a step ([`steps`]).
pub fn merged(
    regions: &[(Range<usize>, usize, usize)],
    secrets: impl Iterator<Item = Range<usize>>,
    mut each: impl FnMut(Range<usize>, Option<usize>, usize),
) {
    let mut values = regions
        .iter()
        .map(|(r, first, count)| (r.clone(), Some(*first), *count))
        .peekable();
    let mut secrets = secrets.map(|r| (r, None, 1)).peekable();
    let mut building: Option<(Range<usize>, Option<usize>, usize)> = None;
    loop {
        let value_first = match (values.peek(), secrets.peek()) {
            (Some(v), Some(s)) => v.0.start <= s.0.start,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        let item = if value_first {
            values.next()
        } else {
            secrets.next()
        };
        let Some((range, first, count)) = item else {
            break;
        };
        count_steps(1);
        match &mut building {
            Some((region, _, _)) if range.end <= region.end && range.start >= region.start => {}
            Some((region, at, n)) if range.start < region.end => {
                region.end = range.end;
                *at = at.or(first);
                *n += count;
            }
            _ => {
                if let Some((region, at, n)) = building.replace((range, first, count)) {
                    each(region, at, n);
                }
            }
        }
    }
    if let Some((region, at, n)) = building {
        each(region, at, n);
    }
}

#[cfg(any(test, feature = "count-steps"))]
thread_local! {
    /// th-2cwf26, th-29jt70: the steps counted on this thread ([`steps`]).
    static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The bytes and spans the user-information scan and [`merged`] compared
/// on this thread, counted apart from any reader's work (test builds and
/// the `count-steps` feature): an uncharged loop shows.
#[cfg(any(test, feature = "count-steps"))]
#[must_use]
pub fn steps() -> u64 {
    STEPS.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "count-steps"))]
fn count_steps(n: usize) {
    STEPS.with(|s| s.set(s.get() + n as u64));
}

#[cfg(not(any(test, feature = "count-steps")))]
const fn count_steps(_n: usize) {}

/// The keys of a text, read as they are asked for ([`Reader::keys`]).
pub struct Keys<'r, 'a> {
    reader: &'r Reader<'a>,
    /// The next byte to read.
    at: usize,
    /// The quote bytes ahead that closed a string that was no key, or a
    /// key.
    closers: BTreeSet<u32>,
    /// The `[`/`{`, `(` and `<` open ([`Context`]), the last
    /// [`STACK_MOST`] of each.
    brackets: VecDeque<u32>,
    parens: VecDeque<u32>,
    angles: VecDeque<u32>,
    /// The last `"`, `'`, backtick after an even run of backslashes, and
    /// `"`, `'` after one.
    quotes: [Option<usize>; 5],
    /// The backslashes just read.
    run: usize,
    done: bool,
}

impl Keys<'_, '_> {
    /// Pushes the bracket at `i` on `stack`, its growth charged first (it
    /// is [`STACK_MOST`] at most: past it the oldest is forgotten); over
    /// budget it is not pushed (the reader is spent: no key is read on).
    fn push(reader: &Reader<'_>, stack: &mut VecDeque<u32>, i: usize) {
        if stack.len() == STACK_MOST {
            stack.pop_front();
        } else if stack.len() == stack.capacity() {
            let more = stack.capacity().max(4).min(STACK_MOST - stack.len());
            if !reader.hold(more * std::mem::size_of::<u32>()) {
                return;
            }
            stack.reserve_exact(more);
        }
        stack.push_back(pos(i));
    }

    /// The contexts open before the byte at `self.at`.
    fn context(&self) -> Context {
        let last = |stack: &VecDeque<u32>| stack.back().map(|&o| o as usize);
        Context {
            bracket: last(&self.brackets),
            paren: last(&self.parens),
            angle: last(&self.angles),
            quotes: self.quotes,
        }
    }

    /// Reads the byte at `i` into the contexts.
    fn step(&mut self, i: usize) {
        let reader = self.reader;
        let b = reader.text[i];
        match b {
            b'[' | b'{' => Self::push(reader, &mut self.brackets, i),
            b']' | b'}' => {
                self.brackets.pop_back();
            }
            b'(' => Self::push(reader, &mut self.parens, i),
            b')' => {
                self.parens.pop_back();
            }
            b'<' => Self::push(reader, &mut self.angles, i),
            b'>' => {
                self.angles.pop_back();
            }
            b'"' | b'\'' | b'`' => {
                let kind = match b {
                    b'"' => 0,
                    b'\'' => 1,
                    _ => 2,
                };
                if self.run.is_multiple_of(2) {
                    self.quotes[kind] = Some(i);
                }
                if self.run == 1 && kind < 2 {
                    self.quotes[kind + 3] = Some(i);
                }
            }
            _ => {}
        }
        self.run = if b == b'\\' { self.run + 1 } else { 0 };
    }

    /// Drops the closers behind `i`.
    fn pass_closers(&mut self, i: usize) {
        let at = pos(i);
        let mut freed = 0;
        while self.closers.first().is_some_and(|&c| c < at) {
            self.closers.pop_first();
            freed += entry::<u32, ()>();
        }
        self.reader.release(freed);
    }
}

impl Iterator for Keys<'_, '_> {
    type Item = Key;

    fn next(&mut self) -> Option<Key> {
        let reader = self.reader;
        let text = reader.text;
        while !self.done && self.at < text.len() {
            let i = self.at;
            reader.prune_spaces(i);
            if reader.spent() {
                self.done = true;
                return Some(Key {
                    start: i,
                    end: i,
                    separator: i,
                    name: None,
                    quote: None,
                    escaped: false,
                    enclosing: None,
                    context: Context::default(),
                    rest: true,
                });
            }
            reader.charge(1);
            self.pass_closers(i);
            let mut found = if matches!(text[i], b'"' | b'\'') {
                reader.quoted_key(i, &mut self.closers)
            } else if name_char(text, i) != 0 && !name_char_before(text, i) {
                reader.bare_key(i)
            } else {
                None
            };
            // The contexts before `i` are the ones before the backslash of
            // an escaped key at `i - 1`: a backslash opens or closes none.
            if let Some(key) = &mut found {
                key.context = self.context();
            }
            self.step(i);
            self.at = i + 1;
            if let Some(key) = found {
                reader.prune(key.start);
                return Some(key);
            }
        }
        self.done = true;
        None
    }
}

/// One part of a value ([`Reader::part_end`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A quoted string (`"v"`, `'v'`), or an escaped one (`\"v\"`): its
    /// quote and the bytes inside.
    Quoted(u8, usize, usize),
    /// Anything else: a word run, a container, a backtick string, a
    /// backslash run, a mask.
    Other,
}

/// Bytes a header field's value reads through between its parts.
const fn filler(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'&')
}

/// Whether a white space character outside ASCII (a no-break space, an em
/// space) starts at `i`, as a word splitter sees it.
fn unicode_space(text: &[u8], i: usize) -> bool {
    let len = utf8_len(text[i]);
    len > 1
        && text
            .get(i..i + len)
            .and_then(|c| std::str::from_utf8(c).ok())
            .and_then(|c| c.chars().next())
            .is_some_and(char::is_whitespace)
}

/// The bytes of the UTF-8 character a lead byte `b` starts (1 for any
/// other byte).
const fn utf8_len(b: u8) -> usize {
    match b {
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => 1,
    }
}

/// Most wrapper characters read around a bare name or value
/// ([`super::WRAPPERS`]).
pub const WRAP_MOST: usize = 4;

/// The bytes of the whole run of wrapper characters at `at`, past
/// [`WRAP_MOST`] (bn-oex6: a run longer than the cap is read through, never
/// stopped in).
fn wrapper_run_whole(text: &[u8], at: usize) -> usize {
    let mut len = 0;
    loop {
        let width = wrapper_char(text, at + len);
        if width == 0 {
            return len;
        }
        len += width;
    }
}

/// The bytes of the wrapper character ([`super::WRAPPERS`]) at `at`; 0 when
/// there is none.
fn wrapper_char(text: &[u8], at: usize) -> usize {
    let rest = &text[at.min(text.len())..];
    let width = match rest.first() {
        None => return 0,
        Some(b) if b.is_ascii() => 1,
        Some(0xC0..=0xDF) => 2,
        Some(0xE0..=0xEF) => 3,
        Some(_) => 4,
    };
    rest.get(..width)
        .and_then(|c| std::str::from_utf8(c).ok())
        .and_then(|c| c.chars().next())
        .filter(|c| super::WRAPPERS.contains(c))
        .map_or(0, |_| width)
}

/// The end of a header field's bare value that starts at `k`.
///
/// [`End::Field`], bn-13yf round 10, fail closed: the value runs past its
/// line break (`Bearer` on one line, the token on the next; a Digest answer
/// folded over lines) up to a line that starts a new `Name:` field or is
/// blank; with neither, to the end of the text.
#[must_use]
pub fn field_end(text: &[u8], k: usize) -> usize {
    let line_break = |from: usize| {
        text[from..]
            .iter()
            .position(|b| matches!(b, b'\n' | b'\r'))
            .map(|e| from + e)
    };
    let Some(mut end) = line_break(k) else {
        return text.len();
    };
    loop {
        let mut start = end;
        if text.get(start) == Some(&b'\r') {
            start += 1;
        }
        if text.get(start) == Some(&b'\n') {
            start += 1;
        }
        if start >= text.len() {
            return text.len();
        }
        let line_end = line_break(start).unwrap_or(text.len());
        let line = &text[start..line_end];
        let name_len = line.iter().take_while(|&&c| name_byte(c)).count();
        let starts_field = name_len > 0
            && line[name_len..]
                .iter()
                .find(|&&c| !matches!(c, b' ' | b'\t'))
                == Some(&b':');
        if line.trim_ascii().is_empty() || starts_field {
            return end;
        }
        end = line_end;
        if end >= text.len() {
            return text.len();
        }
    }
}

/// One spelling of a key for the redaction matrices (bn-13yf round 14): the
/// text between its quotes, and the name it decodes to (`None`: it must be
/// taken for a sensitive name, fail closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spelling {
    /// The key as written between `"` quotes.
    pub written: String,
    /// The name a JSON reader sees, worked out here without [`decode_key`].
    pub decoded: Option<String>,
    /// It imitates the name (a lookalike letter, an emoji inside): its
    /// value must be withheld like the name's (bn-13yf round 14).
    pub imitates: bool,
}

impl Spelling {
    /// The key as written between escaped quotes (`\"..\"`, JSON shown inside
    /// a string): every backslash doubled.
    #[must_use]
    pub fn escaped(&self) -> String {
        self.written.replace('\\', "\\\\")
    }
}

/// Every spelling of `name` (ASCII) the matrices of every layer read.
///
/// So a layer cannot test fewer: one character as `\u00xx` (every position of a
/// name of at most 8 characters, the first, middle and last of a longer
/// one), in lower and upper case hex; every character escaped; `\/` inside;
/// a valid surrogate pair (an emoji) after it and one inside it; a non-ASCII
/// lookalike of its first and its last letter (escaped, and raw): these
/// imitate the name ([`Spelling::imitates`]); and ones that must be taken
/// for sensitive: a lone surrogate, an unknown escape, a zero-width space,
/// and a key over [`KEY_MOST`] bytes.
#[must_use]
pub fn spellings(name: &str) -> Vec<Spelling> {
    let chars: Vec<char> = name.chars().collect();
    let escape = |c: char, upper: bool| {
        if upper {
            format!("\\u{:04X}", u32::from(c))
        } else {
            format!("\\u{:04x}", u32::from(c))
        }
    };
    let with = |at: usize, replacement: &str| -> String {
        chars
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if i == at {
                    replacement.to_owned()
                } else {
                    c.to_string()
                }
            })
            .collect()
    };
    let same = |written: String| Spelling {
        written,
        decoded: Some(name.to_owned()),
        imitates: false,
    };
    let mut out = Vec::new();
    let positions: Vec<usize> = if chars.len() <= 8 {
        (0..chars.len()).collect()
    } else {
        vec![0, chars.len() / 2, chars.len() - 1]
    };
    for &at in &positions {
        out.push(same(with(at, &escape(chars[at], false))));
        out.push(same(with(at, &escape(chars[at], true))));
    }
    out.push(same(chars.iter().map(|&c| escape(c, false)).collect()));
    out.push(same(chars.iter().map(|&c| escape(c, true)).collect()));
    let half = chars.len() / 2;
    let (head, tail): (String, String) = (
        chars[..half].iter().collect(),
        chars[half..].iter().collect(),
    );
    out.push(Spelling {
        written: format!("{head}\\/{tail}"),
        decoded: Some(format!("{head}/{tail}")),
        imitates: false,
    });
    out.push(Spelling {
        written: format!("{name}\\ud83d\\ude00"),
        decoded: Some(format!("{name}\u{1f600}")),
        imitates: true,
    });
    // An emoji inside the name, raw.
    out.push(Spelling {
        written: format!("{head}\u{1f600}{tail}"),
        decoded: Some(format!("{head}\u{1f600}{tail}")),
        imitates: true,
    });
    // A lookalike of its last letter and of its first, escaped and raw.
    let letters = [
        chars.iter().rposition(char::is_ascii_alphabetic),
        chars.iter().position(char::is_ascii_alphabetic),
    ];
    for at in letters.into_iter().flatten() {
        let look = lookalike(chars[at]);
        let decoded: String = with(at, &look.to_string());
        out.push(Spelling {
            written: with(at, &escape(look, false)),
            decoded: Some(decoded.clone()),
            imitates: true,
        });
        out.push(Spelling {
            written: decoded.clone(),
            decoded: Some(decoded),
            imitates: true,
        });
    }
    for broken in ["\\ud800", "\\q", "\\u12", "\\u200b"] {
        out.push(Spelling {
            written: format!("{head}{broken}{tail}"),
            decoded: None,
            imitates: false,
        });
    }
    out.push(Spelling {
        written: format!("{name}{}", "_".repeat(KEY_MOST)),
        decoded: None,
        imitates: false,
    });
    out
}

/// A non-ASCII letter (in the Basic Multilingual Plane: no surrogate pair)
/// that looks like the ASCII letter `c`: its Cyrillic or Greek lookalike
/// from [`super::CONFUSABLES`] when it has one, else its fullwidth form.
fn lookalike(c: char) -> char {
    super::CONFUSABLES
        .iter()
        .find(|(_, ascii)| *ascii == c)
        .map_or_else(
            || char::from_u32(u32::from(c) + 0xFEE0).unwrap_or(c),
            |&(look, _)| look,
        )
}

/// `name` wrapped as bare text wraps a key (bn-13yf round 15).
///
/// For the matrices of every layer: bare, in one and two backticks, `*`, `**`, `_`,
/// `~~`, `[]`, `()`, `<>`, `{}`, guillemets, corner brackets, and mixed
/// (`` **`name`** ``).
#[must_use]
pub fn wrapped(name: &str) -> Vec<String> {
    [
        ("", ""),
        ("`", "`"),
        ("``", "``"),
        ("*", "*"),
        ("**", "**"),
        ("_", "_"),
        ("~~", "~~"),
        ("[", "]"),
        ("(", ")"),
        ("<", ">"),
        ("{", "}"),
        ("\u{ab}", "\u{bb}"),
        ("\u{2039}", "\u{203a}"),
        ("\u{300c}", "\u{300d}"),
        ("\u{300e}", "\u{300f}"),
        ("**`", "`**"),
        ("_`", "`_"),
    ]
    .iter()
    .map(|(open, close)| format!("{open}{name}{close}"))
    .collect()
}

/// Bare words that name no secret, for the wrapped matrices: wrapped, they
/// keep their value (the wrapper rule widens no further).
pub const KEPT_WORDS: &[&str] = &["name", "title", "status", "count"];

/// One case of the header-kind matrices (bn-13yf round 16): a field name
/// in one spelling and a multi-word or multi-cookie value.
#[derive(Debug, Clone)]
pub struct FieldCase {
    /// The text a layer is given.
    pub text: String,
    /// Value tokens none of which may survive.
    pub secrets: Vec<&'static str>,
    /// Words a layer that masks a field by its kind keeps: the scheme word
    /// of an authorization field, a `Set-Cookie` field's attributes.
    pub kept: Vec<&'static str>,
    /// The kind of the case: a field name in one spelling and one way of
    /// writing the value after it. Every kind has one
    /// case for each value; [`sampled_field_cases`] keeps one of them.
    pub kind: usize,
    /// Which value of the matrix the case carries.
    pub value: usize,
}

/// The field names of the header-kind matrices: `(name, set_cookie,
/// authorization)`.
const FIELD_NAMES: &[(&str, bool, bool)] = &[
    ("Authorization", false, true),
    ("authorization", false, true),
    ("Proxy-Authorization", false, true),
    ("proxy_authorization", false, true),
    ("X-Authorization", false, true),
    ("Cookie", false, false),
    ("cookie", false, false),
    ("Set-Cookie", true, false),
    ("set_cookie", true, false),
];

/// Values of the header-kind matrices: `(value, secrets, scheme, attributes)`.
type FieldValue = (
    &'static str,
    &'static [&'static str],
    Option<&'static str>,
    &'static [&'static str],
);
const FIELD_VALUES: &[FieldValue] = &[
    (
        "Digest realm=RLM16X, nonce=NNC16X, response=RSP16X",
        &["RLM16X", "NNC16X", "RSP16X"],
        Some("Digest"),
        &[],
    ),
    ("Basic BSC16X", &["BSC16X"], Some("Basic"), &[]),
    ("Bearer BRR16X", &["BRR16X"], Some("Bearer"), &[]),
    (
        "a=CKA16X; b=CKB16X; c=CKC16X",
        &["CKA16X", "CKB16X", "CKC16X"],
        None,
        &[],
    ),
    (
        "a=CKA16X; b=CKB16X; Path=/; HttpOnly",
        &["CKA16X", "CKB16X"],
        None,
        &["Path=/", "HttpOnly"],
    ),
    (
        "sid=SID16X; Path=/; HttpOnly",
        &["SID16X"],
        None,
        &["Path=/", "HttpOnly"],
    ),
    (
        "sid=SID16X; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly",
        &["SID16X"],
        None,
        &["Path=/", "Secure", "HttpOnly"],
    ),
];

/// How a value is written after a field name in one case.
type Shape = Box<dyn Fn(&str) -> String>;

/// The header-kind matrix (bn-13yf round 16).
///
/// Every field name
/// (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, a suffix
/// form) in every spelling (bare; quoted and escaped-quoted, its escapes
/// and lookalikes; wrapped, the name and a lookalike) by every multi-word
/// value (`Digest realm=.., nonce=..`, `Basic x`, `Bearer x`) and
/// multi-cookie value (with and without attributes).
#[must_use]
pub fn field_cases() -> Vec<FieldCase> {
    let mut out = Vec::new();
    for (name_index, &(name, set_cookie, authorization)) in FIELD_NAMES.iter().enumerate() {
        let spellings: Vec<Spelling> = spellings(name)
            .into_iter()
            .filter(|s| s.imitates || s.decoded.as_deref() == Some(name))
            .collect();
        let mut bare: Vec<String> = vec![name.to_owned()];
        bare.extend(
            spellings
                .iter()
                // A lookalike written raw (an emoji inside is no bare name).
                .filter(|s| {
                    s.imitates
                        && s.written.chars().all(|c| {
                            c.is_ascii_alphanumeric()
                                || c == '-'
                                || c == '_'
                                || (!c.is_ascii() && c.is_alphanumeric())
                        })
                })
                .map(|s| s.written.clone()),
        );
        let mut texts: Vec<Shape> = Vec::new();
        for key in bare.iter().flat_map(|b| wrapped(b)) {
            texts.push(Box::new(move |v| format!("see {key}: {v}")));
        }
        for key in &bare {
            let key = key.clone();
            texts.push(Box::new(move |v| format!("see {key}={v}")));
        }
        for s in &spellings {
            let (written, escaped) = (s.written.clone(), s.escaped());
            texts.push(Box::new(move |v| {
                format!("got {{\"{written}\": \"{v}\"}} ok")
            }));
            texts.push(Box::new(move |v| {
                format!("got \"{{\\\"{escaped}\\\": \\\"{v}\\\"}}\" ok")
            }));
        }
        for (value_index, &(value, secrets, scheme, attributes)) in FIELD_VALUES.iter().enumerate()
        {
            let mut kept = Vec::new();
            if authorization {
                kept.extend(scheme);
            }
            if set_cookie {
                kept.extend(attributes);
            }
            for (shape_index, text) in texts.iter().enumerate() {
                out.push(FieldCase {
                    text: text(value),
                    secrets: secrets.to_vec(),
                    kept: kept.clone(),
                    kind: name_index * 100_000 + shape_index,
                    value: value_index,
                });
            }
        }
    }
    out
}

/// Whether this run is a full one: `TEAPOT_FULL_TESTS` is set and not `0`.
///
/// (bn-2v9p) A default run reads a deterministic sample of each generated
/// case set ([`sampled_field_cases`], [`sample`], [`parts_cases_wanted`]) and
/// the hostile-body memory tests use small bodies; a full run reads every
/// case at its full size. `just check` runs the default. The full run
/// is `just soak` (the CI job "soak", on pushes to main), which sets
/// `TEAPOT_FULL_TESTS=1` for these tests, and a hand run.
#[must_use]
pub fn full_tests() -> bool {
    std::env::var_os("TEAPOT_FULL_TESTS").is_some_and(|v| !v.is_empty() && v != "0")
}

/// The rotating offset of a sampled run: `TEAPOT_SAMPLE_OFFSET`, else the
/// day.
///
/// Days since the epoch: so a run is reproducible within a day and the
/// sample turns from day to day. The tests print it, so a failure can be
/// rerun with the same sample.
#[must_use]
pub fn sample_offset() -> usize {
    std::env::var("TEAPOT_SAMPLE_OFFSET")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            usize::try_from(secs / 86_400).unwrap_or(0)
        })
}

/// Every `stride`th case of `cases`, starting at [`sample_offset`] modulo
/// the stride.
#[must_use]
pub fn sample<T>(cases: Vec<T>, stride: usize) -> Vec<T> {
    let first = sample_offset() % stride.max(1);
    cases
        .into_iter()
        .skip(first)
        .step_by(stride.max(1))
        .collect()
}

/// [`field_cases`] for a default run.
///
/// Of the cases of each kind, the one
/// whose value index is the kind plus [`sample_offset`] modulo the number of
/// values. Every kind (every name spelling in every wrapper and form) is in
/// the sample once, every value turns through the kinds, and the offset
/// turns which value a kind meets. A full run ([`full_tests`]): every case.
#[must_use]
pub fn sampled_field_cases() -> Vec<FieldCase> {
    let all = field_cases();
    if full_tests() {
        return all;
    }
    let (values, offset) = (FIELD_VALUES.len(), sample_offset());
    all.into_iter()
        .filter(|c| c.value == (c.kind + offset) % values)
        .collect()
}

/// The secret of the container matrix ([`container_cases`]).
pub const CONTAINER_SECRET: &str = "CTNR0X6";

/// One case of the container matrix (bn-oex6).
#[derive(Debug, Clone)]
pub struct ContainerCase {
    /// The text a layer is given.
    pub text: String,
    /// Whether [`CONTAINER_SECRET`] must be withheld (a sensitive key) or
    /// kept (a word of [`KEPT_WORDS`]).
    pub withheld: bool,
}

/// Container values (`S` is the secret): a list, a list after another item,
/// an object, a list of objects, three levels and more, quotes, escaped
/// quotes, a backslash run and brackets inside strings, spacing, bare
/// items, single quotes, lines; and ones that never close (cut, the other
/// kind of bracket, nested past [`CONTAINER_MOST`]).
fn container_values() -> Vec<String> {
    let deep = CONTAINER_MOST + 6;
    [
        r#"["S"]"#.to_owned(),
        r#"["a","S"]"#.to_owned(),
        r#"{"a":"S"}"#.to_owned(),
        r#"[{"t":"S"}]"#.to_owned(),
        r#"{"a":[{"b":["S"]}]}"#.to_owned(),
        r#"["x\"]","S"]"#.to_owned(),
        r#"{"a":"}{][","b":"S"}"#.to_owned(),
        r#"["\\","S"]"#.to_owned(),
        r#"[ "a" , "S" ]"#.to_owned(),
        "[a, S]".to_owned(),
        "{a: S}".to_owned(),
        "['x]', 'S']".to_owned(),
        "[\n  \"a\",\n  \"S\"\n]".to_owned(),
        r#"["a", "S""#.to_owned(),
        r#"[{"a":"S"]"#.to_owned(),
        format!("{}\"S\"{}", "[".repeat(deep), "]".repeat(deep)),
    ]
    .into_iter()
    .map(|v| v.replace('S', CONTAINER_SECRET))
    .collect()
}

/// The container matrix (bn-oex6).
///
/// Every sensitive name (and the words of
/// [`KEPT_WORDS`], which keep the value) by every container value
/// ([`container_values`]), the key bare with `:`, `=` and spacing, wrapped,
/// quoted as JSON and escaped-quoted (JSON shown inside a string), and the
/// value wrapped.
#[must_use]
pub fn container_cases() -> Vec<ContainerCase> {
    let sensitive = super::sensitive_exact_names()
        .iter()
        .chain(super::sensitive_name_parts())
        .map(|n| (*n, true));
    let kept = KEPT_WORDS.iter().map(|n| (*n, false));
    let mut out = Vec::new();
    for (name, withheld) in sensitive.chain(kept) {
        for value in container_values() {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            for text in [
                format!("see {name}: {value} ok"),
                format!("see {name}={value} ok"),
                format!("see {name} :{value} ok"),
                format!("see **{name}**: {value} ok"),
                format!("see {name}: **{value}** ok"),
                format!("got {{\"{name}\": {value}}} ok"),
                format!("got \"{{\\\"{name}\\\": {escaped}}}\" ok"),
            ] {
                out.push(ContainerCase { text, withheld });
            }
        }
    }
    out
}

/// The wrapper-count matrix (bn-oex6, th-iio7gz).
///
/// Every sensitive name (and the words of [`KEPT_WORDS`], which keep the
/// value) with 0 to [`WRAP_MOST`] + 2 wrapper characters (`*`, `_`, `~`,
/// `«`, `「`) before the value, and as many after a bare key; the value a
/// list or an object, closed or cut, a word, a quoted string, or a mask
/// already there; the key bare, quoted as JSON and escaped-quoted (JSON
/// shown inside a string).
#[must_use]
pub fn wrapper_count_cases() -> Vec<ContainerCase> {
    let sensitive = super::sensitive_exact_names()
        .iter()
        .chain(super::sensitive_name_parts())
        .map(|n| (*n, true));
    let kept = KEPT_WORDS.iter().map(|n| (*n, false));
    let values = [
        r#"["S"]"#,
        r#"{"a":"S"}"#,
        r#"["a", "S""#,
        r#"{"a":"S""#,
        "S",
        r#""S""#,
        "[REDACTED]",
    ]
    .map(|v| v.replace('S', CONTAINER_SECRET));
    let mut out = Vec::new();
    for (name, withheld) in sensitive.chain(kept) {
        for wrapper in ["*", "_", "~", "\u{ab}", "\u{300c}"] {
            for count in 0..=WRAP_MOST + 2 {
                let run = wrapper.repeat(count);
                for value in &values {
                    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
                    // A mask holds no secret: it is there for idempotence,
                    // under a sensitive name.
                    if !withheld && !value.contains(CONTAINER_SECRET) {
                        continue;
                    }
                    for text in [
                        format!("see {name}: {run}{value} ok"),
                        format!("see {name}={run}{value} ok"),
                        format!("see {run}{name}{run}: {value} ok"),
                        format!("got {{\"{name}\": {run}{value}}} ok"),
                        format!("got \"{{\\\"{name}\\\": {run}{escaped}}}\" ok"),
                    ] {
                        out.push(ContainerCase { text, withheld });
                    }
                }
            }
        }
    }
    out
}

/// The backslash matrix (bn-oex6, th-rvg6ax).
///
/// Every sensitive name (and the words of [`KEPT_WORDS`], which keep the
/// value) with a container value holding a run of 1 to 4 backslashes
/// before `[`, `{`, `]`, `}`, `"` or `'`, outside and inside a quoted
/// string, in a list and in an object, closed, closed by the other kind,
/// cut, and nested past [`CONTAINER_MOST`]; the key bare, quoted as JSON
/// and escaped-quoted (JSON shown inside a string).
#[must_use]
pub fn backslash_cases() -> Vec<ContainerCase> {
    let sensitive = super::sensitive_exact_names()
        .iter()
        .chain(super::sensitive_name_parts())
        .map(|n| (*n, true));
    let kept = KEPT_WORDS.iter().map(|n| (*n, false));
    let s = CONTAINER_SECRET;
    let deep = CONTAINER_MOST + 6;
    let mut values = Vec::new();
    for run in 1..=4 {
        let run = "\\".repeat(run);
        for c in ['[', '{', ']', '}', '"', '\''] {
            let hole = format!("{run}{c}x");
            for (shape, close) in [
                (format!("[{hole}] {s}"), ']'),
                (format!("[\"{hole}\", \"{s}\""), ']'),
                (format!("{{\"a\": {hole}, \"b\": \"{s}\""), '}'),
                (format!("{{\"a\": \"{hole}\", \"b\": \"{s}\""), '}'),
            ] {
                let other = if close == ']' { '}' } else { ']' };
                values.push(format!("{shape}{close}"));
                values.push(format!("{shape}{other}"));
                values.push(shape.clone());
                values.push(format!(
                    "{}{shape}{close}{}",
                    "[".repeat(deep),
                    "]".repeat(deep)
                ));
            }
        }
    }
    let mut out = Vec::new();
    for (name, withheld) in sensitive.chain(kept) {
        for value in &values {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            for text in [
                format!("see {name}: {value} ok"),
                format!("got {{\"{name}\": {value}}} ok"),
                format!("got \"{{\\\"{name}\\\": {escaped}}}\" ok"),
            ] {
                out.push(ContainerCase { text, withheld });
            }
        }
    }
    out
}

/// The unproven-value matrix (bn-oex6, th-1ewnco and th-18kb3v).
///
/// Every sensitive name (and the words of [`KEPT_WORDS`], which keep the
/// value) with a value whose close cannot be proven, the secret on the
/// second or a later line (a container cut, closed by the other kind,
/// nested past [`CONTAINER_MOST`], holding a backslash outside a string;
/// a quoted string after wrappers never closed), and values that start
/// with a mask and go on (`[REDACTED]X`, `*[REDACTED]X`,
/// `[REDACTED][REDACTED]X`, a non-ASCII letter after it, a mask in a
/// wrapper, quoted); the key bare, wrapped, quoted as JSON and
/// escaped-quoted (JSON shown inside a string).
#[must_use]
pub fn unproven_cases() -> Vec<ContainerCase> {
    let sensitive = super::sensitive_exact_names()
        .iter()
        .chain(super::sensitive_name_parts())
        .map(|n| (*n, true));
    let kept = KEPT_WORDS.iter().map(|n| (*n, false));
    let s = CONTAINER_SECRET;
    let deep = "[".repeat(CONTAINER_MOST + 6);
    let mut values = Vec::new();
    for gap in ["\n", "\n\n", "\r\n", "\nnext line\n"] {
        values.extend([
            format!("[{gap}\"{s}\""),
            format!("[\"a\",{gap}\"{s}\""),
            format!("{{\"a\":{gap}\"{s}\""),
            format!("[{gap}\"{s}\"}}"),
            format!("{{\"a\": [{gap}\"{s}\"}}"),
            format!("{deep}{gap}\"{s}\""),
            format!("[\\[x]{gap}{s}]"),
            format!("[x\\{gap}{s}]"),
            format!("**\"x{gap}{s}"),
            format!("*'x{gap}{s}"),
            format!("\"x{gap}{s}"),
        ]);
    }
    for mark in [
        "[REDACTED]",
        "[REDACTED][REDACTED]",
        "*[REDACTED]",
        "**[REDACTED]",
    ] {
        values.extend([
            format!("{mark}{s}"),
            format!("{mark}\u{e9}{s}"),
            format!("{mark}[{s}]"),
            format!("\"{mark}{s}\""),
            format!("`{mark}{s}`"),
        ]);
    }
    let mut out = Vec::new();
    for (name, withheld) in sensitive.chain(kept) {
        for value in &values {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            for text in [
                format!("see {name}: {value} ok"),
                format!("see {name}={value}"),
                format!("see **{name}**: {value} ok"),
                format!("got {{\"{name}\": {value}}} ok"),
                format!("got \"{{\\\"{name}\\\": {escaped}}}\" ok"),
            ] {
                out.push(ContainerCase { text, withheld });
            }
        }
    }
    out
}

/// Keys that are other names, not lookalikes (bn-13yf round 14).
///
/// Non-ASCII
/// names whose ASCII projection names no secret, escaped and raw. Their
/// value must be kept: the lookalike rule widens no further than this.
#[must_use]
pub fn kept_spellings() -> Vec<Spelling> {
    let names = [
        "\u{0438}\u{043c}\u{044f}",
        "\u{540d}\u{524d}",
        "caf\u{e9}",
        "na\u{ef}ve",
        "a\u{f1}o",
        "gr\u{f6}\u{df}e",
        "\u{65e5}\u{4ed8}",
        "\u{03b5}\u{03bb}\u{03bb}\u{03b7}\u{03bd}\u{03b9}\u{03ba}\u{03ac}",
    ];
    let mut out = Vec::new();
    for name in names {
        let escaped: String = name
            .chars()
            .map(|c| {
                if c.is_ascii() {
                    c.to_string()
                } else {
                    format!("\\u{:04x}", u32::from(c))
                }
            })
            .collect();
        for written in [name.to_owned(), escaped] {
            out.push(Spelling {
                written,
                decoded: Some(name.to_owned()),
                imitates: false,
            });
        }
    }
    out
}

/// th-27rme1: JSON fragments shown as text, around a bare sensitive pair.
///
/// Their escaped quotes read as a quoted key across the fragments:
/// `x["\"", "password=S", "\":"]`, after each prefix (none, a word, a BOM,
/// a no-break space, an ideographic space, a log prefix), bare and as the
/// string of a JSON document. The canary is [`CONTAINER_SECRET`]; each is
/// withheld.
#[must_use]
pub fn fragment_cases() -> Vec<ContainerCase> {
    let s = CONTAINER_SECRET;
    let mut out = Vec::new();
    for prefix in ["", "x", "\u{feff}", "\u{a0}", "\u{3000}", "log: "] {
        for inner in [
            format!(r#"{prefix}["\"", "password={s}", "\":"]"#),
            format!(r#"{prefix}["\"", "password={s}"]"#),
            format!(r#"{prefix}["\"", "note password={s} x", "\":"]"#),
            format!(r#"{prefix}{{"a":"\"", "b":"token={s}", "c":"\":"}}"#),
        ] {
            let shown = serde_json::to_string(&inner).unwrap_or_default();
            out.push(ContainerCase {
                text: format!(r#"{{"note":{shown}}}"#),
                withheld: true,
            });
            out.push(ContainerCase {
                text: inner,
                withheld: true,
            });
        }
    }
    out
}

/// The canary every part of a generated value carries (th-1p6cny,
/// [`parts_case`]).
pub const PART_SECRET: &str = "PRT0X7";

/// The kept text after a generated value's delimiter ([`parts_case`]).
pub const PART_KEPT: &str = "KEEP0X7";

/// The sensitive name forms of [`parts_case`]: bare, wrapped (Markdown,
/// backtick), JSON-quoted and escaped.
pub const PART_NAMES: &[&str] = &[
    "password",
    "**password**",
    "`token`",
    "\"password\"",
    "\\\"password\\\"",
    "'api_key'",
];

/// The separators of [`parts_case`].
pub const PART_SEPARATORS: &[&str] = &["=", ":", ": ", " = "];

/// The delimiters that end a generated value ([`parts_case`]).
pub const PART_DELIMITERS: &[&str] = &[" ", ",", ";", "&", "\n", "\t", "\u{a0}"];

/// The parts of [`parts_case`]: its text (`#` is the canary), and whether
/// it closes in plain text and in escaped text (JSON shown inside a
/// string).
pub const PARTS: &[(&str, bool, bool)] = &[
    // Words, plain and not ASCII.
    ("a#b", true, true),
    ("\u{e9}#\u{fc}", true, true),
    ("#\u{2014}x", true, true),
    // Containers of both kinds, closed and cut.
    ("[#]", true, true),
    ("{a:#}", true, true),
    ("[\"#\"]", true, false),
    ("{\"a\":\"#\"}", true, false),
    ("{\\\"a\\\":\\\"#\\\"}", false, true),
    ("[#", false, false),
    ("{\"a\":\"#", false, false),
    // Strings of every quote, closed and cut.
    ("\"#\"", true, true),
    ("\"#", false, false),
    ("'#'", true, true),
    ("'#", false, false),
    ("`#`", true, true),
    ("`#", false, false),
    ("\\\"#\\\"", true, true),
    ("\\\"#", false, false),
    // Wrapper runs.
    ("**#", true, true),
    ("\u{ab}#\u{bb}", true, true),
    ("__#__", true, true),
    // A mask.
    ("[REDACTED]#", true, true),
    // Backslash runs.
    ("\\#", true, true),
    ("\\\\#", true, true),
    ("\\\\\\#", true, true),
    // th-27rme1: a prefix and a JSON fragment list with escaped quotes
    // around a bare sensitive pair (its escaped quotes read as a key whose
    // value is a quote never closed: the end is not provable).
    ("x[\"\\\"\", \"password=#\", \"\\\":\"]", false, false),
    // Closing brackets no context opened.
    ("]#", true, true),
    ("}#", true, true),
    (")#", true, true),
    (">#", true, true),
];

/// One generated value under a sensitive name (th-1p6cny).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartsCase {
    /// `name` `separator` the parts glued with no delimiter between them,
    /// a delimiter, then `ok=` [`PART_KEPT`].
    pub text: String,
    /// Every part closes, so the value's end is provable and the kept text
    /// must survive.
    pub provable: bool,
    /// The delimiter is white space: a path that reads the text as words
    /// (a word with `=` read as a query, where `,` and `;` join) keeps the
    /// kept text only then.
    pub spaced: bool,
}

/// The case of name form `name`, separator `separator`, the parts
/// `parts` and the delimiter `delimiter` (each an index into its list,
/// taken modulo its length): every part carries [`PART_SECRET`].
#[must_use]
pub fn parts_case(name: usize, separator: usize, parts: &[usize], delimiter: usize) -> PartsCase {
    let name = PART_NAMES[name % PART_NAMES.len()];
    let escaped = name.starts_with('\\');
    let mut text = format!(
        "{name}{}",
        PART_SEPARATORS[separator % PART_SEPARATORS.len()]
    );
    let mut provable = true;
    for &p in parts {
        let (part, plain, esc) = PARTS[p % PARTS.len()];
        text.push_str(&part.replace('#', PART_SECRET));
        provable &= if escaped { esc } else { plain };
    }
    let delimiter = PART_DELIMITERS[delimiter % PART_DELIMITERS.len()];
    text.push_str(delimiter);
    text.push_str("ok=");
    text.push_str(PART_KEPT);
    PartsCase {
        text,
        provable,
        spaced: delimiter.chars().all(char::is_whitespace),
    }
}

/// A [`parts_case`] drawn from `seed` (1 to 6 parts), for the callers
/// without a property-test generator.
#[must_use]
pub fn seeded_parts_case(seed: u64) -> PartsCase {
    // splitmix64.
    let mut state = seed;
    let mut next = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % 1_000_003).unwrap_or(0)
    };
    let name = next();
    let separator = next();
    let count = 1 + next() % 6;
    let parts: Vec<usize> = (0..count).map(|_| next()).collect();
    let delimiter = next();
    parts_case(name, separator, &parts, delimiter)
}

/// How many generated cases a run reads: `PROPTEST_CASES`, else `default`.
#[must_use]
pub fn parts_cases_wanted(default: u64) -> u64 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// bn-3jfd: the mark every piece of a [`userinfo_cases`] secret holds, and
/// no other byte of a case: a recorded case that still holds it leaks.
pub const USERINFO_SECRET: &str = "Q7";

/// The user names of the user-information matrix: plain, dotted, every
/// unreserved mark, percent-encoded, non-ASCII, sub-delims, and an e-mail
/// address (a raw `@` in it).
pub const USERINFO_USERS: &[&str] = &[
    "alice",
    "bob.smith",
    "u-1_2~x",
    "%75ser",
    "jöhn",
    "a!b$c",
    "me@corp.example",
];

/// The secrets: plain, with `:` inside, a percent-encoded `@` and `:`,
/// non-ASCII, every sub-delim, a raw `@`, the unreserved marks, ending in `:`.
pub const USERINFO_SECRETS: &[&str] = &[
    "Q7pw",
    "Q7a:Q7b",
    "Q7p%40Q7q",
    "Q7p%3AQ7q",
    "Q7ü€",
    "Q7s!$&'()*+,;=Q7t",
    "Q7p@Q7q",
    "Q7-._~Q7",
    "Q7z:",
];

/// The hosts of the user-information matrix.
///
/// Names, IPv4, IPv6, `localhost`, non-ASCII, ports, one label
/// with a port and without one (a container's or internal host's name),
/// a `git` remote's `host:path`, and a host that starts with every byte an
/// RFC 3986 host may start with (`%`, every mark and sub-delim, any bracket
/// literal, closed or not, a non-ASCII byte).
pub const USERINFO_HOSTS: &[&str] = &[
    "example.com",
    "sub.example.co.uk",
    "example.com:8080",
    "10.0.0.1",
    "10.0.0.1:3128",
    "[::1]",
    "[2001:db8::1]:443",
    "localhost",
    "localhost:5432",
    "bücher.de",
    "db:5432",
    "github.com:org/repo.git",
    "db",
    "redis",
    "c",
    "%65xample.com",
    "-x",
    ".x",
    "~x",
    "!x",
    "$x",
    "'x'",
    "(x)",
    "*x",
    "+x",
    ",x",
    ";x",
    "=x",
    "&x",
    "[v1.example]",
    "[unclosed",
    "ébc.example",
];

/// Where a token stands (`{}` is the token): bare, quoted, in brackets,
/// in JSON, after `=` or `:`, inside a sentence, at its end, glued to
/// punctuation, before a path, and after a URL's scheme or `//`.
pub const USERINFO_CONTEXTS: &[&str] = &[
    "{}",
    "\"{}\"",
    "'{}'",
    "({})",
    "[{}]",
    "<{}>",
    "`{}`",
    "{\"proxy\":\"{}\"}",
    "proxy={}",
    "remote: {}",
    "url:{}",
    "git clone {} now",
    "failed at {}.",
    "{},next",
    "x;{};y",
    "{}\n",
    "ftp {}/pub",
    "https://{}/x",
    "//{}/x",
    "socks5h://{}",
    "http_proxy=http://{}",
];

/// How the colon and the `@` of a `user:secret@host` token are written in the
/// matrix (bn-14k3, th-2j54c8): raw, a percent-encoded marker, an encoded
/// colon, a twice-encoded marker, mixed-case escapes.
pub const USERINFO_SPELLINGS: &[(&str, &str)] = &[
    (":", "@"),
    (":", "%40"),
    ("%3A", "%40"),
    (":", "%2540"),
    ("%3a", "%2540"),
];

/// Texts with an `@` that hold no user information, kept as written.
///
/// A user name alone (an e-mail address, a `git` remote), and a time or
/// ratio before an `@` that no host follows directly (white space or the
/// end of the text after it, or white space before it).
pub const USERINFO_KEPT: &[&str] = &[
    "alice@example.com",
    "mail bob.smith@sub.example.co.uk now",
    "\"carol@example.org\"",
    "user@localhost",
    "git@github.com:org/repo.git",
    "time 10:00 @ example.com",
    // Round 4: a colon before a marker in one word is read as a credential
    // (`at 12:30@ the meeting`, `ratio 3:4@ noon`, `ends at 9:15@`: over-read
    // on purpose, no longer kept).
    // bn-14k3: the percent form of the same shapes.
    "alice%40example.com",
    "see /users/alice%40example.com/x",
];

/// One case of the user-information matrix: its text and its kind (the
/// context and host it stands in).
#[derive(Debug, Clone)]
pub struct UserinfoCase {
    /// The text.
    pub text: String,
    /// Its context and host: `context * hosts + host`.
    pub kind: usize,
}

/// The user-information matrix (bn-3jfd).
///
/// Every user by every secret by every host by every context. A full run ([`full_tests`]) reads all of
/// it; a default run every other context and host pair (turning with
/// [`sample_offset`]), one user and one secret for each, so every user,
/// secret, host and context is read.
#[must_use]
pub fn userinfo_cases() -> Vec<UserinfoCase> {
    let (users, secrets, hosts) = (
        USERINFO_USERS.len(),
        USERINFO_SECRETS.len(),
        USERINFO_HOSTS.len(),
    );
    let full = full_tests();
    let offset = sample_offset();
    let mut out = Vec::new();
    for (c, context) in USERINFO_CONTEXTS.iter().enumerate() {
        for (h, host) in USERINFO_HOSTS.iter().enumerate() {
            let kind = c * hosts + h;
            if !full && !(c + h + offset).is_multiple_of(2) {
                continue;
            }
            for (u, user) in USERINFO_USERS.iter().enumerate() {
                for (s, secret) in USERINFO_SECRETS.iter().enumerate() {
                    if !full && (u != (kind + offset) % users || s != (kind + offset) % secrets) {
                        continue;
                    }
                    // bn-14k3: a full run reads every spelling of the colon
                    // and the marker; a sampled run turns between them.
                    for (m, (colon, marker)) in USERINFO_SPELLINGS.iter().enumerate() {
                        if !full && m != (kind + offset) % USERINFO_SPELLINGS.len() {
                            continue;
                        }
                        // Round 5 (th-2j54c8): a word ends only at written
                        // white space, which no URL secret holds, so every
                        // secret, sub-delimiters and quotes too, is read
                        // back with every spelling of the marker.
                        let token = format!("{user}{colon}{secret}{marker}{host}");
                        out.push(UserinfoCase {
                            text: context.replace("{}", &token),
                            kind,
                        });
                    }
                }
            }
        }
    }
    out
}

/// What one recorder did with the user-information matrix.
#[derive(Debug, Default)]
pub struct UserinfoFailures {
    /// Cases read.
    pub cases: usize,
    /// Recorded cases that still hold a piece of a secret.
    pub leaked: Vec<String>,
    /// Kept texts not kept.
    pub widened: Vec<String>,
    /// Recorded texts a second pass changes.
    pub unstable: Vec<String>,
}

impl UserinfoFailures {
    /// Whether nothing failed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.leaked.is_empty() && self.widened.is_empty() && self.unstable.is_empty()
    }

    /// The counts and the first few of each failure.
    #[must_use]
    pub fn report(&self) -> String {
        let first = |v: &[String]| v.iter().take(5).cloned().collect::<Vec<_>>().join("\n");
        format!(
            "{} of {} cases leak a secret, {} of {} kept texts are changed, {} change on a second pass:\n{}\n--\n{}\n--\n{}",
            self.leaked.len(),
            self.cases,
            self.widened.len(),
            USERINFO_KEPT.len(),
            self.unstable.len(),
            first(&self.leaked),
            first(&self.widened),
            first(&self.unstable)
        )
    }
}

/// Runs `record` over the user-information matrix ([`userinfo_cases`]) and
/// [`USERINFO_KEPT`]: no recorded case may hold [`USERINFO_SECRET`], every
/// kept text is in its record, and (`twice`) a second pass changes nothing.
pub fn userinfo_failures(twice: bool, record: impl Fn(&str) -> String) -> UserinfoFailures {
    userinfo_failures_in(twice, false, record)
}

/// [`userinfo_failures`] for a recorder that quotes its text.
///
/// A clap error writes `'text'`: a kept text whose `@` ends it is not checked there, as
/// its `@` is then followed by the quote, a byte an RFC 3986 host may start
/// with (`'x'` is a host form of the matrix): it is masked, fail closed.
pub fn userinfo_failures_quoted(record: impl Fn(&str) -> String) -> UserinfoFailures {
    userinfo_failures_in(false, true, record)
}

fn userinfo_failures_in(
    twice: bool,
    quoted: bool,
    record: impl Fn(&str) -> String,
) -> UserinfoFailures {
    let mut failures = UserinfoFailures::default();
    for case in userinfo_cases() {
        failures.cases += 1;
        let got = record(&case.text);
        if got.contains(USERINFO_SECRET) {
            failures.leaked.push(format!("{:?} -> {got:?}", case.text));
        }
        if twice {
            let again = record(&got);
            if again != got {
                failures
                    .unstable
                    .push(format!("{:?} -> {got:?} -> {again:?}", case.text));
            }
        }
    }
    for kept in USERINFO_KEPT {
        // A quote after the marker is a host byte (`'` is a sub-delim).
        if quoted && (kept.ends_with('@') || kept.ends_with("%40")) {
            continue;
        }
        let got = record(kept);
        if !got.contains(kept) {
            failures.widened.push(format!("{kept:?} -> {got:?}"));
        }
    }
    failures
}

/// Hostile texts for the user-information scan (bn-3jfd, th-2cwf26).
///
/// Texts of about `n` bytes made to make a reader of user information
/// slow: `@` after `@` with no `:`, a long user with a
/// late `:` then `@` after `@`, the same with sub-delims, `[` never closed
/// after `@`, long runs of `%`, and (th-29jt70) one secret per 8 bytes,
/// alone and among keys and values.
#[must_use]
pub fn userinfo_hostile_shapes(n: usize) -> Vec<(&'static str, String)> {
    vec![
        ("a@ repeated", "a@".repeat(n / 2)),
        (
            "late colon, then @ repeated",
            format!("{}:{}", "a".repeat(n / 2), "@".repeat(n / 2)),
        ),
        (
            "late colon, sub-delims and @",
            format!("{}:{}", "a!$&'()*+,;=".repeat(n / 24), "@=".repeat(n / 4)),
        ),
        ("@[ unclosed repeated", "u:p@[".repeat(n / 5)),
        ("dense separated user information", "a:b@c.d ".repeat(n / 8)),
        (
            "dense keys and user information",
            "a=1 u:p@h.x token=t ".repeat(n / 20),
        ),
        (
            "runs of %",
            format!("{}:{}", "%".repeat(n / 2), "%@".repeat(n / 4)),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quoted_key_is_read_decoded() {
        let text = br#"{"pass\u0077ord" : "v", "\"x\"": 1, bare=2}"#;
        let keys = keys(text);
        let names: Vec<Option<&str>> = keys.iter().map(|k| k.name.as_deref()).collect();
        assert_eq!(names, [Some("password"), Some("\"x\""), Some("bare")]);
        let v = value(text, &keys[0], End::Word).expect("value");
        assert_eq!(&text[v.range], b"v");
    }

    #[test]
    fn a_key_that_hides_its_name_has_none() {
        for raw in [&br"pass\ud800word"[..], br"p\qw", br"pa\u200bss", br"a\u12"] {
            assert_eq!(
                decode_key(raw, false),
                None,
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
        assert_eq!(decode_key(&[b'a'; KEY_MOST + 1], false), None);
        assert_eq!(decode_key(br"p\\u0061ss", true).as_deref(), Some("pass"));
        assert_eq!(
            decode_key(br"\uD83D\uDE00", false).as_deref(),
            Some("\u{1f600}")
        );
    }

    /// bn-oex6: the JSON text `[{"note":["\""]},["\n\":"]]` (a string that
    /// is one quote, then a string of a line break, a quote and a colon).
    /// The text tokenizer knows no document: it pairs the escaped quote of
    /// the first string with the one of the second, across the structural
    /// quotes between them, and reads an escaped key that hides its name
    /// (fail closed). So it must never run over a JSON body's raw text; the
    /// JSON path walks the real strings and scans each one decoded.
    #[test]
    fn an_escaped_quote_and_colon_in_json_text_is_read_across_strings() {
        let text = concat!(r#"[{"note":["\""]},"#, r#"["\n\":"]]"#).as_bytes();
        let value = serde_json::json!([{"note": ["\""]}, ["\n\":"]]);
        assert_eq!(serde_json::to_vec(&value).expect("json"), text);
        let all = keys(text);
        let escaped: Vec<&Key> = all.iter().filter(|k| k.escaped).collect();
        assert_eq!(escaped.len(), 1, "{escaped:?}");
        assert_eq!(escaped[0].name, None);
        assert!(text[escaped[0].start..escaped[0].end].contains(&b'['));
        // Each string of the document, read on its own, holds no key.
        for s in ["\"", "\n\":"] {
            assert!(keys(s.as_bytes()).is_empty(), "{s:?}");
        }
        // The redactor keeps the document a document, and as it was.
        let r = super::super::Redactor::standard();
        let out = r.body_bytes(&crate::flow::Headers::new(), text);
        let back: serde_json::Value = serde_json::from_slice(&out)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out)));
        assert_eq!(back, value);
    }

    /// bn-oex6: a mask after a wrapper (`*[REDACTED]`) is one value with
    /// it (th-1p6cny: parts glued together are one value); a bracket that
    /// opens no mask opens a container, withheld to its match or the end of
    /// the text: redaction is idempotent.
    #[test]
    fn a_mask_after_a_wrapper_is_read_whole() {
        let text = b"password:*[REDACTED]";
        let v = value(text, &keys(text)[0], End::Word).expect("value");
        assert_eq!(&text[v.range], b"*[REDACTED]");
        let text = b"password:{[REDACTED]";
        let v = value(text, &keys(text)[0], End::Word).expect("value");
        assert_eq!(&text[v.range], b"{[REDACTED]");
        assert!(v.container);
        let r = super::super::Redactor::standard();
        for (input, want) in [
            (&b"password:{:"[..], &b"password:[REDACTED]"[..]),
            (b"password:[}x", b"password:[REDACTED]"),
            (b"password:[[x", b"password:[REDACTED]"),
            // th-1ewnco: a container that does not close runs to the end
            // of the text, past line breaks.
            (b"password:*[x\nnext", b"password:[REDACTED]"),
            (b"password:{[REDACTED]", b"password:[REDACTED]"),
            (b"password: [[REDACTED], s2] ok", b"password: [REDACTED] ok"),
            // th-1p6cny: a backslash run is a part of the value, and so is
            // the string after it (cut: to the end of the text).
            (br#"\":password:\\"::"#, br#"\":password:[REDACTED]"#),
            (br#"password=ab\\"c"#, b"password=[REDACTED]"),
            (br"password=ab\\c d", b"password=[REDACTED] d"),
        ] {
            let once = r.scrub(input);
            assert_eq!(once, want, "{}", String::from_utf8_lossy(&once));
            assert_eq!(r.scrub(&once), once, "{}", String::from_utf8_lossy(input));
        }
    }

    /// bn-oex6 (th-iio7gz, th-1p6cny): a run of wrappers, however long, is
    /// a part of the value and what is glued after it (a container, a
    /// quoted string, a word) is another: the value is withheld whole, to
    /// its delimiter; a key after a longer run is read through it. Each is
    /// stable.
    #[test]
    fn the_byte_after_the_most_wrappers_is_read() {
        let r = super::super::Redactor::standard();
        for (input, want) in [
            // `[` is a wrapper too: the run is longer than the most read.
            (
                &br#"password: ****["LEAK"] ok"#[..],
                &b"password: [REDACTED] ok"[..],
            ),
            (br#"password: ***["LEAK"] ok"#, b"password: [REDACTED] ok"),
            (br#"password: *****["LEAK"] ok"#, b"password: [REDACTED] ok"),
            (b"password: ****LEAK ok", b"password: [REDACTED] ok"),
            (br#"password: **"LEAK" ok"#, b"password: [REDACTED] ok"),
            (
                b"see **password*****: LEAK ok",
                b"see **password*****: [REDACTED] ok",
            ),
        ] {
            let once = r.scrub(input);
            assert_eq!(
                String::from_utf8_lossy(&once),
                String::from_utf8_lossy(want),
                "{}",
                String::from_utf8_lossy(input)
            );
            assert_eq!(r.scrub(&once), once, "{}", String::from_utf8_lossy(input));
        }
        let wide = "password: \u{ab}\u{ab}\u{ab}\u{ab}{\"a\":\"LEAK\"} ok";
        let once = r.scrub(wide.as_bytes());
        assert_eq!(String::from_utf8_lossy(&once), "password: [REDACTED] ok");
        assert_eq!(r.scrub(&once), once);
    }

    /// bn-oex6 (th-rvg6ax): a backslash escapes only inside a quoted
    /// string. Outside one it makes the container ambiguous, so the value
    /// runs to the end of its line; inside one the string reads as before.
    #[test]
    fn a_backslash_outside_a_string_makes_the_container_run_to_the_line_end() {
        assert_eq!(container_end(br"[\[x] s]", 0, false), None);
        assert_eq!(container_end(br#"["\[x", "s"] t"#, 0, false), Some(12));
        assert_eq!(container_end(br#"[\"a\", \"s\"] t"#, 0, true), Some(14));
        assert_eq!(container_end(br#"[\n \"s\"] t"#, 0, true), None);
        let r = super::super::Redactor::standard();
        for (input, want) in [
            (
                &br"password: [\[x] LEAK-oex6] ok"[..],
                &b"password: [REDACTED]"[..],
            ),
            (
                br#"password: ["\[x", "LEAK-oex6"] ok"#,
                b"password: [REDACTED] ok",
            ),
        ] {
            let once = r.scrub(input);
            assert_eq!(
                String::from_utf8_lossy(&once),
                String::from_utf8_lossy(want)
            );
            assert_eq!(r.scrub(&once), once);
        }
    }

    /// bn-oex6 (th-1ewnco, th-18kb3v): a value whose close is not proven
    /// runs to the end of the text, past line breaks; a value that starts
    /// with a mask is masked whole like any other, and a mask masks to
    /// itself.
    #[test]
    fn an_unproven_value_runs_to_the_end_and_a_mask_is_plain_text() {
        let r = super::super::Redactor::standard();
        for (input, want) in [
            (
                &b"password: [\n\"LEAK-oex6\"\nmore"[..],
                &b"password: [REDACTED]"[..],
            ),
            (b"password: **\"x\nLEAK-oex6\nmore", b"password: [REDACTED]"),
            (
                b"password:[REDACTED]LEAK-oex6 ok",
                b"password:[REDACTED] ok",
            ),
            (
                b"password:*[REDACTED]LEAK-oex6 ok",
                b"password:[REDACTED] ok",
            ),
            (
                b"password:[REDACTED][REDACTED]LEAK-oex6 ok",
                b"password:[REDACTED] ok",
            ),
            (b"password: [REDACTED] ok", b"password: [REDACTED] ok"),
            (
                b"Authorization: [\n\nLEAK-oex6",
                b"Authorization: [REDACTED]",
            ),
        ] {
            let once = r.scrub(input);
            assert_eq!(
                String::from_utf8_lossy(&once),
                String::from_utf8_lossy(want),
                "{}",
                String::from_utf8_lossy(input)
            );
            assert_eq!(r.scrub(&once), once);
        }
    }

    /// th-2vw1tg: reading every key's value of a text takes work linear
    /// in it, counted by the reader, never by the budget that masks the
    /// rest: the reviewer's shape (`[password=` and many closers it cannot
    /// prove), and its nested, escaped, paren, quote and many-keys
    /// variants, at 1k, 10k and 100k.
    #[test]
    fn reading_every_value_is_linear() {
        type Shape = fn(usize) -> String;
        let shapes: [(&str, Shape); 7] = [
            ("closers", |n| {
                format!("[password={}{}", "a".repeat(n), "]x".repeat(n))
            }),
            ("nested", |n| {
                format!("{{\"a\":[{{password={}{}", "a".repeat(n), "}x]x".repeat(n))
            }),
            ("escaped", |n| {
                format!(r#"[\"password\":{}{}"#, "a".repeat(n), "]x".repeat(n))
            }),
            ("parens", |n| {
                format!("(password={}{}", "a".repeat(n), ")x".repeat(n))
            }),
            ("quotes", |n| {
                format!("\"password={}{}", "a".repeat(n), "\"x".repeat(n))
            }),
            ("keys in a value", |n| "password=".repeat(n / 9 + 1)),
            ("keys in brackets", |n| {
                format!(
                    "{}{}",
                    "[password=".repeat(n / 10 + 1),
                    "]x".repeat(n / 10 + 1)
                )
            }),
        ];
        for (what, shape) in shapes {
            for n in [1_000, 10_000, 100_000] {
                let text = shape(n);
                let reader = Reader::new(text.as_bytes());
                for key in reader.keys() {
                    let _ = reader.value(&key, End::Word);
                    let _ = reader.value(&key, End::Field);
                }
                let len = text.len() as u64;
                assert!(!reader.spent(), "{what} at {n}: the budget was spent");
                assert!(
                    reader.work() <= 24 * len,
                    "{what} at {n}: work {} for {len} bytes",
                    reader.work()
                );
            }
        }
    }

    /// bn-3jfd: a default run of the user-information matrix reads every
    /// host form and every context at least once.
    #[test]
    fn a_sampled_userinfo_run_reads_every_host_and_context() {
        let hosts = USERINFO_HOSTS.len();
        let kinds: BTreeSet<usize> = userinfo_cases().iter().map(|c| c.kind).collect();
        let seen_hosts: BTreeSet<usize> = kinds.iter().map(|k| k % hosts).collect();
        let seen_contexts: BTreeSet<usize> = kinds.iter().map(|k| k / hosts).collect();
        assert_eq!(seen_hosts.len(), hosts);
        assert_eq!(seen_contexts.len(), USERINFO_CONTEXTS.len());
    }

    /// bn-3jfd: reading every `user:secret@host` token of a text takes
    /// work linear in it, counted by the reader with the keys' and values'
    /// work, and memory within its budget: one long run with many `@`
    /// (each a host to read), many tokens (each a span held), long hosts,
    /// unclosed IPv6 brackets, raw `@` in a long secret, and the same after
    /// `//`, at 1k, 10k and 100k.
    #[test]
    fn reading_every_userinfo_secret_is_linear() {
        type Shape = fn(usize) -> String;
        let shapes: [(&str, Shape); 7] = [
            ("one run, many hosts", |n| {
                format!("a:{}", "b@c.d".repeat(n / 5))
            }),
            ("many tokens", |n| "a:b@c.d ".repeat(n / 8)),
            ("long hosts", |n| format!("a:b@{}", "c.".repeat(n / 2))),
            ("unclosed brackets", |n| "a:b@[::1".repeat(n / 8)),
            ("raw @ in a secret", |n| format!("a:{}x@c.d", "@".repeat(n))),
            ("no host", |n| "a:b@ ".repeat(n / 5)),
            ("after //", |n| "//a:b@c/".repeat(n / 8)),
        ];
        for n in [1_000, 10_000, 100_000] {
            // th-2cwf26: the reviewer's shapes too (`@` after `@`, a late
            // `:` then `@` after `@`, sub-delims, `[` never closed, `%`).
            let texts = shapes
                .iter()
                .map(|&(what, shape)| (what, shape(n)))
                .chain(userinfo_hostile_shapes(n));
            for (what, text) in texts {
                let len = text.len() as u64;
                // The scan alone: its charged work, and the bytes it
                // compares counted apart ([`Reader::step`]), both linear.
                let alone = Reader::new(text.as_bytes());
                let before = steps();
                let secrets: Vec<_> = alone.userinfo_secrets().collect();
                let counted = steps() - before;
                assert!(!alone.spent(), "{what} at {n}: the budget was spent");
                assert!(
                    alone.work() <= 4 * len + 4 && counted <= 4 * len + 4,
                    "{what} at {n}: work {}, steps {counted} for {len} bytes",
                    alone.work(),
                );
                assert!(
                    secrets.windows(2).all(|w| w[0].end < w[1].start),
                    "{what} at {n}: spans in order and apart"
                );
                // With the keys and values of the same reader.
                let reader = Reader::new(text.as_bytes());
                for key in reader.keys() {
                    let _ = reader.value(&key, End::Word);
                }
                let _ = reader.userinfo_secrets().count();
                assert!(!reader.spent(), "{what} at {n}: the budget was spent");
                assert!(
                    reader.work() <= 24 * len,
                    "{what} at {n}: work {} for {len} bytes",
                    reader.work()
                );
            }
        }
        // A reader out of memory (th-29jt70: any caller's) reads the whole
        // text as one secret (fail closed).
        let text = b"x a:b@c.d e:f@g.h i:j@k.l";
        let reader = Reader::new(text);
        assert!(!reader.hold(memory_budget(text.len()) + 1));
        assert_eq!(
            reader.userinfo_secrets().collect::<Vec<_>>(),
            vec![0..text.len()]
        );
        // A reader that runs out partway reads the rest from where it is.
        let reader = Reader::new(text);
        let mut secrets = reader.userinfo_secrets();
        assert_eq!(secrets.next(), Some(4..5));
        assert!(!reader.hold(memory_budget(text.len()) + 1));
        // The token read ahead before the failure stands (round 4: the
        // decoded reading also yields it); what was not read is all one secret.
        let rest = secrets.collect::<Vec<_>>();
        assert_eq!(rest.last().map(|r| r.end), Some(text.len()), "{rest:?}");
        assert!(rest.iter().all(|r| r.start >= 12), "{rest:?}");
    }

    #[test]
    fn every_spelling_decodes_to_what_it_says() {
        for name in ["password", "pin", "x_api_key", "authenticity_token"] {
            for s in spellings(name) {
                assert_eq!(decode_key(s.written.as_bytes(), false), s.decoded, "{s:?}");
                assert_eq!(decode_key(s.escaped().as_bytes(), true), s.decoded, "{s:?}");
            }
        }
    }

    /// splitmix64 from `seed`: the draws of the generated texts below.
    fn draws(seed: u64) -> impl FnMut(usize) -> usize {
        let mut state = seed;
        move |below| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            usize::try_from((z ^ (z >> 31)) % below as u64).unwrap_or(0)
        }
    }

    /// Fragments of the adversarial texts: quotes of every kind after runs
    /// of backslashes of every length, separators, keys, brackets, white
    /// space and escapes.
    const ADVERSARIAL: [&str; 24] = [
        "\"",
        "'",
        "`",
        "\\",
        r#"\""#,
        r#"\\""#,
        r#"\\\""#,
        r#"\\\\\""#,
        r"\'",
        r"\\\'",
        "\\`",
        ": ",
        "=",
        "password",
        " ",
        "\n",
        "[",
        "]",
        "{",
        "}",
        "(",
        ")",
        "<",
        "\\n",
    ];

    /// A text of `len` or a few more bytes drawn from [`ADVERSARIAL`].
    fn adversarial(seed: u64, len: usize) -> String {
        let mut draw = draws(seed);
        let mut text = String::new();
        while text.len() < len {
            text.push_str(ADVERSARIAL[draw(ADVERSARIAL.len())]);
        }
        text
    }

    /// th-2vw1tg, th-yscks1: the closes looked up are the closes the quote
    /// readers find, for every quote of texts made of quotes and
    /// backslashes; the closers kept are four bytes each.
    #[test]
    fn every_quote_closes_where_its_reader_finds() {
        let alphabet = *b"\"'`\\a ";
        let mut draw = draws(7);
        for _ in 0..3_000 {
            let len = draw(40);
            let text: Vec<u8> = (0..len).map(|_| alphabet[draw(alphabet.len())]).collect();
            let reader = Reader::new(&text);
            let quotes = text.iter().filter(|b| KINDS.contains(b)).count();
            for (o, &q) in text.iter().enumerate() {
                if !KINDS.contains(&q) {
                    continue;
                }
                let shown = String::from_utf8_lossy(&text);
                assert_eq!(
                    reader.quote_close(o, false),
                    closing_quote(&text, o + 1, q),
                    "{shown} at {o}"
                );
                assert_eq!(
                    reader.quote_close(o, true),
                    escaped_closing_quote(&text, o + 1, q),
                    "{shown} at {o}, escaped"
                );
            }
            assert!(
                reader.held() <= 4 * quotes,
                "{} for {quotes}",
                reader.held()
            );
            assert!(reader.work() <= 2 * len as u64 + 2 * 2 * quotes as u64 + 4);
        }
    }

    /// th-2vw1tg: reading every key of a text and every value of each
    /// takes work linear in it, all counted with one counter, and never
    /// the budget that masks the rest: the reviewer's shape (a quote, many
    /// `\\\"` it cannot close at, its close and a separator), its `'`,
    /// backtick and escaped variants, keys sharing one close and one long
    /// separator, and generated adversarial texts, at 1k, 10k and 100k.
    #[test]
    fn reading_every_key_and_value_is_linear() {
        type Shape = fn(usize) -> String;
        let shapes: [(&str, Shape); 8] = [
            ("reviewer's", |n| {
                format!("\"{}\": x", r#"\\\""#.repeat(n / 4))
            }),
            ("single quotes", |n| {
                format!("'{}': x", r"\\\'".repeat(n / 4))
            }),
            ("backticks", |n| {
                format!("password=`{}` x", r"\\\`".repeat(n / 4))
            }),
            ("backticks around keys", |n| {
                format!("`{}`: x", r"\\\` a=".repeat(n / 7))
            }),
            ("escaped", |n| {
                format!(r#"\"{}\": x"#, r#"\\\""#.repeat(n / 4))
            }),
            ("escaped, one long separator", |n| {
                format!(r#"\"{}\"{}: x"#, r#"\\\""#.repeat(n / 8), " ".repeat(n / 2))
            }),
            ("escaped, a short name each", |n| {
                format!(r#"\"{}\": x"#, r#"\\\"a"#.repeat(n / 5))
            }),
            ("keys in quotes", |n| {
                format!("\"{}\": x", r#"\\\" password="#.repeat(n / 14))
            }),
        ];
        let read = |what: &str, text: &str| {
            let reader = Reader::new(text.as_bytes());
            for key in reader.keys() {
                let _ = reader.value(&key, End::Word);
                let _ = reader.value(&key, End::Field);
            }
            let len = text.len() as u64;
            assert!(!reader.spent(), "{what}: the budget was spent");
            assert!(
                reader.work() <= 24 * len,
                "{what}: work {} for {len} bytes",
                reader.work()
            );
        };
        for n in [1_000, 10_000, 100_000] {
            for (what, shape) in shapes {
                read(&format!("{what} at {n}"), &shape(n));
            }
            for seed in 0..8 {
                read(&format!("adversarial {seed} at {n}"), &adversarial(seed, n));
            }
        }
    }

    /// th-2vw1tg: a reader that runs out of work before it reads keys reads
    /// none; the whole text is the value of a key with no name.
    #[test]
    fn a_reader_out_of_work_reads_the_rest_as_a_secret() {
        let text = b"a password=s1 token=s2";
        let reader = Reader::new(text);
        reader.charge(usize::try_from(WORK_PER_BYTE).unwrap_or(64) * text.len() + 4096);
        let keys: Vec<Key> = reader.keys().collect();
        assert_eq!(keys.len(), 1, "{keys:?}");
        assert!(keys[0].is_sensitive(|_| false));
        let value = reader.value(&keys[0], End::Word).expect("value");
        assert_eq!(value.range, 0..text.len());
    }

    /// th-yscks1: a reader whose memory runs out while its keys are read
    /// reads no key past the byte it is at: everything from there is the
    /// value of a key with no name, to the end of the text.
    #[test]
    fn a_reader_out_of_memory_reads_the_rest_as_a_secret() {
        let text = b"a=1 password=s1 token=s2";
        let reader = Reader::new(text);
        let mut keys = reader.keys();
        let first = keys.next().expect("a key");
        assert_eq!(first.name.as_deref(), Some("a"));
        assert!(!reader.hold(memory_budget(text.len()) + 1));
        let rest: Vec<Key> = keys.collect();
        assert_eq!(rest.len(), 1, "{rest:?}");
        assert!(rest[0].is_sensitive(|_| false));
        let value = reader.value(&rest[0], End::Word).expect("value");
        assert_eq!(value.range, 1..text.len());
    }

    /// th-yscks1: the tables a reader keeps are sized by what it finds
    /// (quotes, brackets, keys), never by the bytes of the text: a long
    /// text of words, keys and values holds little beyond the slack.
    #[test]
    fn a_reader_holds_what_it_finds() {
        let text = "a=1 b=\"two\" c=[3] the rest of a line\n".repeat(20_000);
        let reader = Reader::new(text.as_bytes());
        let mut most = 0;
        for key in reader.keys() {
            let _ = reader.value(&key, End::Word);
            most = most.max(reader.held());
        }
        assert!(!reader.spent());
        // The quotes (four bytes each, two per line) and what one line's
        // keys keep.
        let quotes = 2 * 20_000 * std::mem::size_of::<u32>();
        assert!(most <= quotes + 4096, "{most} held, {quotes} of quotes");
    }
}
