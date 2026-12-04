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
//!   ([`End`]); a quote that never closes runs to the end of the text.

use std::ops::Range;

use super::MASK;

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
        (back == 1 || !text[at].is_ascii()) && name_char(text, at) == back
    })
}

/// Every key of `text`, in order of [`Key::start`].
///
/// Quoted keys (a quoted
/// string followed by a separator, whatever its length) and bare names
/// followed by one, a bare name inside a quoted key not counted. A key may
/// stand inside the value of another; callers skip those inside a value they
/// withhold.
#[must_use]
pub fn keys(text: &[u8]) -> Vec<Key> {
    let mut out = quoted_keys(text);
    let quoted = out.len();
    let inside =
        |at: usize, out: &[Key]| out[..quoted].iter().any(|k| (k.start..k.end).contains(&at));
    let mut i = 0;
    while i < text.len() {
        if name_char(text, i) == 0 || name_char_before(text, i) || inside(i, &out) {
            i += 1;
            continue;
        }
        let start = i;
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
        let wrap = wrapper_run(text, i);
        let opener =
            (start > 0 && matches!(text[start - 1], b'"' | b'\'' | b'`')).then(|| text[start - 1]);
        let escaped = opener.is_some() && start > 1 && text[start - 2] == b'\\';
        // A field stands in its quote (`'Authorization: v'`) only when the
        // quote does not close around the name.
        let enclosing = opener.filter(|_| wrap == 0);
        let k = skip_space(text, i + wrap, escaped);
        if !matches!(text.get(k), Some(b'=' | b':')) {
            continue;
        }
        let ident = String::from_utf8_lossy(&text[start..i]);
        // `_name_` (Markdown emphasis): the name inside the underscores.
        let name = if ident.len() > 2 && ident.starts_with('_') && ident.ends_with('_') {
            ident.trim_matches('_').to_owned()
        } else {
            ident.into_owned()
        };
        out.push(Key {
            start,
            end: i + wrap,
            separator: k,
            name: Some(name),
            quote: None,
            escaped,
            enclosing,
        });
    }
    out.sort_by_key(|k| k.start);
    out
}

/// The quoted keys of `text`, in order.
///
/// A quoted string that is no key is still a string: its closing quote
/// opens a key only when that key's name reads cleanly (`"", ": "` holds
/// no key; `''token'=v` does), and escaped quoted strings inside it are
/// read (`"{\"password\": 1}"`).
fn quoted_keys(text: &[u8]) -> Vec<Key> {
    let mut out = Vec::new();
    // The quote bytes that closed a string that was no key.
    let mut closers = std::collections::BTreeSet::new();
    let mut i = 0;
    while i < text.len() {
        let q = text[i];
        if !matches!(q, b'"' | b'\'') {
            i += 1;
            continue;
        }
        let closer = closers.contains(&i);
        let escaped = i > 0 && text[i - 1] == b'\\';
        let close = if escaped {
            escaped_closing_quote(text, i + 1, q)
        } else {
            closing_quote(text, i + 1, q)
        };
        let Some(close) = close else {
            i += 1;
            continue;
        };
        let end = close + if escaped { 2 } else { 1 };
        let k = skip_space(text, end, escaped);
        if !matches!(text.get(k), Some(b':' | b'=')) {
            closers.insert(end - 1);
            i += 1;
            continue;
        }
        let name = decode_key(&text[i + 1..close], escaped);
        // A quote that closed a string opens a key only when the key reads
        // as one (`''k'=v`, a word quoted in a message); never one that
        // hides its name (`"", ": "` is no key).
        if closer && name.is_none() {
            i += 1;
            continue;
        }
        out.push(Key {
            start: if escaped { i - 1 } else { i },
            end,
            separator: k,
            name,
            quote: Some(q),
            escaped,
            enclosing: None,
        });
        i = end;
    }
    out
}

/// Where a bare value ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// One word: to white space, `&`, `,`, `;`, a quote, a backtick, a
    /// closing bracket, `>`, or a backslash before a quote. A mask in it
    /// (`sid=[REDACTED]`) is one piece.
    Word,
    /// A header field's value: to the quote the field stands in
    /// ([`Key::enclosing`]), or else past line breaks up to a line that
    /// starts a new `Name:` field or is blank, or the end of the text
    /// ([`field_end`]).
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
}

/// The byte where the value of `key` starts, its opening quote included:
/// past the separator and any white space after it.
#[must_use]
pub fn value_start(text: &[u8], key: &Key) -> usize {
    skip_space(text, key.separator + 1, key.escaped)
}

/// The value of `key` in `text`, its bare end by `end`; `None` when it is
/// empty.
#[must_use]
pub fn value(text: &[u8], key: &Key, end: End) -> Option<Value> {
    let k = value_start(text, key);
    let found = match (text.get(k), text.get(k + 1)) {
        (None, _) => return None,
        (Some(b'\\'), Some(&q @ (b'"' | b'\''))) => {
            let (range, after) = escaped_closing_quote(text, k + 2, q)
                .map_or((k + 2..text.len(), text.len()), |e| (k + 2..e, e + 2));
            Value {
                range,
                after,
                quote: Some(q),
            }
        }
        (Some(&q @ (b'"' | b'\'')), _) => {
            let (range, after) = closing_quote(text, k + 1, q)
                .map_or((k + 1..text.len(), text.len()), |e| (k + 1..e, e + 1));
            Value {
                range,
                after,
                quote: Some(q),
            }
        }
        _ => {
            // bn-13yf round 15: a bare word in a wrapper (`` `v` ``, `**v**`)
            // starts inside it.
            let wrap = wrapper_run(text, k);
            let k = if end == End::Word
                && wrap > 0
                && !text[k..].starts_with(MASK)
                && word_end(text, k + wrap) > k + wrap
            {
                k + wrap
            } else {
                k
            };
            let stop = match end {
                End::Word => word_end(text, k),
                End::Field => key.enclosing.map_or_else(
                    || field_end(text, k),
                    |q| {
                        if key.escaped {
                            escaped_closing_quote(text, k, q)
                        } else {
                            closing_quote(text, k, q)
                        }
                        .unwrap_or(text.len())
                    },
                ),
            };
            Value {
                range: k..stop,
                after: stop,
                quote: None,
            }
        }
    };
    (!found.range.is_empty()).then_some(found)
}

/// Most wrapper characters read around a bare name or value
/// ([`super::WRAPPERS`]).
pub const WRAP_MOST: usize = 4;

/// The bytes of the run of wrapper characters ([`super::WRAPPERS`]) at
/// `at`, at most [`WRAP_MOST`] of them.
fn wrapper_run(text: &[u8], at: usize) -> usize {
    let mut len = 0;
    for _ in 0..WRAP_MOST {
        let rest = &text[(at + len).min(text.len())..];
        let width = match rest.first() {
            None => break,
            Some(b) if b.is_ascii() => 1,
            Some(0xC0..=0xDF) => 2,
            Some(0xE0..=0xEF) => 3,
            Some(_) => 4,
        };
        let Some(c) = rest
            .get(..width)
            .and_then(|c| std::str::from_utf8(c).ok())
            .and_then(|c| c.chars().next())
        else {
            break;
        };
        if !super::WRAPPERS.contains(&c) {
            break;
        }
        len += width;
    }
    len
}

/// The end of a bare one-word value that starts at `k` ([`End::Word`]).
fn word_end(text: &[u8], k: usize) -> usize {
    let mut end = k;
    while end < text.len() {
        if text[end..].starts_with(MASK) {
            end += MASK.len();
            continue;
        }
        let b = text[end];
        let stops = b.is_ascii_whitespace()
            || matches!(
                b,
                b'&' | b',' | b';' | b'"' | b'\'' | b')' | b']' | b'}' | b'>' | b'`'
            )
            || (b == b'\\' && matches!(text.get(end + 1), Some(b'"' | b'\'')));
        if stops {
            break;
        }
        // White space outside ASCII (a no-break space, an em space) ends it
        // too, as a word splitter sees it.
        if b >= 0x80 {
            let len = match b {
                0xC0..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF7 => 4,
                _ => 1,
            };
            let unicode_space = text
                .get(end..end + len)
                .and_then(|c| std::str::from_utf8(c).ok())
                .and_then(|c| c.chars().next())
                .is_some_and(char::is_whitespace);
            if unicode_space {
                break;
            }
            end += len.min(text.len() - end);
            continue;
        }
        end += 1;
    }
    end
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
    for &(name, set_cookie, authorization) in FIELD_NAMES {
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
        for &(value, secrets, scheme, attributes) in FIELD_VALUES {
            let mut kept = Vec::new();
            if authorization {
                kept.extend(scheme);
            }
            if set_cookie {
                kept.extend(attributes);
            }
            for text in &texts {
                out.push(FieldCase {
                    text: text(value),
                    secrets: secrets.to_vec(),
                    kept: kept.clone(),
                });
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

    #[test]
    fn every_spelling_decodes_to_what_it_says() {
        for name in ["password", "pin", "x_api_key", "authenticity_token"] {
            for s in spellings(name) {
                assert_eq!(decode_key(s.written.as_bytes(), false), s.decoded, "{s:?}");
                assert_eq!(decode_key(s.escaped().as_bytes(), true), s.decoded, "{s:?}");
            }
        }
    }
}
