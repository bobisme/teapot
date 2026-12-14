//! Names in JavaScript text: one left-to-right pass.
//!
//! It knows as much JavaScript as it needs to tell code from text: quoted
//! strings, template literals (with `${...}` nesting), `//` and `/* */`
//! comments and regular-expression literals (a `/` where a value cannot
//! end, as in the `discover` lexer). It takes:
//!
//! - a whole string literal with no escape whose bytes could be a name
//!   (`"debug"`);
//! - an object key: an identifier after `{` or `,` and before `:`
//!   (`{debug: 1}`);
//! - the name of each `?name=` and `&name=` pair inside a string or a
//!   template's text (`"/report?debug=1"`).
//!
//! A pair's name is a parameter name whatever its spelling. A bare string
//! literal or object key that starts with `x-` is taken as a header name.
//!
//! "Could be a name" is deliberately loose here (ASCII name bytes, `%` and
//! any non-ASCII byte), so the one name rule of the parent module judges a
//! lookalike or an encoded name and counts its refusal. Text that cannot be
//! a name at all (a URL, a sentence) is not passed on.
//!
//! A string, comment, template or regular expression that never ends is an
//! error: the script is skipped whole, never read in part. Each byte is
//! visited a fixed number of times.

use memchr::{memchr, memmem};

use super::Pool;

/// Shortest name taken (bytes): minified code is full of shorter keys.
const MIN_NAME: usize = 3;
/// Longest run passed on to the name rule (it refuses past `MAX_NAME`).
const MAX_RUN: usize = 4 * super::MAX_NAME;
/// Longest regular-expression literal (bytes).
const MAX_REGEX: usize = 4096;
/// Most `${` templates open at once.
pub(super) const MAX_TEMPLATE_NESTING: usize = 32;
/// Words that are JavaScript's own, not an application's names.
const STOP: &[&[u8]] = &[
    b"undefined",
    b"object",
    b"string",
    b"number",
    b"boolean",
    b"function",
    b"symbol",
    b"bigint",
];
/// Words after which a `/` starts a regular expression.
const REGEX_KEYWORDS: &[&[u8]] = &[
    b"return",
    b"typeof",
    b"case",
    b"void",
    b"delete",
    b"throw",
    b"in",
    b"of",
    b"else",
    b"do",
    b"new",
    b"yield",
    b"await",
    b"instanceof",
];

/// The last thing read in code.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    /// Nothing yet.
    Start,
    /// A punctuation byte.
    Punct(u8),
    /// A word after which a `/` starts a regular expression.
    Keyword,
    /// A value: an identifier, number, string, template or regex.
    Value,
}

impl Last {
    const fn regex_may_follow(self) -> bool {
        match self {
            Self::Start | Self::Keyword => true,
            Self::Punct(c) => !matches!(c, b')' | b']'),
            Self::Value => false,
        }
    }
}

/// A byte a name the rule judges may hold.
const fn namish(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']' | b'%') || b >= 0x80
}

const fn ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b >= 0x80
}

const fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// A bare string literal or object key that starts with `x-` (any case)
/// and goes on is taken as a header name; any other as a parameter name.
const fn pool_of(name: &[u8]) -> Pool {
    if matches!(name, [b'x' | b'X', b'-', _, ..]) {
        Pool::Header
    } else {
        Pool::Param
    }
}

/// Pass `name` on to `pool` if it is long enough and not a stop word.
fn emit<'t>(pool: Pool, name: &'t [u8], out: &mut impl FnMut(Pool, &'t [u8])) {
    if name.len() >= MIN_NAME && name.len() <= MAX_RUN && !STOP.contains(&name) {
        out(pool, name);
    }
}

/// The names of `?name=` and `&name=` pairs in `text`.
fn pairs<'t>(text: &'t [u8], out: &mut impl FnMut(Pool, &'t [u8])) {
    let mut i = 0;
    while i < text.len() {
        if matches!(text[i], b'?' | b'&') {
            let start = i + 1;
            let mut end = start;
            while end < text.len() && namish(text[end]) {
                end += 1;
            }
            if end > start && text.get(end) == Some(&b'=') {
                // A `?name=` pair names a query parameter, whatever its
                // spelling.
                emit(Pool::Param, &text[start..end], out);
            }
            i = end.max(start);
        } else {
            i += 1;
        }
    }
}

/// Every name in `text`, passed to `out` (duplicates included).
///
/// # Errors
///
/// What never ended, for a script that is not whole.
pub(super) fn names<'t>(
    text: &'t str,
    out: &mut impl FnMut(Pool, &'t [u8]),
) -> Result<(), &'static str> {
    let b = text.as_bytes();
    let n = b.len();
    let mut i = 0;
    let mut last = Last::Start;
    // Brace depth, and the depth at which each open `${` closes.
    let mut depth = 0usize;
    let mut templates: Vec<usize> = Vec::new();
    while i < n {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => i += 1,
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i = memchr(b'\n', &b[i..]).map_or(n, |at| i + at);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let at = memmem::find(&b[i + 2..], b"*/").ok_or("a comment never ends")?;
                i += 2 + at + 2;
            }
            b'/' if last.regex_may_follow() => {
                i = regex_end(b, i)?;
                last = Last::Value;
            }
            b'\'' | b'"' => {
                let (end, escaped) = string_end(b, i)?;
                let content = &b[i + 1..end - 1];
                if !escaped && content.iter().all(|&x| namish(x)) {
                    emit(pool_of(content), content, out);
                } else {
                    pairs(content, out);
                }
                i = end;
                last = Last::Value;
            }
            b'`' => {
                if templates.len() >= MAX_TEMPLATE_NESTING {
                    return Err("templates are nested too deep");
                }
                (i, last) = template(b, i + 1, &mut depth, &mut templates, out)?;
            }
            b'{' => {
                depth += 1;
                i += 1;
                last = Last::Punct(b'{');
            }
            b'}' => {
                if templates.last() == Some(&depth) {
                    templates.pop();
                    depth -= 1;
                    (i, last) = template(b, i + 1, &mut depth, &mut templates, out)?;
                } else {
                    depth = depth.saturating_sub(1);
                    i += 1;
                    last = Last::Punct(b'}');
                }
            }
            _ if ident_start(c) => (i, last) = word(b, i, last, out),
            b'0'..=b'9' => {
                while i < n && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'.' | b'_')) {
                    i += 1;
                }
                last = Last::Value;
            }
            _ => {
                i += 1;
                last = Last::Punct(c);
            }
        }
    }
    if templates.is_empty() {
        Ok(())
    } else {
        Err("a template literal never ends")
    }
}

/// The identifier starting at `at`: an object key when it follows `{` or
/// `,` and comes before `:`. Returns one past it and what was read.
fn word<'t>(
    b: &'t [u8],
    at: usize,
    last: Last,
    out: &mut impl FnMut(Pool, &'t [u8]),
) -> (usize, Last) {
    let mut i = at;
    while i < b.len() && ident_byte(b[i]) {
        i += 1;
    }
    let word = &b[at..i];
    let mut next = i;
    while next < b.len() && matches!(b[next], b' ' | b'\t' | b'\n' | b'\r') {
        next += 1;
    }
    if matches!(last, Last::Punct(b'{' | b',')) && b.get(next) == Some(&b':') {
        emit(pool_of(word), word, out);
    }
    let read = if REGEX_KEYWORDS.contains(&word) {
        Last::Keyword
    } else {
        Last::Value
    };
    (i, read)
}

/// Template text from `at`: to its end, or into a `${` expression, which
/// opens at brace depth `depth + 1`.
fn template<'t>(
    b: &'t [u8],
    at: usize,
    depth: &mut usize,
    templates: &mut Vec<usize>,
    out: &mut impl FnMut(Pool, &'t [u8]),
) -> Result<(usize, Last), &'static str> {
    let (end, opened) = template_text(b, at, out)?;
    if opened {
        *depth += 1;
        templates.push(*depth);
        Ok((end, Last::Punct(b'{')))
    } else {
        Ok((end, Last::Value))
    }
}

/// The end (one past the closing quote) of the string opening at `at`, and
/// whether it holds an escape.
const fn string_end(b: &[u8], at: usize) -> Result<(usize, bool), &'static str> {
    let quote = b[at];
    let mut i = at + 1;
    let mut escaped = false;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                escaped = true;
                i += 2;
            }
            b'\n' => return Err("a string runs past the end of its line"),
            x if x == quote => return Ok((i + 1, escaped)),
            _ => i += 1,
        }
    }
    Err("a string never ends")
}

/// Template text from `at` to its closing backquote (`false`) or to a `${`
/// (`true`); the pairs in it go to `out`. Returns one past what ended it.
fn template_text<'t>(
    b: &'t [u8],
    at: usize,
    out: &mut impl FnMut(Pool, &'t [u8]),
) -> Result<(usize, bool), &'static str> {
    let mut i = at;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'`' => {
                pairs(&b[at..i], out);
                return Ok((i + 1, false));
            }
            b'$' if b.get(i + 1) == Some(&b'{') => {
                pairs(&b[at..i], out);
                return Ok((i + 2, true));
            }
            _ => i += 1,
        }
    }
    Err("a template literal never ends")
}

/// The end of the regular expression opening at `at`, with its flags.
const fn regex_end(b: &[u8], at: usize) -> Result<usize, &'static str> {
    let mut i = at + 1;
    let mut class = false;
    while i < b.len() {
        if i - at > MAX_REGEX {
            return Err("a regular expression is too long");
        }
        match b[i] {
            b'\\' => i += 2,
            b'\n' => return Err("a regular expression runs past the end of its line"),
            b'[' => {
                class = true;
                i += 1;
            }
            b']' => {
                class = false;
                i += 1;
            }
            b'/' if !class => {
                i += 1;
                while i < b.len() && b[i].is_ascii_alphabetic() {
                    i += 1;
                }
                return Ok(i);
            }
            _ => i += 1,
        }
    }
    Err("a regular expression never ends")
}
