//! Value classes and the token form of a region's text (see the parent
//! module doc, "Tokens" and "Value classes").
//!
//! A region's text is turned into a *normalised* string: its tokens joined
//! by [`SEP`]. A token is a run of alphanumerics and `_` (a *word*), one
//! other visible character (*punctuation*: `-`, `.`, `"`, `<`, ...), or a
//! value-class marker ([`MARK`] and a letter) standing for a whole
//! timestamp. Whitespace and control characters separate tokens and are
//! dropped, so re-indenting a page changes nothing, while a sign, a decimal
//! point or a quote still counts.
//!
//! Work is linear: one pass over the characters, and a class matcher tried
//! only where a word starts, reading at most [`MAX_CLASS_BYTES`] bytes.

/// Separates tokens in a normalised text. A control character, so it is
/// never part of a token.
pub const SEP: char = '\u{1f}';
/// Starts a value-class marker token (a private-use character).
pub const MARK: char = '\u{e000}';
/// What a literal [`MARK`] in a body becomes, so a body cannot forge a
/// marker.
const MARK_ESCAPE: char = '\u{e001}';
/// The longest text a class matcher reads (`Sun, 06 Nov 1994 08:49:37 +0000`
/// and an RFC 3339 time with nanoseconds and an offset are under it).
pub const MAX_CLASS_BYTES: usize = 40;
/// An epoch-shaped number is a time only within this many seconds of the
/// response's own `Date` header (see the parent module doc).
pub const EPOCH_WINDOW_SECS: i64 = 2 * 86_400;

/// A kind of value that changes on its own whatever the samples showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueClass {
    /// An ISO 8601 / RFC 3339 date and time (`2026-11-21T10:00:01Z`,
    /// `2026-11-21 10:00`).
    DateTime,
    /// An HTTP date (`Sat, 21 Nov 2026 10:00:01 GMT`).
    HttpDate,
    /// A time of day with seconds (`10:00:01`, `9:05:59.123`).
    TimeOfDay,
    /// Unix seconds (10 digits, optional fraction) or milliseconds (13
    /// digits) within [`EPOCH_WINDOW_SECS`] of the response's `Date`.
    Epoch,
}

impl ValueClass {
    const fn letter(self) -> char {
        match self {
            Self::DateTime => 'D',
            Self::HttpDate => 'H',
            Self::TimeOfDay => 'T',
            Self::Epoch => 'E',
        }
    }
}

/// What the matchers know about the response a text came from.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClassCtx {
    /// The response's `Date` header as Unix seconds, when it parsed.
    pub date: Option<i64>,
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// A token is a word (or a class marker) rather than punctuation: the
/// similarity counts only these, as `diff::similarity` does.
#[must_use]
pub fn is_word_token(token: &str) -> bool {
    token
        .chars()
        .next()
        .is_some_and(|c| is_word(c) || c == MARK)
}

/// The tokens of a normalised text.
pub fn tokens(normalised: &str) -> impl Iterator<Item = &str> {
    normalised.split(SEP).filter(|t| !t.is_empty())
}

/// Normalise `text` (see the module doc). Returns the text and its token
/// count; adds the characters read to `steps`.
pub fn normalise(text: &str, ctx: ClassCtx, steps: &mut u64) -> (String, u32) {
    let mut out = String::with_capacity(text.len().min(1 << 16));
    let mut count = 0u32;
    let mut push = |out: &mut String, token: &str| {
        if !out.is_empty() {
            out.push(SEP);
        }
        out.push_str(token);
        count = count.saturating_add(1);
    };
    let mut i = 0usize;
    let mut prev: Option<char> = None;
    while let Some(c) = text.get(i..).and_then(|rest| rest.chars().next()) {
        *steps = steps.saturating_add(1);
        if is_word(c) {
            let start_of_word = !prev.is_some_and(is_word);
            if start_of_word && let Some((class, len)) = class_at(text, i, prev, ctx) {
                let mut marker = [0u8; 8];
                let mark = MARK.encode_utf8(&mut marker).len();
                let letter = class.letter().encode_utf8(&mut marker[mark..]).len();
                push(
                    &mut out,
                    std::str::from_utf8(&marker[..mark + letter]).unwrap_or_default(),
                );
                // The matched text is ASCII, so `i + len` is a boundary.
                i += len;
                prev = text.get(..i).and_then(|head| head.chars().next_back());
                continue;
            }
            let end = text
                .get(i..)
                .and_then(|rest| rest.find(|ch: char| !is_word(ch)))
                .map_or(text.len(), |off| i + off);
            let word = text.get(i..end).unwrap_or_default();
            *steps = steps.saturating_add(word.len() as u64);
            push(&mut out, word);
            prev = word.chars().next_back();
            i = end;
            continue;
        }
        if !c.is_whitespace() && !c.is_control() {
            let mut buf = [0u8; 4];
            let shown = if c == MARK { MARK_ESCAPE } else { c };
            push(&mut out, shown.encode_utf8(&mut buf));
        }
        prev = Some(c);
        i += c.len_utf8();
    }
    (out, count)
}

/// The class of the value starting at byte `i` (a word start), and its
/// length in bytes. The value must end where a word would end.
fn class_at(
    text: &str,
    i: usize,
    prev: Option<char>,
    ctx: ClassCtx,
) -> Option<(ValueClass, usize)> {
    let b = text.as_bytes();
    let window = b.get(i..(i + MAX_CLASS_BYTES).min(b.len()))?;
    let first = *window.first()?;
    let found = if first.is_ascii_digit() {
        datetime(window)
            .map(|n| (ValueClass::DateTime, n))
            .or_else(|| time_of_day(window).map(|n| (ValueClass::TimeOfDay, n)))
            .or_else(|| {
                // `1.1732183201` is a decimal, not a time.
                if prev == Some('.') {
                    return None;
                }
                epoch(b, i, ctx).map(|n| (ValueClass::Epoch, n))
            })
    } else if first.is_ascii_alphabetic() {
        http_date(window).map(|n| (ValueClass::HttpDate, n))
    } else {
        None
    };
    let (class, len) = found?;
    // Every matcher reads ASCII only, so `i + len` is a char boundary.
    let next = text.get(i + len..).and_then(|rest| rest.chars().next());
    if next.is_some_and(is_word) {
        return None;
    }
    Some((class, len))
}

/// `n` ASCII digits at `at`, as a number.
fn num(b: &[u8], at: usize, n: usize) -> Option<u32> {
    let digits = b.get(at..at + n)?;
    digits.iter().try_fold(0u32, |acc, &d| {
        d.is_ascii_digit().then(|| acc * 10 + u32::from(d - b'0'))
    })
}

fn is(b: &[u8], at: usize, c: u8) -> bool {
    b.get(at) == Some(&c)
}

/// Digits from `at`, at most `max`: how many.
fn run_of_digits(b: &[u8], at: usize, max: usize) -> usize {
    b.get(at..)
        .unwrap_or_default()
        .iter()
        .take(max)
        .take_while(|d| d.is_ascii_digit())
        .count()
}

/// `HH:MM[:SS[.frac]]` at `at` (seconds optional when `need_seconds` is
/// false). Returns the end.
fn clock(b: &[u8], at: usize, hour_digits: usize, need_seconds: bool) -> Option<usize> {
    let h = num(b, at, hour_digits)?;
    let mut p = at + hour_digits;
    if h > 23 || !is(b, p, b':') {
        return None;
    }
    let m = num(b, p + 1, 2)?;
    if m > 59 {
        return None;
    }
    p += 3;
    if is(b, p, b':') && num(b, p + 1, 2).is_some_and(|s| s <= 60) {
        p += 3;
        if (is(b, p, b'.') || is(b, p, b',')) && run_of_digits(b, p + 1, 9) > 0 {
            p += 1 + run_of_digits(b, p + 1, 9);
        }
    } else if need_seconds {
        return None;
    }
    Some(p)
}

/// `YYYY-MM-DD[T ]HH:MM[:SS[.frac]][Z|±HH[:]MM]`.
fn datetime(b: &[u8]) -> Option<usize> {
    let _year = num(b, 0, 4)?;
    let month = (is(b, 4, b'-').then(|| num(b, 5, 2)))??;
    let day = (is(b, 7, b'-').then(|| num(b, 8, 2)))??;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if !matches!(b.get(10), Some(b'T' | b't' | b' ')) {
        return None;
    }
    let mut p = clock(b, 11, 2, false)?;
    match b.get(p) {
        Some(b'Z' | b'z') => p += 1,
        Some(b'+' | b'-') if num(b, p + 1, 2).is_some() => {
            if is(b, p + 3, b':') && num(b, p + 4, 2).is_some() {
                p += 6;
            } else if num(b, p + 3, 2).is_some() {
                p += 5;
            } else {
                p += 3;
            }
        }
        _ => {}
    }
    Some(p)
}

/// `H:MM:SS` or `HH:MM:SS`, optional fraction.
fn time_of_day(b: &[u8]) -> Option<usize> {
    let hour_digits = run_of_digits(b, 0, 3);
    if !(1..=2).contains(&hour_digits) {
        return None;
    }
    clock(b, 0, hour_digits, true)
}

const DAYS: [&[u8]; 7] = [b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
const MONTHS: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// `Day, DD Mon YYYY HH:MM:SS (GMT|UTC|UT|±HHMM)`; also gives the fields.
fn http_date_fields(b: &[u8]) -> Option<(usize, [u32; 6])> {
    if !DAYS.iter().any(|d| b.get(..3) == Some(*d)) || b.get(3..5) != Some(b", ") {
        return None;
    }
    let day_digits = run_of_digits(b, 5, 3);
    if !(1..=2).contains(&day_digits) {
        return None;
    }
    let day = num(b, 5, day_digits)?;
    let mut p = 5 + day_digits;
    if !is(b, p, b' ') {
        return None;
    }
    let month = MONTHS
        .iter()
        .position(|m| b.get(p + 1..p + 4) == Some(*m))?;
    p += 4;
    let year = (is(b, p, b' ').then(|| num(b, p + 1, 4)))??;
    p += 5;
    if !is(b, p, b' ') {
        return None;
    }
    let hour = num(b, p + 1, 2)?;
    let end = clock(b, p + 1, 2, true)?;
    let minute = num(b, p + 4, 2)?;
    let second = num(b, p + 7, 2)?;
    p = end;
    if !is(b, p, b' ') {
        return None;
    }
    let zone = b.get(p + 1..).unwrap_or_default();
    let zone_len = if zone.starts_with(b"GMT") || zone.starts_with(b"UTC") {
        3
    } else if zone.starts_with(b"UT") {
        2
    } else if matches!(zone.first(), Some(b'+' | b'-')) && run_of_digits(zone, 1, 5) == 4 {
        5
    } else {
        return None;
    };
    // `month` is below 12.
    #[allow(clippy::cast_possible_truncation, reason = "month index is below 12")]
    let month = month as u32 + 1;
    Some((p + 1 + zone_len, [year, month, day, hour, minute, second]))
}

fn http_date(b: &[u8]) -> Option<usize> {
    http_date_fields(b).map(|(n, _)| n)
}

/// Days from 1970-01-01 to a civil date (H. Hinnant's algorithm).
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The Unix seconds of an HTTP `Date` header value (GMT form; an offset is
/// applied).
#[must_use]
pub fn http_date_secs(value: &[u8]) -> Option<i64> {
    let trimmed = value.trim_ascii();
    let (end, [year, month, day, hour, minute, second]) = http_date_fields(trimmed)?;
    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    let mut secs =
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    // A numeric zone: `+HHMM` is ahead of UTC.
    if let Some(zone) = trimmed.get(end - 5..end)
        && matches!(zone.first(), Some(b'+' | b'-'))
        && let (Some(hh), Some(mm)) = (num(zone, 1, 2), num(zone, 3, 2))
    {
        let offset = i64::from(hh) * 3600 + i64::from(mm) * 60;
        secs += if zone.first() == Some(&b'+') {
            -offset
        } else {
            offset
        };
    }
    Some(secs)
}

/// Unix seconds (10 digits, optional `.fraction`) or milliseconds (13
/// digits) near the response's `Date`.
fn epoch(b: &[u8], i: usize, ctx: ClassCtx) -> Option<usize> {
    let date = ctx.date?;
    let len = run_of_digits(b, i, 14);
    let value = b
        .get(i..i + len)?
        .iter()
        .fold(0i64, |acc, &d| acc * 10 + i64::from(d - b'0'));
    let (secs, mut end) = match len {
        10 => (value, i + 10),
        13 => (value / 1000, i + 13),
        _ => return None,
    };
    if (secs - date).abs() > EPOCH_WINDOW_SECS {
        return None;
    }
    if len == 10 && is(b, end, b'.') && run_of_digits(b, end + 1, 9) > 0 {
        end += 1 + run_of_digits(b, end + 1, 9);
    }
    Some(end - i)
}
