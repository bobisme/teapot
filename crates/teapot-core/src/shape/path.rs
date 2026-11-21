//! Path normalisation and segment templating; the rules are in the module
//! doc of [`super`] ("What counts as the same path", "Which segments are
//! parameters").

use std::fmt::Write as _;

/// Most path bytes read; the rest is ignored (and the analysis truncated).
pub const MAX_PATH: usize = 8 * 1024;

/// Most segments kept; a longer path ends in `/{rest}`.
pub const MAX_SEGMENTS: usize = 32;

/// What stands for the segments past [`MAX_SEGMENTS`].
const REST: &str = concat!("/", "{", "rest", "}");

/// A decoded segment longer than this is a parameter (`{id}`): a long
/// opaque token. Also bounds every literal in a template.
pub const LONG_SEGMENT: usize = 96;

/// What a variable segment is. The text is the placeholder in the template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placeholder {
    /// Numeric, a token, or anything else variable.
    Id,
    /// A UUID (`8-4-4-4-12` hex).
    Uuid,
    /// Hex digits, 8 or more, with at least one digit and one letter.
    Hex,
    /// A calendar date, `YYYY-MM-DD`.
    Date,
}

impl Placeholder {
    /// The placeholder text, braces included.
    pub const fn text(self) -> &'static str {
        match self {
            Self::Id => "{id}",
            Self::Uuid => "{uuid}",
            Self::Hex => "{hex}",
            Self::Date => "{date}",
        }
    }
}

/// A templated segment of one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathVar {
    /// Segment number, 1-based, in the normalised path.
    pub position: usize,
    /// The placeholder (and kept extension) as written in the template,
    /// for example `{id}` or `{id}.json`.
    pub written: String,
    /// The decoded segment as sent (lossy UTF-8).
    pub value: String,
    /// Byte range of the raw (still encoded) segment in the path given.
    pub start: usize,
    /// End of that range.
    pub end: usize,
}

/// The template of one path and its templated segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// `/v1/orders/{id}`; ASCII.
    pub text: String,
    /// The templated segments, in order.
    pub vars: Vec<PathVar>,
    /// A limit cut the path.
    pub truncated: bool,
}

/// Templates one path (the path part of a request target, no query).
pub fn template(path: &[u8]) -> Template {
    let mut truncated = path.len() > MAX_PATH;
    let path = path.get(..MAX_PATH).unwrap_or(path);
    if path == b"*" {
        return Template {
            text: "*".to_owned(),
            vars: Vec::new(),
            truncated,
        };
    }
    // (decoded, raw start, raw end)
    let mut segments: Vec<(Vec<u8>, usize, usize)> = Vec::new();
    let mut start = 0;
    for raw in path.split(|&b| b == b'/') {
        let at = start;
        start += raw.len() + 1;
        let raw = strip_session_id(raw);
        match raw {
            b"" | b"." => {}
            b".." => {
                segments.pop();
            }
            _ => segments.push((percent_decode(raw), at, at + raw.len())),
        }
    }
    let rest = segments.len() > MAX_SEGMENTS;
    segments.truncate(MAX_SEGMENTS);
    truncated |= rest;
    let mut text = String::new();
    let mut vars = Vec::new();
    for (n, (segment, raw_start, raw_end)) in segments.iter().enumerate() {
        text.push('/');
        if let Some((placeholder, ext)) = classify(segment) {
            let mut written = placeholder.text().to_owned();
            if let Some(ext) = ext {
                written.push('.');
                encode_into(&mut written, ext);
            }
            text.push_str(&written);
            vars.push(PathVar {
                position: n + 1,
                written,
                value: String::from_utf8_lossy(segment).into_owned(),
                start: *raw_start,
                end: *raw_end,
            });
        } else {
            encode_into(&mut text, segment);
        }
    }
    if rest {
        text.push_str(REST);
    }
    if text.is_empty() {
        text.push('/');
    }
    Template {
        text,
        vars,
        truncated,
    }
}

/// Drops a `;jsessionid=...` path parameter (Java servlet session ids in
/// the path), any letter case.
fn strip_session_id(raw: &[u8]) -> &[u8] {
    const MARK: &[u8] = b";jsessionid=";
    raw.windows(MARK.len())
        .position(|w| w.eq_ignore_ascii_case(MARK))
        .map_or(raw, |at| &raw[..at])
}

/// `%XX` decoded to its byte; a `%` not followed by two hex digits stays.
/// `+` is not a space in a path.
pub fn percent_decode(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    while let Some(&byte) = raw.get(at) {
        if byte == b'%'
            && let (Some(high), Some(low)) = (
                raw.get(at + 1).and_then(|&b| hex_value(b)),
                raw.get(at + 2).and_then(|&b| hex_value(b)),
            )
        {
            out.push(high * 16 + low);
            at += 3;
            continue;
        }
        out.push(byte);
        at += 1;
    }
    out
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Writes a decoded segment in the one canonical spelling: unreserved
/// characters, sub-delimiters, `:` and `@` as they are, every other byte
/// (including `%`, `/`, `{`, `}`, space and non-ASCII) as upper-case `%XX`.
/// A segment that decodes to `.` or `..` is written encoded so it cannot be
/// read as a dot segment.
pub fn encode_into(out: &mut String, segment: &[u8]) {
    let dots = segment == b"." || segment == b"..";
    for &byte in segment {
        let keep = !dots
            && (byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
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
                        | b':'
                        | b'@'
                ));
        if keep {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

/// Whether a decoded segment is a parameter, and as what. A kept file
/// extension (`42.json` gives `{id}` and `json`) comes back beside it.
pub fn classify(segment: &[u8]) -> Option<(Placeholder, Option<&[u8]>)> {
    if segment.len() > LONG_SEGMENT {
        return Some((Placeholder::Id, None));
    }
    let (stem, ext) = split_extension(segment);
    classify_stem(stem).map(|p| (p, ext))
}

/// Whether a whole name (a query or form name, a JSON key) is a parameter:
/// the same rules as a segment, with no extension split.
pub fn is_variable_name(name: &[u8]) -> bool {
    name.len() > LONG_SEGMENT || classify_stem(name).is_some()
}

/// `name.ext` with `ext` of 1 to 5 ASCII letters and digits, at least one a
/// letter, and a non-empty stem; else the whole segment and no extension.
fn split_extension(segment: &[u8]) -> (&[u8], Option<&[u8]>) {
    let Some(dot) = segment.iter().rposition(|&b| b == b'.') else {
        return (segment, None);
    };
    let (stem, ext) = (&segment[..dot], &segment[dot + 1..]);
    let ext_ok = (1..=5).contains(&ext.len())
        && ext.iter().all(u8::is_ascii_alphanumeric)
        && ext.iter().any(u8::is_ascii_alphabetic);
    if ext_ok && !stem.is_empty() {
        (stem, Some(ext))
    } else {
        (segment, None)
    }
}

fn classify_stem(stem: &[u8]) -> Option<Placeholder> {
    if stem.is_empty() {
        return None;
    }
    if stem.iter().all(u8::is_ascii_digit) {
        return Some(Placeholder::Id);
    }
    if is_uuid(stem) {
        return Some(Placeholder::Uuid);
    }
    if is_date(stem) {
        return Some(Placeholder::Date);
    }
    if is_hex_token(stem) {
        return Some(Placeholder::Hex);
    }
    (base64url_token(stem) || stem.split(|b| !b.is_ascii_alphanumeric()).any(token_like))
        .then_some(Placeholder::Id)
}

/// 16 or more base64url characters with upper case, lower case and digits,
/// switching between letters and digits at least three times (`-` and `_`
/// ignored): `Xk9_aB-3cDeFgH12`, not `Release-Notes-2024`.
fn base64url_token(stem: &[u8]) -> bool {
    if stem.len() < 16
        || !stem
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    let alnum: Vec<u8> = stem
        .iter()
        .copied()
        .filter(u8::is_ascii_alphanumeric)
        .collect();
    alnum.iter().any(u8::is_ascii_uppercase)
        && alnum.iter().any(u8::is_ascii_lowercase)
        && alnum.iter().any(u8::is_ascii_digit)
        && letter_digit_switches(&alnum) >= 3
}

fn is_uuid(stem: &[u8]) -> bool {
    stem.len() == 36
        && stem.iter().enumerate().all(|(n, &b)| {
            if matches!(n, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn is_date(stem: &[u8]) -> bool {
    let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = *stem else {
        return false;
    };
    let digits = [y1, y2, y3, y4, m1, m2, d1, d2];
    if !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let num = |a: u8, b: u8| (a - b'0') * 10 + (b - b'0');
    let (century, month, day) = (num(y1, y2), num(m1, m2), num(d1, d2));
    (10..=29).contains(&century) && (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// 8 or more hex digits with at least one digit and one letter.
fn is_hex_token(piece: &[u8]) -> bool {
    piece.len() >= 8
        && piece.iter().all(u8::is_ascii_hexdigit)
        && piece.iter().any(u8::is_ascii_digit)
        && piece.iter().any(u8::is_ascii_alphabetic)
}

/// A run of ASCII letters and digits that looks generated, not written.
fn token_like(piece: &[u8]) -> bool {
    longest_digit_run(piece) >= 5
        || is_hex_token(piece)
        || (piece.len() >= 8 && letter_digit_switches(piece) >= 3)
        || case_noise(piece)
}

fn longest_digit_run(piece: &[u8]) -> usize {
    piece
        .split(|b| !b.is_ascii_digit())
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0)
}

/// How often a letter is followed by a digit or a digit by a letter.
fn letter_digit_switches(piece: &[u8]) -> usize {
    piece
        .windows(2)
        .filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit())
        .count()
}

/// Twelve or more letters whose case flips between neighbouring letters at
/// least half the time, with two upper-case letters side by side somewhere
/// and two lower-case ones elsewhere: random mixed case (`NffrFeUfNVHib`),
/// not camelCase words (`getUserProfileById` flips 8 times in 17).
fn case_noise(piece: &[u8]) -> bool {
    let letters: Vec<bool> = piece
        .iter()
        .filter(|b| b.is_ascii_alphabetic())
        .map(u8::is_ascii_uppercase)
        .collect();
    if letters.len() < 12 {
        return false;
    }
    let pairs = letters.len() - 1;
    let flips = letters.windows(2).filter(|w| w[0] != w[1]).count();
    let upper_pair = letters.windows(2).any(|w| w[0] && w[1]);
    let lower_pair = letters.windows(2).any(|w| !w[0] && !w[1]);
    flips * 2 >= pairs && upper_pair && lower_pair
}
