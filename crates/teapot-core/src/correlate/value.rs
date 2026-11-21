//! Which request values are worth explaining (module doc, "Which values").
//!
//! Decided on the decoded value alone, so the same value always gets the
//! same answer whatever else is in the recording.

/// Shortest value that can be explained at all.
pub const MIN_LEN: usize = 8;
/// Fewest distinct bytes in a value that can be explained.
pub const MIN_DISTINCT: usize = 5;
/// Fewest ASCII digits in a mixed value of the structured tier.
pub const MIN_DIGITS: usize = 3;
/// Fewest ASCII letters in a mixed value of the structured tier.
pub const MIN_LETTERS: usize = 2;
/// Shortest all-digit value of the structured tier.
pub const MIN_DIGITS_ONLY: usize = 10;
/// Shortest value of the text tier (found in free text, read by a regex).
pub const MIN_TEXT_LEN: usize = 12;
/// Fewest distinct bytes in a value of the text tier.
pub const MIN_TEXT_DISTINCT: usize = 8;
/// Shortest all-digit or all-hex value of the text tier.
pub const MIN_TEXT_RUN: usize = 16;
/// Fewest switches between letters and digits in a mixed value of the
/// text tier.
pub const MIN_TEXT_SWITCHES: usize = 3;

/// How much a value can be trusted not to match by coincidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// Never explained.
    Weak,
    /// Explained only by a whole structured value equal to it (a cookie, a
    /// header, a JSON leaf, an input or meta value).
    Structured,
    /// Also explained by an occurrence in free text (a regex rule).
    Text,
}

/// The strength of a value. Decided on its percent-decoded form, so the
/// digits and letters of `%2F` escapes (a cookie written url-encoded) do not
/// make a common value look generated.
#[must_use]
pub fn strength(value: &str) -> Strength {
    let decoded = percent_decoded(value.as_bytes());
    let b = decoded.as_slice();
    if b.len() < MIN_LEN
        || b.len() > crate::shape::MAX_VALUE
        || !b.iter().all(|&c| c.is_ascii_graphic())
        || is_date(b)
    {
        return Strength::Weak;
    }
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    let letters = b.iter().filter(|c| c.is_ascii_alphabetic()).count();
    let distinct = distinct(b);
    if distinct < MIN_DISTINCT {
        return Strength::Weak;
    }
    if is_text_tier(b, digits, letters, distinct) {
        return Strength::Text;
    }
    let all_digits = digits == b.len();
    if (all_digits && b.len() >= MIN_DIGITS_ONLY)
        || (digits >= MIN_DIGITS && letters >= MIN_LETTERS)
    {
        Strength::Structured
    } else {
        Strength::Weak
    }
}

fn is_text_tier(b: &[u8], digits: usize, letters: usize, distinct: usize) -> bool {
    if b.len() < MIN_TEXT_LEN || distinct < MIN_TEXT_DISTINCT {
        return false;
    }
    if digits == b.len() {
        return b.len() >= MIN_TEXT_RUN;
    }
    if is_uuid(b) {
        return true;
    }
    let hex = b.iter().filter(|c| c.is_ascii_hexdigit()).count();
    let hex_like = b.iter().all(|&c| c.is_ascii_hexdigit() || c == b'-');
    if hex_like && hex >= MIN_TEXT_RUN && digits > 0 && letters > 0 {
        return true;
    }
    // A base64 or base64url token: upper, lower and digits, switching
    // between letters and digits often, nothing outside the alphabets.
    let alphabet = b.iter().all(|&c| {
        c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'+' | b'/' | b'=' | b'.')
    });
    let upper = b.iter().any(u8::is_ascii_uppercase);
    let lower = b.iter().any(u8::is_ascii_lowercase);
    alphabet && upper && lower && digits > 0 && switches(b) >= MIN_TEXT_SWITCHES
}

/// `%XX` escapes decoded; anything else as it is.
fn percent_decoded(b: &[u8]) -> Vec<u8> {
    let hex = |c: u8| char::from(c).to_digit(16);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hex),
                b.get(i + 2).copied().and_then(hex),
            )
        {
            // Two hex digits make one byte.
            out.push(u8::try_from(h * 16 + l).unwrap_or(b'%'));
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// Distinct bytes.
fn distinct(b: &[u8]) -> usize {
    let mut seen = [false; 256];
    let mut n = 0;
    for &c in b {
        if !seen[usize::from(c)] {
            seen[usize::from(c)] = true;
            n += 1;
        }
    }
    n
}

/// Switches between a letter and a digit, ignoring other bytes.
fn switches(b: &[u8]) -> usize {
    let mut last: Option<bool> = None;
    let mut n = 0;
    for &c in b {
        let digit = if c.is_ascii_digit() {
            true
        } else if c.is_ascii_alphabetic() {
            false
        } else {
            continue;
        };
        if last.is_some_and(|l| l != digit) {
            n += 1;
        }
        last = Some(digit);
    }
    n
}

/// `YYYY-MM-DD` at the start (a date or an ISO timestamp).
fn is_date(b: &[u8]) -> bool {
    b.len() >= 10
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
}

/// `8-4-4-4-12` hex digits.
fn is_uuid(b: &[u8]) -> bool {
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Word parts of names that carry credentials (compared lower case, with
/// everything but letters and digits removed).
const CREDENTIAL_PARTS: &[&str] = &[
    "pass",
    "pwd",
    "secret",
    "token",
    "apikey",
    "auth",
    "credential",
    "sess",
    "jwt",
    "bearer",
    "otp",
];

/// Whether a parameter name looks like it carries a credential.
///
/// Such a value is reported even when it is too short to explain, and is marked
/// [`super::Unexplained::credential_name`]. The caller's own sensitive-name
/// rules (the store's redactor) decide what becomes a session secret.
#[must_use]
pub fn is_credential_name(name: &str) -> bool {
    let norm = normalize(name);
    norm == "sid" || CREDENTIAL_PARTS.iter().any(|p| norm.contains(p))
}

/// Lower case, letters and digits only: how names are compared for
/// affinity (`csrf_token`, `csrf-token` and `CSRF-Token` are one).
#[must_use]
pub fn normalize(name: &str) -> String {
    name.bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|c| char::from(c.to_ascii_lowercase()))
        .collect()
}
