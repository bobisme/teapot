//! Joining a found reference to the document's URL.
//!
//! The one http(s) join rule of teapot-core: the `url` crate's WHATWG join,
//! `http` and `https` only, a host required, the fragment dropped
//! ([`join_http_raw`]). The HTML link extractor (`core/html`, bn-4914) and
//! the crawl frontier (`core/crawl`, bn-3n26) call it; discovery adds its own
//! trimming and length cap on top ([`join_http`]). It lives here so that
//! discovery has no dependency on `html`.

use url::Url;

/// Longest URL accepted, in bytes.
pub const MAX_URL_LEN: usize = 2048;

/// Why [`join_http_raw`] gave no URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinSkip {
    /// Resolved, but not `http`/`https` with a host (`javascript:`,
    /// `mailto:`, `data:`, ...).
    Scheme,
    /// Did not parse, or the reference is longer than the cap.
    Invalid,
}

/// Longest scheme [`scheme_of`] reads; a longer one is left to the join.
const MAX_SCHEME: usize = 64;

/// The scheme a browser's URL parser would read from `reference`, lower
/// case: leading C0 controls and spaces skipped, tabs and newlines anywhere
/// ignored, then an ASCII letter and letters, digits, `+`, `-` or `.` up to
/// a `:`. `None` for a reference without one (a relative reference).
fn scheme_of(reference: &str) -> Option<String> {
    let mut scheme = String::new();
    for c in reference.trim_start_matches(|c: char| c <= ' ').chars() {
        match c {
            '\t' | '\n' | '\r' => {}
            ':' => return (!scheme.is_empty()).then_some(scheme),
            c if c.is_ascii_alphabetic()
                || (!scheme.is_empty() && (c.is_ascii_digit() || matches!(c, '+' | '-' | '.'))) =>
            {
                if scheme.len() == MAX_SCHEME {
                    return None;
                }
                scheme.push(c.to_ascii_lowercase());
            }
            _ => return None,
        }
    }
    None
}

/// The join rule itself: `reference` resolved against `base`.
///
/// The scheme is decided BEFORE the join, as a browser reads it (leading
/// whitespace skipped, tabs and newlines ignored, case-blind): a
/// `javascript:`, `data:`, `mailto:` or any other non-`http(s)` reference
/// is [`JoinSkip::Scheme`] whatever the rest looks like (even when the rest
/// would not parse, as `javascript://:`). Only then is it joined: at most
/// `max_reference` bytes, taken as written (the `url` crate strips the same
/// whitespace); the result is `http` or `https` with a host, fragment
/// removed.
///
/// # Errors
///
/// [`JoinSkip::Scheme`] for another scheme; [`JoinSkip::Invalid`] for a
/// reference over `max_reference` or one that does not parse.
pub fn join_http_raw(base: &Url, reference: &str, max_reference: usize) -> Result<Url, JoinSkip> {
    if scheme_of(reference).is_some_and(|s| s != "http" && s != "https") {
        return Err(JoinSkip::Scheme);
    }
    if reference.len() > max_reference {
        return Err(JoinSkip::Invalid);
    }
    let mut url = base.join(reference).map_err(|_| JoinSkip::Invalid)?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(JoinSkip::Scheme);
    }
    url.set_fragment(None);
    Ok(url)
}

/// `reference` resolved against `base`, or `None` when it is not an `http` or
/// `https` URL with a host, is empty, or is longer than [`MAX_URL_LEN`]
/// (before or after the join). [`join_http_raw`] with discovery's caps.
#[must_use]
pub fn join_http(base: &Url, reference: &str) -> Option<Url> {
    let reference = reference.trim();
    if reference.is_empty() {
        return None;
    }
    let url = join_http_raw(base, reference, MAX_URL_LEN).ok()?;
    if url.as_str().len() > MAX_URL_LEN {
        return None;
    }
    Some(url)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://example.test/app/main.js").unwrap()
    }

    #[test]
    fn the_scheme_is_decided_before_the_join() {
        let b = base();
        // `javascript://:` does not parse (empty host), yet it is a dropped
        // scheme, not an invalid reference.
        for reference in [
            "\tjavascript://:",
            "java\tscript:alert(1)",
            " JaVaScRiPt:x",
            "\n DATA:text/html,x",
            "mailto:a@b.test",
            "x-custom+1.0:whatever",
        ] {
            assert_eq!(
                join_http_raw(&b, reference, MAX_URL_LEN),
                Err(JoinSkip::Scheme),
                "{reference:?}"
            );
        }
        let long = format!("javascript:{}", "a".repeat(MAX_URL_LEN));
        assert_eq!(join_http_raw(&b, &long, MAX_URL_LEN), Err(JoinSkip::Scheme));
        assert_eq!(
            join_http_raw(&b, " HTTPS://x.test/a", MAX_URL_LEN).map(String::from),
            Ok("https://x.test/a".to_owned())
        );
        assert_eq!(
            join_http_raw(&b, "http://", MAX_URL_LEN),
            Err(JoinSkip::Invalid)
        );
        assert_eq!(
            join_http_raw(&b, "a/b:c", MAX_URL_LEN).map(String::from),
            Ok("https://example.test/app/a/b:c".to_owned())
        );
    }

    #[test]
    fn joins_and_filters() {
        let b = base();
        assert_eq!(
            join_http(&b, "/api/x#f").unwrap().as_str(),
            "https://example.test/api/x"
        );
        assert_eq!(
            join_http(&b, "y").unwrap().as_str(),
            "https://example.test/app/y"
        );
        assert_eq!(
            join_http(&b, "//cdn.test/a").unwrap().as_str(),
            "https://cdn.test/a"
        );
        assert!(join_http(&b, "javascript:alert(1)").is_none());
        assert!(join_http(&b, "mailto:a@b.test").is_none());
        assert!(join_http(&b, "data:text/plain,hi").is_none());
        assert!(join_http(&b, "").is_none());
        assert!(join_http(&b, &format!("/{}", "a".repeat(MAX_URL_LEN))).is_none());
    }
}
