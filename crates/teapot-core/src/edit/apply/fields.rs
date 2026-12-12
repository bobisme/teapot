//! Field-level splices for the `form`, `query`, `cookie`, `header` and target
//! edits. Each works on bytes and leaves everything it does not name exactly
//! as it was.

use crate::codec::head::TargetForm;
use crate::flow::Headers;

/// Percent-decodes `bytes`; with `plus`, `+` is a space. A `%` not followed by
/// two hex digits is kept as it is.
pub(super) fn percent_decode(bytes: &[u8], plus: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escape = match (bytes.get(i), bytes.get(i + 1), bytes.get(i + 2)) {
            (Some(b'%'), Some(&high), Some(&low)) => hex(high).zip(hex(low)),
            _ => None,
        };
        if let Some((high, low)) = escape {
            out.push(high << 4 | low);
            i += 3;
        } else {
            out.push(if plus && bytes[i] == b'+' {
                b' '
            } else {
                bytes[i]
            });
            i += 1;
        }
    }
    out
}

const fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-encodes everything but the RFC 3986 unreserved characters.
pub(super) fn encode_component(text: &str) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(DIGITS[usize::from(b >> 4)]));
            out.push(char::from(DIGITS[usize::from(b & 15)]));
        }
    }
    out
}

/// Sets `name` in urlencoded `a=b&c=d` text. The first pair whose decoded key
/// is `name` keeps its place and its key spelling and gets the encoded
/// `value`; later pairs with that key are removed; when there is none the
/// pair is appended. Returns the new text and whether a pair was added.
pub(super) fn set_pair(text: &[u8], name: &str, value: &str) -> (Vec<u8>, bool) {
    let encoded = encode_component(value);
    let mut out = Vec::with_capacity(text.len() + encoded.len() + name.len() * 3 + 2);
    let mut done = false;
    let mut first = true;
    for segment in text.split(|&b| b == b'&') {
        let key = segment.split(|&b| b == b'=').next().unwrap_or_default();
        let matches = !segment.is_empty() && percent_decode(key, true) == name.as_bytes();
        if matches && done {
            continue;
        }
        if !first {
            out.push(b'&');
        }
        first = false;
        if matches {
            done = true;
            out.extend_from_slice(key);
            out.push(b'=');
            out.extend_from_slice(encoded.as_bytes());
        } else {
            out.extend_from_slice(segment);
        }
    }
    if !done {
        if !out.is_empty() && out.last() != Some(&b'&') {
            out.push(b'&');
        }
        out.extend_from_slice(encode_component(name).as_bytes());
        out.push(b'=');
        out.extend_from_slice(encoded.as_bytes());
    }
    (out, !done)
}

/// Sets the `nth` pair (from 1) of urlencoded text whose decoded key is
/// `name` to the encoded `value`, keeping its key spelling and every other
/// pair as it was (bn-3pn5). `Err(found)`, how many pairs have that key,
/// when there are fewer than `nth`.
pub(super) fn set_nth_pair(
    text: &[u8],
    name: &str,
    nth: usize,
    value: &str,
) -> Result<Vec<u8>, usize> {
    let mut seen = 0;
    let mut at = 0;
    for segment in text.split(|&b| b == b'&') {
        let key = segment.split(|&b| b == b'=').next().unwrap_or_default();
        if !segment.is_empty() && percent_decode(key, true) == name.as_bytes() {
            seen += 1;
            if seen == nth {
                let encoded = encode_component(value);
                let mut out = Vec::with_capacity(text.len() + encoded.len());
                out.extend_from_slice(&text[..at]);
                out.extend_from_slice(key);
                out.push(b'=');
                out.extend_from_slice(encoded.as_bytes());
                out.extend_from_slice(&text[at + segment.len()..]);
                return Ok(out);
            }
        }
        at += segment.len() + 1;
    }
    Err(seen)
}

/// Removes every pair of urlencoded text whose decoded key is `name`.
/// `None` when there is none. Other pairs are copied as they were.
pub(super) fn remove_pair(text: &[u8], name: &str) -> Option<Vec<u8>> {
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut removed = false;
    for segment in text.split(|&b| b == b'&') {
        let key = segment.split(|&b| b == b'=').next().unwrap_or_default();
        if !segment.is_empty() && percent_decode(key, true) == name.as_bytes() {
            removed = true;
        } else {
            kept.push(segment);
        }
    }
    removed.then(|| kept.join(&b'&'))
}

/// The decoded keys of urlencoded text, in order.
pub(super) fn pair_names(text: &[u8]) -> Vec<String> {
    text.split(|&b| b == b'&')
        .filter(|s| !s.is_empty())
        .take(super::NAMES_SCANNED)
        .map(|s| {
            let key = s.split(|&b| b == b'=').next().unwrap_or_default();
            String::from_utf8_lossy(&percent_decode(key, true)).into_owned()
        })
        .collect()
}

/// The names of the cookies in every `Cookie` header, in order.
pub(super) fn cookie_names(headers: &Headers) -> Vec<String> {
    headers
        .iter()
        .filter(|h| h.is(b"cookie"))
        .flat_map(|h| h.value().split(|&b| b == b';'))
        .map(|pair| {
            let key = pair
                .trim_ascii()
                .split(|&b| b == b'=')
                .next()
                .unwrap_or_default();
            String::from_utf8_lossy(key.trim_ascii_end()).into_owned()
        })
        .filter(|n| !n.is_empty())
        .take(super::NAMES_SCANNED)
        .collect()
}

/// Removes every cookie named `name`; a `Cookie` header left empty goes too.
/// `None` when there is none.
pub(super) fn remove_cookie(headers: &Headers, name: &str) -> Option<Headers> {
    let mut out = Headers::with_capacity(headers.len());
    let mut removed = false;
    for header in headers {
        if !header.is(b"cookie") {
            out.push(header.name(), header.value());
            continue;
        }
        let mut kept: Vec<&[u8]> = Vec::new();
        for pair in header.value().split(|&b| b == b';') {
            let key = pair
                .trim_ascii_start()
                .split(|&b| b == b'=')
                .next()
                .unwrap_or_default();
            if key.trim_ascii_end() == name.as_bytes() {
                removed = true;
            } else {
                kept.push(pair);
            }
        }
        let joined = kept.join(&b';');
        let joined = joined.trim_ascii_start();
        if !joined.is_empty() {
            out.push(header.name(), joined);
        }
    }
    removed.then_some(out)
}

/// A request target cut into the parts an edit changes.
pub(super) struct Target<'a> {
    /// `scheme://authority` of an absolute-form target; empty for origin-form.
    pub prefix: &'a [u8],
    /// The path (may be empty after an authority).
    pub path: &'a [u8],
    /// The query, without the `?`.
    pub query: Option<&'a [u8]>,
    /// The fragment, without the `#`.
    pub fragment: Option<&'a [u8]>,
}

impl<'a> Target<'a> {
    /// Cuts an origin-form or absolute-form target; `None` for `*`,
    /// authority-form and anything else.
    pub(super) fn split(target: &'a [u8]) -> Option<Self> {
        let (rest, fragment) = target
            .iter()
            .position(|&b| b == b'#')
            .map_or((target, None), |i| (&target[..i], Some(&target[i + 1..])));
        let (base, query) = rest
            .iter()
            .position(|&b| b == b'?')
            .map_or((rest, None), |i| (&rest[..i], Some(&rest[i + 1..])));
        let (prefix, path) = match TargetForm::of(target) {
            TargetForm::Origin => (&base[..0], base),
            TargetForm::Absolute => {
                let scheme_end = base.windows(3).position(|w| w == b"://")?;
                let authority = scheme_end + 3;
                let end = base[authority..]
                    .iter()
                    .position(|&b| b == b'/')
                    .map_or(base.len(), |i| authority + i);
                (&base[..end], &base[end..])
            }
            _ => return None,
        };
        Some(Self {
            prefix,
            path,
            query,
            fragment,
        })
    }

    /// The target written back, with `path` and `query` as given.
    pub(super) fn join(&self, path: &[u8], query: Option<&[u8]>) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.prefix.len()
                + path.len()
                + query.map_or(0, <[u8]>::len)
                + self.fragment.map_or(0, <[u8]>::len)
                + 2,
        );
        out.extend_from_slice(self.prefix);
        out.extend_from_slice(path);
        if let Some(query) = query {
            out.push(b'?');
            out.extend_from_slice(query);
        }
        if let Some(fragment) = self.fragment {
            out.push(b'#');
            out.extend_from_slice(fragment);
        }
        out
    }
}

/// Replaces every header named `name`: the first keeps its place and takes
/// the name as given, the rest go; `None` removes them all. Appended when
/// there was none and `value` is set.
pub(super) fn set_header(headers: &Headers, name: &str, value: Option<&str>) -> Headers {
    let mut out = Headers::with_capacity(headers.len() + 1);
    let mut placed = false;
    for header in headers {
        if header.is(name.as_bytes()) {
            if let (Some(value), false) = (value, placed) {
                out.push(name.as_bytes(), value.as_bytes());
            }
            placed = true;
        } else {
            out.push(header.name(), header.value());
        }
    }
    if let (Some(value), false) = (value, placed) {
        out.push(name.as_bytes(), value.as_bytes());
    }
    out
}

/// Sets cookie `name` across the `Cookie` headers. The first cookie of that
/// name keeps its place; repeats are removed; when absent it is appended to
/// the first `Cookie` header (or a new one). Returns whether it was added.
pub(super) fn set_cookie(headers: &Headers, name: &str, value: &str) -> (Headers, bool) {
    let mut out = Headers::with_capacity(headers.len() + 1);
    let mut found = false;
    let mut first_cookie = None;
    for header in headers {
        if !header.is(b"cookie") {
            out.push(header.name(), header.value());
            continue;
        }
        let mut kept: Vec<Vec<u8>> = Vec::new();
        for pair in header.value().split(|&b| b == b';') {
            let trimmed = pair.trim_ascii_start();
            let key = trimmed.split(|&b| b == b'=').next().unwrap_or_default();
            if key.trim_ascii_end() == name.as_bytes() {
                if found {
                    continue;
                }
                found = true;
                let mut replaced = pair[..pair.len() - trimmed.len()].to_vec();
                replaced.extend_from_slice(name.as_bytes());
                replaced.push(b'=');
                replaced.extend_from_slice(value.as_bytes());
                kept.push(replaced);
            } else {
                kept.push(pair.to_vec());
            }
        }
        let joined = kept.join(&b';');
        let joined = joined.trim_ascii_start();
        if joined.is_empty() {
            continue;
        }
        if first_cookie.is_none() {
            first_cookie = Some(out.len());
        }
        out.push(header.name(), joined);
    }
    if found {
        return (out, false);
    }
    match first_cookie.and_then(|index| out.get_mut(index)) {
        Some(header) => {
            let mut text = header.value().to_vec();
            if !text.trim_ascii_end().ends_with(b";") && !text.is_empty() {
                text.push(b';');
            }
            text.push(b' ');
            text.extend_from_slice(name.as_bytes());
            text.push(b'=');
            text.extend_from_slice(value.as_bytes());
            header.set_value(text);
        }
        None => out.push(
            b"Cookie".as_slice(),
            [name.as_bytes(), b"=", value.as_bytes()].concat(),
        ),
    }
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(text: &str, name: &str, value: &str) -> (String, bool) {
        let (out, added) = set_pair(text.as_bytes(), name, value);
        (String::from_utf8(out).unwrap_or_default(), added)
    }

    #[test]
    fn pairs() {
        assert_eq!(pair("a=1&b=2", "b", "9"), ("a=1&b=9".into(), false));
        assert_eq!(
            pair("a=1&b=2&a=3", "a", "x y"),
            ("a=x%20y&b=2".into(), false)
        );
        assert_eq!(pair("a=1", "c", "&="), ("a=1&c=%26%3D".into(), true));
        assert_eq!(pair("", "c", "1"), ("c=1".into(), true));
        assert_eq!(pair("a=1&", "c", "1"), ("a=1&c=1".into(), true));
        assert_eq!(pair("a%20b=1&x", "a b", "2"), ("a%20b=2&x".into(), false));
        assert_eq!(pair("a+b=1", "a b", "2"), ("a+b=2".into(), false));
        assert_eq!(
            pair("flag&b=1", "flag", "on"),
            ("flag=on&b=1".into(), false)
        );
        assert_eq!(pair("a=1&&b=2", "b", "3"), ("a=1&&b=3".into(), false));
    }

    #[test]
    fn nth_pairs_keep_every_other_pair() {
        let nth = |text: &str, name: &str, n: usize, value: &str| {
            set_nth_pair(text.as_bytes(), name, n, value)
                .map(|out| String::from_utf8(out).unwrap_or_default())
        };
        let text = "a=1&p=x&b=2&p%61ss=y&p=z";
        assert_eq!(
            nth(text, "p", 1, "v"),
            Ok("a=1&p=v&b=2&p%61ss=y&p=z".into())
        );
        assert_eq!(
            nth(text, "p", 2, "a&b c+%=d"),
            Ok("a=1&p=x&b=2&p%61ss=y&p=a%26b%20c%2B%25%3Dd".into())
        );
        assert_eq!(
            nth(text, "pass", 1, "w"),
            Ok("a=1&p=x&b=2&p%61ss=w&p=z".into())
        );
        assert_eq!(nth(text, "p", 3, "v"), Err(2));
        assert_eq!(nth("", "p", 1, "v"), Err(0));
        // A key with no `=` and empty segments are kept as they were.
        assert_eq!(nth("p&&p=1", "p", 2, "v"), Ok("p&&p=v".into()));
        assert_eq!(nth("p&&p=1", "p", 1, "v"), Ok("p=v&&p=1".into()));
    }

    #[test]
    fn removals() {
        assert_eq!(remove_pair(b"a=1&b=2&a=3", "a"), Some(b"b=2".to_vec()));
        assert_eq!(remove_pair(b"a=1", "a"), Some(Vec::new()));
        assert_eq!(remove_pair(b"a=1", "z"), None);
        assert_eq!(pair_names(b"a=1&&b%20c=2"), ["a", "b c"]);
        let headers: Headers = [("Cookie", "a=1; b=2"), ("Cookie", "b=3")]
            .into_iter()
            .collect();
        let out = remove_cookie(&headers, "b");
        assert_eq!(out.as_ref().map(Headers::len), Some(1));
        assert_eq!(
            out.and_then(|h| h.get(b"cookie").map(<[u8]>::to_vec)),
            Some(b"a=1".to_vec())
        );
        assert_eq!(remove_cookie(&headers, "z"), None);
        assert_eq!(cookie_names(&headers), ["a", "b", "b"]);
    }

    #[test]
    fn decode_keeps_bad_escapes() {
        assert_eq!(percent_decode(b"a%2", false), b"a%2");
        assert_eq!(percent_decode(b"a%zz+%41", true), b"a%zz A");
        assert_eq!(percent_decode(b"%", false), b"%");
        assert_eq!(percent_decode(b"%41", false), b"A");
    }

    #[test]
    fn targets() {
        let t = Target::split(b"/a/b?x=1#f").map(|t| t.join(b"/c", t.query));
        assert_eq!(t.as_deref(), Some(&b"/c?x=1#f"[..]));
        let t = Target::split(b"http://h:80/a?x").map(|t| (t.prefix.to_vec(), t.path.to_vec()));
        assert_eq!(t, Some((b"http://h:80".to_vec(), b"/a".to_vec())));
        let t = Target::split(b"http://h").map(|t| t.join(b"/p", None));
        assert_eq!(t.as_deref(), Some(&b"http://h/p"[..]));
        assert!(Target::split(b"*").is_none());
        assert!(Target::split(b"h:443").is_none());
    }

    #[test]
    fn cookies() {
        let headers: Headers = [
            ("Host", "x"),
            ("Cookie", "a=1; b=2"),
            ("cookie", "b=3; c=4"),
        ]
        .into_iter()
        .collect();
        let (out, added) = set_cookie(&headers, "b", "9");
        assert!(!added);
        let texts: Vec<_> = out
            .iter()
            .map(|h| String::from_utf8_lossy(h.value()).into_owned())
            .collect();
        assert_eq!(texts, ["x", "a=1; b=9", "c=4"]);
        let (out, added) = set_cookie(&headers, "z", "0");
        assert!(added);
        assert_eq!(out.get(b"cookie"), Some(&b"a=1; b=2; z=0"[..]));
        let (out, _) = set_cookie(&Headers::new(), "z", "0");
        assert_eq!(out.get(b"cookie"), Some(&b"z=0"[..]));
    }

    #[test]
    fn headers_replace_and_remove() {
        let headers: Headers = [("a", "1"), ("X-T", "1"), ("b", "2"), ("x-t", "2")]
            .into_iter()
            .collect();
        let out = set_header(&headers, "X-Token", Some("v"));
        assert_eq!(out.len(), 5);
        let out = set_header(&headers, "x-t", Some("v"));
        let names: Vec<_> = out.iter().map(|h| h.name().to_vec()).collect();
        assert_eq!(names, [b"a".to_vec(), b"x-t".to_vec(), b"b".to_vec()]);
        assert_eq!(set_header(&headers, "X-T", None).len(), 2);
        assert_eq!(set_header(&headers, "Nope", None), headers);
    }
}
