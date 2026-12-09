//! The escaping each location needs so a payload cannot break it, and no
//! more (module doc of [`super`], "What is written").
//!
//! Every function returns the bytes to splice and how many input bytes it
//! had to escape, which the report says (`WriteNote::Escaped`).

/// Bytes that are never written literally into a request target or a urlencoded body:
/// C0 controls and DEL (a space or line break ends the request line),
/// space, and everything from 0x80 up (not valid in a target; a check that
/// wants a UTF-8 or overlong form writes `%C3%A9` itself).
const fn always_escaped(byte: u8) -> bool {
    byte <= 0x20 || byte >= 0x7F
}

/// RFC 3986 unreserved characters.
const fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn push_escaped(out: &mut Vec<u8>, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(b'%');
    out.push(HEX[usize::from(byte >> 4)]);
    out.push(HEX[usize::from(byte & 15)]);
}

/// Percent-escapes the bytes of `payload` that are always escaped in a
/// target or urlencoded body, and those in `also`. Everything else, `%`
/// and `+` included, goes as given: the payload chooses its own encoding.
pub fn minimal(payload: &[u8], also: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(payload.len());
    let mut escaped = 0;
    for &byte in payload {
        if always_escaped(byte) || also.contains(&byte) {
            push_escaped(&mut out, byte);
            escaped += 1;
        } else {
            out.push(byte);
        }
    }
    (out, escaped)
}

/// `captured` (a value's bytes as captured in a query, form or path) then
/// `tail` (already escaped), for a payload written after the captured value
/// (bn-10kc). The captured bytes go as they are, so the value reads as it
/// did under any decoder: a `/` that was `%2F` stays `%2F`, a `+` that was
/// `%2B` stays `%2B`, a `%` that was `%25` stays `%25`. The one change: a
/// `%` at the end of `captured` that is not an escape (`50%`, `%4`) would
/// become one with the tail's first bytes (`50%` then `41`), so that `%` is
/// written `%25` -- the value still reads the same, and it is counted in
/// `escaped`.
pub fn after_captured(captured: &[u8], tail: &[u8], mut escaped: usize) -> (Vec<u8>, usize) {
    let hex = |b: Option<&u8>| b.is_some_and(u8::is_ascii_hexdigit);
    let n = captured.len();
    // Where a `%` sits that the tail would complete into an escape.
    let open = if n >= 1 && captured[n - 1] == b'%' && hex(tail.first()) && hex(tail.get(1)) {
        Some(n - 1)
    } else if n >= 2 && captured[n - 2] == b'%' && hex(captured.get(n - 1)) && hex(tail.first()) {
        Some(n - 2)
    } else {
        None
    };
    let mut out = Vec::with_capacity(captured.len() + tail.len() + 2);
    match open {
        Some(at) => {
            out.extend_from_slice(&captured[..at]);
            out.extend_from_slice(b"%25");
            out.extend_from_slice(&captured[at + 1..]);
            escaped += 1;
        }
        None => out.extend_from_slice(captured),
    }
    out.extend_from_slice(tail);
    (out, escaped)
}

/// Percent-escapes everything but the unreserved characters: for a value
/// that is decoded text (what a nested rewrite gives for a query, form or
/// path value), so `%` and `+` are escaped too.
pub fn full(value: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(value.len());
    let mut escaped = 0;
    for &byte in value {
        if unreserved(byte) {
            out.push(byte);
        } else {
            push_escaped(&mut out, byte);
            escaped += 1;
        }
    }
    (out, escaped)
}

/// A JSON string literal of `text`: `"`, `\` and control characters
/// escaped, nothing else (`serde_json`'s rule, which is the minimal one).
pub fn json_string(text: &str) -> (Vec<u8>, usize) {
    let out = serde_json::to_vec(text).unwrap_or_else(|_| b"\"\"".to_vec());
    // Quotes, plus one byte for each byte of escape text beyond the text.
    let escaped = out.len().saturating_sub(text.len() + 2);
    (out, escaped)
}

/// `text` as XML character data or an attribute value in either quote
/// style: `& < > " '` become entities.
pub fn xml_text(text: &str) -> (Vec<u8>, usize) {
    let mut out = String::with_capacity(text.len());
    let mut escaped = 0;
    for c in text.chars() {
        let entity = match c {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&apos;",
            _ => {
                out.push(c);
                continue;
            }
        };
        out.push_str(entity);
        escaped += 1;
    }
    (out.into_bytes(), escaped)
}

/// A cookie value: `;` would start another cookie, so it is written `%3B`
/// (cookie values are not percent-decoded by the server's cookie parser, so
/// this is a visible change, which the report counts).
pub fn cookie_value(payload: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(payload.len());
    let mut escaped = 0;
    for &byte in payload {
        if byte == b';' {
            push_escaped(&mut out, byte);
            escaped += 1;
        } else {
            out.push(byte);
        }
    }
    (out, escaped)
}

/// A multipart `filename="..."` value: `"` and `\` get a backslash.
pub fn quoted(payload: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(payload.len());
    let mut escaped = 0;
    for &byte in payload {
        if matches!(byte, b'"' | b'\\') {
            out.push(b'\\');
            escaped += 1;
        }
        out.push(byte);
    }
    (out, escaped)
}

/// True when `bytes` holds a CR, LF or NUL: a byte no header, cookie or
/// multipart file name can carry (a raw send writes those).
pub fn has_line_break(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_escapes_only_what_breaks_the_syntax() {
        let (out, n) = minimal(b"a b&c#d%41+e\xc3\xa9'\"<>", b"&#");
        assert_eq!(out, b"a%20b%26c%23d%41+e%C3%A9'\"<>");
        assert_eq!(n, 5);
    }

    #[test]
    fn captured_bytes_go_first_and_an_open_percent_is_closed() {
        assert_eq!(
            after_captured(b"a%2Fb%2Bc%25", b"%27", 1),
            (b"a%2Fb%2Bc%25%27".to_vec(), 1)
        );
        // `50%` then `41`: the `%` would start `%41` (an `A`).
        assert_eq!(after_captured(b"50%", b"41", 0), (b"50%2541".to_vec(), 1));
        assert_eq!(after_captured(b"x%4", b"1", 0), (b"x%2541".to_vec(), 1));
        // A tail that cannot complete it leaves the `%` alone.
        assert_eq!(after_captured(b"50%", b"'", 0), (b"50%'".to_vec(), 0));
        assert_eq!(after_captured(b"", b"'", 0), (b"'".to_vec(), 0));
    }

    #[test]
    fn full_escapes_everything_but_unreserved() {
        let (out, _) = full(b"aZ0-._~ %+/=");
        assert_eq!(out, b"aZ0-._~%20%25%2B%2F%3D");
    }

    #[test]
    fn json_strings_escape_the_minimum() {
        let (out, n) = json_string("a\"b\\c\u{1}/é");
        assert_eq!(out, "\"a\\\"b\\\\c\\u0001/é\"".as_bytes());
        assert!(n >= 3);
    }

    #[test]
    fn xml_text_escapes_the_five() {
        assert_eq!(xml_text("a&b<c>\"'").0, b"a&amp;b&lt;c&gt;&quot;&apos;");
    }
}
