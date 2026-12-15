//! What may go into a log line, and how hostile bytes are made safe there.
//!
//! # The rules (plan 13: logs are output meant for other people)
//!
//! Logs never contain header values, bodies, cookies, tokens, query strings,
//! URL user information or key material. What a log line may carry, by level:
//!
//! | Level | May carry |
//! |---|---|
//! | `error`, `warn`, `info` | engine and connection IDs, counts, states, error kinds, local addresses |
//! | `debug` | also host names (escaped, [`host`]) and the client's address |
//! | `trace` | also request methods and paths without query or fragment ([`path`]) |
//!
//! Header *names* may be logged; their values never are ([`header`] prints
//! the length only). A credential that must be referred to is a [`Secret`],
//! whose `Debug` and `Display` print `[redacted]`.
//!
//! # Escaping
//!
//! Every byte that came from a peer (a host name, a method, a path, the text
//! of a parse or I/O error) is logged through [`escaped`] or [`display`]: only
//! printable ASCII passes, everything else becomes `\xNN` (or `\u{..}` for a
//! character of an error text), and the length is bounded. A logged value
//! therefore cannot end the line, start a forged one, carry a terminal escape
//! or a bidirectional override, or make a line unbounded.
//!
//! As a second line of defence the log writers ([`super::log_file`]) escape
//! any control character still left in a finished line, whoever logged it.
//!
//! Owner: bn-1du. Used by every bone that logs.

use std::fmt::{self, Write as _};

/// Most bytes of one hostile value a log line carries.
pub const MAX_VALUE_BYTES: usize = 256;

/// Most bytes of a host name (a DNS name is at most 253).
pub const MAX_HOST_BYTES: usize = 255;

/// Most characters of a logged error text.
pub const MAX_ERROR_CHARS: usize = 512;

/// Bytes shown with everything outside printable ASCII escaped; see the
/// module docs. Build with [`escaped`], [`host`] or [`path`].
#[derive(Clone, Copy)]
pub struct Escaped<'a> {
    bytes: &'a [u8],
    max: usize,
    suffix: &'static str,
}

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown = &self.bytes[..self.bytes.len().min(self.max)];
        for &b in shown {
            match b {
                b'\\' => f.write_str("\\\\")?,
                b'"' => f.write_str("\\\"")?,
                0x20..=0x7e => f.write_char(char::from(b))?,
                _ => write!(f, "\\x{b:02x}")?,
            }
        }
        if shown.len() < self.bytes.len() {
            write!(f, "...(+{} bytes)", self.bytes.len() - shown.len())?;
        }
        f.write_str(self.suffix)
    }
}

impl fmt::Debug for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

/// `bytes` escaped and bounded to [`MAX_VALUE_BYTES`].
#[must_use]
pub const fn escaped(bytes: &[u8]) -> Escaped<'_> {
    Escaped {
        bytes,
        max: MAX_VALUE_BYTES,
        suffix: "",
    }
}

/// `bytes` escaped as [`escaped`] does, bounded to `max` bytes: a longer
/// text a line carries on purpose (a script's `t.log` line, bn-1gbx).
#[must_use]
pub const fn escaped_up_to(bytes: &[u8], max: usize) -> Escaped<'_> {
    Escaped {
        bytes,
        max,
        suffix: "",
    }
}

/// A host name for a `debug` line: escaped, bounded to [`MAX_HOST_BYTES`].
/// User information before an `@` is dropped (`user:pass@host` logs `host`).
#[must_use]
pub fn host(raw: &[u8]) -> Escaped<'_> {
    let bytes = raw
        .iter()
        .rposition(|&b| b == b'@')
        .map_or(raw, |at| &raw[at + 1..]);
    Escaped {
        bytes,
        max: MAX_HOST_BYTES,
        suffix: "",
    }
}

/// The path of a request target for a `trace` line.
///
/// The scheme, authority and user information of an absolute-form target are dropped, and so are
/// the query and the fragment. A target that had a query shows `?[redacted]`,
/// so a reader knows there was one. Escaped and bounded.
#[must_use]
pub fn path(target: &[u8]) -> Escaped<'_> {
    let mut rest = target;
    if let Some(at) = find(rest, b"://") {
        rest = &rest[at + 3..];
        let end = rest
            .iter()
            .position(|&b| matches!(b, b'/' | b'?' | b'#'))
            .unwrap_or(rest.len());
        rest = &rest[end..];
    }
    let end = rest
        .iter()
        .position(|&b| matches!(b, b'?' | b'#'))
        .unwrap_or(rest.len());
    let suffix = if rest.get(end) == Some(&b'?') {
        "?[redacted]"
    } else {
        ""
    };
    Escaped {
        bytes: &rest[..end],
        max: MAX_VALUE_BYTES,
        suffix,
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// A header as a log line may show it: the name, escaped, and the length of
/// the value. The value itself is never shown, whatever the header.
#[derive(Clone, Copy)]
pub struct Header<'a> {
    name: &'a [u8],
    value_len: usize,
}

/// See [`Header`].
#[must_use]
pub const fn header<'a>(name: &'a [u8], value: &[u8]) -> Header<'a> {
    Header {
        name,
        value_len: value.len(),
    }
}

impl fmt::Display for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: [redacted {} bytes]",
            Escaped {
                bytes: self.name,
                max: 64,
                suffix: "",
            },
            self.value_len
        )
    }
}

impl fmt::Debug for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A value that must never be shown: `Debug` and `Display` print
/// `[redacted]`. Wrap tokens, cookies and keys in it before they go anywhere
/// near a log macro or a `Debug` derive.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Secret<T>(pub T);

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Any `Display` (an error whose text may quote peer bytes) with control and
/// non-ASCII characters escaped and the length bounded to
/// [`MAX_ERROR_CHARS`]. Log errors as `error = %mask::display(&e)`.
#[derive(Clone, Copy)]
pub struct EscapedDisplay<'a, T: ?Sized>(&'a T);

/// See [`EscapedDisplay`].
#[must_use]
pub const fn display<T: fmt::Display + ?Sized>(value: &T) -> EscapedDisplay<'_, T> {
    EscapedDisplay(value)
}

impl<T: fmt::Display + ?Sized> fmt::Display for EscapedDisplay<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = Escaper {
            out: f,
            left: MAX_ERROR_CHARS,
            cut: false,
        };
        // An `Err` here is only ever the bound cutting the text short.
        let _ = write!(out, "{}", self.0);
        if out.cut {
            out.out.write_str("...")?;
        }
        Ok(())
    }
}

impl<T: fmt::Display + ?Sized> fmt::Debug for EscapedDisplay<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Any `Debug`, escaped and bounded as [`display`] does. Log values whose
/// `Debug` may quote peer bytes as `ended = %mask::debug(&ended)`.
#[derive(Clone, Copy)]
pub struct EscapedDebug<'a, T: ?Sized>(&'a T);

/// See [`EscapedDebug`].
#[must_use]
pub const fn debug<T: fmt::Debug + ?Sized>(value: &T) -> EscapedDebug<'_, T> {
    EscapedDebug(value)
}

impl<T: fmt::Debug + ?Sized> fmt::Display for EscapedDebug<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = Escaper {
            out: f,
            left: MAX_ERROR_CHARS,
            cut: false,
        };
        let _ = write!(out, "{:?}", self.0);
        if out.cut {
            out.out.write_str("...")?;
        }
        Ok(())
    }
}

impl<T: fmt::Debug + ?Sized> fmt::Debug for EscapedDebug<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

struct Escaper<'a, 'b> {
    out: &'a mut fmt::Formatter<'b>,
    left: usize,
    cut: bool,
}

impl fmt::Write for Escaper<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if self.left == 0 {
                self.cut = true;
                return Err(fmt::Error);
            }
            self.left -= 1;
            match c {
                '\\' => self.out.write_str("\\\\")?,
                ' '..='~' => self.out.write_char(c)?,
                _ => write!(self.out, "\\u{{{:x}}}", u32::from(c))?,
            }
        }
        Ok(())
    }
}

/// True for a character a finished log line must not carry raw.
///
/// That is C0 controls (the line's own trailing newline aside), DEL, C1 controls, line and
/// paragraph separators, and bidirectional overrides and isolates.
#[must_use]
pub const fn is_unsafe_char(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{61c}'
    )
}

/// `line` with every [`is_unsafe_char`] replaced by `\uXXXX` (valid in a
/// JSON string, and inert in a text line); one trailing newline is kept.
///
/// Invalid UTF-8 is replaced, and every literal secret the engine registered
/// is masked (`teapot_core::redact::literal`). The log writers apply this to
/// every line.
#[must_use]
pub fn sanitize_line(line: &[u8]) -> Vec<u8> {
    let (body, newline) = line
        .strip_suffix(b"\n")
        .map_or((line, false), |body| (body, true));
    let text = String::from_utf8_lossy(body);
    let mut out = String::with_capacity(text.len() + 1);
    for c in text.chars() {
        if is_unsafe_char(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    if newline {
        out.push('\n');
    }
    // The engine's literal secrets never reach a log (bn-1wcr).
    teapot_core::redact::literal::mask_string(&mut out);
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn escaped_values_are_printable_ascii_and_bounded() {
        assert_eq!(escaped(b"ok.example").to_string(), "ok.example");
        assert_eq!(
            escaped(b"a\r\nb\x1b[31m\"\\\xff").to_string(),
            "a\\x0d\\x0ab\\x1b[31m\\\"\\\\\\xff"
        );
        let long = vec![b'a'; 300];
        let shown = escaped(&long).to_string();
        assert!(shown.ends_with("...(+44 bytes)"), "{shown}");
    }

    #[test]
    fn hosts_lose_user_information() {
        assert_eq!(
            host(b"user:hunter2@example.test").to_string(),
            "example.test"
        );
        assert_eq!(host(b"example.test:8443").to_string(), "example.test:8443");
    }

    #[test]
    fn paths_lose_queries_fragments_and_authorities() {
        assert_eq!(path(b"/a/b?token=s3cret").to_string(), "/a/b?[redacted]");
        assert_eq!(path(b"/a#frag").to_string(), "/a");
        assert_eq!(
            path(b"http://u:p@example.test:81/x?q=1").to_string(),
            "/x?[redacted]"
        );
        assert_eq!(path(b"http://example.test?q=1").to_string(), "?[redacted]");
        assert_eq!(path(b"*").to_string(), "*");
    }

    #[test]
    fn headers_and_secrets_show_no_value() {
        assert_eq!(
            header(b"Authorization", b"Bearer s3cret").to_string(),
            "Authorization: [redacted 13 bytes]"
        );
        assert_eq!(format!("{:?}", Secret("s3cret")), "[redacted]");
        assert_eq!(Secret("s3cret").to_string(), "[redacted]");
    }

    #[test]
    fn error_text_is_escaped_and_bounded() {
        let text = "bad host \u{1b}[2J\u{202e}x\n";
        assert_eq!(
            display(text).to_string(),
            "bad host \\u{1b}[2J\\u{202e}x\\u{a}"
        );
        assert_eq!(debug(&"a\u{e9}").to_string(), "\"a\\u{e9}\"");
        let long = "x".repeat(2 * MAX_ERROR_CHARS);
        let shown = display(&long).to_string();
        assert_eq!(shown.len(), MAX_ERROR_CHARS + 3);
    }

    #[test]
    fn lines_are_sanitized_but_keep_their_newline() {
        assert_eq!(
            sanitize_line(b"a\x1b[31mb\rc\n"),
            b"a\\u001b[31mb\\u000dc\n".to_vec()
        );
        assert_eq!(
            sanitize_line("x\u{85}\u{202e}y".as_bytes()),
            b"x\\u0085\\u202ey".to_vec()
        );
    }

    proptest! {
        #[test]
        fn nothing_unsafe_survives(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            for shown in [escaped(&bytes).to_string(), host(&bytes).to_string(), path(&bytes).to_string()] {
                prop_assert!(shown.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{shown:?}");
                prop_assert!(shown.len() <= 4 * MAX_VALUE_BYTES + 32);
            }
            let text = String::from_utf8_lossy(&bytes);
            let shown = display(&*text).to_string();
            prop_assert!(shown.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{shown:?}");
            let line = sanitize_line(&bytes);
            let line = String::from_utf8(line).expect("utf8");
            let body = line.strip_suffix('\n').unwrap_or(&line);
            prop_assert!(!body.chars().any(is_unsafe_char), "{body:?}");
        }
    }
}
