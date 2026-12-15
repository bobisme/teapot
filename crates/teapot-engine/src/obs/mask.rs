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

use std::borrow::Cow;
use std::fmt::{self, Write as _};

use teapot_core::codec::head::TargetForm;

/// Most bytes of one hostile value a log line carries.
pub const MAX_VALUE_BYTES: usize = 256;

/// Most bytes of a host name (a DNS name is at most 253).
pub const MAX_HOST_BYTES: usize = 255;

/// Most characters of a logged error text.
pub const MAX_ERROR_CHARS: usize = 512;

/// Bytes shown with everything outside printable ASCII escaped; see the
/// module docs. Build with [`escaped`], [`host`] or [`path`].
#[derive(Clone)]
pub struct Escaped<'a> {
    bytes: Cow<'a, [u8]>,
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
        bytes: Cow::Borrowed(bytes),
        max: MAX_VALUE_BYTES,
        suffix: "",
    }
}

/// `bytes` escaped as [`escaped`] does, bounded to `max` bytes: a longer
/// text a line carries on purpose (a script's `t.log` line, bn-1gbx).
#[must_use]
pub const fn escaped_up_to(bytes: &[u8], max: usize) -> Escaped<'_> {
    Escaped {
        bytes: Cow::Borrowed(bytes),
        max,
        suffix: "",
    }
}

/// A host name for a `debug` line: escaped, bounded to [`MAX_HOST_BYTES`].
/// User information before an `@` or a `%40` is dropped (`user:pass@host`
/// logs `host`), by the marker rule [`without_userinfo`] uses.
#[must_use]
pub fn host(raw: &[u8]) -> Escaped<'_> {
    let bytes = last_marker(raw).map_or(raw, |at| &raw[at + if raw[at] == b'@' { 1 } else { 3 }..]);
    Escaped {
        bytes: Cow::Borrowed(bytes),
        max: MAX_HOST_BYTES,
        suffix: "",
    }
}

/// The path of a request target for a `trace` line: the one function every
/// log line that shows a target goes through.
///
/// The scheme, authority and user information of an absolute-form target are
/// dropped, and so are the query and the fragment. A target that had a query
/// shows `?[redacted]`, so a reader knows there was one. Escaped and bounded.
///
/// bn-wgw2 (th-53o16j): masking is not routing. Routing reads an authority
/// only from an absolute-form target (`TargetForm::absolute_parts`), but a
/// log line withholds URL user information wherever it stands, whatever the
/// target's form: in `/relay/https://alice:pw@host/x` and in a malformed
/// `1http://alice:pw@host/x` the run `alice:pw` is shown as `[redacted]`
/// ([`without_userinfo`]).
#[must_use]
pub fn path(target: &[u8]) -> Escaped<'_> {
    let rest = match TargetForm::absolute_parts(target) {
        Some((scheme, authority)) => &target[scheme.len() + 3 + authority.len()..],
        None => target,
    };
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
        bytes: without_userinfo(&rest[..end]),
        max: MAX_VALUE_BYTES,
        suffix,
    }
}

/// `bytes` with the user information of every segment replaced by
/// `[redacted]` (bn-wgw2, th-53o16j).
///
/// The text is split into segments at `/`, `\`, `?`, `#` and their percent
/// forms (`%2F`, `%5C`, `%3F`, `%23`, any case). In a segment that holds an
/// `@` or a `%40` (any case) everything before the last one is user
/// information and shows as `[redacted]`; the marker and the rest of the
/// segment stay. Nothing depends on a scheme, on a `//` before the segment or
/// on how many slashes there are, so no run of slashes can hide user
/// information from it. It over-masks on purpose: an e-mail address in a path
/// (`/users/a@example.test/x`) loses its local part. Bytes with no marker are
/// returned as they are.
fn without_userinfo(bytes: &[u8]) -> Cow<'_, [u8]> {
    let mut out: Option<Vec<u8>> = None;
    let (mut start, mut copied, mut at) = (0, 0, 0);
    while at <= bytes.len() {
        let delimiter = if at == bytes.len() {
            Some(0)
        } else {
            delimiter_len(&bytes[at..])
        };
        let Some(width) = delimiter else {
            at += 1;
            continue;
        };
        if let Some(marker) = last_marker(&bytes[start..at]) {
            let out = out.get_or_insert_with(Vec::new);
            out.extend_from_slice(&bytes[copied..start]);
            out.extend_from_slice(b"[redacted]");
            copied = start + marker;
        }
        at += width.max(1);
        start = at;
    }
    out.map_or(Cow::Borrowed(bytes), |mut out| {
        out.extend_from_slice(&bytes[copied..]);
        Cow::Owned(out)
    })
}

/// The width of the segment delimiter `bytes` starts with: one byte for `/`,
/// `\`, `?` and `#`, three for `%2F`, `%5C`, `%3F` and `%23` in any case.
const fn delimiter_len(bytes: &[u8]) -> Option<usize> {
    match bytes {
        [b'/' | b'\\' | b'?' | b'#', ..] => Some(1),
        [b'%', hi, lo, ..]
            if matches!(
                (*hi, lo.to_ascii_uppercase()),
                (b'2', b'F' | b'3') | (b'5', b'C') | (b'3', b'F')
            ) =>
        {
            Some(3)
        }
        _ => None,
    }
}

/// The offset in `segment` of the last `@` or `%40` (any case): where the
/// user information before it ends and the marker begins.
fn last_marker(segment: &[u8]) -> Option<usize> {
    (0..segment.len())
        .rev()
        .find(|&i| matches!(&segment[i..], [b'@', ..] | [b'%', b'4', b'0', ..]))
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
                bytes: Cow::Borrowed(self.name),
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
        assert_eq!(host(b"user:pw%40example.test").to_string(), "example.test");
        assert_eq!(host(b"user:p@ss@example.test").to_string(), "example.test");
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

    /// bn-wgw2: URL text in an origin-form target is not an authority: the
    /// path is the target's own, and what follows the embedded URL's host
    /// (query text) is not shown as a path.
    #[test]
    fn a_url_inside_an_origin_form_target_is_not_an_authority() {
        assert_eq!(
            path(b"/fetch?url=https://other.test/secret?k=v").to_string(),
            "/fetch?[redacted]"
        );
        assert_eq!(path(b"/a://b").to_string(), "/a://b");
        // A URL with no user information is logged as it came.
        assert_eq!(
            path(b"/relay/https://example.test/private").to_string(),
            "/relay/https://example.test/private"
        );
        // bn-wgw2 (round 4): an `@` in any segment is withheld, so an e-mail
        // address in a path loses its local part. Over-masking on purpose.
        assert_eq!(
            path(b"/users/a@example.test/x").to_string(),
            "/users/[redacted]@example.test/x"
        );
    }

    /// bn-wgw2 (th-53o16j): masking is not routing. URL user information is
    /// withheld wherever it stands in the logged target, whatever the
    /// target's form, and a true absolute-form target still loses its
    /// authority.
    #[test]
    fn user_information_is_never_logged_whatever_the_target_form() {
        let shown = |t: &str| path(t.as_bytes()).to_string();
        for (target, want) in [
            // The reviewer's two reproducers.
            (
                "/relay/https://alice:hunter2@example.test/private",
                "/relay/https://[redacted]@example.test/private",
            ),
            (
                "1http://alice:hunter2@example.test/private",
                "1http://[redacted]@example.test/private",
            ),
            // A bare `userinfo@host` after `//`, two runs, a password that
            // holds an `@`, a user with no password.
            (
                "/relay//alice:hunter2@example.test/x",
                "/relay//[redacted]@example.test/x",
            ),
            // The review's round-4 reproducer: three slashes, four, more.
            (
                "/relay///alice:hunter2@example.test/private",
                "/relay///[redacted]@example.test/private",
            ),
            (
                "/relay////alice:hunter2@example.test/private",
                "/relay////[redacted]@example.test/private",
            ),
            (
                "/relay/////////alice:hunter2@example.test/private",
                "/relay/////////[redacted]@example.test/private",
            ),
            // No scheme, no slashes before it.
            (
                "/alice:hunter2@example.test/x",
                "/[redacted]@example.test/x",
            ),
            ("alice:hunter2@example.test", "[redacted]@example.test"),
            // Backslash forms (the log shows a backslash doubled).
            (
                "/relay/https:\\\\alice:pw@h/x",
                "/relay/https:\\\\\\\\[redacted]@h/x",
            ),
            ("\\\\alice:pw@h", "\\\\\\\\[redacted]@h"),
            ("/relay/\\alice:pw@h/x", "/relay/\\\\[redacted]@h/x"),
            // Percent forms: an encoded slash before it, an encoded `@`
            // in it, either case, and an encoded `?` or `#` before it.
            ("/relay/%2F%2Falice:pw@h/x", "/relay/%2F%2F[redacted]@h/x"),
            ("/relay/%2f%2falice:pw@h/x", "/relay/%2f%2f[redacted]@h/x"),
            ("/relay/%5Calice:pw@h/x", "/relay/%5C[redacted]@h/x"),
            ("/relay/%3Falice:pw@h/x", "/relay/%3F[redacted]@h/x"),
            ("/relay/x%23alice:pw@h/x", "/relay/x%23[redacted]@h/x"),
            (
                "/relay/https:%2F%2Falice:pw%40h/x",
                "/relay/https:%2F%2F[redacted]%40h/x",
            ),
            ("/relay/alice:pw%40h/x", "/relay/[redacted]%40h/x"),
            ("/relay/alice:pw%40h", "/relay/[redacted]%40h"),
            ("/relay/alice:pw%40h%2Fx", "/relay/[redacted]%40h%2Fx"),
            // An `@` in the password, a segment with two, a lone `@`.
            ("/relay///alice:p@ss:w@rd@h/x", "/relay///[redacted]@h/x"),
            ("/relay/a@b@c/x", "/relay/[redacted]@c/x"),
            ("/relay/a%40b@c/x", "/relay/[redacted]@c/x"),
            ("/relay/a@b%40c/x", "/relay/[redacted]%40c/x"),
            ("/relay/@h/x", "/relay/[redacted]@h/x"),
            (
                "/a/http://u:p@one.test/b/ftp://v:q@two.test/c",
                "/a/http://[redacted]@one.test/b/ftp://[redacted]@two.test/c",
            ),
            (
                "/r/http://alice:p@ss@h.test/x",
                "/r/http://[redacted]@h.test/x",
            ),
            ("/r/http://alice@h.test/x", "/r/http://[redacted]@h.test/x"),
            // In the query: the query is not shown at all.
            ("/q?u=https://alice:hunter2@example.test/", "/q?[redacted]"),
            // True absolute form: the authority goes, user information too,
            // and one inside the path is withheld as well.
            (
                "http://alice:hunter2@example.test:81/x?q=1",
                "/x?[redacted]",
            ),
            (
                "https://example.test/go/http://alice:hunter2@h.test/x",
                "/go/http://[redacted]@h.test/x",
            ),
        ] {
            let got = shown(target);
            assert_eq!(got, want, "{target}");
            assert!(!got.contains("alice") && !got.contains("hunter2"), "{got}");
        }
        // No `@` or `%40` in a segment: unchanged; a later segment's marker
        // masks that segment only.
        assert_eq!(shown("/a//b/c@d"), "/a//b/[redacted]@d");
        assert_eq!(shown("/a//b/c/d"), "/a//b/c/d");
        assert_eq!(shown("/a%2Fb%252Fc"), "/a%2Fb%252Fc");
        assert_eq!(shown("//"), "//");
        assert_eq!(shown("////"), "////");
    }

    /// bn-wgw2 (th-53o16j round 4): no prefix of delimiters, schemes or
    /// slashes hides user information. Every sequence of up to five pieces
    /// before `user:secret@host` (or its `%40` form) is tried.
    #[test]
    fn no_prefix_hides_user_information() {
        const PIECES: [&str; 11] = [
            "/", "\\", "?", "#", "%2F", "%5c", "%3f", "%23", ":", "http", "x@",
        ];
        let mut prefixes = vec![String::new()];
        let mut level = vec![String::new()];
        for _ in 0..4 {
            level = level
                .iter()
                .flat_map(|p| PIECES.iter().map(move |piece| format!("{p}{piece}")))
                .collect();
            prefixes.extend(level.iter().cloned());
        }
        for prefix in &prefixes {
            for tail in ["alicecred:pwcred@h.test/x", "alicecred:pwcred%40h.test/x"] {
                for target in [format!("{prefix}{tail}"), format!("/{prefix}{tail}")] {
                    let got = path(target.as_bytes()).to_string();
                    assert!(
                        !got.contains("alicecred") && !got.contains("pwcred"),
                        "{target} -> {got}"
                    );
                }
            }
        }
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
