//! The one strict `multipart/form-data` reader (bn-26rd).
//!
//! Shape analysis, the redactor and the points writer all frame a body and
//! read part headers here, so they can never disagree about where a part
//! starts, which field it is, or what its `filename` range is. A reader that
//! cannot prove its reading is the server's says so (`Err(Ambiguous)`, a
//! `cut` or `ambiguous` flag); the caller fails closed: shape analysis sets
//! `truncated`, the redactor masks the rest of the body.
//!
//! Framing accepts only the canonical shape browsers and clients send
//! (bn-26rd, review th-1g2rmg); everything else is ambiguous, so no two
//! readers can split a body differently:
//!
//! * the body starts with a delimiter (`--B` and CRLF), or with the close
//!   delimiter: no preamble;
//! * a delimiter line is exactly `--B` and CRLF, the close exactly `--B--`
//!   and CRLF or the end of the body: no transport padding (a candidate line
//!   `--B` followed by a space or tab is ambiguous);
//! * after the close delimiter only nothing or one CRLF follows: no
//!   epilogue;
//! * part headers end at a blank CRLF line; a part with no headers starts
//!   with that CRLF.
//!
//! A line that goes on with other text after `--B` is content. A bare-LF
//! body has no delimiter at all (ambiguous).

// The functions are public for the crawl boundary (teapot-engine); every
// `Err(Ambiguous)` means one thing, so a section per function adds nothing.
#![allow(
    clippy::missing_errors_doc,
    clippy::must_use_candidate,
    clippy::too_long_first_doc_paragraph
)]

use memchr::memmem;

/// The longest boundary read (RFC 2046 allows 70).
pub const MAX_BOUNDARY: usize = 200;

/// The most parts one body is framed into (bn-26rd, review th-3jf0c9). A
/// part needs at least seven bytes, so a body at the capture limit could
/// hold millions; the list is bounded instead, and past the cap the caller
/// fails closed: shape analysis is `truncated`, the redactor masks from the
/// cap onward.
pub const MAX_PARTS: usize = 10_000;

/// The longest part header block read, in bytes (bn-26rd, review
/// th-3hxv48). A longer block is [`Ambiguous`].
pub const MAX_PART_HEAD: usize = 8 * 1024;

/// The most parameters one `Content-Type` field is read with (bn-26rd,
/// review th-3hxv48). More are [`Ambiguous`].
pub const MAX_CONTENT_TYPE_PARAMS: usize = 32;

/// Syntax the reader cannot prove the server reads the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ambiguous;

/// One part of a framed body. The part's bytes are `body[start..end]`: its
/// headers, a blank line, its content and the CRLF that belongs to the next
/// delimiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Where the delimiter line that opens the part starts.
    pub delim: usize,
    /// Where the part starts (after the delimiter line's CRLF).
    pub start: usize,
    /// Where the next delimiter starts, or the end of the body when the
    /// last part has none.
    pub end: usize,
}

/// A body split at its delimiters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Framed {
    /// Where the first delimiter starts (always 0: no preamble); `None` when
    /// there is none.
    pub first: Option<usize>,
    /// The parts, in order.
    pub parts: Vec<Span>,
    /// The close delimiter: where it starts and where its line ends (before
    /// its CRLF). Only nothing or one CRLF follows.
    pub close: Option<(usize, usize)>,
    /// More parts than the limit given: the rest is not framed.
    pub cut: bool,
    /// A reader that takes bare LF, transport padding, a preamble or an
    /// epilogue frames the body another way. Nothing is framed.
    pub ambiguous: bool,
}

impl Framed {
    /// Whether the body ended as RFC 2046 wants: a first delimiter and a
    /// close delimiter, and no part left out.
    pub const fn whole(&self) -> bool {
        self.first.is_some() && self.close.is_some() && !self.cut && !self.ambiguous
    }
}

/// A delimiter line found by [`next_delimiter`].
struct Delimiter {
    /// Where `--boundary` starts.
    at: usize,
    /// Where the part after it starts, or where the close line ends.
    next: usize,
    close: bool,
}

/// Frames `body` by `boundary` (not empty, at most [`MAX_BOUNDARY`]); at
/// most `max_parts` parts are listed.
pub fn frame(body: &[u8], boundary: &str, max_parts: usize) -> Framed {
    let mut framed = Framed::default();
    if boundary.is_empty() || boundary.len() > MAX_BOUNDARY {
        return framed;
    }
    let delimiter = [b"--", boundary.as_bytes()].concat();
    let finder = memmem::Finder::new(&delimiter);
    let len = delimiter.len();
    // bn-26rd (reviews th-pilve3, th-1g2rmg): a parser that also takes a
    // bare LF as a line end, or transport padding, finds delimiters this
    // reader does not. A candidate line that is no strict delimiter line
    // makes the framing ambiguous: nothing is framed.
    let ambiguous = || Framed {
        ambiguous: true,
        ..Framed::default()
    };
    if delimiter_ambiguous(body, &finder, len) {
        return ambiguous();
    }
    let Some(mut at) = next_delimiter(body, &finder, len, 0) else {
        return framed;
    };
    // No preamble: the body starts with its first delimiter.
    if at.at != 0 {
        return ambiguous();
    }
    framed.first = Some(at.at);
    loop {
        if at.close {
            // No epilogue: nothing, or one CRLF.
            if !matches!(&body[at.next..], b"" | b"\r\n") {
                return ambiguous();
            }
            framed.close = Some((at.at, at.next));
            return framed;
        }
        if framed.parts.len() >= max_parts {
            framed.cut = true;
            return framed;
        }
        let start = at.next;
        let next = next_delimiter(body, &finder, len, start);
        framed.parts.push(Span {
            delim: at.at,
            start,
            end: next.as_ref().map_or(body.len(), |n| n.at),
        });
        let Some(n) = next else {
            return framed;
        };
        at = n;
    }
}

/// Whether any candidate `--boundary` line is not a strict delimiter line.
/// A candidate starts at the body start or right after any LF. It must
/// follow a CRLF (or start the body) and end right after the token with CRLF
/// (a close may also end the body). An LF-only line start, a bare LF or CR
/// terminator, transport padding (a space or tab after the token) or a
/// delimiter that never ends makes the frame ambiguous. A line that goes on
/// with other text is content. One forward pass, linear.
fn delimiter_ambiguous(body: &[u8], finder: &memmem::Finder<'_>, len: usize) -> bool {
    let mut from = 0;
    while let Some(p) = finder.find(&body[from..]) {
        let at = from + p;
        from = at + 1;
        if at != 0 {
            if body[at - 1] != b'\n' {
                continue;
            }
            if !(at >= 2 && body[at - 2] == b'\r') {
                return true;
            }
        }
        let rest = &body[at + len..];
        let (tail, close) = rest
            .strip_prefix(b"--")
            .map_or((rest, false), |tail| (tail, true));
        // Anything else after the token (`--B--junk`, `--Bmore`) is content.
        let ends = match tail.first() {
            None => !close,
            Some(b' ' | b'\t' | b'\n') => true,
            Some(b'\r') => tail.get(1) != Some(&b'\n'),
            Some(_) => false,
        };
        if ends {
            return true;
        }
    }
    false
}

/// Whether a message's `Content-Type` is not exactly one field with one
/// type: two fields (a recipient may pick the first or the last), or a comma
/// anywhere in one, quoted or not (a joined list, or a parameter a
/// recipient splits at the comma, bn-26rd review th-cvsov5). Such a message
/// is not read as any format: analysis is `truncated`, redaction masks the
/// body, the crawl guard refuses it.
pub fn content_type_ambiguous<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> bool {
    let mut seen = 0usize;
    for value in values {
        seen += 1;
        if seen > 1 || value.contains(&b',') {
            return true;
        }
    }
    false
}

/// The first delimiter that starts at or after `from`. Work is linear: each
/// candidate is looked at once.
fn next_delimiter(
    body: &[u8],
    finder: &memmem::Finder<'_>,
    len: usize,
    from: usize,
) -> Option<Delimiter> {
    let mut search = from;
    while search <= body.len() {
        let at = search + finder.find(&body[search..])?;
        search = at + 1;
        if at != 0 && !body[..at].ends_with(b"\r\n") {
            continue;
        }
        let after = at + len;
        let rest = &body[after..];
        if let Some(tail) = rest.strip_prefix(b"--") {
            if tail.is_empty() || tail.starts_with(b"\r\n") {
                return Some(Delimiter {
                    at,
                    next: after + 2,
                    close: true,
                });
            }
            continue;
        }
        if rest.starts_with(b"\r\n") {
            return Some(Delimiter {
                at,
                next: after + 2,
                close: false,
            });
        }
    }
    None
}

/// Splits a part into its header block and the offset of its content. The
/// header block ends at a blank CRLF line; a part with no headers starts
/// with it. A part with no blank CRLF line is [`Ambiguous`].
pub fn split_head(part: &[u8]) -> Result<(&[u8], usize), Ambiguous> {
    if part.starts_with(b"\r\n") {
        return Ok((&[], 2));
    }
    // bn-26rd (review th-3hxv48): the blank line is looked for within the
    // cap only; a longer header block is ambiguous, found before any parse.
    let window = part.get(..MAX_PART_HEAD + 4).unwrap_or(part);
    let n = memmem::find(window, b"\r\n\r\n").ok_or(Ambiguous)?;
    Ok((&part[..n], n + 4))
}

/// The `Content-Disposition` field of a header block: where its value
/// starts in the block, and the value. `None` when there is no such field.
///
/// A header block the reader cannot prove it reads like a server is
/// [`Ambiguous`]: a continuation (folded) line, a bare CR or LF, a line
/// with no colon or with white space or a control byte in its name, or two
/// `Content-Disposition` fields.
pub fn disposition(head: &[u8]) -> Result<Option<(usize, &[u8])>, Ambiguous> {
    if head.is_empty() {
        return Ok(None);
    }
    let mut found = None;
    let mut content_type: Option<&[u8]> = None;
    let mut at = 0;
    loop {
        let end = memmem::find(&head[at..], b"\r\n").map_or(head.len(), |n| at + n);
        let line = &head[at..end];
        // bn-26rd (review th-s9c2x4): every byte printable ASCII; a tab, a
        // NUL, another control or a byte over 0x7e is read differently by
        // different parsers.
        if line.iter().any(|b| !(0x20..=0x7e).contains(b)) {
            return Err(Ambiguous);
        }
        if matches!(line.first(), None | Some(b' ' | b'\t')) {
            return Err(Ambiguous);
        }
        let colon = line.iter().position(|&b| b == b':').ok_or(Ambiguous)?;
        let name = &line[..colon];
        if name.is_empty() || name.iter().any(|&b| b <= b' ' || b == 0x7f) {
            return Err(Ambiguous);
        }
        if name.eq_ignore_ascii_case(b"content-disposition") {
            if found.is_some() {
                return Err(Ambiguous);
            }
            found = Some((at + colon + 1, &line[colon + 1..]));
        } else if name.eq_ignore_ascii_case(b"content-type") {
            if content_type.is_some() {
                return Err(Ambiguous);
            }
            content_type = Some(&line[colon + 1..]);
        } else {
            // bn-26rd (review th-3gqlo0): any other header (a
            // `Content-Transfer-Encoding`, say) may change how the part's
            // content is decoded: the part is not read.
            return Err(Ambiguous);
        }
        if end >= head.len() {
            check_part_head(found, content_type)?;
            return Ok(found);
        }
        at = end + 2;
    }
}

/// The allow list of a part's headers (bn-26rd, review th-3gqlo0): one
/// `Content-Disposition` that starts `form-data`, and at most one
/// `Content-Type`. A part without a file name must be `text/plain`; any
/// charset must be UTF-8 or US-ASCII, once.
fn check_part_head(
    disposition: Option<(usize, &[u8])>,
    content_type: Option<&[u8]>,
) -> Result<(), Ambiguous> {
    let file = if let Some((_, value)) = disposition {
        let fields = disposition_fields(value, 4096);
        if fields.fields.first().map(|f| f.key.as_str()) != Some("form-data") {
            return Err(Ambiguous);
        }
        fields.get("filename").is_some()
    } else {
        false
    };
    let Some(value) = content_type else {
        return Ok(());
    };
    let text = std::str::from_utf8(value).map_err(|_| Ambiguous)?;
    let media = text
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !file && media != "text/plain" {
        return Err(Ambiguous);
    }
    let mut charsets = 0;
    for (name, val) in part_content_type_params(text)? {
        if name == "charset" {
            charsets += 1;
            let val = val.trim().to_ascii_lowercase();
            if charsets > 1 || !matches!(val.as_str(), "utf-8" | "utf8" | "us-ascii" | "ascii") {
                return Err(Ambiguous);
            }
        }
    }
    Ok(())
}

/// One `key=value` of a `Content-Disposition`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Lower case, trimmed.
    pub key: String,
    /// Quotes removed (a backslash escapes the next byte); an unquoted value
    /// is trimmed.
    pub value: Vec<u8>,
    /// The bytes between the quotes of a quoted value (or the raw value),
    /// in the input.
    pub range: (usize, usize),
    pub quoted: bool,
}

/// The fields of a `Content-Disposition` value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Disposition {
    /// At most 16.
    pub fields: Vec<Field>,
    /// Bytes past `max_raw`, or fields past the 16th, were not read.
    pub cut: bool,
    /// The value cannot be proven to be read the server's way: an
    /// unterminated quote, text after a closing quote, a repeated `name` or
    /// `filename`, an extended or continued one (`name*`, `filename*0`), or a
    /// look-alike (`names`).
    pub ambiguous: bool,
}

impl Disposition {
    /// The first field with `key`.
    pub fn get(&self, key: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.key == key)
    }

    /// Whether the reading is not whole: cut or ambiguous.
    pub const fn doubtful(&self) -> bool {
        self.cut || self.ambiguous
    }
}

fn is_plain(key: &str) -> bool {
    key == "name" || key == "filename"
}

/// A non-empty RFC 9110 token without `'`.
fn strict_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// `form-data; name="a"; filename="b.txt"`: at most 16 fields, reading at
/// most `max_raw` bytes.
pub fn disposition_fields(raw: &[u8], max_raw: usize) -> Disposition {
    let mut out = Disposition {
        cut: raw.len() > max_raw,
        ..Disposition::default()
    };
    let raw = raw.get(..max_raw).unwrap_or(raw);
    let len = raw.len();
    // bn-26rd (review th-s9c2x4): printable ASCII only.
    if raw.iter().any(|b| !(0x20..=0x7e).contains(b)) {
        out.ambiguous = true;
    }
    let mut i = 0;
    while i < len {
        if out.fields.len() == 16 {
            out.cut = true;
            break;
        }
        let key_start = i;
        while i < len && raw[i] != b'=' && raw[i] != b';' {
            i += 1;
        }
        let key = String::from_utf8_lossy(raw[key_start..i].trim_ascii()).to_ascii_lowercase();
        let mut value = Vec::new();
        let (mut vs, mut ve, mut quoted) = (i, i, false);
        if raw.get(i) == Some(&b'=') {
            i += 1;
            while matches!(raw.get(i), Some(b' ' | b'\t')) {
                i += 1;
            }
            if raw.get(i) == Some(&b'"') {
                i += 1;
                vs = i;
                quoted = true;
                let mut closed = false;
                while i < len {
                    match raw[i] {
                        b'\\' => {
                            // bn-26rd (th-3ib4u6): parsers disagree about a
                            // backslash (dropped, or kept), so a backslash
                            // anywhere in a quoted value is ambiguous.
                            out.ambiguous = true;
                            if let Some(&c) = raw.get(i + 1) {
                                value.push(c);
                            }
                            i += 2;
                        }
                        b'"' => {
                            closed = true;
                            break;
                        }
                        c => {
                            // A quote or a `;` inside a quoted value is read
                            // as a delimiter by some parsers (th-s9c2x4).
                            if c == b'\'' || c == b';' {
                                out.ambiguous = true;
                            }
                            value.push(c);
                            i += 1;
                        }
                    }
                }
                i = i.min(len);
                ve = i;
                if closed {
                    i += 1;
                } else {
                    out.ambiguous = true;
                }
                while i < len && raw[i] != b';' {
                    if !matches!(raw[i], b' ' | b'\t') {
                        out.ambiguous = true;
                    }
                    i += 1;
                }
            } else {
                vs = i;
                while i < len && raw[i] != b';' {
                    i += 1;
                }
                ve = i;
                value = raw[vs..ve].trim_ascii().to_vec();
                // An unquoted value is a strict token (th-3ib4u6,
                // th-s9c2x4): no white space, quote, `'`, backslash or
                // delimiter.
                if !strict_token(&value) {
                    out.ambiguous = true;
                }
            }
        }
        if !key.is_empty() {
            // RFC 2231 spellings (`name*`, `name*0`, `filename*1*`, ...) and
            // look-alikes (`names`, `filename2`) may be read as `name` or
            // `filename` by another parser; a repeated `name`/`filename`
            // is a choice. All are ambiguous.
            let lookalike = (key.starts_with("name") || key.starts_with("filename"))
                && key != "name"
                && key != "filename";
            if key.contains('*') || lookalike || (is_plain(&key) && out.get(&key).is_some()) {
                out.ambiguous = true;
            }
            out.fields.push(Field {
                key,
                value,
                range: (vs, ve),
                quoted,
            });
        }
        i += 1;
    }
    out
}

/// The parameters of a `Content-Type` value after its first `;`, as
/// `(lower-case name, value)`. Names are exact (case ignored, white space
/// around them trimmed); a quoted value has its quotes removed and a
/// backslash escapes the next byte. A parameter with no `=` is skipped. An
/// unterminated quote, or text after a closing quote, is [`Ambiguous`].
pub fn content_type_params(value: &str) -> Result<Vec<(String, String)>, Ambiguous> {
    params_of(value, false)
}

/// [`content_type_params`] for a part's own `Content-Type` (bn-26rd, review
/// th-s9c2x4): every byte is printable ASCII, an unquoted value is a strict
/// token, and a quoted one holds no `'` or `;`.
pub fn part_content_type_params(value: &str) -> Result<Vec<(String, String)>, Ambiguous> {
    if value.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
        return Err(Ambiguous);
    }
    params_of(value, true)
}

fn params_of(value: &str, strict: bool) -> Result<Vec<(String, String)>, Ambiguous> {
    let Some((_, rest)) = value.split_once(';') else {
        return Ok(Vec::new());
    };
    let b = rest.as_bytes();
    let n = b.len();
    let mut out = Vec::new();
    let mut i = 0;
    let mut count = 0;
    loop {
        let start = i;
        while i < n && b[i] != b'=' && b[i] != b';' {
            i += 1;
        }
        // The cap is checked before this parameter is read or copied.
        count += 1;
        if count > MAX_CONTENT_TYPE_PARAMS {
            return Err(Ambiguous);
        }
        let name = rest[start..i].trim().to_ascii_lowercase();
        // A parameter with no name or no `=` (a stray or trailing `;`) is
        // read differently by different parsers (bn-26rd, review
        // th-cvsov5).
        if name.is_empty() || i >= n || b[i] != b'=' {
            return Err(Ambiguous);
        }
        {
            i += 1;
            while i < n && matches!(b[i], b' ' | b'\t') {
                i += 1;
            }
            let val = if i < n && b[i] == b'"' {
                i += 1;
                let mut bytes = Vec::new();
                loop {
                    match b.get(i) {
                        // Parsers disagree about a backslash (th-3ib4u6).
                        None | Some(b'\\') => return Err(Ambiguous),
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(&c) => {
                            if strict && (c == b'\'' || c == b';') {
                                return Err(Ambiguous);
                            }
                            bytes.push(c);
                            i += 1;
                        }
                    }
                }
                while i < n && b[i] != b';' {
                    if !matches!(b[i], b' ' | b'\t') {
                        return Err(Ambiguous);
                    }
                    i += 1;
                }
                String::from_utf8_lossy(&bytes).into_owned()
            } else {
                let vs = i;
                while i < n && b[i] != b';' {
                    i += 1;
                }
                let token = rest[vs..i].trim();
                if token.is_empty()
                    || token.contains('\\')
                    || (strict && !strict_token(token.as_bytes()))
                {
                    return Err(Ambiguous);
                }
                token.to_owned()
            };
            // RFC 2231 spellings (`boundary*`, `charset*0*`, `x*`) may be
            // read by another parser as the plain parameter: ambiguous.
            if name.contains('*') {
                return Err(Ambiguous);
            }
            out.push((name, val));
        }
        if i >= n {
            return Ok(out);
        }
        i += 1;
    }
}

/// The longest boundary a multipart `Content-Type` may carry (RFC 2046).
const STRICT_BOUNDARY: usize = 70;

/// The boundary of a `multipart/form-data` `Content-Type`, read on the raw
/// bytes of the field and accepting only the canonical shape (bn-26rd,
/// review th-1g2rmg):
///
/// `multipart/form-data` (any case), `;`, at most one space,
/// `boundary=` (any case), the boundary, then optionally `;`, at most one
/// space and `charset=utf-8` or `charset=us-ascii` (any case), then the end
/// of the field. No other white space, no trimming: not around `=`, not
/// before `;`, not at the end. The boundary is 1 to 70 bytes of
/// `[A-Za-z0-9_.-]`, bare or inside double quotes (the same bytes either
/// way). It is returned exactly as written.
pub fn strict_multipart_boundary(value: &str) -> Result<String, Ambiguous> {
    let rest = strip_name(value.as_bytes(), b"multipart/form-data")
        .and_then(|r| r.strip_prefix(b";"))
        .ok_or(Ambiguous)?;
    let rest = rest.strip_prefix(b" ").unwrap_or(rest);
    let rest = strip_name(rest, b"boundary=").ok_or(Ambiguous)?;
    let alphabet = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-');
    let (boundary, rest) = if let Some(quoted) = rest.strip_prefix(b"\"") {
        let n = quoted.iter().take_while(|c| alphabet(c)).count();
        let (boundary, after) = quoted.split_at(n);
        (boundary, after.strip_prefix(b"\"").ok_or(Ambiguous)?)
    } else {
        let n = rest.iter().take_while(|c| alphabet(c)).count();
        rest.split_at(n)
    };
    if boundary.is_empty() || boundary.len() > STRICT_BOUNDARY {
        return Err(Ambiguous);
    }
    if !rest.is_empty() {
        let rest = rest.strip_prefix(b";").ok_or(Ambiguous)?;
        let rest = rest.strip_prefix(b" ").unwrap_or(rest);
        let charset = strip_name(rest, b"charset=").ok_or(Ambiguous)?;
        if !(charset.eq_ignore_ascii_case(b"utf-8") || charset.eq_ignore_ascii_case(b"us-ascii")) {
            return Err(Ambiguous);
        }
    }
    // The alphabet is ASCII.
    Ok(String::from_utf8_lossy(boundary).into_owned())
}

/// `bytes` after `name` (matched in any case), when it starts with it.
fn strip_name<'a>(bytes: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let (head, rest) = bytes.split_at_checked(name.len())?;
    head.eq_ignore_ascii_case(name).then_some(rest)
}

/// The `boundary` parameter of parameters already read: `Ok(None)` when
/// there is none, [`Ambiguous`] when it is repeated, empty, longer than
/// [`MAX_BOUNDARY`] or a look-alike (`boundaryx`).
pub fn boundary_of(params: Vec<(String, String)>) -> Result<Option<String>, Ambiguous> {
    // `boundaryx`, `Boundary2`: look-alikes of the parameter are ambiguous.
    if params
        .iter()
        .any(|(k, _)| k.starts_with("boundary") && k != "boundary")
    {
        return Err(Ambiguous);
    }
    let mut found = params.into_iter().filter(|(k, _)| k == "boundary");
    let Some((_, boundary)) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() || boundary.is_empty() || boundary.len() > MAX_BOUNDARY {
        return Err(Ambiguous);
    }
    Ok(Some(boundary))
}

#[cfg(test)]
mod tests {
    use super::*;

    mod round15 {
        use super::*;
        include!("sniff/php_cases.in");

        #[test]
        fn padding_a_preamble_an_epilogue_or_a_polyglot_frame_nothing() {
            for (what, body) in hostile_frames() {
                let f = frame(body.as_bytes(), "B", MAX_PARTS);
                assert!(f.ambiguous, "{what}");
                assert!(!f.whole() && f.parts.is_empty(), "{what}");
            }
        }

        #[test]
        fn a_real_client_type_and_body_frame_whole() {
            for (what, ct, body, boundary) in real_clients() {
                assert_eq!(
                    strict_multipart_boundary(&ct).as_deref(),
                    Ok(boundary.as_str()),
                    "{what}"
                );
                let f = frame(body.as_bytes(), &boundary, MAX_PARTS);
                assert!(f.whole() && f.parts.len() == 1, "{what}");
            }
            for (what, ct) in hostile_types() {
                assert!(strict_multipart_boundary(&ct).is_err(), "{what}");
            }
        }

        #[test]
        fn quoted_and_bare_boundaries_give_the_same_bytes() {
            assert_eq!(
                strict_multipart_boundary("multipart/form-data; boundary=\"a.b-c_1\""),
                strict_multipart_boundary("multipart/form-data; boundary=a.b-c_1")
            );
        }
    }

    fn spans(body: &[u8], boundary: &str) -> Framed {
        frame(body, boundary, usize::MAX)
    }

    #[test]
    fn frame_is_bounded_by_the_part_cap() {
        let dense = format!(
            "--B\r\n\r\n{}--B--\r\n",
            "--B\r\n\r\n".repeat(MAX_PARTS + 5)
        );
        let f = frame(dense.as_bytes(), "B", MAX_PARTS);
        assert_eq!(f.parts.len(), MAX_PARTS);
        assert!(f.cut && !f.whole());
        // Within the cap the same body shape is whole.
        let ok = format!(
            "--B\r\n\r\n{}--B--\r\n",
            "--B\r\n\r\n".repeat(MAX_PARTS - 2)
        );
        assert!(frame(ok.as_bytes(), "B", MAX_PARTS).whole());
    }

    #[test]
    fn content_type_parameter_and_part_head_caps_are_exact() {
        let params = |n: usize| format!("a/b{}", "; p=1".repeat(n));
        assert_eq!(
            content_type_params(&params(MAX_CONTENT_TYPE_PARAMS)).map(|p| p.len()),
            Ok(MAX_CONTENT_TYPE_PARAMS)
        );
        assert_eq!(
            content_type_params(&params(MAX_CONTENT_TYPE_PARAMS + 1)),
            Err(Ambiguous)
        );
        // A stray or trailing `;`, a parameter with no `=`, no name or no
        // value is ambiguous.
        for bad in [
            "a/b;",
            "a/b;;x=1",
            "a/b; x",
            "a/b; =1",
            "a/b; x=",
            "a/b; x=1;",
        ] {
            assert_eq!(content_type_params(bad), Err(Ambiguous), "{bad}");
        }
        let head = |n: usize| format!("{}\r\n\r\ncontent", "h".repeat(n));
        let at = head(MAX_PART_HEAD);
        assert_eq!(
            split_head(at.as_bytes()).map(|(h, _)| h.len()),
            Ok(MAX_PART_HEAD)
        );
        let over = head(MAX_PART_HEAD + 1);
        assert_eq!(split_head(over.as_bytes()), Err(Ambiguous));
    }

    #[test]
    fn content_type_fields_that_are_not_one_type() {
        assert!(content_type_ambiguous([&b"a/b; c=\"x,y\""[..]]));
        assert!(content_type_ambiguous([&b"x=y, application/z"[..]]));
        assert!(!content_type_ambiguous(std::iter::empty::<&[u8]>()));
        assert!(content_type_ambiguous([&b"a/b"[..], b"a/b"]));
        assert!(content_type_ambiguous([&b"a/b, c/d"[..]]));
    }

    #[test]
    fn close_delimiter_grammar() {
        // A false close is content; the scan reaches the real one.
        let body = b"--B\r\nH: x\r\n\r\np\r\n--B--junk\r\nS\r\n--B---\r\n--B--\r\n";
        let f = spans(body, "B");
        assert_eq!(f.parts.len(), 1);
        assert!(f.whole());
        let (at, end) = f.close.unwrap_or_default();
        assert_eq!(&body[at..end], b"--B--");
        // A close at the end of the body, and one with CRLF.
        assert!(spans(b"--B\r\n\r\n\r\n--B--", "B").whole());
        assert!(spans(b"--B\r\n\r\n\r\n--B--\r\n", "B").whole());
        // No close: a false one only.
        assert!(!spans(b"--B\r\n\r\n\r\n--B--x", "B").whole());
    }

    #[test]
    fn header_blocks_that_cannot_be_proven() {
        fn ok(h: &[u8]) -> Result<Option<(usize, &[u8])>, Ambiguous> {
            disposition(h)
        }
        assert_eq!(
            ok(b"Content-Disposition: form-data; name=\"a\""),
            Ok(Some((20, &b" form-data; name=\"a\""[..])))
        );
        // Any header but the two a part may carry is not read (th-3gqlo0).
        assert_eq!(ok(b"X: y"), Err(Ambiguous));
        assert_eq!(ok(b"Content-Type: text/plain"), Ok(None));
        // Folded, bare LF, bare CR, no colon, spaced name, duplicate.
        assert_eq!(
            ok(b"Content-Disposition: form-data;\r\n name=\"a\""),
            Err(Ambiguous)
        );
        assert_eq!(ok(b"A: b\nContent-Disposition: x"), Err(Ambiguous));
        assert_eq!(ok(b"A: b\rC: d"), Err(Ambiguous));
        assert_eq!(ok(b"nocolon"), Err(Ambiguous));
        assert_eq!(ok(b"Content-Disposition : x"), Err(Ambiguous));
        assert_eq!(
            ok(b"Content-Disposition: a\r\ncontent-disposition: b"),
            Err(Ambiguous)
        );
        assert_eq!(split_head(b"no blank line"), Err(Ambiguous));
        assert_eq!(split_head(b"\r\ncontent"), Ok((&b""[..], 2)));
    }

    #[test]
    fn disposition_doubt() {
        let d = disposition_fields(br#" form-data; name="a"; name="b""#, 1024);
        assert!(d.ambiguous);
        assert!(disposition_fields(br#" form-data; name="a"#, 1024).ambiguous);
        assert!(disposition_fields(br#" form-data; name="a" x"#, 1024).ambiguous);
        assert!(disposition_fields(b" form-data; filename*=utf-8''a", 1024).ambiguous);
        let d = disposition_fields(br#" form-data; name="a"; filename="b""#, 1024);
        assert!(!d.doubtful());
        assert!(disposition_fields(b" form-data; name=abcdef", 8).cut);
        for raw in [
            &b" form-data; name*0=\"a\"; name*1=\"b\""[..],
            b" form-data; name*0*=utf-8''a",
            b" form-data; filename*1*=a",
            b" form-data; x*=1",
            b" form-data; names=a",
            b" form-data; Filename2=a",
            b" form-data; name=a; name*=utf-8''b",
        ] {
            assert!(disposition_fields(raw, 1024).ambiguous, "{raw:?}");
        }
    }
}
