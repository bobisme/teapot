//! Fallback head scanner for input httparse refuses, and the line reading that
//! finds every anomaly.
//!
//! [`scan_head`] reads a head line by line and never refuses: whatever the
//! bytes, it returns a start line (or [`StartLine::Unparsed`]), a header list
//! and the anomalies, each with its byte offset in the head. The head parser
//! (`head.rs`) always runs it, because httparse reports no anomalies and no
//! offsets; when httparse accepts the head, its reading must equal this one
//! (checked on every head, see `ParsedBy`).
//!
//! # How a head is read
//!
//! - A line ends at LF. One CR right before the LF is part of the line
//!   ending; an LF with no CR is recorded as `bare_lf`. Any other CR is an
//!   ordinary (invalid) byte.
//! - Empty lines before the start line are skipped (`leading_empty_line`).
//! - Start-line parts are separated by runs of SP and HTAB. Anything other
//!   than one SP is `start_line_whitespace`. A request line keeps its first
//!   token as the method, its last as the version and everything between as
//!   the target (so a target with a space in it is kept whole and flagged).
//!   The reason phrase is everything after the SP (and any further SPs) that
//!   follows the status code, as sent, not trimmed.
//! - A header line is split at its first colon. SP and HTAB between the name
//!   and the colon are dropped from the name (`whitespace_before_colon`). The
//!   value is trimmed of leading and trailing SP and HTAB.
//! - A line that starts with SP or HTAB after a header continues that header
//!   (`obsolete_line_folding`): its value then spans the fold, line ending
//!   included, exactly as httparse returns it. Nothing is replaced.
//! - A line with no colon is kept as a header whose name is the whole line
//!   and whose value is empty (`missing_colon`), so the header list keeps one
//!   entry per line and nothing that arrived is dropped.
//!
//! # Bounded output
//!
//! Each line yields at most one anomaly of each kind, and the empty lines
//! before the start line yield at most one `leading_empty_line` and one
//! `bare_lf` between them, so the anomaly list is bounded by the header-line
//! limit, not by the head's byte count.
//!
//! Owner: bn-136.

use memchr::memchr;

use super::head::{MessageKind, StartLine, TargetForm};
use crate::flow::{Anomaly, AnomalyKind, Headers, HttpVersion, RequestLine, StatusLine};

/// What the scanner read from a head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    /// The start line.
    pub start: StartLine,
    /// Header fields in order, one per header line (folded lines joined).
    pub headers: Headers,
    /// Every oddity, ordered by offset.
    pub anomalies: Vec<Anomaly>,
}

/// Reads a head line by line. Never fails and never panics.
///
/// `raw` is a complete head (ending with its empty line) or, for a head cut
/// off by a limit, the bytes captured; only complete lines are read, and
/// bytes after the end of the head or after the last line ending are
/// ignored.
#[must_use]
pub fn scan_head(kind: MessageKind, raw: &[u8]) -> Scan {
    let mut log = Log::default();
    let mut lines = Lines { raw, pos: 0 };

    let mut leading_seen = false;
    let mut leading_bare_lf_seen = false;
    let start_line = loop {
        let Some(line) = lines.next() else {
            return Scan {
                start: StartLine::Unparsed,
                headers: Headers::new(),
                anomalies: log.finish(),
            };
        };
        if !line.is_blank() {
            break line;
        }
        if !leading_seen {
            leading_seen = true;
            log.push(AnomalyKind::LeadingEmptyLine, line.start, None);
        }
        if line.bare_lf() && !leading_bare_lf_seen {
            leading_bare_lf_seen = true;
            log.push(AnomalyKind::BareLf, line.lf, None);
        }
    };
    if start_line.bare_lf() {
        log.push(AnomalyKind::BareLf, start_line.lf, None);
    }
    let start = match kind {
        MessageKind::Request => request_line(raw, start_line, &mut log),
        MessageKind::Response => status_line(raw, start_line, &mut log),
    };

    let mut fields: Vec<Field> = Vec::new();
    for line in lines {
        if line.is_blank() {
            if line.bare_lf() {
                log.push(AnomalyKind::BareLf, line.lf, None);
            }
            break;
        }
        let content = &raw[line.start..line.content_end];
        let folds_into = if content.first().is_some_and(|&b| is_ws(b)) {
            fields.len().checked_sub(1)
        } else {
            None
        };
        if let Some(index) = folds_into {
            log.push(AnomalyKind::ObsoleteLineFolding, line.start, Some(index));
            if line.bare_lf() {
                log.push(AnomalyKind::BareLf, line.lf, Some(index));
            }
            check_value_bytes(raw, line.start, line.content_end, index, &mut log);
            if let Some(field) = fields.last_mut() {
                field.value_end = line.content_end;
            }
            continue;
        }
        let index = fields.len();
        if line.bare_lf() {
            log.push(AnomalyKind::BareLf, line.lf, Some(index));
        }
        fields.push(header_line(raw, line, index, &mut log));
    }

    let headers: Headers = fields
        .iter()
        .map(|field| {
            let (from, to) = trim_value(raw, field.value_start, field.value_end);
            (
                raw[field.name_start..field.name_end].to_vec(),
                raw[from..to].to_vec(),
            )
        })
        .collect();
    flag_duplicates(&headers, &fields, &mut log);

    Scan {
        start,
        headers,
        anomalies: log.finish(),
    }
}

/// Header names that must appear at most once (RFC 9110 singleton fields
/// that are not lists). `Content-Length` and `Transfer-Encoding` are left to
/// the framing decision (bn-3gj), which records its own kinds for them.
const SINGLETONS: &[&[u8]] = &[
    b"host",
    b"content-type",
    b"authorization",
    b"proxy-authorization",
    b"location",
    b"user-agent",
    b"referer",
    b"date",
    b"expires",
    b"last-modified",
    b"etag",
    b"age",
    b"retry-after",
    b"max-forwards",
    b"if-modified-since",
    b"if-unmodified-since",
    b"from",
    b"content-location",
    b"content-range",
];

fn flag_duplicates(headers: &Headers, fields: &[Field], log: &mut Log) {
    for name in SINGLETONS {
        let mut seen = false;
        for (index, header) in headers.iter().enumerate() {
            if header.is(name) {
                if seen {
                    let offset = fields.get(index).map_or(0, |f| f.line_start);
                    log.push(AnomalyKind::DuplicateHeader, offset, Some(index));
                }
                seen = true;
            }
        }
    }
}

/// One header line's pieces as offsets into the head.
struct Field {
    line_start: usize,
    name_start: usize,
    name_end: usize,
    /// Value region before trimming: from after the colon to the end of the
    /// content of the last line of the field (folds included).
    value_start: usize,
    value_end: usize,
}

fn header_line(raw: &[u8], line: Line, index: usize, log: &mut Log) -> Field {
    let content = &raw[line.start..line.content_end];
    let Some(colon) = memchr(b':', content).map(|c| line.start + c) else {
        log.push(AnomalyKind::MissingColon, line.start, Some(index));
        if let Some(bad) = first(raw, line.start, line.content_end, |b| !is_tchar(b)) {
            log.push(AnomalyKind::InvalidHeaderNameByte, bad, Some(index));
        }
        return Field {
            line_start: line.start,
            name_start: line.start,
            name_end: line.content_end,
            value_start: line.content_end,
            value_end: line.content_end,
        };
    };
    let mut name_end = colon;
    while name_end > line.start && is_ws(raw[name_end - 1]) {
        name_end -= 1;
    }
    if name_end < colon {
        log.push(AnomalyKind::WhitespaceBeforeColon, name_end, Some(index));
    }
    if name_end == line.start {
        log.push(AnomalyKind::EmptyHeaderName, line.start, Some(index));
    }
    if let Some(bad) = first(raw, line.start, name_end, |b| !is_tchar(b)) {
        log.push(AnomalyKind::InvalidHeaderNameByte, bad, Some(index));
    }
    check_value_bytes(raw, colon + 1, line.content_end, index, log);
    Field {
        line_start: line.start,
        name_start: line.start,
        name_end,
        value_start: colon + 1,
        value_end: line.content_end,
    }
}

fn check_value_bytes(raw: &[u8], from: usize, to: usize, index: usize, log: &mut Log) {
    if let Some(bad) = first(raw, from, to, is_ctl) {
        log.push(AnomalyKind::InvalidHeaderValueByte, bad, Some(index));
    }
}

/// Trims SP and HTAB, and the line endings of folds, from both ends of a
/// value region. Inside the region every LF ends a line, and a CR right
/// before an LF belongs to that line ending; a lone CR is kept.
const fn trim_value(raw: &[u8], mut from: usize, mut to: usize) -> (usize, usize) {
    while from < to {
        match raw[from] {
            b' ' | b'\t' | b'\n' => from += 1,
            b'\r' if from + 1 < to && raw[from + 1] == b'\n' => from += 2,
            _ => break,
        }
    }
    while to > from {
        match raw[to - 1] {
            b' ' | b'\t' => to -= 1,
            b'\n' => {
                to -= 1;
                if to > from && raw[to - 1] == b'\r' {
                    to -= 1;
                }
            }
            _ => break,
        }
    }
    (from, to)
}

fn request_line(raw: &[u8], line: Line, log: &mut Log) -> StartLine {
    let (start, end) = (line.start, line.content_end);
    let Some(parts) = Parts::of(raw, start, end) else {
        log.push(AnomalyKind::InvalidStartLine, start, None);
        return StartLine::Unparsed;
    };
    let mut odd_space = None;
    if parts.first.0 > start {
        odd_space = Some(start);
    } else if parts.count >= 2 && raw[parts.first.1..parts.second.0] != *b" " {
        odd_space = Some(parts.first.1);
    } else if parts.count >= 3 && raw[parts.before_last.1..parts.last.0] != *b" " {
        odd_space = Some(parts.before_last.1);
    } else if parts.last.1 < end {
        odd_space = Some(parts.last.1);
    }
    if let Some(offset) = odd_space {
        log.push(AnomalyKind::StartLineWhitespace, offset, None);
    }
    if parts.count < 3 {
        log.push(AnomalyKind::InvalidStartLine, start, None);
        return StartLine::Unparsed;
    }
    let method = &raw[parts.first.0..parts.first.1];
    let target = &raw[parts.second.0..parts.before_last.1];
    let version = &raw[parts.last.0..parts.last.1];
    if let Some(bad) = first(raw, parts.first.0, parts.first.1, |b| !is_tchar(b)) {
        log.push(AnomalyKind::InvalidStartLine, bad, None);
    } else if !is_http1_version(version) {
        log.push(AnomalyKind::InvalidStartLine, parts.last.0, None);
    }
    if let Some(bad) = first(raw, parts.second.0, parts.before_last.1, |b| {
        !(0x21..=0x7e).contains(&b)
    }) {
        log.push(AnomalyKind::InvalidTargetByte, bad, None);
    }
    let form = TargetForm::of(target);
    if !form.suits(method) {
        log.push(AnomalyKind::TargetFormMismatch, parts.second.0, None);
    }
    StartLine::Request {
        line: RequestLine {
            method: method.into(),
            target: target.into(),
            version: HttpVersion::from_bytes(version),
        },
        form,
    }
}

fn status_line(raw: &[u8], line: Line, log: &mut Log) -> StartLine {
    let (start, end) = (line.start, line.content_end);
    let mut odd_space = None;
    let version_start = skip(raw, start, end, is_ws);
    if version_start > start {
        odd_space = Some(start);
    }
    let version_end = skip(raw, version_start, end, |b| !is_ws(b));
    let code_start = skip(raw, version_end, end, is_ws);
    if odd_space.is_none() && code_start > version_end && raw[version_end..code_start] != *b" " {
        odd_space = Some(version_end);
    }
    let code_end = skip(raw, code_start, end, |b| !is_ws(b));
    // After the code: one SP or HTAB, then any further SPs (httparse's
    // reading); the reason phrase is the rest, as sent.
    let reason_start = if code_end < end {
        skip(raw, code_end + 1, end, |b| b == b' ')
    } else {
        end
    };
    if odd_space.is_none() && raw[code_end..reason_start] != *b" " && reason_start > code_end {
        odd_space = Some(code_end);
    }
    if let Some(offset) = odd_space {
        log.push(AnomalyKind::StartLineWhitespace, offset, None);
    }
    let version = &raw[version_start..version_end];
    let code = &raw[code_start..code_end];
    let status = parse_status(code);
    if status.is_none() || code.len() != 3 {
        log.push(AnomalyKind::InvalidStartLine, code_start, None);
    } else if !is_http1_version(version) {
        log.push(AnomalyKind::InvalidStartLine, version_start, None);
    }
    let Some(status) = status else {
        return StartLine::Unparsed;
    };
    if let Some(bad) = first(raw, reason_start, end, is_ctl) {
        log.push(AnomalyKind::InvalidReasonByte, bad, None);
    }
    StartLine::Response {
        line: StatusLine {
            version: HttpVersion::from_bytes(version),
            status,
            reason: raw[reason_start..end].into(),
        },
    }
}

/// A status code of one to five digits that fits a `u16`.
fn parse_status(code: &[u8]) -> Option<u16> {
    if code.is_empty() || code.len() > 5 || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    code.iter()
        .try_fold(0u32, |acc, &d| Some(acc * 10 + u32::from(d - b'0')))
        .and_then(|value| u16::try_from(value).ok())
}

/// `HTTP/1.` followed by one digit. Exact case.
const fn is_http1_version(version: &[u8]) -> bool {
    matches!(version, [b'H', b'T', b'T', b'P', b'/', b'1', b'.', minor] if minor.is_ascii_digit())
}

/// The first, second, second-to-last and last whitespace-separated parts of
/// a start line, and how many there are. Tracked without a list, so a long
/// line costs no allocation.
struct Parts {
    first: (usize, usize),
    second: (usize, usize),
    before_last: (usize, usize),
    last: (usize, usize),
    count: usize,
}

impl Parts {
    fn of(raw: &[u8], start: usize, end: usize) -> Option<Self> {
        let mut pos = skip(raw, start, end, is_ws);
        let mut parts: Option<Self> = None;
        while pos < end {
            let part_end = skip(raw, pos, end, |b| !is_ws(b));
            let part = (pos, part_end);
            match parts.as_mut() {
                None => {
                    parts = Some(Self {
                        first: part,
                        second: part,
                        before_last: part,
                        last: part,
                        count: 1,
                    });
                }
                Some(p) => {
                    if p.count == 1 {
                        p.second = part;
                    }
                    p.before_last = p.last;
                    p.last = part;
                    p.count += 1;
                }
            }
            pos = skip(raw, part_end, end, is_ws);
        }
        parts
    }
}

/// One line of the head, as offsets.
#[derive(Clone, Copy)]
struct Line {
    start: usize,
    /// End of the content: before the CR of a CRLF, or before a bare LF.
    content_end: usize,
    /// Offset of the LF.
    lf: usize,
}

impl Line {
    const fn is_blank(self) -> bool {
        self.content_end == self.start
    }

    const fn bare_lf(self) -> bool {
        self.content_end == self.lf
    }
}

/// Complete lines (ending in LF) of a buffer.
struct Lines<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl Iterator for Lines<'_> {
    type Item = Line;

    fn next(&mut self) -> Option<Line> {
        let rest = self.raw.get(self.pos..)?;
        let lf = self.pos + memchr(b'\n', rest)?;
        let start = self.pos;
        let content_end = if lf > start && self.raw[lf - 1] == b'\r' {
            lf - 1
        } else {
            lf
        };
        self.pos = lf + 1;
        Some(Line {
            start,
            content_end,
            lf,
        })
    }
}

/// Collects anomalies; at most one of each kind per line is the caller's
/// rule (each check above records once per line).
#[derive(Default)]
struct Log {
    anomalies: Vec<Anomaly>,
}

impl Log {
    fn push(&mut self, kind: AnomalyKind, offset: usize, header: Option<usize>) {
        let mut anomaly = Anomaly::new(kind).at(u64::try_from(offset).unwrap_or(u64::MAX));
        if let Some(index) = header {
            anomaly = anomaly.on_header(u32::try_from(index).unwrap_or(u32::MAX));
        }
        self.anomalies.push(anomaly);
    }

    fn finish(mut self) -> Vec<Anomaly> {
        self.anomalies.sort_by_key(|a| a.offset);
        self.anomalies
    }
}

/// Offset of the first byte in `raw[from..to]` for which `pred` holds.
fn first(raw: &[u8], from: usize, to: usize, pred: impl Fn(u8) -> bool) -> Option<usize> {
    raw[from..to]
        .iter()
        .position(|&b| pred(b))
        .map(|i| from + i)
}

/// Offset of the first byte at or after `from` (before `to`) for which
/// `pred` does not hold; `to` if none.
fn skip(raw: &[u8], from: usize, to: usize, pred: impl Fn(u8) -> bool) -> usize {
    first(raw, from, to, |b| !pred(b)).unwrap_or(to)
}

const fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// A control byte other than HTAB (RFC 9110 field values and reason phrase).
const fn is_ctl(b: u8) -> bool {
    (b < 0x20 && b != b'\t') || b == 0x7f
}

/// RFC 9110 `tchar`.
pub(crate) const fn is_tchar(b: u8) -> bool {
    matches!(b,
        b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'
        | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+'
        | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(scan: &Scan) -> Vec<(AnomalyKind, Option<u64>, Option<u32>)> {
        scan.anomalies
            .iter()
            .map(|a| (a.kind, a.offset, a.header))
            .collect()
    }

    #[test]
    fn folded_value_keeps_the_fold_bytes() {
        let raw = b"HTTP/1.1 200 OK\r\nA: one\r\n\t two \r\nB:\r\n  x\r\n\r\n";
        let scan = scan_head(MessageKind::Response, raw);
        assert_eq!(scan.headers.get(b"a"), Some(&b"one\r\n\t two"[..]));
        assert_eq!(scan.headers.get(b"b"), Some(&b"x"[..]));
        assert_eq!(
            kinds(&scan),
            vec![
                (AnomalyKind::ObsoleteLineFolding, Some(25), Some(0)),
                (AnomalyKind::ObsoleteLineFolding, Some(37), Some(1)),
            ]
        );
    }

    #[test]
    fn lone_cr_is_kept_and_flagged() {
        let raw = b"GET / HTTP/1.1\r\nA: x\ry\r\nB: z\r\r\n\r\n";
        let scan = scan_head(MessageKind::Request, raw);
        assert_eq!(scan.headers.get(b"a"), Some(&b"x\ry"[..]));
        assert_eq!(scan.headers.get(b"b"), Some(&b"z\r"[..]));
        assert_eq!(
            kinds(&scan),
            vec![
                (AnomalyKind::InvalidHeaderValueByte, Some(20), Some(0)),
                (AnomalyKind::InvalidHeaderValueByte, Some(28), Some(1)),
            ]
        );
    }

    type StatusCase = (&'static [u8], Option<(u16, &'static [u8])>);

    #[test]
    fn status_line_shapes() {
        let cases: &[StatusCase] = &[
            (b"HTTP/1.1 200 OK", Some((200, b"OK"))),
            (b"HTTP/1.1 200", Some((200, b""))),
            (b"HTTP/1.1 200 ", Some((200, b""))),
            (b"HTTP/1.1 200 \tOK ", Some((200, b"\tOK "))),
            (b"HTTP/1.1   404   Not  Found", Some((404, b"Not  Found"))),
            (b"HTTP/1.1 2000 OK", Some((2000, b"OK"))),
            (b"HTTP/1.1 99999 OK", None),
            (b"HTTP/1.1 OK", None),
            (b"HTTP/1.1", None),
            (b"", None),
        ];
        for (line, expected) in cases {
            let mut raw = line.to_vec();
            raw.extend_from_slice(b"\r\n\r\n");
            let scan = scan_head(MessageKind::Response, &raw);
            let got = scan
                .start
                .status_line()
                .map(|l| (l.status, l.reason.as_bytes().to_vec()));
            assert_eq!(
                got,
                expected.map(|(s, r)| (s, r.to_vec())),
                "{}",
                line.escape_ascii()
            );
        }
    }

    #[test]
    fn parts_tracks_ends_without_a_list() {
        let raw = b" a  b c d ";
        let parts = Parts::of(raw, 0, raw.len());
        let p = parts
            .as_ref()
            .map(|p| (p.first, p.second, p.before_last, p.last, p.count));
        assert_eq!(p, Some(((1, 2), (4, 5), (6, 7), (8, 9), 4)));
        assert!(Parts::of(b"   ", 0, 3).is_none());
    }
}
