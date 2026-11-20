//! Body rendering by sniffed type: decoded, highlighted, JSON folding, forms
//! and multipart as fields; control bytes always escaped.
//!
//! [`render`] turns one body of a `flows show` reply (its text and its
//! [`BodyInfo`]) into a [`Body`]: the notes that say what the bytes are and
//! how complete they are, and the content as lines of pieces (or a
//! [`JsonDoc`] that folds). It runs on the fetch worker, never on the UI
//! thread.
//!
//! - **Type.** By the kind the engine sniffed from the content (`info.kind`,
//!   which wins over the header), then the declared type for JavaScript and
//!   CSS (sniffing calls both `text`). JSON that parses is a [`JsonDoc`];
//!   JSON that does not (cut short) is pretty-printed and highlighted as far
//!   as it goes. HTML and XML are laid out one tag per line
//!   (`teapot_core::sniff::pretty`), forms one `name = value` field per line,
//!   multipart one block per part.
//! - **Completeness (plan 6.6).** A body that is `truncated`, `interrupted`,
//!   cut for display, not decoded, or left out says so in a note above it,
//!   in the warning style; nothing that is not whole is shown without one.
//! - **Escaping (plan 7.2).** [`escape_lines`] runs over every line before
//!   it is drawn: C0 and C1 controls, DEL and invisible or reordering
//!   characters are shown as `\x1b` or `\u{202e}` in the [`Class::Escape`]
//!   style, never sent to the terminal. A tab becomes spaces; a `\r` that
//!   ends a line (CRLF) is dropped.
//!
//! Owner: bn-2un.

use std::fmt::Write as _;

use teapot_api::commands::flows::BodyInfo;
use teapot_core::sniff::Kind;
use teapot_core::sniff::pretty::{self, percent_decode};

use super::tokenize;
use std::collections::BTreeSet;

use crate::render_backend::highlight::{self, Class, Lang, Piece, Pieces};

/// Most lines of one body kept for display; the rest is counted in a note.
pub const MAX_LINES: usize = 20_000;

/// Most parts of a multipart body shown as fields.
pub const MAX_PARTS: usize = 256;

/// Most bytes a pretty-printer may produce (laying out adds indentation).
const MAX_PRETTY: usize = 4 * 1024 * 1024;

/// Columns a tab takes.
const TAB: &str = "    ";

/// One body, ready to draw.
#[derive(Debug, Clone)]
pub struct Body {
    /// What the body is and how whole it is, one note per line.
    pub notes: Vec<Pieces>,
    /// The content.
    pub content: Content,
}

/// A body's content.
#[derive(Debug, Clone)]
pub enum Content {
    /// Nothing to show (the notes say why).
    None,
    /// Lines of pieces, not yet escaped.
    Lines(Vec<Pieces>),
    /// A JSON document with folds.
    Json(JsonDoc),
}

/// Renders a body from `text` (the body as text, when it was included) and
/// `info` (what `flows show` knows about it).
#[must_use]
pub fn render(text: Option<&str>, info: Option<&BodyInfo>) -> Body {
    let mut notes = Vec::new();
    let Some(info) = info else {
        return Body {
            notes: vec![muted("no body information")],
            content: Content::None,
        };
    };
    notes.push(summary(info));
    notes.extend(completeness(info));
    let content = match text {
        Some(text) if !text.is_empty() => content(text, info, &mut notes),
        Some(_) => {
            if info.captured == 0 && info.omitted.is_none() {
                notes.push(muted("empty body"));
            }
            Content::None
        }
        None => Content::None,
    };
    Body { notes, content }
}

/// `body: json · 1,234 bytes · decoded from gzip · application/json`
fn summary(info: &BodyInfo) -> Pieces {
    let mut text = format!("body: {} · {} bytes", info.kind, grouped(info.captured));
    if let Some(codings) = info.decoding.strip_prefix("decoded:") {
        let _ = write!(text, " · decoded from {codings}");
    }
    if let Some(ct) = &info.content_type {
        let ct: String = ct.chars().take(80).collect();
        let _ = write!(text, " · {ct}");
    }
    vec![Piece::new(text, Class::Muted)]
}

fn warning(text: impl Into<String>) -> Pieces {
    vec![Piece::new(text, Class::StatusClient)]
}

fn muted(text: impl Into<String>) -> Pieces {
    vec![Piece::new(text, Class::Muted)]
}

/// The warnings a body that is not whole carries.
fn completeness(info: &BodyInfo) -> Vec<Pieces> {
    let mut out = Vec::new();
    match info.capture.as_str() {
        "truncated" => out.push(warning(format!(
            "TRUNCATED at {} of {} bytes: not the whole body",
            grouped(info.captured),
            info.observed.map_or_else(|| "more".to_owned(), grouped)
        ))),
        "interrupted" => out.push(warning(format!(
            "INTERRUPTED after {} bytes: not the whole body",
            grouped(info.observed.unwrap_or(info.captured))
        ))),
        // bn-2xer: read while it streams.
        "partial" => out.push(warning(format!(
            "LIVE: {} bytes so far, still arriving: not the whole body",
            grouped(info.observed.unwrap_or(info.captured).max(info.captured))
        ))),
        "complete" | "none" => {}
        other => out.push(warning(format!(
            "capture {}: maybe not the whole body",
            other.chars().take(40).collect::<String>()
        ))),
    }
    if let Some(why) = info.decoding.strip_prefix("decode-stopped:") {
        out.push(warning(format!(
            "decoding stopped ({why}): shown as far as it decoded"
        )));
    } else if let Some(why) = info.decoding.strip_prefix("unsupported:") {
        out.push(warning(format!("not decoded ({why}): shown as stored")));
    }
    if let Some(omitted) = &info.omitted {
        out.push(muted(omitted.chars().take(200).collect::<String>()));
    } else if !info.whole
        && info.capture == "complete"
        && (info.decoding == "as-stored" || info.decoding.starts_with("decoded:"))
    {
        out.push(warning(format!(
            "CUT at {} bytes: not the whole body",
            grouped(info.shown)
        )));
    }
    if let Some(rest) = &info.rest {
        out.push(muted(format!(
            "more: {}",
            rest.chars().take(200).collect::<String>()
        )));
    }
    out
}

fn content(text: &str, info: &BodyInfo, notes: &mut Vec<Pieces>) -> Content {
    let ct = info
        .content_type
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let max = text
        .len()
        .saturating_mul(2)
        .saturating_add(4096)
        .min(MAX_PRETTY);
    let lines = match info.kind.as_str() {
        "json" => return json(text, notes),
        "graphql" if text.trim_start().starts_with(['{', '[']) => return json(text, notes),
        "jwt" => highlight::highlight(&pretty::pretty(&Kind::Jwt, text, max).text, Lang::Json),
        "base64_json" => highlight::highlight(
            &pretty::pretty(&Kind::Base64Json, text, max).text,
            Lang::Json,
        ),
        "form" => form(text),
        "multipart" => multipart(text, info.content_type.as_deref().unwrap_or("")),
        "xml" => tokenize::xml(&pretty::markup(text, max, false).text),
        "html" => highlight::highlight(&pretty::markup(text, max, true).text, Lang::Html),
        _ if ct.contains("javascript") || ct.contains("ecmascript") => {
            highlight::highlight(text, Lang::Js)
        }
        _ if ct.contains("css") => highlight::highlight(text, Lang::Css),
        _ => text
            .split('\n')
            .map(|l| vec![Piece::new(l, Class::Plain)])
            .collect(),
    };
    Content::Lines(capped(lines, notes))
}

fn json(text: &str, notes: &mut Vec<Pieces>) -> Content {
    // serde_json bounds the nesting (128), so the fold view only ever sees
    // a document of sane depth.
    if serde_json::from_str::<serde_json::Value>(text).is_ok() {
        return Content::Json(JsonDoc::new(text, notes));
    }
    let max = text
        .len()
        .saturating_mul(2)
        .saturating_add(4096)
        .min(MAX_PRETTY);
    let laid_out = pretty::json(text, max).text;
    Content::Lines(capped(highlight::highlight(&laid_out, Lang::Json), notes))
}

fn capped(mut lines: Vec<Pieces>, notes: &mut Vec<Pieces>) -> Vec<Pieces> {
    if lines.len() > MAX_LINES {
        let more = lines.len() - MAX_LINES;
        lines.truncate(MAX_LINES);
        notes.push(warning(format!(
            "{} more lines are not shown",
            grouped(more as u64)
        )));
    }
    lines
}

/// One `name = value` field per line, percent-decoded.
fn form(text: &str) -> Vec<Pieces> {
    text.trim()
        .split(['&', ';'])
        .filter(|p| !p.is_empty())
        .flat_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_decode(value);
            // A decoded value may hold newlines: they continue the field.
            let mut lines: Vec<Pieces> = Vec::new();
            for (n, part) in value.split('\n').enumerate() {
                if n == 0 {
                    lines.push(vec![
                        Piece::new(percent_decode(key), Class::Key),
                        Piece::new(" = ", Class::Punct),
                        Piece::new(part, Class::String),
                    ]);
                } else {
                    lines.push(vec![
                        Piece::new("  ", Class::Plain),
                        Piece::new(part, Class::String),
                    ]);
                }
            }
            lines
        })
        .collect()
}

/// The `boundary` parameter of a content type, or the first line of the body
/// when it starts with `--`.
fn boundary(ct: &str, text: &str) -> Option<String> {
    let from_header = ct.split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"').to_owned())
    });
    from_header.filter(|b| !b.is_empty()).or_else(|| {
        let first = text.lines().next()?.trim_end_matches('\r');
        first
            .strip_prefix("--")
            .filter(|b| !b.is_empty())
            .map(str::to_owned)
    })
}

/// Each part as a block: a `part N` rule, its headers, its content.
fn multipart(text: &str, ct: &str) -> Vec<Pieces> {
    let Some(boundary) = boundary(ct, text) else {
        return text
            .split('\n')
            .map(|l| vec![Piece::new(l, Class::Plain)])
            .collect();
    };
    let delimiter = format!("--{boundary}");
    let mut out = Vec::new();
    let mut parts = text.split(delimiter.as_str());
    let preamble = parts.next().unwrap_or("");
    if !preamble.trim().is_empty() {
        out.push(vec![Piece::new("preamble", Class::Muted)]);
        out.extend(
            preamble
                .split('\n')
                .map(|l| vec![Piece::new(l, Class::Plain)]),
        );
    }
    for (n, part) in parts.enumerate() {
        if part.starts_with("--") {
            break; // the closing delimiter
        }
        if n >= MAX_PARTS {
            out.push(warning(format!(
                "more than {MAX_PARTS} parts: the rest is not shown"
            )));
            break;
        }
        let part = part
            .strip_prefix("\r\n")
            .or_else(|| part.strip_prefix('\n'))
            .unwrap_or(part);
        let part = part
            .strip_suffix("\r\n")
            .or_else(|| part.strip_suffix('\n'))
            .unwrap_or(part);
        let (head, body) = part
            .split_once("\r\n\r\n")
            .or_else(|| part.split_once("\n\n"))
            .unwrap_or((part, ""));
        out.push(vec![Piece::new(
            format!("── part {} ──", n + 1),
            Class::Muted,
        )]);
        for line in head.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            out.push(tokenize::header_line(line));
        }
        out.extend(body.split('\n').map(|l| vec![Piece::new(l, Class::String)]));
    }
    out
}

/// A point a JSON document can be folded at: the line that opens an object
/// or an array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FoldPoint(usize);

/// One line of a [`JsonDoc`] as the folds leave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonLine {
    /// The pieces, not yet escaped.
    pub pieces: Pieces,
    /// The object or array this line opens, if any.
    pub fold: Option<FoldPoint>,
}

/// A JSON document laid out one member per line
/// (`teapot_core::sniff::pretty::json`), highlighted, with folds.
///
/// Built only for JSON that parses, so every line that ends in `{` or `[`
/// opens a node and every line that starts with `}` or `]` closes one.
#[derive(Debug, Clone)]
pub struct JsonDoc {
    lines: Vec<Pieces>,
    /// For a line that opens a node: the line that closes it.
    close: Vec<Option<usize>>,
    folded: BTreeSet<usize>,
}

impl JsonDoc {
    /// `text` laid out, nothing folded; a note is added when lines are cut.
    #[must_use]
    pub fn new(text: &str, notes: &mut Vec<Pieces>) -> Self {
        let max = text
            .len()
            .saturating_mul(2)
            .saturating_add(4096)
            .min(MAX_PRETTY);
        let lines = capped(
            highlight::highlight(&pretty::json(text, max).text, Lang::Json),
            notes,
        );
        let mut close = vec![None; lines.len()];
        let mut open = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let text: String = line.iter().map(|p| p.text.as_str()).collect();
            let trimmed = text.trim();
            if trimmed.starts_with(['}', ']'])
                && let Some(start) = open.pop()
                && let Some(slot) = close.get_mut(start)
            {
                *slot = Some(i);
            }
            if trimmed.ends_with(['{', '[']) {
                open.push(i);
            }
        }
        Self {
            lines,
            close,
            folded: BTreeSet::new(),
        }
    }

    /// The lines as the folds leave them: a folded node is its first line,
    /// `…`, its closing bracket and how many lines it hides.
    #[must_use]
    pub fn lines(&self) -> Vec<JsonLine> {
        let mut out = Vec::with_capacity(self.lines.len());
        let mut i = 0;
        while let Some(line) = self.lines.get(i) {
            let close = self.close.get(i).copied().flatten();
            match close {
                Some(end) if self.folded.contains(&i) => {
                    let mut pieces = line.clone();
                    pieces.push(Piece::new(" … ", Class::Muted));
                    if let Some(last) = self.lines.get(end) {
                        pieces.extend(last.iter().filter(|p| !p.text.trim().is_empty()).cloned());
                    }
                    pieces.push(Piece::new(
                        format!("  ({} lines)", end - i - 1),
                        Class::Muted,
                    ));
                    out.push(JsonLine {
                        pieces,
                        fold: Some(FoldPoint(i)),
                    });
                    i = end + 1;
                }
                _ => {
                    out.push(JsonLine {
                        pieces: line.clone(),
                        fold: close.map(|_| FoldPoint(i)),
                    });
                    i += 1;
                }
            }
        }
        out
    }

    /// Folds or unfolds `point`.
    pub fn toggle(&mut self, point: FoldPoint) {
        if !self.folded.remove(&point.0) {
            self.folded.insert(point.0);
        }
    }

    /// Folds every node below the top level when nothing is folded;
    /// otherwise unfolds everything.
    pub fn toggle_all(&mut self) {
        if self.folded.is_empty() {
            self.folded = self
                .close
                .iter()
                .enumerate()
                .filter(|&(i, c)| i > 0 && c.is_some())
                .map(|(i, _)| i)
                .collect();
        } else {
            self.folded.clear();
        }
    }

    /// How many nodes are folded.
    #[must_use]
    pub fn folded_count(&self) -> usize {
        self.folded.len()
    }
}

/// `n` with thousands separators.
#[must_use]
pub fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Whether `c` is shown escaped: C0 (but tab), DEL, C1, and the invisible
/// or reordering characters (the same set the CLI escapes).
#[must_use]
pub const fn needs_escape(c: char) -> bool {
    matches!(c as u32, 0x00..=0x08 | 0x0A..=0x1F | 0x7F..=0x9F) || is_hidden(c)
}

/// Whether `c` is an invisible or reordering character.
///
/// Format characters (bidirectional controls, zero-width characters, tags),
/// line and paragraph separators, the combining grapheme joiner and the
/// Hangul fillers. Kept in step with the CLI's list (`teapot`
/// `format/escape.rs`).
#[must_use]
pub const fn is_hidden(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

/// One line's pieces with every control and invisible character shown as an
/// escape in its own [`Class::Escape`] piece, tabs as spaces, and a `\r`
/// that ends the line dropped.
#[must_use]
pub fn escape_line(line: &[Piece]) -> Pieces {
    let mut out = Vec::with_capacity(line.len());
    let last = line.len().saturating_sub(1);
    for (n, piece) in line.iter().enumerate() {
        let mut text = piece.text.as_str();
        if n == last {
            text = text.strip_suffix('\r').unwrap_or(text);
        }
        if !text.chars().any(|c| c == '\t' || needs_escape(c)) {
            out.push(Piece::new(text, piece.class));
            continue;
        }
        let mut run = String::new();
        for c in text.chars() {
            if c == '\t' {
                run.push_str(TAB);
            } else if needs_escape(c) {
                if !run.is_empty() {
                    out.push(Piece::new(std::mem::take(&mut run), piece.class));
                }
                let code = u32::from(c);
                let shown = if code < 0x80 {
                    format!("\\x{code:02x}")
                } else {
                    format!("\\u{{{code:x}}}")
                };
                out.push(Piece::new(shown, Class::Escape));
            } else {
                run.push(c);
            }
        }
        if !run.is_empty() {
            out.push(Piece::new(run, piece.class));
        }
    }
    out
}

/// [`escape_line`] over every line.
#[must_use]
pub fn escape_lines(lines: &[Pieces]) -> Vec<Pieces> {
    lines.iter().map(|l| escape_line(l)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(kind: &str) -> BodyInfo {
        BodyInfo {
            kind: kind.to_owned(),
            content_type: None,
            captured: 10,
            observed: Some(10),
            shown: 10,
            capture: "complete".to_owned(),
            decoding: "as-stored".to_owned(),
            whole: true,
            binary: false,
            omitted: None,
            rest: None,
        }
    }

    fn text(lines: &[Pieces]) -> Vec<String> {
        lines
            .iter()
            .map(|l| l.iter().map(|p| p.text.as_str()).collect())
            .collect()
    }

    #[test]
    fn escapes_show_every_control_and_keep_text() {
        let line = vec![Piece::new(
            "a\u{1b}[31mb\u{7f}\u{9b}\u{202e}c\td\r",
            Class::String,
        )];
        let out = escape_line(&line);
        let shown: String = out.iter().map(|p| p.text.as_str()).collect();
        assert_eq!(shown, "a\\x1b[31mb\\x7f\\u{9b}\\u{202e}c    d");
        assert!(
            out.iter()
                .any(|p| p.class == Class::Escape && p.text == "\\x1b")
        );
        assert!(
            out.iter()
                .all(|p| !p.text.chars().any(|c| c.is_control() || is_hidden(c)))
        );
    }

    #[test]
    fn a_truncated_or_interrupted_body_never_looks_whole() {
        for capture in ["truncated", "interrupted"] {
            let mut i = info("text");
            i.capture = capture.to_owned();
            i.whole = false;
            i.observed = Some(100);
            let body = render(Some("abc"), Some(&i));
            let notes = text(&body.notes).join("\n");
            assert!(notes.contains("not the whole body"), "{notes}");
            assert!(notes.contains(&capture.to_ascii_uppercase()), "{notes}");
        }
        // bn-2xer: a body read while it streams.
        let mut live = info("text");
        live.capture = "partial".to_owned();
        live.whole = false;
        live.captured = 3;
        live.observed = Some(3);
        let notes = text(&render(Some("abc"), Some(&live)).notes).join("\n");
        assert!(notes.contains("LIVE: 3 bytes so far"), "{notes}");
        assert!(notes.contains("not the whole body"), "{notes}");
        let mut cut = info("text");
        cut.whole = false;
        cut.shown = 4;
        let notes = text(&render(Some("abcd"), Some(&cut)).notes).join("\n");
        assert!(notes.contains("CUT at 4 bytes"), "{notes}");
    }

    #[test]
    fn a_decoded_body_names_its_coding() {
        let mut i = info("json");
        i.decoding = "decoded:gzip".to_owned();
        let notes = text(&render(Some("{}"), Some(&i)).notes).join("\n");
        assert!(notes.contains("decoded from gzip"), "{notes}");
    }

    #[test]
    fn forms_and_multipart_are_fields() {
        let Content::Lines(lines) =
            render(Some("a=1&b=two+words&c=%3Cx%3E"), Some(&info("form"))).content
        else {
            panic!("lines");
        };
        assert_eq!(text(&lines), ["a = 1", "b = two words", "c = <x>"]);

        let mut i = info("multipart");
        i.content_type = Some("multipart/form-data; boundary=XyZ".to_owned());
        let body = "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\nfile\r\n--XyZ--\r\n";
        let Content::Lines(lines) = render(Some(body), Some(&i)).content else {
            panic!("lines");
        };
        let shown: Vec<String> = text(&escape_lines(&lines));
        assert_eq!(
            shown,
            [
                "── part 1 ──",
                "Content-Disposition: form-data; name=\"a\"",
                "hello",
                "── part 2 ──",
                "Content-Disposition: form-data; name=\"f\"; filename=\"x.txt\"",
                "Content-Type: text/plain",
                "file",
            ]
        );
    }

    #[test]
    fn json_that_parses_folds_and_broken_json_is_still_laid_out() {
        assert!(matches!(
            render(Some(r#"{"a":[1,2]}"#), Some(&info("json"))).content,
            Content::Json(_)
        ));
        let Content::Lines(lines) = render(Some(r#"{"a":[1,2"#), Some(&info("json"))).content
        else {
            panic!("lines");
        };
        assert!(lines.len() > 1);
    }

    #[test]
    fn a_json_doc_folds_and_unfolds() {
        let mut notes = Vec::new();
        let mut doc = JsonDoc::new(r#"{"a":{"b":1,"c":[1,2]},"d":"e"}"#, &mut notes);
        let all = |doc: &JsonDoc| -> Vec<String> {
            doc.lines()
                .iter()
                .map(|l| l.pieces.iter().map(|p| p.text.as_str()).collect())
                .collect()
        };
        let open = all(&doc);
        assert_eq!(
            open,
            [
                "{",
                "  \"a\": {",
                "    \"b\": 1,",
                "    \"c\": [",
                "      1,",
                "      2",
                "    ]",
                "  },",
                "  \"d\": \"e\"",
                "}"
            ]
        );
        let a = doc.lines()[1].fold.expect("a folds");
        doc.toggle(a);
        assert_eq!(all(&doc)[1], "  \"a\": { … },  (5 lines)");
        assert_eq!(all(&doc).len(), 4);
        doc.toggle(a);
        assert_eq!(all(&doc), open);
        doc.toggle_all();
        assert_eq!(doc.folded_count(), 2);
        assert_eq!(all(&doc).len(), 4);
        doc.toggle_all();
        assert_eq!(doc.folded_count(), 0);
    }

    #[test]
    fn numbers_are_grouped() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(1234), "1,234");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }
}
