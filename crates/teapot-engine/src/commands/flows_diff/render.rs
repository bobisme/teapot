//! The text of a flow diff: what `flows diff` prints for people.
//!
//! Owner: bn-1w9.
//!
//! The text is built from the structured diff of `teapot_core::diff` and holds
//! captured bytes (header values, JSON previews, body lines). It does not
//! escape them: the CLI escapes the whole text field for a terminal (plan
//! 7.2), and `--json` carries it as an ordinary JSON string. Every captured
//! value is cut at [`CLIP`] characters and the whole text at [`MAX_LINES`]
//! lines, so a hostile pair of flows cannot make a large reply.
//!
//! Layout: a summary, then for each message `== request ==` and its changes.
//! `-` is what only flow A has, `+` what only flow B has, `~` a value that
//! changed (`before -> after`).

use std::fmt::{Display, Write as _};

use teapot_api::commands::flows::Part;
use teapot_core::diff::{
    BodyDetail, BodyDiff, Change, CompareMode, Equality, FlowDiff, HeaderDiff, IncompleteReason,
    JsonChangeKind, MessageDiff, MessageKind, Presence, Side, TextDiff,
};
use teapot_core::flow::WireBytes;

/// Longest captured value shown, in characters.
pub const CLIP: usize = 200;
/// Most lines of text; the rest is replaced by one marker line.
pub const MAX_LINES: usize = 2000;

/// The decoded text of side `a`'s bodies, by line, for context lines. A body
/// that is `None` is not known or does not match the diff: it gets none.
#[derive(Debug, Default, Clone)]
pub struct Context {
    /// How many unchanged lines to show around a changed run.
    pub lines: usize,
    /// Side `a`'s request body, one entry per line (no line end).
    pub request: Option<Vec<String>>,
    /// Side `a`'s response body.
    pub response: Option<Vec<String>>,
}

struct Text {
    out: String,
    lines: usize,
    cut: bool,
}

impl Text {
    fn line(&mut self, line: &str) {
        if self.lines >= MAX_LINES {
            self.cut = true;
            return;
        }
        self.lines += 1;
        self.out.push_str(line);
        self.out.push('\n');
    }
}

/// Cuts `s` to [`CLIP`] characters, marking a cut with an ellipsis.
fn clip(s: &str) -> String {
    let mut out: String = s.chars().take(CLIP).collect();
    if s.chars().nth(CLIP).is_some() {
        out.push('\u{2026}');
    }
    out
}

fn show(bytes: &WireBytes) -> String {
    clip(&String::from_utf8_lossy(bytes.as_bytes()))
}

fn code(code: Option<u16>) -> String {
    code.map_or_else(|| "-".to_owned(), |c| c.to_string())
}

/// `a`, or `a -> b` when they differ.
fn pair<T: PartialEq + Display + Copy>(a: Option<T>, b: Option<T>, unit: &str) -> String {
    let f = |x: Option<T>| x.map_or_else(|| "-".to_owned(), |v| format!("{v}{unit}"));
    if a == b {
        f(a)
    } else {
        format!("{} -> {}", f(a), f(b))
    }
}

const fn side(side: Side) -> &'static str {
    match side {
        Side::A => "a",
        Side::B => "b",
    }
}

const fn why(reason: IncompleteReason) -> &'static str {
    match reason {
        IncompleteReason::Truncated => "truncated by the capture limit",
        IncompleteReason::Interrupted => "interrupted",
        IncompleteReason::Partial => "still arriving",
        IncompleteReason::DecodeTruncated => "decoding stopped at a limit",
        IncompleteReason::DecodeMalformed => "content coding is corrupt",
        IncompleteReason::Unavailable => "not in the store",
        IncompleteReason::Missing => "missing: its head announces a body that is not stored",
    }
}

const fn verdict(e: Equality) -> &'static str {
    match e {
        Equality::Equal => "equal",
        Equality::Different => "different",
        Equality::Undetermined => "undetermined",
    }
}

/// Renders `diff` for `part`; `a`, `b` are the flow IDs. Context lines come
/// from `context` where they are known.
#[must_use]
pub fn render(diff: &FlowDiff, a: u64, b: u64, part: Part, context: &Context) -> String {
    let mut t = Text {
        out: String::new(),
        lines: 0,
        cut: false,
    };
    summary(&mut t, diff, a, b);
    let (head, body) = match part {
        Part::All | Part::Request | Part::Response => (true, true),
        Part::Headers => (true, false),
        Part::Body => (false, true),
    };
    if !matches!(part, Part::Response) {
        let shown = Shown {
            head,
            body,
            a_lines: context.request.as_deref(),
            context: context.lines,
        };
        section(&mut t, "request", &diff.request, &shown);
    }
    if !matches!(part, Part::Request) {
        match (&diff.response.diff, diff.response.presence) {
            (Some(d), _) => {
                let shown = Shown {
                    head,
                    body,
                    a_lines: context.response.as_deref(),
                    context: context.lines,
                };
                section(&mut t, "response", d, &shown);
            }
            (None, Presence::Neither) => {}
            (None, Presence::OnlyA) => t.line("response  only a has one"),
            (None, _) => t.line("response  only b has one"),
        }
    }
    if t.cut {
        t.out
            .push_str("... more lines not shown; --json has the whole diff\n");
    }
    t.out
}

fn summary(t: &mut Text, diff: &FlowDiff, a: u64, b: u64) {
    let s = &diff.summary;
    t.line(&format!("flows  {a} {b}"));
    let status = if s.status == Change::Same {
        format!("{} (same)", code(s.status_code.a))
    } else {
        format!("{} -> {}", code(s.status_code.a), code(s.status_code.b))
    };
    t.line(&format!("status  {status}"));
    let similarity =
        (s.body_similarity).map_or_else(String::new, |x| format!(", similarity {x:.2}"));
    t.line(&format!("body  {}{similarity}", verdict(s.body)));
    if s.request_length.a != s.request_length.b {
        t.line(&format!(
            "request-length  {}",
            pair(s.request_length.a, s.request_length.b, "")
        ));
    }
    if s.response_length.a != s.response_length.b {
        t.line(&format!(
            "response-length  {}",
            pair(s.response_length.a, s.response_length.b, "")
        ));
    }
    if s.time_ms.a.is_some() || s.time_ms.b.is_some() {
        t.line(&format!("time  {}", pair(s.time_ms.a, s.time_ms.b, "ms")));
    }
    for i in &s.incomplete {
        let message = match i.message {
            MessageKind::Request => "request",
            MessageKind::Response => "response",
        };
        t.line(&format!(
            "incomplete  {message} body of {}: {}",
            side(i.side),
            why(i.reason)
        ));
    }
    t.line(&format!(
        "identical  {}",
        if s.identical { "yes" } else { "no" }
    ));
}

/// What of one message the text shows.
struct Shown<'a> {
    head: bool,
    body: bool,
    a_lines: Option<&'a [String]>,
    context: usize,
}

fn section(t: &mut Text, name: &str, diff: &MessageDiff, shown: &Shown<'_>) {
    t.line(&format!("== {name} =="));
    let before = t.lines;
    if shown.head {
        for f in &diff.start_line {
            t.line(&format!(
                "~ {}  {} -> {}",
                f.field,
                show(&f.before),
                show(&f.after)
            ));
        }
        headers(t, &diff.headers, "");
        headers(t, &diff.trailers, "trailer ");
    }
    if shown.body {
        body_diff(t, &diff.body, shown);
    }
    if t.lines == before {
        t.line("same");
    }
}

fn headers(t: &mut Text, diff: &HeaderDiff, prefix: &str) {
    for h in &diff.removed {
        t.line(&format!("- {prefix}{}: {}", show(&h.name), show(&h.value)));
    }
    for h in &diff.added {
        t.line(&format!("+ {prefix}{}: {}", show(&h.name), show(&h.value)));
    }
    for c in &diff.changed {
        let join = |values: &[WireBytes]| values.iter().map(show).collect::<Vec<_>>().join(", ");
        t.line(&format!(
            "~ {prefix}{}: {} -> {}",
            show(&c.name),
            join(&c.before),
            join(&c.after)
        ));
    }
    if diff.order_changed == Some(true) {
        t.line(&format!("~ {prefix}header order changed"));
    }
}

fn body_diff(t: &mut Text, body: &BodyDiff, shown: &Shown<'_>) {
    for i in &body.incomplete {
        t.line(&format!(
            "body of {} is not whole: {}",
            side(i.side),
            why(i.reason)
        ));
    }
    match &body.detail {
        BodyDetail::Json(json) if !json.changes.is_empty() || json.truncated => {
            t.line(&format!("body (json)  {} changes", json.total_changes));
            for c in &json.changes {
                let before = clip(c.before.as_deref().unwrap_or(""));
                let after = clip(c.after.as_deref().unwrap_or(""));
                let (mark, value) = match c.kind {
                    JsonChangeKind::Added => ("+", after),
                    JsonChangeKind::Removed => ("-", before),
                    JsonChangeKind::Changed => ("~", format!("{before} -> {after}")),
                };
                t.line(&format!("{mark} {}  {value}", clip(&c.path)));
            }
            let listed = u64::try_from(json.changes.len()).unwrap_or(u64::MAX);
            if json.total_changes > listed {
                t.line(&format!(
                    "... {} more changes not listed",
                    json.total_changes - listed
                ));
            }
        }
        BodyDetail::Text(text) if !text.is_empty() => {
            text_diff(t, text, shown.a_lines, shown.context);
        }
        _ => other(t, body),
    }
}

/// Bodies that are not compared by detail: said in one line.
fn other(t: &mut Text, body: &BodyDiff) {
    let how = match body.mode {
        CompareMode::Binary => "binary",
        CompareMode::Hashed => "compared by length and hash only (too large to decode)",
        CompareMode::Unavailable => "a body is not available",
        CompareMode::Identical | CompareMode::Json | CompareMode::Text => {
            // Equal content, or an undecided one: only the verdict matters.
            if body.equality == Equality::Undetermined {
                t.line("body  undetermined");
            }
            return;
        }
    };
    let mut line = format!("body  {how}: {}", verdict(body.equality));
    let (la, lb) = (body.a.captured_len, body.b.captured_len);
    if la != lb {
        let _ = write!(line, ", {la} -> {lb} bytes");
    }
    if body.equality == Equality::Different
        && let (Some(ha), Some(hb)) = (&body.a.hash, &body.b.hash)
    {
        let _ = write!(line, ", {} -> {}", clip(ha), clip(hb));
    }
    t.line(&line);
}

fn index(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

fn text_diff(t: &mut Text, text: &TextDiff, a_lines: Option<&[String]>, context: usize) {
    if text.aligned {
        t.line(&format!(
            "body (text)  -{} +{} lines",
            text.lines_removed, text.lines_added
        ));
    } else {
        t.line("body (text)  too different to align: the differing lines are shown as one block");
    }
    // Context is shown only when the diff is aligned and the lines are known.
    let lines = a_lines.filter(|_| text.aligned && context > 0);
    // Index in `lines` after the last line printed.
    let mut printed_to = 0usize;
    for (n, h) in text.hunks.iter().enumerate() {
        let start = index(h.a_start.saturating_sub(1));
        let end = start.saturating_add(index(h.a_count));
        let (before, after) = lines.map_or((0, 0), |l| {
            let before = context.min(start.saturating_sub(printed_to));
            let limit = text
                .hunks
                .get(n + 1)
                .map_or(l.len(), |next| index(next.a_start.saturating_sub(1)))
                .min(l.len());
            (before, context.min(limit.saturating_sub(end)))
        });
        if text.aligned {
            let (c1, c2) = (
                u64::try_from(before).unwrap_or(0),
                u64::try_from(after).unwrap_or(0),
            );
            t.line(&format!(
                "@@ -{},{} +{},{} @@",
                h.a_start.saturating_sub(c1),
                h.a_count + c1 + c2,
                h.b_start.saturating_sub(c1),
                h.b_count + c1 + c2
            ));
        } else {
            t.line("@@");
        }
        if let Some(l) = lines {
            for line in l.iter().skip(start - before.min(start)).take(before) {
                t.line(&format!(" {line}"));
            }
        }
        for line in &h.removed {
            t.line(&format!("-{line}"));
        }
        for line in &h.added {
            t.line(&format!("+{line}"));
        }
        if let Some(l) = lines {
            for line in l.iter().skip(end).take(after) {
                t.line(&format!(" {line}"));
            }
            printed_to = end.saturating_add(after);
        }
    }
    if text.truncated {
        t.line(&format!(
            "... more changes not listed: -{} +{} lines in all",
            text.lines_removed, text.lines_added
        ));
    }
}
