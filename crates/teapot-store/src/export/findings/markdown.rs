//! Findings export as Markdown, grouped by severity, with the approval
//! header.
//!
//! ```text
//! <!-- teapot.findings-export 1 -->
//! # Findings report
//! ## Approval        the pass (id, owner, reference, window, digest) or
//!                    `unbound`, and the operator when `[report] operator` is set
//! ## Summary         the count, whether it is redacted, the filter, a table by severity
//! ## Incomplete scans  only when a scan of the selection lost its target (bn-3m6r)
//! ## Critical (1)    one section per severity that has findings, worst first;
//! ### 12. Title      each finding by id, with its check, endpoint, point,
//!                    times, description, remediation and evidence flows
//! ```
//!
//! # Safe text
//!
//! Everything a script or a response wrote reaches the page through
//! [`text`] (one line), [`block`] (paragraphs) or [`code`] (a code span), so
//! a title with backticks, pipes, HTML, a link that closes its bracket or a
//! line break cannot make a link, a heading, a list, a table, HTML or a
//! second line. Control characters and the characters that reorder text are
//! shown as U+FFFD. The page's own words and numbers are written as they
//! are. It never writes a link or an image.
//!
//! Owner: bn-2zjr (M5, notes/m5-layout.md).

use std::fmt::Write as _;
use std::io::Write;

use teapot_core::findings::Severity;

use super::{Approval, EXPORT_VERSION, ExportError, Exported, SCHEMA_NAME, Source, Tally, rfc3339};

/// Characters that start Markdown or HTML or make a link or an emphasis
/// anywhere in a line.
const ESCAPED: &str = "\\`*_[]<>|~&@$!^";

/// Characters that make a line a heading, a list item, a quote or a setext
/// underline when they start it.
const LINE_START: &str = "#+-=>";

/// Characters that are never shown: control characters, the zero-width and
/// byte-order marks, and the bidirectional controls that reorder text.
const fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// One line of text, Markdown-safe: a line break and a tab are a blank, a
/// hidden character is U+FFFD, and every character that means something to
/// Markdown or HTML is escaped (`<`, `>` and `&` as entities).
#[must_use]
pub fn text(raw: &str) -> String {
    line(&raw.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Paragraphs of text: each line is made safe as [`text`] makes one, blank
/// lines are kept (at most one in a row), and at most `MAX_LINES` lines
/// are written.
#[must_use]
pub fn block(raw: &str) -> String {
    const MAX_LINES: usize = 400;
    let mut out = String::new();
    let mut blank = true;
    for l in raw.lines().take(MAX_LINES) {
        let l = l.trim();
        if l.is_empty() {
            if !blank {
                out.push('\n');
            }
            blank = true;
            continue;
        }
        out.push_str(&line(&l.split_whitespace().collect::<Vec<_>>().join(" ")));
        out.push('\n');
        blank = false;
    }
    out.trim_end().to_owned()
}

fn line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    let mut previous = ['\0'; 3];
    for (at, c) in raw.char_indices() {
        let i = at;
        if hidden(c) {
            out.push('\u{FFFD}');
        } else if c == '<' {
            out.push_str("&lt;");
        } else if c == '>' {
            out.push_str("&gt;");
        } else if c == '&' {
            out.push_str("&amp;");
        } else if ESCAPED.contains(c)
            || (i == 0 && LINE_START.contains(c))
            || (c == ':' && url_scheme_before(raw.as_bytes(), i))
        {
            out.push('\\');
            out.push(c);
        } else if c == '.'
            && previous
                .iter()
                .collect::<String>()
                .eq_ignore_ascii_case("www")
        {
            // "www." starts an autolink in GitHub's Markdown.
            out.push('\\');
            out.push(c);
        } else if (c == ')' || c == '.')
            && i > 0
            && raw.as_bytes()[..i].iter().all(u8::is_ascii_digit)
        {
            // "1." and "1)" at the start of a line make a list.
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
        previous = [previous[1], previous[2], c];
    }
    out
}

fn url_scheme_before(raw: &[u8], colon: usize) -> bool {
    [b"http".as_slice(), b"https", b"ftp", b"mailto"]
        .iter()
        .any(|scheme| {
            colon
                .checked_sub(scheme.len())
                .is_some_and(|start| raw[start..colon].eq_ignore_ascii_case(scheme))
        })
}

/// `raw` as an inline code span: one line, hidden characters as U+FFFD, the
/// fence one backtick longer than any run inside.
#[must_use]
pub fn code(raw: &str) -> String {
    let one: String = raw
        .chars()
        .map(|c| {
            if hidden(c) {
                if matches!(c, '\n' | '\r' | '\t') {
                    ' '
                } else {
                    '\u{FFFD}'
                }
            } else {
                c
            }
        })
        .collect();
    let mut longest = 0;
    let mut run = 0;
    for c in one.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(longest + 1);
    // An empty span is not one, and a span that starts or ends with a
    // backtick needs a blank beside the fence.
    let pad = if one.is_empty() || one.starts_with('`') || one.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{one}{pad}{fence}")
}

const fn title_case(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

fn approval_section(out: &mut dyn Write, approval: &Approval) -> Result<(), ExportError> {
    writeln!(out, "## Approval\n")?;
    match &approval.pass {
        Some(pass) => {
            writeln!(out, "- Pass: {} ({})", code(&pass.id), text(&pass.name))?;
            writeln!(out, "- Owner: {}", text(&pass.owner))?;
            writeln!(out, "- Reference: {}", text(&pass.reference))?;
            writeln!(
                out,
                "- Window: {} to {} ({})",
                code(&pass.valid_from),
                code(&pass.valid_until),
                text(&pass.window)
            )?;
            writeln!(out, "- Digest: {}", code(&pass.digest))?;
            if approval.state != "bound" {
                writeln!(out, "- State: {}", text(&approval.state))?;
            }
        }
        None if approval.state == "unbound" => {
            writeln!(
                out,
                "- Pass: unbound (no pass is attached, so this report is not tied to an approved engagement)"
            )?;
        }
        None => {
            writeln!(
                out,
                "- Pass: {} (the pass could not be used, so this report is not tied to an approved engagement)",
                text(&approval.state)
            )?;
        }
    }
    if let Some(operator) = &approval.operator {
        writeln!(out, "- Operator: {}", text(operator))?;
    }
    writeln!(out)?;
    Ok(())
}

/// `host:port`, with brackets round an IPv6 address.
fn target(host: &str, port: u64) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// bn-bpe4: a blind finding's callbacks (its detail's count and kept
/// interactions): one line with the count, then one per kept interaction.
fn callbacks_lines(out: &mut dyn Write, detail: &serde_json::Value) -> Result<(), ExportError> {
    if let Some(callbacks) = super::Callbacks::of(detail) {
        writeln!(
            out,
            "- Callbacks: {}, the first {} kept",
            callbacks.count,
            callbacks.kept.len()
        )?;
        for kept in &callbacks.kept {
            writeln!(out, "  - {}", code(&super::Callbacks::line(kept)))?;
        }
    }
    Ok(())
}

/// bn-9ys7f: a finding's doubt as one line. bn-3gsw1: an identity doubt
/// names the session, the send, the probe and why (never a principal).
fn doubt_line(out: &mut dyn Write, doubt: &crate::findings::Doubt) -> Result<(), ExportError> {
    if let Some(identity) = &doubt.identity {
        let what = match (identity.probe.as_deref(), identity.why.as_deref()) {
            (Some(probe), Some(why)) => {
                format!("the {} identity probe: {}", text(probe), text(why))
            }
            (Some(probe), None) => format!("the {} identity probe", text(probe)),
            (None, _) => {
                "the identity probes before and after it read different principals".to_owned()
            }
        };
        let send = identity
            .send
            .map_or_else(String::new, |f| format!("send flow {f}, "));
        writeln!(
            out,
            "- Doubt: {}: session {}, {send}{what} (at {})",
            text(&doubt.reason),
            code(&identity.session),
            text(&doubt.at)
        )?;
        return Ok(());
    }
    writeln!(
        out,
        "- Doubt: {}: control label {} was called at {} from {}, after the finding was decided (interaction {})",
        text(&doubt.reason),
        code(&doubt.label),
        text(&doubt.at),
        code(&doubt.source),
        code(&doubt.interaction)
    )?;
    Ok(())
}

fn finding_section(out: &mut dyn Write, f: &Exported) -> Result<(), ExportError> {
    let row = &f.row;
    writeln!(out, "### {}. {}\n", row.id, text(&row.title))?;
    writeln!(
        out,
        "- Check: {} (fingerprint {})",
        code(&row.check_id),
        code(row.fingerprint.as_str())
    )?;
    writeln!(
        out,
        "- Severity: {}, confidence: {}, state: {}",
        row.severity, row.confidence, row.state
    )?;
    let e = &row.endpoint;
    writeln!(
        out,
        "- Endpoint: {}",
        code(&format!(
            "{} {}://{}:{}{}",
            e.method, e.scheme, e.host, e.port, e.template
        ))
    )?;
    if let Some(point) = &row.point {
        writeln!(out, "- Point: {}", code(&point.id))?;
    }
    if let Some(session) = &row.session {
        writeln!(out, "- Found as session: {}", text(session))?;
    }
    writeln!(
        out,
        "- Seen: {} time(s), first {}, last {}",
        row.seen_count,
        rfc3339(row.first_seen_at),
        rfc3339(row.last_seen_at)
    )?;
    if let Some(reason) = &row.dismissed_reason {
        writeln!(out, "- Dismissed: {}", text(reason))?;
    }
    // bn-9ys7f: a doubt is information; the finding still counts.
    if let Some(doubt) = &row.doubt {
        doubt_line(out, doubt)?;
    }
    callbacks_lines(out, &row.detail)?;
    writeln!(out, "- Reproduction: {}", text(&row.repro_state))?;
    // bn-26qq: a race finding's reproduction is the command that re-runs it.
    if let Some(command) = row
        .repro_note
        .as_ref()
        .and_then(|n| n.get("command"))
        .and_then(serde_json::Value::as_str)
    {
        writeln!(out, "- Reproduction command: {}", text(command))?;
    }
    if let Some(note) = &row.note {
        writeln!(out, "- Note: {}", text(note))?;
    }
    if !row.description.is_empty() {
        writeln!(out, "\n{}", block(&row.description))?;
    }
    if !row.remediation.is_empty() {
        writeln!(out, "\nRemediation:\n\n{}", block(&row.remediation))?;
    }
    if !f.evidence.is_empty() {
        writeln!(
            out,
            "\nEvidence, {} of {} shown:\n",
            f.evidence.len(),
            f.evidence_total
        )?;
        for e in &f.evidence {
            let mut item = e.flow.map_or_else(
                || format!("- no flow saved, {}", e.role),
                |flow| format!("- flow {flow}, {}", e.role),
            );
            if let (Some(method), Some(url)) = (&e.method, &e.url) {
                let _ = write!(item, ": {}", code(&format!("{method} {url}")));
            }
            if let Some(status) = e.status {
                let _ = write!(item, ", status {status}");
            }
            if e.raw_payload {
                item.push_str(", sent in raw payload mode");
            }
            writeln!(out, "{item}")?;
        }
    }
    writeln!(out)?;
    Ok(())
}

/// Writes the document.
///
/// # Errors
///
/// [`ExportError`].
pub fn write(
    source: &Source<'_>,
    approval: &Approval,
    matched: u64,
    out: &mut dyn Write,
    tally: &mut Tally,
) -> Result<(), ExportError> {
    writeln!(out, "<!-- {SCHEMA_NAME} {EXPORT_VERSION} -->")?;
    writeln!(out, "# Findings report\n")?;
    approval_section(out, approval)?;
    writeln!(out, "## Summary\n")?;
    writeln!(out, "- Findings: {matched}")?;
    let options = source.options();
    writeln!(
        out,
        "- Redacted: {}",
        if options.redactor.is_some() {
            "yes"
        } else {
            "no"
        }
    )?;
    writeln!(
        out,
        "- Bodies: {}",
        if options.bodies {
            "included"
        } else {
            "left out"
        }
    )?;
    let filter = source.selection().to_json();
    if filter.as_object().is_some_and(|o| !o.is_empty()) {
        writeln!(out, "- Filter: {}", code(&filter.to_string()))?;
    }
    writeln!(out, "\n| Severity | Findings |\n|---|---|")?;
    let mut counts = Vec::new();
    for severity in Severity::ALL.iter().rev() {
        let n = source.matched(Some(&[*severity]))?;
        writeln!(out, "| {severity} | {n} |")?;
        counts.push((*severity, n));
    }
    writeln!(out)?;
    incomplete_scans(source, out)?;
    if matched == 0 {
        writeln!(out, "No findings match.")?;
    }
    for (severity, n) in counts {
        if n == 0 {
            continue;
        }
        writeln!(out, "## {} ({n})\n", title_case(severity))?;
        source.findings(Some(&[severity]), tally, &mut |f| finding_section(out, &f))?;
    }
    Ok(())
}

/// The "Incomplete scans" section, when a contributing scan lost a target.
fn incomplete_scans(source: &Source<'_>, out: &mut dyn Write) -> Result<(), ExportError> {
    // bn-3m6r: a scan that lost its target did not test everything.
    let incomplete = source.incomplete_scans()?;
    if incomplete.any() {
        writeln!(out, "## Incomplete scans\n")?;
        writeln!(
            out,
            "These scans stopped work on a target that stopped answering connects, so not everything was tested:\n"
        )?;
        for scan in &incomplete.listed {
            let job = scan
                .get("job")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let hosts = scan
                .get("unreachable")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten();
            let more = scan
                .get("unreachable_omitted")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            if more > 0 {
                writeln!(
                    out,
                    "- Scan {job}: and {more} more unreachable target(s) not listed"
                )?;
            }
            if scan
                .get("unreachable_overflow")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
            {
                writeln!(
                    out,
                    "- Scan {job}: more targets stopped answering than the scan could track; any host may be affected"
                )?;
            }
            for h in hosts {
                let field = |k: &str| h.get(k).and_then(serde_json::Value::as_str).unwrap_or("");
                let count = |k: &str| h.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
                writeln!(
                    out,
                    "- Scan {job}: {} unreachable after {} connect failures in a row ({}); {} endpoint(s) and {} check(s) were not tested",
                    code(&target(field("host"), count("port"))),
                    count("failures"),
                    text(field("last_error")),
                    count("untested_endpoints"),
                    count("untested_checks"),
                )?;
            }
        }
        if incomplete.omitted > 0 {
            writeln!(out, "- and {} more scan(s)", incomplete.omitted)?;
        }
        writeln!(out)?;
    }
    Ok(())
}
