//! Output formats: `--format text|pretty|json`, `--json`, `--fields`.
//!
//! Owner: bn-1qi.
//!
//! Results go to stdout, errors to stderr, in every format. In JSON a result is
//! the envelope on one line; a streaming command prints each item on its own
//! line first (JSON Lines); an error is the error envelope
//! (`{"error": {...}, "advice": []}`) on one line of stderr, and stdout stays
//! empty. The exit code says which happened. `--fields` and `--raw` change
//! text and pretty output only: JSON is always the whole envelope, made safe by
//! JSON escaping.

pub mod escape;
pub mod json;
pub mod text;

use std::io::{self, Write};

use serde_json::Value;
use teapot_api::registry::{CommandError, Envelope, ItemSink, StreamClosed};

/// An output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Token-efficient text; the default off a terminal.
    Text,
    /// Text with colour; the default at a terminal.
    Pretty,
    /// The JSON envelope.
    Json,
}

impl Format {
    /// Parses `text`, `pretty` or `json`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "text" => Some(Self::Text),
            "pretty" => Some(Self::Pretty),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// How to print: the format and the output switches.
#[derive(Debug, Clone, PartialEq, Eq)]
// Independent output switches, each one a flag on the command line or spec.
#[allow(clippy::struct_excessive_bools)]
pub struct Style {
    /// The format.
    pub format: Format,
    /// Colour (pretty only).
    pub color: bool,
    /// `--quiet`: no info-level advice lines.
    pub quiet: bool,
    /// `--raw`: print data unescaped.
    pub raw: bool,
    /// `--fields`: the columns to show, in order.
    pub fields: Vec<String>,
    /// The command opted in to blocks for a table wider than
    /// [`text::WIDTH`] (`CommandSpec::wide_as_blocks`).
    pub blocks: bool,
    /// bn-21o9: escape every character that is not plain ASCII
    /// (`CommandSpec::ascii_text`).
    pub ascii: bool,
    /// bn-20av: a table starts with a header row of its column names (off
    /// with `--no-header`).
    pub header: bool,
    /// bn-339l: boolean columns shown as words (`CommandSpec::bool_words`).
    pub bool_words: &'static [(&'static str, &'static str, &'static str)],
    /// bn-gg3q: null fields shown as words (`CommandSpec::null_words`).
    pub null_words: &'static [(&'static str, &'static str)],
    /// The result field that holds a table's rows inside a record
    /// (`CommandSpec::rows_field`).
    pub rows_field: Option<String>,
    /// bn-32pm: nested objects one fact per line
    /// (`CommandSpec::facts_as_lines`).
    pub facts: bool,
    /// A record leaves out its empty fields (`CommandSpec::omit_empty`),
    /// except the ones `--fields` names.
    pub omit_empty: bool,
    /// `fields` is what `--fields` gave, not the command's default columns.
    pub fields_given: bool,
    /// A summary (`status_summary`): a fact that would run past 80 columns
    /// goes on indented lines under its key, whatever its length (a path has
    /// no space to break at).
    pub fold_long: bool,
}

/// Writes a finished result.
///
/// # Errors
///
/// An I/O error from `out` (a closed pipe).
pub fn write_envelope(out: &mut dyn Write, env: &Envelope, style: &Style) -> io::Result<()> {
    let text = match style.format {
        Format::Json => line(env)?,
        Format::Text | Format::Pretty => text::envelope(env, style),
    };
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// bn-6keo: writes a script command's result in text or pretty
/// ([`text::script_result`]); JSON is the envelope as for every command.
///
/// # Errors
///
/// An I/O error from `out` (a closed pipe).
pub fn write_script_result(out: &mut dyn Write, env: &Envelope, style: &Style) -> io::Result<()> {
    let text = match style.format {
        Format::Json => line(env)?,
        Format::Text | Format::Pretty => text::script_result(env, style),
    };
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// bn-6keo: [`write_script_result`] for a script command's result,
/// [`write_envelope`] for any other.
///
/// # Errors
///
/// An I/O error from `out` (a closed pipe).
pub fn write_result(
    out: &mut dyn Write,
    env: &Envelope,
    style: &Style,
    script: bool,
) -> io::Result<()> {
    if script {
        write_script_result(out, env, style)
    } else {
        write_envelope(out, env, style)
    }
}

/// A concise view of status: a few facts of the full record, each under its
/// dotted JSON path (`engine.listener`, `progress.endpoints_done`), so a key
/// names the field `--json` has (bn-3cav: no spaced labels). Its lines keep
/// to 80 columns: render it with `Style::fold_long`, which puts a value too
/// long for the line on indented lines under its key (bn-25on4). The ordinary
/// JSON rendering, and text with `--fields`, remain for the full record.
#[must_use]
pub fn status_summary(command: &str, env: &Envelope) -> Option<Envelope> {
    let fields = summary_fields(command)?;
    let mut value: serde_json::Map<String, Value> = fields
        .iter()
        .filter_map(|path| {
            env.value
                .pointer(&format!("/{}", path.replace('.', "/")))
                .filter(|value| !value.is_null() && !value.is_array() && !value.is_object())
                .map(|value| ((*path).to_owned(), value.clone()))
        })
        .collect();
    summary_rest(command, env, &mut value)
}

/// The dotted JSON paths a command's summary shows, in no order (the text
/// renderer sorts them); `None` for a command without a summary.
fn summary_fields(command: &str) -> Option<&'static [&'static str]> {
    Some(match command {
        "proxy.status" => &[
            "running",
            "project",
            "engine.listener",
            "engine.pid",
            "engine.mode",
            "engine.enforced",
            "engine.policy_locked",
            "health.capture.state",
            "health.gate.state",
            "health.counters.flows.completed",
            "health.paused_ws_messages",
            "health.pending.active_jobs",
            "health.capture.warning",
            "health.unavailable",
            // bn-mnt4: the engine's log file, whether it can be written
            // (bn-2t1km), and the lines it could not write.
            "health.log.file.path",
            "health.log.file.state",
            "health.log.file.dropped_lines",
            // bn-1wcr: the setup listener (`proxy setup`); never its URL.
            "setup.active",
            "setup.address",
            "setup.expires_at",
            // bn-1n7m: under --remote, the engine reached over ssh.
            "remote.dest",
            "remote.project",
            "remote.instance",
            "remote.build",
        ],
        "scan.start" | "scan.status" => &[
            "job",
            "state",
            "stage",
            "reason",
            "incomplete",
            "sent",
            "refused_total",
            "errors",
            "progress.endpoints_done",
            "progress.endpoints_unreachable",
            "progress.endpoints_refused",
            "progress.endpoints_partly_refused",
            "progress.endpoints_partly_blocked",
            "progress.endpoints_unanswered",
            "plan.endpoints",
            "plan.requests.at_most",
            "plan.units",
            "plan.units_left",
            "progress.work_ran",
            "probe.requests",
            "findings.reported",
            "waiting.idle_secs",
            "waiting.on",
            // bn-3ba1: `--baseline NAME --fail-on new`; `baseline.reason`
            // is joined in `summary_rest`.
            "baseline.name",
            "baseline.passed",
            "baseline.new_findings",
            "baseline.not_retested",
            "baseline.coverage.unevaluated",
            "baseline.coverage.allowed",
            "baseline.diff.status",
        ],
        _ => return None,
    })
}

/// bn-2dm1e: what the selected backend kept the scan from testing, and why.
fn not_tested(env: &Envelope, value: &mut serde_json::Map<String, Value>) {
    use teapot_api::commands::scan::ScanNotTested;
    let rows = env.value.get("not_tested").cloned().unwrap_or_default();
    let rows: Vec<ScanNotTested> = serde_json::from_value(rows).unwrap_or_default();
    if !rows.is_empty() {
        let planned = env.value.pointer("/plan/work").and_then(Value::as_u64);
        let planned = planned.unwrap_or_default();
        let lines: Vec<String> = rows.iter().map(|row| row.describe(planned)).collect();
        value.insert("not_tested".to_owned(), Value::String(lines.join("\n")));
    }
}

/// The rest of [`status_summary`]: the check errors, the notes and the
/// envelope.
fn summary_rest(
    command: &str,
    env: &Envelope,
    value: &mut serde_json::Map<String, Value>,
) -> Option<Envelope> {
    if let Some(details) = env.value.get("check_error_details")
        && let Ok(errors) = serde_json::from_value::<Vec<teapot_api::commands::scan::ScanCheckError>>(
            details.clone(),
        )
        && !errors.is_empty()
    {
        let details = errors
            .iter()
            .map(|error| {
                format!(
                    "check={}, reason={}, runs={}",
                    error.check, error.reason, error.runs
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        value.insert("check_error_details".to_owned(), Value::String(details));
    }
    // bn-3ba1: every cause of a failed baseline verdict, in its order.
    if let Some(reason) = env
        .value
        .pointer("/baseline/reason")
        .and_then(Value::as_array)
        .filter(|r| !r.is_empty())
    {
        let words: Vec<&str> = reason.iter().filter_map(Value::as_str).collect();
        value.insert(
            "baseline.reason".to_owned(),
            Value::String(words.join(", ")),
        );
    }
    // bn-3m6r: a target that stopped answering, and what was not tested.
    if let Some(list) = env.value.get("unreachable")
        && let Ok(hosts) =
            serde_json::from_value::<Vec<teapot_api::commands::scan::ScanUnreachable>>(list.clone())
        && !hosts.is_empty()
    {
        let lines = hosts
            .iter()
            .map(teapot_api::commands::scan::ScanUnreachable::describe)
            .collect::<Vec<_>>()
            .join("\n");
        value.insert("unreachable".to_owned(), Value::String(lines));
    }
    not_tested(env, value);
    // bn-dmw5: a host that challenged the scan and was not cleared, and why.
    if let Some(list) = env.value.get("challenged_not_cleared")
        && let Ok(hosts) =
            serde_json::from_value::<Vec<teapot_api::commands::scan::ScanNotCleared>>(list.clone())
        && !hosts.is_empty()
    {
        let mut lines = hosts
            .iter()
            .map(teapot_api::commands::scan::ScanNotCleared::describe)
            .collect::<Vec<_>>();
        if let Some(more) = env
            .value
            .get("challenged_not_cleared_omitted")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0)
        {
            lines.push(format!("{more} more host(s) not listed"));
        }
        value.insert(
            "challenged_not_cleared".to_owned(),
            Value::String(lines.join("\n")),
        );
    }
    if value.is_empty() {
        return None;
    }
    let mut summary = Envelope {
        key: env.key.clone(),
        value: Value::Object(std::mem::take(value)),
        advice: env.advice.clone(),
        exit: env.exit,
    };
    if command == "scan.status" && env.value.get("state").and_then(Value::as_str) == Some("running")
    {
        summary.advice.push(teapot_api::registry::Advice::new(
            teapot_api::registry::AdviceLevel::Info,
            "endpoint-counters",
            "Requests sent is a live total. Work and probe counts are recorded as endpoints finish.",
        ));
    }
    if command == "proxy.status" && env.value.get("health").is_some() {
        summary.advice.push(teapot_api::registry::Advice::new(
            teapot_api::registry::AdviceLevel::Info,
            "full-status",
            "the full record: teapot proxy status --fields health (or --json)",
        ));
    }
    Some(summary)
}

/// Writes the result of a command that makes a document (`flows export`'s
/// `content`, bn-30v): the document alone on `out`, as a file would hold
/// it, and the advice on `err`, so `> file` keeps only the document. To a
/// terminal the document is escaped in block mode unless `--raw`, and ends its
/// last line, so the advice starts on a new one (bn-313yr); to a pipe
/// or file it is written as it is, because it is a file's contents. A
/// result without the document (it went to `--output`) is printed as a
/// record on `out`, its advice still on `err`.
///
/// # Errors
///
/// An I/O error from `out` or `err`.
pub fn write_document(
    out: &mut dyn Write,
    err: &mut dyn Write,
    env: &Envelope,
    field: &str,
    style: &Style,
    terminal: bool,
) -> io::Result<()> {
    if let Value::Object(map) = &env.value
        && let Some(Value::String(doc)) = map.get(field)
    {
        return document(out, err, env, doc, style, terminal);
    }
    let value = Envelope {
        advice: Vec::new(),
        ..env.clone()
    };
    out.write_all(text::envelope(&value, style).as_bytes())?;
    out.flush()?;
    let advice = Envelope {
        value: Value::Null,
        ..env.clone()
    };
    err.write_all(text::envelope(&advice, style).as_bytes())?;
    err.flush()
}

fn document(
    out: &mut dyn Write,
    err: &mut dyn Write,
    env: &Envelope,
    doc: &str,
    style: &Style,
    terminal: bool,
) -> io::Result<()> {
    if terminal && !style.raw {
        out.write_all(escape::escape_str(doc, escape::Mode::Block).as_bytes())?;
    } else {
        out.write_all(doc.as_bytes())?;
    }
    if terminal && !doc.ends_with('\n') {
        out.write_all(b"\n")?;
    }
    out.flush()?;
    let advice = Envelope {
        value: Value::Null,
        ..env.clone()
    };
    err.write_all(text::envelope(&advice, style).as_bytes())?;
    err.flush()
}

/// Writes one streamed item.
///
/// # Errors
///
/// An I/O error from `out`.
pub fn write_item(out: &mut dyn Write, item: &Value, style: &Style) -> io::Result<()> {
    let text = match style.format {
        Format::Json => line(item)?,
        Format::Text | Format::Pretty => text::item(item, style),
    };
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// Writes an error (to stderr).
///
/// # Errors
///
/// An I/O error from `out`.
pub fn write_error(out: &mut dyn Write, err: &CommandError, style: &Style) -> io::Result<()> {
    let text = match style.format {
        Format::Json => line(&err.to_envelope())?,
        Format::Text | Format::Pretty => text::error(err, style),
    };
    out.write_all(text.as_bytes())?;
    out.flush()
}

fn line<T: serde::Serialize + ?Sized>(value: &T) -> io::Result<String> {
    let mut text = json::to_line(value).map_err(io::Error::other)?;
    text.push('\n');
    Ok(text)
}

/// An [`ItemSink`] that prints each item as it arrives. A failed write (the
/// reader went away) closes the stream so the handler stops. In text and
/// pretty the first item that is a record is preceded by the header row
/// ([`text::item_header`]), unless `--no-header`.
pub struct PrintItems<'a> {
    out: &'a mut (dyn Write + Send),
    style: &'a Style,
    started: bool,
    json_only: bool,
}

impl<'a> PrintItems<'a> {
    /// Prints to `out` in `style`, skipping non-JSON items if `json_only`.
    pub fn new(out: &'a mut (dyn Write + Send), style: &'a Style, json_only: bool) -> Self {
        Self {
            out,
            style,
            started: false,
            json_only,
        }
    }
}

impl ItemSink for PrintItems<'_> {
    fn send(&mut self, item: Value) -> Result<(), StreamClosed> {
        // bn-2nmj: a `lead` item of `flows tail` is a view hint (a row's
        // mark changed): in text it prints nothing, and it is no first item
        // for the header. `--json` prints it like any other.
        if self.style.format != Format::Json
            && (self.json_only || item.get("item").and_then(Value::as_str) == Some("lead"))
        {
            return Ok(());
        }
        // bn-oy72: an `advice` item (a session offer) prints as an advice
        // line, and is no first record for the header.
        if self.style.format != Format::Json
            && let Some(line) = text::advice_item(&item, self.style)
        {
            return self
                .out
                .write_all(line.as_bytes())
                .map_err(|_| StreamClosed);
        }
        if !self.started {
            self.started = true;
            if self.style.format != Format::Json
                && let Some(header) = text::item_header(&item, self.style)
            {
                self.out
                    .write_all(header.as_bytes())
                    .map_err(|_| StreamClosed)?;
            }
        }
        write_item(self.out, &item, self.style).map_err(|_| StreamClosed)
    }
}

#[cfg(test)]
pub mod width_tests;

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use serde_json::json;
    use teapot_api::registry::{Advice, Exit};

    use super::*;

    fn style(format: Format) -> Style {
        Style {
            format,
            color: false,
            quiet: false,
            raw: false,
            fields: vec!["id".into()],
            blocks: false,
            ascii: false,
            header: true,
            bool_words: &[],
            null_words: &[],
            rows_field: None,
            omit_empty: false,
            fields_given: false,
            fold_long: false,
            facts: false,
        }
    }

    #[test]
    fn status_summary_explains_the_difference_between_live_and_recorded_counts() {
        let env = Envelope {
            key: Cow::Borrowed("scan"),
            value: json!({
                "job": 4, "state": "running", "sent": 42, "plan": {"endpoints": 2},
                "progress": {"endpoints_done": 0, "work_ran": 0}, "probe": {"requests": 0},
            }),
            advice: Vec::new(),
            exit: Exit::Success,
        };
        let summary = status_summary("scan.status", &env).expect("summary");
        assert_eq!(summary.value["sent"], 42);
        assert_eq!(summary.value["progress.work_ran"], 0);
        assert!(summary.value.get("plan").is_none());
        assert!(summary.advice[0].message.contains("as endpoints finish"));
        assert!(env.value["plan"].is_object());
    }

    /// bn-2dm1e: the text summary says what the backend kept from the scan, a
    /// line for each reason.
    #[test]
    fn status_summary_says_what_was_not_tested_and_why() {
        let env = Envelope {
            key: Cow::Borrowed("scan"),
            value: json!({
                "job": 4, "state": "completed", "incomplete": "backend-refused",
                "progress": {"endpoints_refused": 1, "endpoints_partly_refused": 2},
                "plan": {"work": 241},
                "not_tested": [
                    {"reason": "the lab backend cannot send `<` in a URL",
                     "endpoints": 2, "points": 3, "runs": 4, "checks": ["xss.reflected"]},
                    {"reason": "the lab backend refused requests (no name)",
                     "endpoints_untested": 1},
                ],
            }),
            advice: Vec::new(),
            exit: Exit::Success,
        };
        let summary = status_summary("scan.status", &env).expect("summary");
        assert_eq!(summary.value["progress.endpoints_partly_refused"], 2);
        assert_eq!(
            summary.value["not_tested"],
            "the lab backend cannot send `<` in a URL, so 3 point(s) of 2 endpoint(s) were not fully tested (4 of 241 check runs lost or cut short: xss.reflected)\n\
             the lab backend refused requests (no name), so 1 endpoint(s) were not tested"
        );
    }

    /// bn-dmw5: the text summary says which hosts challenged the scan and
    /// were not cleared, and why.
    #[test]
    fn status_summary_names_each_challenged_host_not_cleared_and_why() {
        let env = Envelope {
            key: Cow::Borrowed("scan"),
            value: json!({
                "job": 4, "state": "completed", "sent": 4,
                "challenged_not_cleared": [
                    {"host": "app.example.test", "reason": "the solve timed out"},
                ],
                "challenged_not_cleared_omitted": 2,
            }),
            advice: Vec::new(),
            exit: Exit::Success,
        };
        let summary = status_summary("scan.start", &env).expect("summary");
        assert_eq!(
            summary.value["challenged_not_cleared"],
            "app.example.test: challenged, not cleared: the solve timed out\n\
             2 more host(s) not listed"
        );
    }

    /// bn-3cav: a summary's keys are the dotted `snake_case` JSON paths of
    /// the record, never words with spaces.
    #[test]
    fn summary_keys_are_json_paths() {
        for command in ["proxy.status", "scan.start", "scan.status"] {
            for key in summary_fields(command).expect("a summary") {
                assert!(
                    key.bytes().all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b == b'_'
                        || b == b'.'),
                    "{command}: {key}"
                );
            }
        }
    }

    #[test]
    fn json_is_the_envelope_exactly() {
        let env = Envelope {
            key: Cow::Borrowed("flow"),
            value: json!({"id": 431, "status": 500}),
            advice: vec![Advice::next("teapot flows diff 412 431")],
            exit: Exit::Success,
        };
        let mut out = Vec::new();
        write_envelope(&mut out, &env, &style(Format::Json)).expect("writes");
        let printed: Value = serde_json::from_slice(&out).expect("one JSON value");
        assert_eq!(printed, env.to_value());
        assert_eq!(out.last(), Some(&b'\n'));
        assert!(!out[..out.len() - 1].contains(&b'\n'));
    }

    #[test]
    fn json_error_is_the_error_envelope() {
        let err = CommandError::usage("bad", "no").with_fix("teapot x");
        let mut out = Vec::new();
        write_error(&mut out, &err, &style(Format::Json)).expect("writes");
        let printed: Value = serde_json::from_slice(&out).expect("JSON");
        assert_eq!(printed, err.to_envelope().to_value());
    }

    /// bn-2nv: a document that holds captured bytes (`flows export`) is
    /// written as a file would hold it to a pipe, and escaped at a terminal
    /// unless `--raw` asks otherwise.
    #[test]
    fn a_document_is_escaped_at_a_terminal_by_default() {
        let hostile = "ok\u{1b}]0;pwned\u{7}\u{1b}[2J\r\u{0}\n";
        let env = Envelope {
            key: Cow::Borrowed("export"),
            value: json!({"content": hostile, "bytes": 9}),
            advice: Vec::new(),
            exit: Exit::Success,
        };
        let write = |style: &Style, terminal: bool| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            write_document(&mut out, &mut err, &env, "content", style, terminal).expect("writes");
            String::from_utf8(out).expect("utf-8")
        };
        let terminal = write(&style(Format::Text), true);
        assert!(
            terminal.chars().all(|c| !c.is_control() || c == '\n'),
            "{terminal:?}"
        );
        assert!(terminal.contains("ok"));
        assert_eq!(
            write(&style(Format::Text), false),
            hostile,
            "a pipe gets the file"
        );
        let raw = Style {
            raw: true,
            ..style(Format::Text)
        };
        assert_eq!(write(&raw, true), hostile, "--raw is the explicit opt-out");
    }

    /// bn-313yr: a value of one line (`token edit`, `encode`) leaves the cursor of a
    /// terminal on a new line, with `--raw` too. A pipe or file gets the value alone.
    #[test]
    fn a_document_ends_its_line_at_a_terminal_only() {
        let env = Envelope {
            key: Cow::Borrowed("token"),
            value: json!({"token": "aaa.bbb.ccc"}),
            advice: vec![Advice::new(
                teapot_api::registry::AdviceLevel::Warn,
                "unsigned",
                "not signed",
            )],
            exit: Exit::Success,
        };
        for raw in [false, true] {
            let style = Style {
                raw,
                ..style(Format::Text)
            };
            for (terminal, printed) in [(true, "aaa.bbb.ccc\n"), (false, "aaa.bbb.ccc")] {
                let (mut out, mut err) = (Vec::new(), Vec::new());
                write_document(&mut out, &mut err, &env, "token", &style, terminal)
                    .expect("writes");
                assert_eq!(out, printed.as_bytes(), "raw {raw}, terminal {terminal}");
                assert_eq!(err, b"Warn: not signed\n");
            }
        }
    }

    /// bn-2nmj: a `lead` item of `flows tail` prints nothing in text (and is
    /// no first item for the header), and is one JSON line with `--json`.
    #[test]
    fn a_lead_item_prints_nothing_in_text_and_one_line_in_json() {
        let lead = json!({"item": "lead", "flow": 7, "has_lead": true});
        let row = json!({"item": "flow", "id": 7});
        for format in [Format::Text, Format::Pretty] {
            let st = style(format);
            let mut out: Vec<u8> = Vec::new();
            PrintItems::new(&mut out, &st, false)
                .send(lead.clone())
                .expect("ok");
            assert!(out.is_empty(), "{format:?}: {out:?}");
        }
        let st = style(Format::Text);
        let mut out: Vec<u8> = Vec::new();
        {
            let mut sink = PrintItems::new(&mut out, &st, false);
            sink.send(lead.clone()).expect("ok");
            sink.send(row).expect("ok");
            sink.send(lead.clone()).expect("ok");
        }
        let text = String::from_utf8(out).expect("utf8");
        assert!(!text.contains("lead"), "{text}");
        assert!(text.contains('7'), "the row prints: {text}");
        let st = style(Format::Json);
        let mut out: Vec<u8> = Vec::new();
        PrintItems::new(&mut out, &st, false)
            .send(lead.clone())
            .expect("ok");
        let printed: Value = serde_json::from_slice(&out).expect("one JSON line");
        assert_eq!(printed, lead);
    }
}
