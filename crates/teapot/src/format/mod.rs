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
    /// The result field that holds a table's rows inside a record
    /// (`CommandSpec::rows_field`).
    pub rows_field: Option<String>,
    /// bn-32pm: nested objects one fact per line
    /// (`CommandSpec::facts_as_lines`).
    pub facts: bool,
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

/// A concise terminal view of status. The ordinary text and JSON renderings
/// remain available for the full record.
#[must_use]
pub fn status_summary(command: &str, env: &Envelope) -> Option<Envelope> {
    let fields: &[(&str, &str)] = match command {
        "proxy.status" => &[
            ("running", "/running"),
            ("project", "/project"),
            ("listener", "/engine/listener"),
            ("pid", "/engine/pid"),
            ("mode", "/engine/mode"),
            ("enforced", "/engine/enforced"),
            ("policy locked", "/engine/policy_locked"),
            ("capture", "/health/capture/state"),
            ("pass", "/health/gate/state"),
            ("flows completed", "/health/counters/flows/completed"),
            ("paused messages", "/health/paused_ws_messages"),
            ("active jobs", "/health/pending/active_jobs"),
            ("capture warning", "/health/capture/warning"),
            ("health unavailable", "/health/unavailable"),
        ],
        "scan.start" | "scan.status" => &[
            ("job", "/job"),
            ("state", "/state"),
            ("stage", "/stage"),
            ("reason", "/reason"),
            ("requests sent", "/sent"),
            ("requests refused", "/refused_total"),
            ("request errors", "/errors"),
            ("endpoints finished", "/progress/endpoints_done"),
            ("endpoints planned", "/plan/endpoints"),
            ("estimated requests", "/plan/requests/at_most"),
            ("maximum units", "/plan/units"),
            ("units left", "/plan/units_left"),
            ("work recorded", "/progress/work_ran"),
            ("probe requests recorded", "/probe/requests"),
            ("findings recorded", "/findings/reported"),
        ],
        _ => return None,
    };
    let mut value: serde_json::Map<String, Value> = fields
        .iter()
        .filter_map(|(label, path)| {
            env.value
                .pointer(path)
                .filter(|value| !value.is_null() && !value.is_array() && !value.is_object())
                .map(|value| ((*label).to_owned(), value.clone()))
        })
        .collect();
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
        value.insert("check errors".to_owned(), Value::String(details));
    }
    if value.is_empty() {
        return None;
    }
    let mut summary = Envelope {
        key: env.key.clone(),
        value: Value::Object(value),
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
    Some(summary)
}

/// Writes the result of a command that makes a document (`flows export`'s
/// `content`, bn-30v): the document alone on `out`, as a file would hold
/// it, and the advice on `err`, so `> file` keeps only the document. To a
/// terminal the document is escaped in block mode unless `--raw`; to a pipe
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
        if !doc.ends_with('\n') {
            out.write_all(b"\n")?;
        }
    } else {
        out.write_all(doc.as_bytes())?;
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
            rows_field: None,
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
        assert_eq!(summary.value["requests sent"], 42);
        assert_eq!(summary.value["work recorded"], 0);
        assert!(summary.value.get("plan").is_none());
        assert!(summary.advice[0].message.contains("as endpoints finish"));
        assert!(env.value["plan"].is_object());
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
