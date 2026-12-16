//! Text: ID first, two-space columns, a `Next:` line.
//!
//! Owner: bn-1qi.
//!
//! The renderer knows nothing about any command: it lays out whatever value is
//! under the envelope's collection key.
//!
//! - A list of objects is a table, one record per line: the `id` column first,
//!   then the other keys in name order (or the `--fields` columns in the order
//!   given), columns separated by at least two spaces and padded to line up.
//!   bn-20av: the first line is a header row of the column names, as the
//!   JSON keys and `--fields` spell them, lined up like the rows; `--no-header`
//!   leaves it out, and an empty table has none. A streamed table's header
//!   comes before its first record.
//! - One object is one `key  value` line per field, `id` first. A command
//!   that opts in (`CommandSpec::omit_empty`) leaves out the fields that hold
//!   nothing (null, empty) unless `--fields` names them; a nested fact
//!   (`health.gate.pass`) is left out under `--fields health`.
//! - A scalar is printed alone; `null` and missing cells are `-`.
//! - A cell that is a list or an object is plain text, never JSON: list items
//!   joined by `; `, object fields as `key=value` joined by `, `, a list or
//!   object inside one in parentheses, an empty one as `-`. A boolean column
//!   the command gives words for (`CommandSpec::bool_words`) shows the word.
//! - Advice follows: `Next: <command>` for `next`, `Warn: <message>` and the
//!   like for the rest. `--quiet` drops the info-level lines.
//!
//! - A command that opts in (`CommandSpec::wide_as_blocks`) gets, for a table
//!   whose lines would pass [`WIDTH`] columns, one block per
//!   record instead: the first two columns on a line, then each further
//!   column as an indented `name  value` line, wrapped to [`WIDTH`]. Empty
//!   cells are left out.
//!
//! - Every width here is in display columns ([`display_cols`]), never
//!   characters: a wide character counts two, a combining mark none, a tab
//!   eight (the most a tab stop advances; a cell escapes its tabs, a block
//!   keeps them). Padding, the [`WIDTH`] test, blocks and folding all use it.
//!
//! `pretty` is the same layout, with colour when colour is on (the header row
//! bold).
//! Every data string is escaped ([`super::escape`], line mode) unless `--raw`:
//! cells, and object keys, column names, block labels and headers too. The
//! escape comes before a width is measured and before a line is cut.

use std::borrow::Cow;
use std::fmt::Write as _;

use serde_json::{Map, Value};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Envelope};
use teapot_tui::render_backend::{Span, text_area::graphemes};

use super::escape::{Mode, escape_str};
use super::{Format, Style};

/// The widest line a table may have before it is laid out as blocks.
pub const WIDTH: usize = 100;

const BOLD: &str = "\u{1b}[1m";
const DIM: &str = "\u{1b}[2m";
const RED: &str = "\u{1b}[31m";
const YELLOW: &str = "\u{1b}[33m";
const RESET: &str = "\u{1b}[0m";

/// bn-gg3q: `value` with each null field named in `words` replaced by its
/// word, at any depth.
fn null_words(value: &mut Value, words: &[(&str, &str)]) {
    match value {
        Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                if v.is_null()
                    && let Some((_, word)) = words.iter().find(|(k, _)| k == key)
                {
                    *v = Value::String((*word).to_owned());
                } else {
                    null_words(v, words);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| null_words(v, words)),
        _ => {}
    }
}

/// Renders a finished envelope; every line ends with a newline.
#[must_use]
pub fn envelope(env: &Envelope, style: &Style) -> String {
    let worded;
    let env = if style.null_words.is_empty() {
        env
    } else {
        let mut copy = env.clone();
        null_words(&mut copy.value, style.null_words);
        worded = copy;
        &worded
    };
    let mut out = String::new();
    match &env.value {
        Value::Array(items) => table(&mut out, items, style),
        Value::Object(map) => {
            let rows = style
                .rows_field
                .as_deref()
                .and_then(|field| map.get(field).map(|rows| (field, rows)));
            if let Some((field, Value::Array(items))) = rows {
                // A record whose rows are a table: the totals as lines, then
                // the rows with the command's columns, as the list prints them.
                let mut rest = map.clone();
                rest.remove(field);
                let plain = Style {
                    fields: Vec::new(),
                    ..style.clone()
                };
                record(&mut out, &rest, &plain);
                table(&mut out, items, style);
            } else {
                record(&mut out, map, style);
            }
        }
        Value::Null => {}
        scalar => {
            out.push_str(&cell(scalar, style));
            out.push('\n');
        }
    }
    for advice in &env.advice {
        advice_line(&mut out, advice, style);
    }
    out
}

/// bn-6keo: renders a script command's result, whose shape no declaration
/// gives: a list of scalars one per line, a list of flat objects as a table,
/// a flat object as key/value lines, a scalar alone, anything else as indented JSON (escaped as a block, so
/// newlines stay and control bytes do not). Then the advice.
#[must_use]
pub fn script_result(env: &Envelope, style: &Style) -> String {
    let scalar = |v: &Value| !v.is_array() && !v.is_object();
    let flat = |v: &Value| v.as_object().is_some_and(|m| m.values().all(scalar));
    let mut out = String::new();
    match &env.value {
        Value::Array(items) if items.iter().all(scalar) => table(&mut out, items, style),
        Value::Array(items) if items.iter().all(flat) => table(&mut out, items, style),
        Value::Object(map) if map.values().all(scalar) => record(&mut out, map, style),
        Value::Null => {}
        value if scalar(value) => {
            out.push_str(&cell(value, style));
            out.push('\n');
        }
        value => {
            let json = serde_json::to_string_pretty(value).unwrap_or_default();
            if style.raw {
                out.push_str(&json);
            } else {
                out.push_str(&escape_str(&json, Mode::Block));
            }
            out.push('\n');
        }
    }
    for advice in &env.advice {
        advice_line(&mut out, advice, style);
    }
    out
}

/// Renders one streamed item as one line (no padding: later widths are not
/// known yet).
#[must_use]
pub fn item(value: &Value, style: &Style) -> String {
    let mut line = match value {
        Value::Object(map) => {
            let columns = columns(std::slice::from_ref(value), style, false);
            columns
                .iter()
                .map(|c| cell(map.get(c.as_str()).unwrap_or(&Value::Null), style))
                .collect::<Vec<_>>()
                .join("  ")
        }
        other => cell(other, style).into_owned(),
    };
    line.push('\n');
    line
}

/// bn-oy72: an `advice` item of a stream (`flows tail`) as the advice line
/// a command's result ends with; `None` for any other item.
#[must_use]
pub fn advice_item(value: &Value, style: &Style) -> Option<String> {
    if value.get("item").and_then(Value::as_str) != Some("advice") {
        return None;
    }
    let advice: Advice = teapot_api::registry::from_wire(value.clone()).ok()?;
    let mut out = String::new();
    advice_line(&mut out, &advice, style);
    Some(out)
}

/// bn-20av: the header row a stream of records starts with: the columns of
/// its first record, unpadded as [`item`] prints the records. `None` for an
/// item that is not a record, or with `--no-header`.
#[must_use]
pub fn item_header(value: &Value, style: &Style) -> Option<String> {
    if !style.header || !value.is_object() {
        return None;
    }
    let names: Vec<String> = columns(std::slice::from_ref(value), style, false)
        .iter()
        .map(|c| text(c, style).into_owned())
        .collect();
    let (on, off) = paint(style, BOLD);
    Some(format!("{on}{}{off}\n", names.join("  ")))
}

/// Renders an error for stderr: the message, then the fixing command.
#[must_use]
pub fn error(err: &CommandError, style: &Style) -> String {
    let (on, off) = paint(style, RED);
    let mut out = format!(
        "{on}Error:{off} {} ({})\n",
        text(err.message(), style),
        text(err.reason(), style)
    );
    if let Some(fix) = err.fix() {
        let _ = writeln!(out, "Fix: {}", text(fix, style));
    }
    out
}

fn paint(style: &Style, color: &'static str) -> (&'static str, &'static str) {
    if style.format == Format::Pretty && style.color {
        (color, RESET)
    } else {
        ("", "")
    }
}

fn text<'a>(s: &'a str, style: &Style) -> Cow<'a, str> {
    if style.raw {
        Cow::Borrowed(s)
    } else if style.ascii {
        escape_str(s, Mode::Ascii)
    } else {
        escape_str(s, Mode::Line)
    }
}

fn cell<'a>(value: &'a Value, style: &Style) -> Cow<'a, str> {
    match value {
        Value::Null => Cow::Borrowed("-"),
        Value::String(s) if s.is_empty() => Cow::Borrowed("\"\""),
        Value::String(s) => text(s, style),
        Value::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
        Value::Number(n) => Cow::Owned(n.to_string()),
        Value::Array(items) if items.is_empty() => Cow::Borrowed("-"),
        Value::Object(map) if map.is_empty() => Cow::Borrowed("-"),
        Value::Array(items) => Cow::Owned(
            items
                .iter()
                .map(|v| nested(v, style))
                .collect::<Vec<_>>()
                .join("; "),
        ),
        Value::Object(map) => Cow::Owned(
            map.iter()
                .map(|(k, v)| format!("{}={}", text(k, style), nested(v, style)))
                .collect::<Vec<_>>()
                .join(", "),
        ),
    }
}

/// bn-20av: a value inside a list or object cell: as a cell, with a
/// non-empty list or object in parentheses so its parts stay together.
fn nested(value: &Value, style: &Style) -> String {
    // bn-2kig: a structured item that carries its display string as `text`
    // (a hook of `scripts list`) shows that string, as it did before the
    // item was structured.
    if let Value::Object(map) = value
        && let Some(text @ Value::String(_)) = map.get("text")
    {
        return cell(text, style).into_owned();
    }
    let plain = cell(value, style);
    match value {
        Value::Array(items) if !items.is_empty() => format!("({plain})"),
        Value::Object(map) if !map.is_empty() => format!("({plain})"),
        _ => plain.into_owned(),
    }
}

/// The columns of a table: `--fields` (or the command's default columns) if
/// any row has one of them, otherwise `id` and then every other key in name
/// order.
///
/// A default column spelled with a trailing `?` (`graphql?`) is shown only in
/// a table (`optional`), and only when some row has a value for it, so a page
/// with none keeps its columns. A stream of rows, which cannot know what later
/// rows hold, leaves it out; `--fields` names it plainly.
fn columns(rows: &[Value], style: &Style, optional: bool) -> Vec<String> {
    let has = |key: &String| {
        rows.iter()
            .any(|r| r.as_object().is_some_and(|m| m.contains_key(key)))
    };
    let has_value = |key: &str| {
        rows.iter().any(|r| {
            r.as_object()
                .and_then(|m| m.get(key))
                .is_some_and(|v| !v.is_null())
        })
    };
    if !style.fields.is_empty() {
        let fields: Vec<String> = style
            .fields
            .iter()
            .filter_map(|f| {
                f.strip_suffix('?').map_or_else(
                    || Some(f.clone()),
                    |name| (optional && has_value(name)).then(|| name.to_owned()),
                )
            })
            .collect();
        if fields.iter().any(has) {
            return fields;
        }
    }
    let mut keys: Vec<String> = Vec::new();
    for row in rows {
        if let Value::Object(map) = row {
            for key in map.keys() {
                if !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        }
    }
    keys.sort_unstable();
    if let Some(pos) = keys.iter().position(|k| k == "id") {
        let id = keys.remove(pos);
        keys.insert(0, id);
    }
    keys
}

fn table(out: &mut String, items: &[Value], style: &Style) {
    if !items.iter().all(Value::is_object) {
        for value in items {
            out.push_str(&cell(value, style));
            out.push('\n');
        }
        return;
    }
    // An empty table prints nothing, not even its header.
    if items.is_empty() {
        return;
    }
    let columns = columns(items, style, true);
    let mut rows: Vec<Vec<Cow<'_, str>>> = Vec::with_capacity(items.len() + 1);
    // bn-20av: the header row, the column names as `--fields` takes them.
    let header = style.header && !columns.is_empty();
    if header {
        rows.push(columns.iter().map(|c| text(c, style)).collect());
    }
    for value in items {
        if let Value::Object(map) = value {
            rows.push(
                columns
                    .iter()
                    .map(|c| {
                        let value = map.get(c.as_str()).unwrap_or(&Value::Null);
                        match (value, style.bool_words.iter().find(|w| w.0 == c)) {
                            (Value::Bool(b), Some(w)) => Cow::Borrowed(if *b { w.1 } else { w.2 }),
                            _ => cell(value, style),
                        }
                    })
                    .collect(),
            );
        }
    }
    let widths: Vec<usize> = (0..columns.len())
        .map(|i| rows.iter().map(|r| display_cols(&r[i])).max().unwrap_or(0))
        .collect();
    let total = widths.iter().sum::<usize>() + 2 * widths.len().saturating_sub(1);
    // A multi-line string (a filter error with its caret line) only reads
    // as lines, so a command that opted in to blocks gets blocks for it.
    let multi_line = style.blocks
        && items.iter().any(|v| {
            v.as_object().is_some_and(|m| {
                m.values()
                    .any(|c| c.as_str().is_some_and(|s| s.contains('\n')))
            })
        });
    if style.blocks && (total > WIDTH || multi_line) {
        // The header names the two columns each block starts with; the
        // others are named on their own lines.
        let head = &widths[..widths.len().min(2)];
        if header {
            let (on, off) = paint(style, BOLD);
            out.push_str(on);
            push_row(out, &rows[0][..head.len()], head);
            out.push_str(off);
            out.push('\n');
        }
        blocks(
            out,
            &columns,
            &rows[usize::from(header)..],
            head,
            items,
            style,
        );
        return;
    }
    for (n, row) in rows.iter().enumerate() {
        let (on, off) = if header && n == 0 {
            paint(style, BOLD)
        } else {
            ("", "")
        };
        out.push_str(on);
        push_row(out, row, &widths);
        out.push_str(off);
        out.push('\n');
    }
}

/// Lays rows out as blocks that fit [`WIDTH`]: see the module notes.
fn blocks(
    out: &mut String,
    columns: &[String],
    rows: &[Vec<Cow<'_, str>>],
    head: &[usize],
    items: &[Value],
    style: &Style,
) {
    // A column name is data (an object key): it is escaped, as a cell is,
    // before it is measured and before it is printed (bn-3sxnn, th-1fc17n).
    // The raw name only looks the value up.
    let shown: Vec<Cow<'_, str>> = columns.iter().map(|c| text(c, style)).collect();
    let label = shown
        .iter()
        .skip(2)
        .map(|c| display_cols(c))
        .max()
        .unwrap_or(0);
    let indent = 2 + label + 2;
    for (n, row) in rows.iter().enumerate() {
        if n > 0 {
            out.push('\n');
        }
        // The first two columns, lined up under the header's.
        push_row(out, &row[..head.len()], head);
        out.push('\n');
        for ((name, shown), value) in columns.iter().zip(&shown).zip(row).skip(2) {
            if value == "-" {
                continue;
            }
            let gap = " ".repeat(label - display_cols(shown) + 2);
            // A multi-line string keeps its lines (and the columns of a caret
            // under them): the first beside the name, the rest indented,
            // each escaped in block mode so data cannot start a line.
            if let Some(Value::String(raw)) = items
                .iter()
                .filter(|v| v.is_object())
                .nth(n)
                .and_then(|v| v.get(name.as_str()))
                && raw.contains('\n')
            {
                let body = if style.raw {
                    Cow::Borrowed(raw.as_str())
                } else {
                    escape_str(raw, Mode::Block)
                };
                let mut lines = body.trim_end_matches('\n').split('\n');
                let _ = writeln!(out, "  {shown}{gap}{}", lines.next().unwrap_or_default());
                for line in lines {
                    let _ = writeln!(out, "{}{line}", " ".repeat(indent));
                }
                continue;
            }
            let mut lines = wrap(value, WIDTH.saturating_sub(indent).max(20)).into_iter();
            let _ = writeln!(out, "  {shown}{gap}{}", lines.next().unwrap_or_default());
            for line in lines {
                let _ = writeln!(out, "{}{line}", " ".repeat(indent));
            }
        }
    }
}

/// The columns a tab counts: the most a tab stop can advance a line, so a
/// line measured with it never passes its width on a terminal whatever column
/// the tab starts at (bn-3sxnn). A block keeps its tabs (data, as printed), so
/// the measure must say something about them; a cell escapes its tabs first.
const TAB_COLS: usize = 8;

/// The columns one grapheme cluster takes: [`TAB_COLS`] for a tab, else what
/// the TUI draws it with.
fn cluster_cols(g: &str) -> usize {
    if g == "\t" {
        TAB_COLS
    } else {
        Span::raw(g).width()
    }
}

/// The columns `s` takes on a terminal (a wide character counts two, a
/// combining mark none, a tab [`TAB_COLS`]): the sum of its clusters, each
/// the width the TUI draws with, so a line the CLI folds to 80 columns is 80
/// columns in the TUI too (bn-2c6hk). The one measure of every column in this
/// file: tables, blocks, facts, wraps.
#[must_use]
pub fn display_cols(s: &str) -> usize {
    graphemes(s).map(cluster_cols).sum()
}

/// The byte length of the longest prefix of `word` that takes at most `width`
/// columns, cut between grapheme clusters, and the columns it takes; one
/// cluster at least, so a caller that cuts always moves on. It reads no
/// further than the cut, so cutting a long word piece by piece is linear
/// (bn-3sxnn).
fn fit(word: &str, width: usize) -> (usize, usize) {
    let (mut end, mut cols) = (0, 0);
    for g in graphemes(word) {
        let next = cols + cluster_cols(g);
        if end > 0 && next > width {
            break;
        }
        end += g.len();
        cols = next;
    }
    (end, cols)
}

/// Breaks `text` at spaces into lines of at most `width` columns
/// ([`display_cols`]); a word wider than that is cut between grapheme
/// clusters, never inside one. Every space but the one a break consumes is
/// kept: a run of spaces stays a run, a leading one stays (bn-3sxnn).
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    // Whether `line` holds a word yet (an empty one, between two spaces, too).
    let mut started = false;
    let mut used = 0;
    for mut word in text.split(' ') {
        loop {
            let (end, cols) = fit(word, width);
            let whole = end == word.len() && cols <= width;
            if whole && !started {
                line.push_str(word);
                used = cols;
                started = true;
                break;
            }
            if whole && used + 1 + cols <= width {
                line.push(' ');
                line.push_str(word);
                used += 1 + cols;
                break;
            }
            if started {
                lines.push(std::mem::take(&mut line));
                started = false;
                used = 0;
                continue;
            }
            lines.push(word[..end].to_owned());
            word = &word[end..];
            if word.is_empty() {
                break;
            }
        }
    }
    lines.push(line);
    lines
}

/// One line of a block as lines of at most `width` columns: a line that fits
/// is kept as it is, a longer one breaks at spaces (or between grapheme
/// clusters) and repeats its own leading spaces (as many as fit half the
/// width) before every piece. The leading spaces are all kept: those past the
/// half stay on the first piece (bn-3sxnn).
fn fold_line(line: &str, width: usize) -> Vec<String> {
    if display_cols(line) <= width {
        return vec![line.to_owned()];
    }
    let lead = line.len() - line.trim_start_matches(' ').len();
    let indent = lead.min(width / 2);
    let pad = " ".repeat(indent);
    wrap(&line[indent..], width - indent)
        .into_iter()
        .map(|piece| format!("{pad}{piece}"))
        .collect()
}

fn push_row(out: &mut String, row: &[Cow<'_, str>], widths: &[usize]) {
    let last = row.len().saturating_sub(1);
    for (i, value) in row.iter().enumerate() {
        out.push_str(value);
        if i < last {
            let pad = widths[i].saturating_sub(display_cols(value)) + 2;
            out.extend(std::iter::repeat_n(' ', pad));
        }
    }
}

/// How deep [`flatten`] goes before a nested object is one cell again.
const FACT_DEPTH: usize = 6;

/// bn-32pm: `value` under `key` as facts: a non-empty object becomes its
/// members under `key.member`, to `depth` levels; anything else is one fact.
fn flatten<'a>(
    out: &mut Vec<(String, &'a Value)>,
    key: String,
    value: &'a Value,
    style: &Style,
    depth: usize,
) {
    match value {
        Value::Object(members) if !members.is_empty() && depth > 0 => {
            for (k, v) in members {
                flatten(
                    out,
                    format!("{key}.{}", text(k, style)),
                    v,
                    style,
                    depth - 1,
                );
            }
        }
        _ => out.push((key, value)),
    }
}

/// A string with line breaks as a block: the key on its own line, then each
/// line of the value indented by two spaces and escaped in block mode. A
/// summary (`fold_long`) keeps to the line: a long block line folds under the
/// key like a long value (bn-2c6hk).
fn block(out: &mut String, key: &str, s: &str, style: &Style) {
    let _ = writeln!(out, "{key}");
    let body = if style.raw {
        Cow::Borrowed(s)
    } else if key == "request_head" || key == "response_head" {
        Cow::Owned(escape_str(&s.replace("\r\n", "\n"), Mode::Block).into_owned())
    } else {
        escape_str(s, Mode::Block)
    };
    for line in body.split('\n') {
        if style.fold_long {
            for piece in fold_line(line, LINE_WIDTH - 2) {
                let _ = writeln!(out, "  {piece}");
            }
        } else {
            let _ = writeln!(out, "  {line}");
        }
    }
}

/// One object: `key  value` lines. With `--fields` (or default columns) the
/// keys the object has, in that order. A string with line breaks (a body, a
/// head) is a block: the key on its own line, then each line of the value
/// indented by two spaces, escaped in block mode, so data cannot start a
/// line of its own.
fn record(out: &mut String, map: &Map<String, Value>, style: &Style) {
    let keys: Vec<String> = columns(&[Value::Object(map.clone())], style, false)
        .into_iter()
        .filter(|k| map.contains_key(k))
        .collect();
    // A record that shows one multi-line string (a command whose only column
    // is its text, such as `flows diff`) prints that text alone, escaped in
    // block mode, with no key line and no indent.
    if let [only] = keys.as_slice()
        && let Some(Value::String(s)) = map.get(only.as_str())
        && s.contains('\n')
    {
        let body = if style.raw {
            Cow::Borrowed(s.as_str())
        } else {
            escape_str(s, Mode::Block)
        };
        if style.fold_long {
            // The text as `out.push_str` below prints it: one final line
            // break is the end of the last line, any other is a blank line.
            let body = body.strip_suffix('\n').unwrap_or(&body);
            for line in body.split('\n') {
                for piece in fold_line(line, LINE_WIDTH) {
                    let _ = writeln!(out, "{piece}");
                }
            }
            return;
        }
        out.push_str(&body);
        if !body.ends_with('\n') {
            out.push('\n');
        }
        return;
    }
    // bn-32pm: a command that opts in shows its nested objects one fact per
    // line, under dotted keys (`health.flows.total`).
    let mut facts: Vec<(String, &Value)> = Vec::new();
    // A key is data: escaped here, once, before it is measured or printed
    // (bn-3sxnn, th-1fc17n); the raw key only looks the value up.
    for key in &keys {
        let raw = map.get(key.as_str()).unwrap_or(&Value::Null);
        let shown = text(key, style).into_owned();
        if style.facts {
            flatten(&mut facts, shown, raw, style, FACT_DEPTH);
        } else {
            facts.push((shown, raw));
        }
    }
    if style.omit_empty {
        facts.retain(|(key, value)| {
            !holds_nothing(value)
                || (style.fields_given && style.fields.iter().any(|f| text(f, style) == *key))
        });
    }
    let width = facts
        .iter()
        .map(|(k, _)| display_cols(k))
        .max()
        .unwrap_or(0);
    for (key, raw) in facts {
        if let Value::String(s) = raw
            && s.contains('\n')
        {
            block(out, &key, s, style);
            continue;
        }
        let pad = width - display_cols(&key) + 2;
        // bn-jq0v: a list that would run past the line is one item a line,
        // under the first, each wrapped to the line.
        if let Value::Array(items) = raw
            && items.len() > 1
            && width + 2 + display_cols(&cell(raw, style)) > LINE_WIDTH
        {
            let indent = width + 2;
            let room = LINE_WIDTH.saturating_sub(indent).max(20);
            for (n, item) in items.iter().enumerate() {
                let item = nested(item, style);
                for (m, piece) in wrap(&item, room).iter().enumerate() {
                    let lead = match (n, m) {
                        (0, 0) => format!("{key}{}", " ".repeat(pad)),
                        (_, 0) => " ".repeat(indent),
                        _ => " ".repeat(indent + 2),
                    };
                    let _ = writeln!(out, "{lead}{piece}");
                }
            }
            continue;
        }
        let value = cell(raw, style);
        // A summary's fact that would run past the line: the key alone, then
        // the value on indented lines (a path has no space to break at, so it
        // stays whole on its own line when it fits).
        if style.fold_long
            && matches!(raw, Value::String(_))
            && width + 2 + display_cols(&value) > LINE_WIDTH
        {
            let _ = writeln!(out, "{key}");
            for line in wrap(&value, LINE_WIDTH - 2) {
                let _ = writeln!(out, "  {line}");
            }
            continue;
        }
        let _ = writeln!(out, "{key}{}{value}", " ".repeat(pad));
    }
}

/// The column a record's long lists wrap to.
const LINE_WIDTH: usize = 80;

/// A value a record with `omit_empty` leaves out: null, or an empty string,
/// list or object.
fn holds_nothing(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(members) => members.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

fn advice_line(out: &mut String, advice: &Advice, style: &Style) {
    let (label, color) = match (advice.kind.as_ref(), advice.level) {
        ("next", _) => ("Next", DIM),
        (_, AdviceLevel::Info) => ("Note", DIM),
        (_, AdviceLevel::Warn) => ("Warn", YELLOW),
        (_, AdviceLevel::Error) => ("Error", RED),
    };
    if style.quiet && advice.level == AdviceLevel::Info {
        return;
    }
    let (on, off) = paint(style, color);
    let _ = write!(out, "{on}{label}:{off} {}", text(&advice.message, style));
    if let Some(command) = advice.command.as_deref().filter(|c| *c != advice.message) {
        let _ = write!(out, "  Try: {}", text(command, style));
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use serde_json::json;
    use teapot_api::registry::Exit;

    use super::*;

    fn style(format: Format) -> Style {
        Style {
            format,
            color: false,
            quiet: false,
            raw: false,
            fields: Vec::new(),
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

    /// The text style with `--no-header`.
    fn headless() -> Style {
        Style {
            header: false,
            ..style(Format::Text)
        }
    }

    fn env(value: Value, advice: Vec<Advice>) -> Envelope {
        Envelope {
            key: Cow::Borrowed("flows"),
            value,
            advice,
            exit: Exit::Success,
        }
    }

    #[test]
    fn list_is_id_first_two_space_columns_with_next() {
        let e = env(
            json!([
                {"status": 500, "id": 412, "host": "api.example.com", "method": "POST"},
                {"status": 502, "id": 398, "host": "api.example.com", "method": "GET", "x": null},
            ]),
            vec![Advice::next("teapot flows show 412")],
        );
        insta::assert_snapshot!(envelope(&e, &style(Format::Text)), @r"
        id   host             method  status  x
        412  api.example.com  POST    500     -
        398  api.example.com  GET     502     -
        Next: teapot flows show 412
        ");
        insta::assert_snapshot!(envelope(&e, &headless()), @r"
        412  api.example.com  POST  500  -
        398  api.example.com  GET   502  -
        Next: teapot flows show 412
        ");
    }

    /// bn-20av: the header names are the keys `--fields` takes, so a header
    /// cell pasted into `--fields` picks that column; an empty table has no
    /// header.
    #[test]
    fn the_header_cells_are_fields_names_and_an_empty_table_has_none() {
        let e = env(
            json!([{"id": 1, "p95_us": 7, "host": "a"}, {"id": 2, "host": "b"}]),
            vec![],
        );
        let out = envelope(&e, &style(Format::Text));
        let header: Vec<String> = out
            .lines()
            .next()
            .expect("a header")
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert_eq!(header, ["id", "host", "p95_us"]);
        let mut s = style(Format::Text);
        s.fields = vec![header[2].clone(), header[0].clone()];
        assert_eq!(envelope(&e, &s), "p95_us  id\n7       1\n-       2\n");
        assert_eq!(envelope(&env(json!([]), vec![]), &style(Format::Text)), "");
        assert_eq!(
            envelope(
                &env(json!([]), vec![Advice::next("teapot a")]),
                &style(Format::Text)
            ),
            "Next: teapot a\n"
        );
    }

    /// bn-20av: list and object cells are plain text, never JSON.
    #[test]
    fn list_and_object_cells_are_plain_text() {
        let e = env(
            json!([{
                "id": 1,
                "tags": ["a", "b"],
                "none": [],
                "nums": [1, true, null],
                "obj": {"k": "v", "n": 2, "deep": {"x": [1, 2]}},
            }]),
            vec![],
        );
        let out = envelope(&e, &headless());
        assert_eq!(
            out, "1  -  1; true; -  deep=(x=(1; 2)), k=v, n=2  a; b\n",
            "{out}"
        );
        assert!(!out.contains('[') && !out.contains('{'), "{out}");
    }

    /// bn-339l/bn-20av: a boolean column with words shows the word.
    #[test]
    fn bool_words_name_a_boolean() {
        let e = env(
            json!([{"id": "x", "sub": true}, {"id": "y", "sub": false}]),
            vec![],
        );
        let mut s = style(Format::Text);
        s.bool_words = &[("sub", "subdomains", "exact")];
        assert_eq!(envelope(&e, &s), "id  sub\nx   subdomains\ny   exact\n");
    }

    /// bn-20av: a stream's header is its first record's columns.
    #[test]
    fn a_stream_header_comes_from_the_first_record() {
        let s = style(Format::Text);
        let first = json!({"text": "a b", "id": 3});
        assert_eq!(item_header(&first, &s).as_deref(), Some("id  text\n"));
        assert_eq!(item_header(&json!("scalar"), &s), None);
        assert_eq!(item_header(&first, &headless()), None);
    }

    #[test]
    fn a_wide_table_is_one_line_per_row_unless_the_command_opted_in() {
        let url = "u".repeat(150);
        let e = env(
            json!([{"id": 1, "kind": "a", "url": url}, {"id": 2, "kind": "b", "url": "x"}]),
            vec![],
        );
        let plain = envelope(&e, &headless());
        assert_eq!(plain.lines().count(), 2, "{plain}");
        let mut s = style(Format::Text);
        s.blocks = true;
        let blocks = envelope(&e, &s);
        assert!(blocks.lines().all(|l| display_cols(l) <= WIDTH), "{blocks}");
        assert!(blocks.lines().count() > 3, "{blocks}");
        // One header, naming the two columns each block starts with.
        assert!(blocks.starts_with("id  kind\n1   a\n  url  u"), "{blocks}");
        assert_eq!(blocks.matches("id  kind").count(), 1, "{blocks}");
    }

    #[test]
    fn fields_choose_and_order_columns() {
        let e = env(json!([{"id": 1, "a": "x", "b": "y"}]), vec![]);
        let mut s = style(Format::Text);
        s.fields = vec!["b".into(), "id".into(), "zz".into()];
        assert_eq!(envelope(&e, &s), "b  id  zz\ny  1   -\n");
    }

    #[test]
    fn pretty_has_the_same_header_and_colour_when_on() {
        let e = env(json!([{"id": 1, "a": "x"}]), vec![]);
        let mut s = style(Format::Pretty);
        assert_eq!(envelope(&e, &s), "id  a\n1   x\n");
        s.color = true;
        assert_eq!(envelope(&e, &s), "\u{1b}[1mid  a\u{1b}[0m\n1   x\n");
        s.header = false;
        assert_eq!(envelope(&e, &s), "1  x\n");
    }

    /// bn-jq0v: a list too long for one line is one item a line.
    #[test]
    fn a_long_list_in_a_record_is_one_item_per_line() {
        let items: Vec<Value> = (0..4)
            .map(|n| json!({"name": format!("script-number-{n}.lua"), "failures": n, "state": "loaded"}))
            .collect();
        let e = env(
            json!({"id": 7, "scripts": items, "few": ["a", "b"]}),
            vec![],
        );
        let out = envelope(&e, &style(Format::Text));
        assert!(out.lines().all(|l| display_cols(l) <= 80), "{out}");
        assert!(out.contains("few      a; b\n"), "{out}");
        let listed: Vec<&str> = out
            .lines()
            .filter(|l| l.contains("script-number-"))
            .collect();
        assert_eq!(listed.len(), 4, "{out}");
        assert!(listed[0].starts_with("scripts  ("), "{out}");
        assert!(listed[1].starts_with("         ("), "{out}");
    }

    #[test]
    fn one_object_is_key_value_lines() {
        let e = env(json!({"status": 200, "id": 7, "tags": ["a"]}), vec![]);
        assert_eq!(
            envelope(&e, &style(Format::Text)),
            "id      7\nstatus  200\ntags    a\n"
        );
    }

    /// bn-25on4: a summary keeps to 80 columns whatever the length of a
    /// path in it (a temp directory, a home directory): a value that does not
    /// fit beside its key goes on indented lines under it, a path whole when
    /// it fits and cut at the line only when it does not.
    #[test]
    fn fold_long_puts_a_value_too_long_for_the_line_under_its_key() {
        let fold = Style {
            fold_long: true,
            ..style(Format::Text)
        };
        for len in [10, 45, 46, 47, 67, 73, 74, 75, 78, 79, 80, 200] {
            let path = format!("/{}", "d".repeat(len));
            let e = env(json!({"log": path}), vec![]);
            let out = envelope(&e, &fold);
            assert!(out.lines().all(|l| display_cols(l) <= 80), "{len}: {out}");
            if 3 + 2 + path.len() > 80 {
                // Nothing is lost: the path is all there, once the cuts are joined.
                let kept: String = out.lines().skip(1).map(str::trim_start).collect();
                assert!(out.starts_with("log\n  /"), "{len}: {out}");
                assert_eq!(kept, path, "{len}: {out}");
            } else {
                assert_eq!(out, format!("log  {path}\n"), "{len}");
            }
        }
        // Whole, on its own line, when it fits there.
        let path = format!("/{}", "d".repeat(75));
        let e = env(json!({"log": path, "pid": 7}), vec![]);
        assert_eq!(
            envelope(&e, &fold),
            format!("log\n  {path}\npid  7\n"),
            "a path that fits the line is not cut"
        );
        // Words break at spaces, as before; not folded without the style.
        let words = vec!["word"; 30].join(" ");
        let e = env(json!({"waiting.on": words}), vec![]);
        let out = envelope(&e, &fold);
        assert!(out.starts_with("waiting.on\n  word word"), "{out}");
        assert!(out.lines().all(|l| display_cols(l) <= 80), "{out}");
        let plain = envelope(&e, &style(Format::Text));
        assert_eq!(plain.lines().count(), 1, "{plain}");
    }

    /// bn-2c6hk: `wrap` counts columns and cuts between grapheme clusters.
    #[test]
    fn wrap_counts_columns_and_keeps_a_cluster_whole() {
        // Wide characters take two columns each: 7 fit in 14, 8 do not.
        let wide = "界".repeat(20);
        let lines = wrap(&wide, 15);
        assert!(lines.iter().all(|l| display_cols(l) <= 15), "{lines:?}");
        assert_eq!(lines.concat(), wide);
        assert_eq!(lines[0].chars().count(), 7, "{lines:?}");
        // A mark stays with its base, a flag (two characters) stays whole.
        for unit in ["e\u{301}", "\u{1f1ef}\u{1f1f5}", "a\u{301}\u{323}"] {
            let word = unit.repeat(30);
            for width in [2, 3, 5, 8] {
                let lines = wrap(&word, width);
                assert_eq!(lines.concat(), word, "{unit:?} at {width}");
                for line in &lines {
                    assert!(
                        display_cols(line) <= width.max(display_cols(unit)),
                        "{line:?}"
                    );
                    assert_eq!(
                        line.matches(unit).count() * unit.len(),
                        line.len(),
                        "{line:?}"
                    );
                }
            }
        }
        // A line that fits is kept (its spaces too); a longer one keeps its indent.
        assert_eq!(fold_line("  a  b", 10), ["  a  b"]);
        let long = format!("    {}", "word ".repeat(30));
        let lines = fold_line(&long, 40);
        assert!(
            lines
                .iter()
                .all(|l| display_cols(l) <= 40 && l.starts_with("    ")),
            "{lines:?}"
        );
    }

    /// The columns the text before byte `at` of `line` takes, as a terminal
    /// with eight-column tab stops draws it: the oracle for a block line, which
    /// keeps its tabs (bn-3sxnn). It shares nothing with `display_cols`.
    fn terminal_col(line: &str, at: usize) -> usize {
        let mut col = 0;
        for g in graphemes(&line[..at]) {
            col = if g == "\t" {
                (col / 8 + 1) * 8
            } else {
                col + Span::raw(g).width()
            };
        }
        col
    }

    /// The column each row's second cell starts at, on a terminal.
    fn second_cell_starts(out: &str, cells: &[&str]) -> Vec<usize> {
        out.lines()
            .zip(cells)
            .map(|(line, cell)| terminal_col(line, line.rfind(cell).expect(cell)))
            .collect()
    }

    /// bn-3sxnn: a table pads by display columns, not characters: wide
    /// characters, an emoji and a combining mark all line the next column up.
    #[test]
    fn a_table_of_wide_emoji_and_combining_cells_lines_up() {
        let rows = [
            ("host", "plain"),
            ("界界界", "wide"),
            ("🎉🎉x", "emoji"),
            ("e\u{301}e\u{301}e\u{301}", "marks"),
            ("🇯🇵", "flag"),
        ];
        let items: Vec<Value> = rows
            .iter()
            .skip(1)
            .map(|(id, name)| json!({"id": id, "name": name}))
            .collect();
        let out = envelope(&env(Value::Array(items), vec![]), &style(Format::Text));
        // The header, then each row; every `name` cell starts in one column.
        let cells: Vec<&str> = std::iter::once("name")
            .chain(rows.iter().skip(1).map(|r| r.1))
            .collect();
        let starts = second_cell_starts(&out, &cells);
        assert!(starts.iter().all(|s| *s == starts[0]), "{starts:?}\n{out}");
        // Two spaces after the widest first cell (the wide one, 6 columns).
        assert_eq!(starts[0], 3 * 2 + 2, "{out}");
    }

    /// bn-3sxnn: the first two columns of a block, and a block's `name  value`
    /// lines, line up by display columns too; a wide table is blocked by its
    /// columns, not its characters.
    #[test]
    fn blocks_line_up_wide_names_and_first_columns() {
        let mut s = style(Format::Text);
        s.blocks = true;
        let items = json!([
            {"id": "界界界界界界界界界界", "kind": "a", "網址": "u".repeat(60), "地": "x".repeat(60)},
            {"id": "e\u{301}", "kind": "b", "網址": "v", "地": "y"},
        ]);
        let out = envelope(&env(items, vec![]), &s);
        // Wide: 20 + 4 + 60 + 4... would pass WIDTH counted in characters
        // either way; the point is where the values start.
        let start = |line: &str, value: &str| terminal_col(line, line.find(value).expect(value));
        let lines: Vec<&str> = out.lines().collect();
        let at = |needle: &str| {
            let line = lines
                .iter()
                .find(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("{needle}: {out}"));
            start(line, needle)
        };
        assert_eq!(at("uuuu"), at("xxxx"), "{out}");
        assert_eq!(at("v"), at("y"), "{out}");
        assert_eq!(at("uuuu"), 2 + 4 + 2, "{out}");
        assert_eq!(at("x"), 2 + 4 + 2, "{out}");
        // The first two columns of the first block line up under the header.
        let head = lines[0];
        assert!(head.starts_with("id"), "{out}");
        let kind = |line: &str, c: &str| terminal_col(line, line.rfind(c).expect(c));
        assert_eq!(kind(head, "kind"), kind(lines[1], "a"), "{out}");
    }

    /// bn-3sxnn: a table is laid out as blocks when it is wide in columns:
    /// forty wide characters are eighty columns.
    #[test]
    fn a_table_is_wide_by_columns_not_characters() {
        let mut s = style(Format::Text);
        s.blocks = true;
        let cell = "界".repeat(40);
        let items = json!([{"id": cell, "kind": "k", "more": cell}]);
        let out = envelope(&env(items, vec![]), &s);
        assert!(out.lines().all(|l| display_cols(l) <= WIDTH), "{out}");
        assert!(out.contains("\n  more  "), "{out}");
    }

    /// bn-3sxnn: a tab in a block line counts as the most a tab stop can
    /// advance (eight columns), so a folded line never passes its width on a
    /// terminal whatever column the tab starts at.
    #[test]
    fn a_tab_counts_as_eight_columns() {
        assert_eq!(display_cols("\t"), 8);
        assert_eq!(display_cols("a\tb"), 10);
        let fold = Style {
            fold_long: true,
            ..style(Format::Text)
        };
        for tabs in [10, 11, 25, 100] {
            let value = format!("x\n{}", "\t".repeat(tabs));
            let out = envelope(&env(json!({"reason": value, "job": 7}), vec![]), &fold);
            for line in out.lines() {
                assert!(terminal_col(line, line.len()) <= 80, "{tabs}: {line:?}");
            }
            assert_eq!(out.matches('\t').count(), tabs, "no tab is lost: {out}");
        }
        // A tab in the middle of text, after words, counts too.
        let value = format!("x\n{}", "a\tb ".repeat(40));
        let out = envelope(&env(json!({"reason": value, "job": 7}), vec![]), &fold);
        for line in out.lines() {
            assert!(terminal_col(line, line.len()) <= 80, "{line:?}");
        }
        // A cell escapes its tab, so a table measures the escape.
        let out = envelope(
            &env(
                json!([{"id": "a\tb", "n": 1}, {"id": "ccccc", "n": 2}]),
                vec![],
            ),
            &style(Format::Text),
        );
        assert_eq!(out, "id      n\na\\x09b  1\nccccc   2\n");
    }

    /// What `wrap` and `fold_line` pieces were cut from: the pieces joined by
    /// the one space each break consumed.
    fn unfolded(pieces: &[String], pad: usize) -> String {
        pieces
            .iter()
            .map(|p| &p[pad..])
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// bn-3sxnn (th-t8hqbh): folding keeps every space but the one a break
    /// consumes: a leading run, a run inside a line, a run at the cut.
    #[test]
    fn wrap_and_fold_keep_every_space() {
        // Each text with the widths that hold its longest word whole.
        let cases: [(String, &[usize]); 6] = [
            ("a  b   c".into(), &[3, 10, 78]),
            ("  lead and  gap".into(), &[5, 10, 78]),
            ("trail  ".into(), &[5, 10]),
            (format!("{}  b", "x".repeat(78)), &[78, 80]),
            (
                format!("{}   {} y", "x".repeat(40), "z".repeat(30)),
                &[40, 78],
            ),
            (" ".repeat(200), &[10, 78]),
        ];
        for (text, widths) in &cases {
            for &width in *widths {
                let lines = wrap(text, width);
                assert!(lines.iter().all(|l| display_cols(l) <= width), "{lines:?}");
                assert_eq!(unfolded(&lines, 0), *text, "wrap {text:?} at {width}");
            }
        }
        // A line of blanks longer than the width keeps all of them.
        let line = format!("{}z", " ".repeat(80));
        let pieces = fold_line(&line, 80);
        assert!(pieces.iter().all(|p| display_cols(p) <= 80), "{pieces:?}");
        assert_eq!(unfolded(&pieces, 40), line[40..], "{pieces:?}");
        // A line that is indented and folds repeats its indent, all of it.
        let line = format!("  {}  {}", "a".repeat(50), "b".repeat(50));
        let pieces = fold_line(&line, 78);
        assert!(pieces.iter().all(|p| p.starts_with("  ")), "{pieces:?}");
        assert_eq!(unfolded(&pieces, 2), line[2..], "{pieces:?}");
    }

    /// bn-3sxnn (th-t8hqbh): a summary that is one multi-line string prints
    /// its blank lines at the end as it did before it was folded.
    #[test]
    fn a_folded_single_text_keeps_its_trailing_blank_lines() {
        let fold = Style {
            fold_long: true,
            ..style(Format::Text)
        };
        for text in ["x\n\n", "x\n\n\n", "x\n", "x\n  \ny"] {
            let out = envelope(&env(json!({"reason": text}), vec![]), &fold);
            let plain = envelope(&env(json!({"reason": text}), vec![]), &style(Format::Text));
            assert_eq!(out, plain, "{text:?}");
        }
    }

    /// bn-3sxnn (th-3qqled): cutting a long word measures a piece at a time,
    /// not what is left of it each time. A megabyte takes milliseconds when
    /// linear, minutes when each cut measures the rest.
    #[test]
    fn folding_a_huge_word_is_linear() {
        let word = "a".repeat(1_000_000);
        let start = std::time::Instant::now();
        let lines = wrap(&word, 78);
        assert_eq!(lines.len(), 1_000_000_usize.div_ceil(78));
        let fold = Style {
            fold_long: true,
            ..style(Format::Text)
        };
        let out = envelope(
            &env(json!({"reason": format!("x\n{word}"), "job": 7}), vec![]),
            &fold,
        );
        assert!(out.lines().all(|l| display_cols(l) <= 80));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
    }

    /// Keys, column names and labels carrying ESC, CSI, BEL, CR and a C1
    /// control (U+009B).
    const HOSTILE: [&str; 3] = [
        "a\u{1b}[2J\u{7}",
        "bb\r\u{9b}31m",
        "c\u{1b}]0;x\u{7}\u{202e}",
    ];

    /// No character of `out` but a line break reaches a terminal as a
    /// control or a reordering mark.
    fn assert_visible(out: &str) {
        assert!(
            out.chars().all(|c| c == '\n'
                || !(super::super::escape::is_control(c) || super::super::escape::is_hidden(c))),
            "{out:?}"
        );
    }

    /// bn-3sxnn (th-1fc17n): an object key is data: a record prints it as a
    /// visible escape, measured as printed, so the values still line up.
    #[test]
    fn a_hostile_key_in_a_record_prints_as_a_visible_escape() {
        let map = json!({HOSTILE[0]: "x", HOSTILE[1]: "y", HOSTILE[2]: "z", "id": 1});
        let all_styles = [
            style(Format::Text),
            style(Format::Pretty),
            Style {
                facts: true,
                ..style(Format::Text)
            },
            Style {
                fold_long: true,
                ..style(Format::Text)
            },
        ];
        for st in &all_styles {
            for out in [
                envelope(&env(map.clone(), vec![]), st),
                script_result(&env(map.clone(), vec![]), st),
            ] {
                assert_visible(&out);
                assert!(out.contains("a\\x1b[2J\\x07  "), "{out}");
                assert!(out.contains("bb\\x0d\\u{9b}31m  "), "{out}");
                // Every value starts in one column.
                let at: Vec<usize> = out
                    .lines()
                    .map(|l| display_cols(&l[..l.len() - 1]))
                    .collect();
                assert!(at.windows(2).all(|w| w[0] == w[1]), "{at:?}\n{out}");
            }
        }
        // A key beside a multi-line value (a block) and a long list.
        let blocks = json!({HOSTILE[0]: "one\ntwo", "n": 1});
        let out = envelope(&env(blocks, vec![]), &style(Format::Text));
        assert_visible(&out);
        assert!(out.starts_with("a\\x1b[2J\\x07\n  one\n"), "{out}");
        let list = json!({HOSTILE[1]: ["x".repeat(40), "y".repeat(40)]});
        assert_visible(&envelope(&env(list, vec![]), &style(Format::Text)));
        // Only `--raw` leaves a key as it is.
        let mut raw = style(Format::Text);
        raw.raw = true;
        assert!(envelope(&env(map, vec![]), &raw).contains('\u{1b}'));
    }

    /// bn-3sxnn (th-1fc17n): a column name is escaped in the header, in a
    /// table's cells' padding, and as a block's label, whose values line up.
    #[test]
    fn a_hostile_column_name_prints_as_a_visible_escape_in_tables_and_blocks() {
        let row = json!({
            "id": "1", "kind": "k",
            HOSTILE[0]: "x".repeat(101),
            HOSTILE[1]: "y",
            HOSTILE[2]: "p\nq",
        });
        let rows = Value::Array(vec![row.clone(), row]);
        // `--fields` names the columns in order (a sorted key list would put
        // the hostile names before `kind`).
        let fields: Vec<String> = ["id", "kind"]
            .into_iter()
            .chain(HOSTILE)
            .map(String::from)
            .collect();
        let table_style = Style {
            fields,
            ..style(Format::Text)
        };
        let table = envelope(&env(rows.clone(), vec![]), &table_style);
        assert_visible(&table);
        assert!(table.starts_with("id  kind  a\\x1b[2J\\x07"), "{table}");
        let blocks_style = Style {
            blocks: true,
            ..table_style
        };
        let blocks = envelope(&env(rows, vec![]), &blocks_style);
        assert_visible(&blocks);
        for label in [
            "a\\x1b[2J\\x07",
            "bb\\x0d\\u{9b}31m",
            "c\\x1b]0;x\\x07\\u{202e}",
        ] {
            assert!(blocks.contains(&format!("  {label}  ")), "{blocks}");
        }
        // The values start in one column: after the widest label.
        let widest = HOSTILE
            .iter()
            .map(|k| display_cols(&escape_str(k, Mode::Line)))
            .max()
            .expect("three keys");
        let starts: Vec<usize> = blocks
            .lines()
            .filter(|l| {
                ["  a\\x1b", "  bb\\x0d", "  c\\x1b]"]
                    .iter()
                    .any(|p| l.starts_with(p))
            })
            .map(|l| {
                let value = l.rsplit("  ").next().unwrap_or_default();
                display_cols(&l[..l.len() - value.len()])
            })
            .collect();
        assert_eq!(starts.len(), 6, "{blocks}");
        assert!(
            starts.iter().all(|s| *s == 2 + widest + 2),
            "{starts:?}\n{blocks}"
        );
    }

    #[test]
    fn facts_as_lines_puts_each_nested_member_on_its_own_line() {
        // bn-32pm: `proxy status` opts in.
        let e = env(
            json!({"running": true, "health": {"flows": {"total": 3, "error": 0}, "pass": {}}}),
            vec![],
        );
        let facts = Style {
            facts: true,
            ..style(Format::Text)
        };
        assert_eq!(
            envelope(&e, &facts),
            "health.flows.error  0\nhealth.flows.total  3\nhealth.pass         -\nrunning             true\n"
        );
        // Not opted in: the object is one line, as before.
        assert!(envelope(&e, &style(Format::Text)).contains("health   flows=(error=0, total=3)"));
    }

    /// bn-2ru6: a command that opts in leaves out fields that hold nothing;
    /// zero and false are information and stay.
    #[test]
    fn omit_empty_leaves_out_fields_that_hold_nothing() {
        let e = env(
            json!({"job": 4, "macro": null, "with": [], "summary": "", "session": {},
                   "once": false, "units": 0, "health": {"pass": {}, "flows": 2}}),
            vec![],
        );
        let omit = Style {
            omit_empty: true,
            facts: true,
            ..style(Format::Text)
        };
        assert_eq!(
            envelope(&e, &omit),
            "health.flows  2\njob           4\nonce          false\nunits         0\n"
        );
        // A field `--fields` names is shown even when empty.
        let named = Style {
            fields: vec!["macro".into(), "health".into()],
            fields_given: true,
            ..omit
        };
        assert_eq!(envelope(&e, &named), "macro         -\nhealth.flows  2\n");
        // Not opted in: every field, empty ones as `-`.
        assert!(envelope(&e, &style(Format::Text)).contains("macro    -\n"));
    }

    #[test]
    fn data_is_escaped_unless_raw() {
        let e = env(
            json!([{"id": 1, "body": "\u{1b}]0;x\u{7}\nline"}]),
            vec![Advice::next("teapot x \u{1b}[2J")],
        );
        let out = envelope(&e, &style(Format::Text));
        assert!(!out.contains('\u{1b}'));
        assert_eq!(
            out,
            "id  body\n1   \\x1b]0;x\\x07\\x0aline\nNext: teapot x \\x1b[2J\n"
        );
        let mut raw = style(Format::Text);
        raw.raw = true;
        assert!(envelope(&e, &raw).contains('\u{1b}'));
    }

    #[test]
    fn quiet_drops_info_advice_only() {
        let e = env(
            json!([]),
            vec![
                Advice::next("teapot a"),
                Advice::new(AdviceLevel::Warn, "guessed-scope", "scope was guessed")
                    .with_command("teapot scope add x"),
            ],
        );
        let mut s = style(Format::Text);
        assert_eq!(
            envelope(&e, &s),
            "Next: teapot a\nWarn: scope was guessed  Try: teapot scope add x\n"
        );
        s.quiet = true;
        assert_eq!(
            envelope(&e, &s),
            "Warn: scope was guessed  Try: teapot scope add x\n"
        );
    }

    #[test]
    fn error_has_message_reason_and_fix() {
        let err = CommandError::refused("out-of-scope", "evil.test is not in scope")
            .with_fix("teapot scope add evil.test");
        assert_eq!(
            error(&err, &style(Format::Text)),
            "Error: evil.test is not in scope (out-of-scope)\nFix: teapot scope add evil.test\n"
        );
    }

    #[test]
    fn streamed_item_is_one_unpadded_line() {
        let s = style(Format::Text);
        assert_eq!(item(&json!({"text": "a b", "id": 3}), &s), "3  a b\n");
    }

    #[test]
    fn default_columns_skip_keys_a_record_lacks_and_fall_back_when_none_fit() {
        let mut st = style(Format::Text);
        st.fields = vec!["id".into(), "status".into(), "url".into()];
        let out = envelope(&env(json!({"id": 1, "url": "http://x/"}), vec![]), &st);
        assert_eq!(out, "id   1\nurl  http://x/\n");
        // A `--count` object has none of the columns: every key.
        let out = envelope(&env(json!({"matched": 2, "complete": true}), vec![]), &st);
        assert_eq!(out, "complete  true\nmatched   2\n");
        let out = envelope(&env(json!([{"matched": 2}]), vec![]), &st);
        assert_eq!(out, "matched\n2\n");
    }

    #[test]
    fn a_multi_line_cell_in_a_block_keeps_its_lines_escaped() {
        let mut st = style(Format::Text);
        st.blocks = true;
        let out = envelope(
            &env(
                json!([{"a": "x", "b": "y", "detail": "one\n  ^^\n\u{1b}[2J"}]),
                vec![],
            ),
            &st,
        );
        assert_eq!(
            out,
            "a  b\nx  y\n  detail  one\n            ^^\n          \\x1b[2J\n"
        );
    }

    #[test]
    fn a_multi_line_value_is_an_indented_escaped_block() {
        let st = style(Format::Text);
        let out = envelope(
            &env(
                json!({"id": 1, "head": "GET / HTTP/1.1\nx: \u{1b}[2J\r"}),
                vec![],
            ),
            &st,
        );
        assert_eq!(out, "id    1\nhead\n  GET / HTTP/1.1\n  x: \\x1b[2J\\x0d\n");
    }
}
