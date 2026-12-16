//! The M5 guide recipes run against the testbed, and the text and JSON
//! snapshots of every M5 command. Owner: bn-bn9y (M5, notes/m5-layout.md).
//!
//! `snapshots.rs` snapshots the help and the schema of every registered
//! command. This file runs what it cannot run in a scratch project, in the
//! world of `macros_run.rs` (a real engine, the testbed, 127.0.0.1 in
//! scope):
//!
//! - every step of the guide topics `scan`, `race`, `findings`, `leads`,
//!   `fuzz` and `checks`, in order, each with the exit it makes (a `*_WALK`
//!   table: a new step fails the test until it has a row). The topic's
//!   commands are parsed out of the guide text and run; the docs' host
//!   becomes the testbed and the docs' ids the ids of this world;
//! - each walk runs twice, in two worlds: once for the text of every step and
//!   once with `--json` added, so each command has both outputs. The row's
//!   last field names the step whose output is the command's snapshot
//!   (`scan.start` is `scan.start-text.snap` and `scan.start-json.snap`);
//!   `m5_surface.rs` fails when a registered M5 command has none.
//!
//! A recipe never depends on timing: a job is waited for with the product's
//! own `--wait` (or read with its status once it has ended), never with a
//! sleep, and a step that stops something is run only when the thing has
//! ended, so its exit does not depend on how fast the job ran.
//!
//! What varies between runs (the port, the project path, times, durations,
//! the order in which a scan's findings were numbered) is replaced before a
//! snapshot is taken ([`steady`], [`finding_names`]).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::{command_of, split_command_line, topic};

use crate::exit_codes::{code, stderr, stdout};
use crate::macros_run::{CHECKOUT, GUARD, World};
use teapot_test_support::sock::bounded_within;

// ---- the world ------------------------------------------------------------------------

/// The engine's listener, which a client uses as its proxy.
fn proxy(w: &World) -> String {
    let (exit, status) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    status["proxy"]["engine"]["listener"]
        .as_str()
        .expect("listener")
        .to_owned()
}

/// `GET path` to the testbed through the engine, as a browser sends it. The
/// status of the answer.
fn browse(w: &World, path: &str) -> u16 {
    let origin = w.tb_origin();
    let authority = origin.trim_start_matches("http://");
    let mut stream = bounded_within(TcpStream::connect(proxy(w)).expect("connect"), GUARD);
    let head =
        format!("GET {origin}{path} HTTP/1.1\r\nhost: {authority}\r\nconnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let text = String::from_utf8_lossy(&reply).into_owned();
    text.split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status: {text}"))
}

/// The newest flow's ID, if there is one.
fn newest(w: &World) -> Option<u64> {
    let (exit, listed) = w.json(&["flows", "list", "--limit", "1"]);
    assert_eq!(exit, 0, "{listed:#}");
    listed["flows"][0]["id"].as_u64()
}

/// Waits until the store has a flow newer than `before` and none is live
/// (the writer commits a moment after the client has its answer).
fn settled(w: &World, before: Option<u64>) -> u64 {
    let began = Instant::now();
    loop {
        let (_, listed) = w.json(&["flows", "list", "--limit", "5"]);
        let rows = listed["flows"].as_array().cloned().unwrap_or_default();
        let id = rows.first().and_then(|r| r["id"].as_u64());
        if let Some(id) = id.filter(|id| Some(*id) != before)
            && rows.iter().all(|r| r["state"] != "live")
        {
            return id;
        }
        assert!(began.elapsed() < GUARD, "the flow was never recorded");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Browses `paths` through the proxy, one after the other; the IDs of the
/// flows they made.
pub fn browse_all(w: &World, paths: &[&str]) -> Vec<u64> {
    let mut last = newest(w);
    let mut ids = Vec::new();
    for path in paths {
        let status = browse(w, path);
        assert!(status < 500, "{path}: {status}");
        let id = settled(w, last);
        last = Some(id);
        ids.push(id);
    }
    ids
}

/// A flow of `method path` imported from a HAR: nothing is sent to make it.
fn import(w: &World, method: &str, path: &str, name: &str) -> u64 {
    let authority = w.tb_origin().trim_start_matches("http://").to_owned();
    let har = format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"{method}","url":"http://{authority}{path}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"{authority}"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{{"size":2,"text":"ok"}}}}}}]}}}}"#
    );
    let file = w.root().join(format!("{name}.har"));
    std::fs::write(&file, har).expect("har");
    let (exit, value) = w.json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{value:#}");
    newest(w).expect("an imported flow")
}

// ---- running a recipe -----------------------------------------------------------------

/// A doc's command line as it runs in `w`: the docs' host becomes the
/// testbed, and each `(word, value)` of `ids` replaces that whole word.
fn args_of(w: &World, line: &str, ids: &[(&str, String)]) -> Vec<String> {
    let line = line
        .replace("https://app.example.test", &w.tb_origin())
        .replace("http://app.example.test", &w.tb_origin())
        .replace("app.example.test", "127.0.0.1");
    split_command_line(&line)
        .into_iter()
        .skip(1)
        .map(|word| {
            ids.iter()
                .find(|(from, _)| word == *from)
                .map_or(word, |(_, to)| to.clone())
        })
        .collect()
}

/// The directory every step of a walk runs in: not the engine's, not the
/// project's, so a relative path in a guide line is the person's own.
fn work(w: &World) -> std::path::PathBuf {
    let dir = w.root().join("work");
    std::fs::create_dir_all(&dir).expect("work directory");
    dir
}

fn run_args(w: &World, args: &[String]) -> Output {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut cmd = w.command(&refs);
    cmd.current_dir(work(w));
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.output().expect("teapot runs")
}

/// One row of a walk table: the step's command line (the guide's, exactly),
/// the exit it makes, and the name of the snapshot its output is (`""`: none).
type Row = (&'static str, i32, &'static str);

/// Text, or the same step with `--json` added.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Text,
    Json,
}

impl Mode {
    const fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }
}

/// What a walk saw of one step.
struct Ran {
    line: &'static str,
    /// Standard output, then standard error, as the person sees them.
    out: String,
}

/// Runs every step of topic `name` in `w`, in order. The topic's lines must
/// be the table's, and each step must exit as its row says. `ids` gives the
/// words to replace in a line (the docs' flow and finding ids).
fn walk(
    w: &World,
    mode: Mode,
    name: &str,
    table: &[Row],
    mut ids: impl FnMut(&World, &str) -> Vec<(&'static str, String)>,
) -> Vec<Ran> {
    let t = topic(name).unwrap_or_else(|| panic!("no topic {name}"));
    let lines: Vec<&str> = t.steps.iter().map(|s| s.command).collect();
    let rows: Vec<&str> = table.iter().map(|(l, _, _)| *l).collect();
    assert_eq!(
        lines, rows,
        "the {name} recipe and its walk table differ: give each step its exit"
    );
    let infos = all().expect("registry");
    let mut ran = Vec::new();
    let mut wrong: Vec<String> = Vec::new();
    for (line, want, snap) in table {
        assert!(command_of(&infos, line).is_some(), "{line}");
        let mut args = args_of(w, line, &ids(w, line));
        if mode == Mode::Json && !args.iter().any(|a| a == "--json") {
            args.push("--json".to_owned());
        }
        let out = run_args(w, &args);
        let text = format!("{}{}", stdout(&out), stderr(&out));
        if code(&out) != *want {
            wrong.push(format!(
                "{name}: `{line}` ran as {args:?}: exit {}, not {want}\n{text}",
                code(&out)
            ));
            continue;
        }
        let json = (mode == Mode::Json).then(|| {
            // A result on standard output (exit 0 or 3), an error on standard error.
            let source = if matches!(code(&out), 0 | 3) {
                stdout(&out)
            } else {
                stderr(&out)
            };
            let last = source
                .lines()
                .rev()
                .find(|l| l.starts_with('{'))
                .unwrap_or_else(|| panic!("{line}: no JSON in {text}"));
            serde_json::from_str::<Value>(last).expect("JSON")
        });
        if !snap.is_empty() {
            snapshot(w, mode, snap, &out, json.as_ref());
        }
        ran.push(Ran { line, out: text });
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    ran
}

fn output_of<'a>(ran: &'a [Ran], line: &str) -> &'a Ran {
    ran.iter()
        .find(|r| r.line == line)
        .unwrap_or_else(|| panic!("{line} did not run"))
}

// ---- what a snapshot holds --------------------------------------------------------------

/// `text` with what varies between runs replaced: the testbed's origin and
/// port, the engine's port, the project's directory, times and durations.
fn steady(w: &World, text: &str) -> String {
    let authority = w.tb_origin().trim_start_matches("http://").to_owned();
    let text = text
        .replace(&format!("http://{authority}"), "http://TESTBED")
        .replace(&authority, "TESTBED");
    let text = crate::test_support::normalize_temp_path(&text, w.root(), "<root>");
    let text = other_ports(&text);
    let text = hashes(&text);
    let text = measured_columns(&text);
    times_and_durations(&text)
}

/// Whether a field named `key` holds a measurement of this run (a time, a
/// duration), which differs on every run.
fn measured(key: &str) -> bool {
    key.ends_with("_ms")
        || key.ends_with("_ns")
        || key.ends_with("_secs")
        || key.ends_with("_at")
        || key.contains("elapsed")
        || key.contains("duration")
        || key.contains("spread")
        || key == "port"
        || matches!(key, "at" | "time" | "ms" | "started" | "ended" | "bytes")
}

/// A key (`l1-`, `f1-`, `s1-` and the like) followed by 32 hex digits is a
/// hash of the project's own origin: it differs with the testbed's port.
fn hashes(text: &str) -> String {
    let b: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let key = i + 3 < b.len()
            && b[i].is_ascii_lowercase()
            && b[i + 1].is_ascii_digit()
            && b[i + 2] == '-'
            && (i == 0 || !b[i - 1].is_alphanumeric())
            && b[i + 3..]
                .iter()
                .take(32)
                .filter(|c| c.is_ascii_hexdigit())
                .count()
                == 32
            && !b.get(i + 35).is_some_and(char::is_ascii_hexdigit);
        if key {
            out.extend(&b[i..i + 3]);
            out.push_str("<hash>");
            i += 35;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// In a text table, a column whose header is a measurement (`time_ms`) and,
/// in a `key  value` row, a number whose key is one, are set to 0.
fn measured_columns(text: &str) -> String {
    let mut out = Vec::new();
    // The columns of the table being read, and which of them are measured.
    let mut table: Option<(usize, Vec<usize>)> = None;
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let header: Vec<usize> = words
            .iter()
            .enumerate()
            .filter(|(_, w)| measured(w) && w.ends_with("_ms"))
            .map(|(i, _)| i)
            .collect();
        if words.len() > 2
            && !header.is_empty()
            && words
                .iter()
                .all(|w| w.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        {
            table = Some((words.len(), header));
            out.push(words.join("  "));
            continue;
        }
        if let Some((n, columns)) = &table
            && words.len() == *n
        {
            let row: Vec<&str> = words
                .iter()
                .enumerate()
                .map(|(i, w)| if columns.contains(&i) { "0" } else { *w })
                .collect();
            out.push(row.join("  "));
            continue;
        }
        table = None;
        if words.len() == 2
            && measured(words[0])
            && words[1].chars().all(|c| c.is_ascii_digit() || c == '.')
        {
            out.push(format!("{}  0", words[0]));
            continue;
        }
        out.push(line.to_owned());
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

/// `127.0.0.1:<digits>` (the engine's listener) is `127.0.0.1:<port>`.
fn other_ports(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("127.0.0.1:") {
        let (head, tail) = rest.split_at(at + "127.0.0.1:".len());
        out.push_str(head);
        let digits = tail.chars().take_while(char::is_ascii_digit).count();
        if digits > 0 {
            out.push_str("<port>");
        }
        rest = &tail[digits..];
    }
    out.push_str(rest);
    out
}

/// A timestamp (`2026-11-22T15:20:36Z`, with a fraction or an offset) is
/// `<time>`, a duration (`1.2s`, `35ms`) is `<duration>`.
fn times_and_durations(text: &str) -> String {
    let b: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let digit = |k: usize| b.get(k).is_some_and(char::is_ascii_digit);
    while i < b.len() {
        // `dddd-dd-ddTdd:dd:dd`, then a fraction, then `Z` or an offset.
        if digit(i)
            && digit(i + 1)
            && digit(i + 2)
            && digit(i + 3)
            && b.get(i + 4) == Some(&'-')
            && digit(i + 5)
            && digit(i + 6)
            && b.get(i + 7) == Some(&'-')
            && digit(i + 8)
            && digit(i + 9)
            && matches!(b.get(i + 10), Some('T' | ' '))
            && digit(i + 11)
            && digit(i + 12)
            && b.get(i + 13) == Some(&':')
        {
            let mut j = i + 14;
            while j < b.len() && (b[j].is_ascii_digit() || matches!(b[j], ':' | '.')) {
                j += 1;
            }
            if b.get(j) == Some(&'Z') {
                j += 1;
            } else if matches!(b.get(j), Some('+' | '-')) && digit(j + 1) {
                j += 1;
                while j < b.len() && (b[j].is_ascii_digit() || b[j] == ':') {
                    j += 1;
                }
            }
            out.push_str("<time>");
            i = j;
            continue;
        }
        // A number followed by `ms` or `s` that ends the word.
        let starts_number =
            digit(i) && (i == 0 || !(b[i - 1].is_alphanumeric() || matches!(b[i - 1], '.' | '-')));
        if starts_number {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == '.') {
                j += 1;
            }
            let len = if b.get(j) == Some(&'m') && b.get(j + 1) == Some(&'s') {
                2
            } else {
                usize::from(b.get(j) == Some(&'s'))
            };
            if len > 0 && !b.get(j + len).is_some_and(|c| c.is_alphanumeric()) {
                out.push_str("<duration>");
                i = j + len;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// `value` with every string run through [`steady`] and every number under a
/// key that holds a time or a duration set to 0.
fn steady_json(w: &World, value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(steady(w, s)),
        Value::Array(a) => Value::Array(a.iter().map(|v| steady_json(w, v)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| {
                    let varies = v.is_number() && measured(k);
                    let v = if varies {
                        Value::from(0)
                    } else {
                        steady_json(w, v)
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// What of a step's output depends on timing and cannot be a snapshot: how a
/// race's twenty answers split into groups (the body of a redeemed coupon
/// counts the redemptions that overlapped), and which flows are in which.
fn timing_text(snap: &str, text: &str) -> String {
    if snap != "flows.race" {
        return text.to_owned();
    }
    let mut out = Vec::new();
    let mut in_groups = false;
    for line in text.lines() {
        if line.starts_with("count") && line.contains("status") {
            in_groups = true;
            out.push("<groups: how the answers split by body depends on timing>".to_owned());
        } else if in_groups && line.starts_with(|c: char| c.is_ascii_digit()) {
            // A group row.
        } else if line.starts_with("summary") {
            out.push("summary            <the groups, and 20 successes>".to_owned());
        } else {
            in_groups = false;
            out.push(line.to_owned());
        }
    }
    out.join("\n") + "\n"
}

fn timing_json(snap: &str, mut json: Value) -> Value {
    if snap == "flows.race" {
        json["raced"]["groups"] =
            Value::from("<groups: how the answers split by body depends on timing>");
        json["raced"]["summary"] = Value::from("<the groups, and 20 successes>");
    }
    json
}

/// bn-1nnn: the check of each finding a scan step's snapshot lists by id
/// (`ids=(1; 2)`, `"ids": [1, 2]`); empty for other steps. The scan lists its
/// findings in plan order (bn-1b46), but the store numbers them in the order
/// they are recorded, and the endpoints' pipelines run side by side: under
/// load the second endpoint's finding was recorded first and the snapshot
/// read `ids=(2; 1)`. The check of each id does not depend on timing and
/// still shows the plan order.
fn finding_names(w: &World, snap: &str) -> BTreeMap<u64, String> {
    if matches!(snap, "scan.start" | "scan.status" | "scan.stop") {
        finding_checks(w).into_iter().collect()
    } else {
        BTreeMap::new()
    }
}

/// `<check>` for each id named in `findings`, in every `ids=(...)` of `text`.
fn finding_ids_text(findings: &BTreeMap<u64, String>, text: &str) -> String {
    const OPEN: &str = "ids=(";
    if findings.is_empty() {
        return text.to_owned();
    }
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(OPEN) {
        let (head, tail) = rest.split_at(at + OPEN.len());
        out.push_str(head);
        let end = tail.find(')').unwrap_or(tail.len());
        let list: Vec<String> = tail[..end]
            .split("; ")
            .map(|id| {
                id.parse::<u64>()
                    .ok()
                    .and_then(|n| findings.get(&n))
                    .map_or_else(|| id.to_owned(), |check| format!("<{check}>"))
            })
            .collect();
        out.push_str(&list.join("; "));
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// `json` with `scan.findings.ids` as `<check>` strings, as [`finding_ids_text`].
fn finding_ids_json(findings: &BTreeMap<u64, String>, mut json: Value) -> Value {
    if let Some(ids) = json
        .pointer_mut("/scan/findings/ids")
        .and_then(Value::as_array_mut)
    {
        for id in ids {
            if let Some(check) = id.as_u64().and_then(|n| findings.get(&n)) {
                *id = Value::from(format!("<{check}>"));
            }
        }
    }
    json
}

/// bn-3mhv: the job and flow ids a snapshot shows, by order of first
/// appearance. Which id a job or a flow gets depends on how many requests
/// the steps before it sent, so a new check (a few more requests in a scan)
/// would change every id printed after it: a snapshot says `<flow-3>`, the
/// same placeholder for the same flow, so a step's id can still be seen to be
/// the one the next step uses. Counts (`flows 2`) and ids of other things
/// (findings, leads) are not touched.
#[derive(Default)]
struct Ids {
    jobs: Vec<u64>,
    flows: Vec<u64>,
}

#[derive(Clone, Copy)]
enum Kind {
    Job,
    Flow,
}

impl Ids {
    /// The placeholder of id `n`. Id 0 is "none" and stays.
    fn name(&mut self, kind: Kind, n: u64) -> String {
        if n == 0 {
            return "0".to_owned();
        }
        let (seen, word) = match kind {
            Kind::Job => (&mut self.jobs, "job"),
            Kind::Flow => (&mut self.flows, "flow"),
        };
        let at = seen.iter().position(|v| *v == n).unwrap_or_else(|| {
            seen.push(n);
            seen.len() - 1
        });
        format!("<{word}-{}>", at + 1)
    }

    /// `text` with the id after `job`, `flow`, `minimised` and `flows show`
    /// (a number after spaces or `=`), and the ids the commands of the
    /// recipes take (`fuzz results 1`), replaced.
    fn text(&mut self, text: &str) -> String {
        // A word that takes spaces or `=` before the id, then a phrase that
        // ends in a space (the id follows it at once).
        const WORDS: [(&str, Kind); 10] = [
            ("job", Kind::Job),
            ("scan", Kind::Job),
            ("flow", Kind::Flow),
            ("minimised", Kind::Flow),
            ("fuzz run ", Kind::Job),
            ("fuzz results ", Kind::Job),
            ("flows show ", Kind::Flow),
            ("flows replay ", Kind::Flow),
            ("fuzz start ", Kind::Flow),
            ("scan start ", Kind::Flow),
        ];
        let chars: Vec<char> = text.chars().collect();
        let word_char = |c: char| c.is_alphanumeric() || c == '_';
        let mut out = String::new();
        let mut at = 0;
        'next: while at < chars.len() {
            if at == 0 || !word_char(chars[at - 1]) {
                for (word, kind) in &WORDS {
                    let phrase: Vec<char> = word.chars().collect();
                    if !chars[at..].starts_with(&phrase) {
                        continue;
                    }
                    let mut from = at + phrase.len();
                    if !word.ends_with(' ') && !matches!(chars.get(from), Some(' ' | '\t' | '=')) {
                        continue;
                    }
                    while matches!(chars.get(from), Some(' ' | '\t')) {
                        from += 1;
                    }
                    if chars.get(from) == Some(&'=') && !word.ends_with(' ') {
                        from += 1;
                    }
                    let digits = chars[from..]
                        .iter()
                        .take_while(|c| c.is_ascii_digit())
                        .count();
                    let end = from + digits;
                    let more = chars.get(end).is_some_and(|c| word_char(*c))
                        || (chars.get(end) == Some(&'.')
                            && chars.get(end + 1).is_some_and(char::is_ascii_digit));
                    if digits == 0 || more {
                        continue;
                    }
                    let id: u64 = chars[from..end]
                        .iter()
                        .collect::<String>()
                        .parse()
                        .unwrap_or(0);
                    out.extend(&chars[at..from]);
                    out.push_str(&self.name(*kind, id));
                    at = end;
                    continue 'next;
                }
            }
            out.push(chars[at]);
            at += 1;
        }
        out
    }

    /// `value` with every string run through [`Ids::text`] and the number
    /// under `job`, `flow` or `minimised` (and the numbers of a `jobs` or
    /// `flows` list) replaced.
    fn json(&mut self, value: &Value) -> Value {
        match value {
            Value::String(s) => Value::String(self.text(s)),
            Value::Array(a) => Value::Array(a.iter().map(|v| self.json(v)).collect()),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, v)| (k.clone(), self.json_field(k, v)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    fn json_field(&mut self, key: &str, value: &Value) -> Value {
        let kind = match key {
            "job" | "jobs" => Kind::Job,
            "flow" | "flows" | "minimised" => Kind::Flow,
            _ => return self.json(value),
        };
        let mut id = |v: &Value| match v.as_u64() {
            Some(n) if n > 0 => Value::String(self.name(kind, n)),
            _ => v.clone(),
        };
        match value {
            Value::Number(_) => id(value),
            Value::Array(a) if matches!(key, "jobs" | "flows") => {
                Value::Array(a.iter().map(id).collect())
            }
            other => self.json(other),
        }
    }
}

/// The snapshot `<snap>-<mode>` of one step's output.
fn snapshot(w: &World, mode: Mode, snap: &str, out: &Output, json: Option<&Value>) {
    let name = format!("{snap}-{}", mode.name());
    let findings = finding_names(w, snap);
    let body = json.map_or_else(
        || {
            let mut ids = Ids::default();
            let text = finding_ids_text(&findings, &stdout(out));
            let mut text = ids.text(&timing_text(snap, &steady(w, &text)));
            let err = stderr(out);
            if !err.is_empty() {
                let _ = write!(
                    text,
                    "--- standard error ---\n{}",
                    ids.text(&steady(w, &err))
                );
            }
            text
        },
        |json| {
            let json = finding_ids_json(&findings, json.clone());
            let json = timing_json(snap, Ids::default().json(&steady_json(w, &json)));
            let mut text = serde_json::to_string_pretty(&json).expect("serializes");
            text.push('\n');
            text
        },
    );
    insta::assert_snapshot!(name, body);
}

// ---- the worlds -----------------------------------------------------------------------

/// A world with the per-host rate lifted, so a scan or a run takes as long
/// as its requests, not as long as the default politeness (10 a second to a
/// host). `[jobs] rate` is read when the engine starts, so it is set before
/// the engine does (bn-3mhv: set after, it had no effect, and a scan of 300
/// requests took 30 s).
pub fn world() -> World {
    World::with_config(&[], &[("jobs.rate", "1000")])
}

/// bn-3qv6: a [`world`] whose scans run one endpoint at a time, for the
/// recipes whose snapshots show finding ids. A scan runs `[jobs]
/// concurrency` endpoints at once (bn-1b46), and each finding gets its id
/// when its run reports it, so with two endpoints at once the file read and
/// the reflected `q` took ids 1 and 2 in either order (`ids=(2; 1)` in
/// `scan status`, the rows of `findings list` swapped). The report lists
/// ids in plan order on purpose; which id a finding gets is not part of
/// what a guide step shows. Overlapped scans have their own tests (lab
/// `scan::`).
fn serial_world() -> World {
    World::with_config(&[], &[("jobs.rate", "1000"), ("jobs.concurrency", "1")])
}

/// `args` as JSON in `w`: the result on exit 0 or 3.
fn read(w: &World, args: &[&str]) -> Value {
    let (exit, value) = w.json(args);
    assert!(matches!(exit, 0 | 3), "{args:?}: exit {exit}: {value:#}");
    value
}

/// The pages a person browses before the scan: a reflected `q` and a page
/// that reads a file by name.
pub const SCAN_PAGES: &[&str] = &[
    "/app/vuln/xss/html?q=hello",
    "/app/vuln/files/read?name=notes.txt",
];

/// Runs `recipe` in both modes at once, each in its own world (its own
/// engine, project and testbed): the text pass and the JSON pass do not
/// depend on one another, and the walk of a scan is mostly waiting for
/// requests, so the two together take as long as one.
fn both(recipe: fn(Mode)) {
    std::thread::scope(|scope| {
        let json = scope.spawn(|| recipe(Mode::Json));
        recipe(Mode::Text);
        if let Err(panic) = json.join() {
            std::panic::resume_unwind(panic);
        }
    });
}

// ---- the scan topic -------------------------------------------------------------------

const SCAN_START: &str =
    "teapot scan start https://app.example.test/ --max-requests 1500 --wait --fail-on high --yes";

const SCAN_WALK: &[Row] = &[
    ("teapot flows list 'host:app.example.test'", 0, ""),
    (
        "teapot scan start https://app.example.test/ --dry-run",
        0,
        "scan.start-dry-run",
    ),
    (
        "teapot scan start 'host:app.example.test' --passive --wait",
        0,
        "scan.start-passive",
    ),
    // The testbed has a high finding (a file read): the gate fails.
    (SCAN_START, 3, "scan.start"),
    ("teapot scan status", 0, "scan.status"),
    // The scan ended when --wait returned: stop is the no-op `already-ended`
    // (bn-3mhv), with one exit whether or not the scan had just ended.
    ("teapot scan stop", 0, "scan.stop"),
    (
        "teapot scan start --macro checkout --step 4 --macro-each request --methods all --session alice --dry-run",
        0,
        "scan.start-macro-dry-run",
    ),
    ("teapot checks list --profile standard", 0, "checks.list"),
    ("teapot findings list", 0, ""),
    (
        "teapot flows minimise 412 --dry-run",
        0,
        "flows.minimise-dry-run",
    ),
    ("teapot flows minimise 412 --yes", 0, "flows.minimise"),
];

fn scan_recipe(mode: Mode) {
    let w = serial_world();
    let flows = browse_all(&w, SCAN_PAGES);
    // The real checkout macro: it uses alice's secrets, so the printed line
    // names her session, as a person must type it.
    w.macro_file("checkout", CHECKOUT);
    let ran = walk(&w, mode, "scan", SCAN_WALK, |_, _| {
        vec![("412", flows[0].to_string())]
    });
    // The scan found the planted file read and the reflected `q`.
    let scan = &output_of(&ran, SCAN_START).out;
    assert!(scan.contains("completed"), "{scan}");
    // The recipe's budget has headroom (bn-3mhv): every check added to the
    // bundle sends more requests, and a scan that ends on its budget is
    // `incomplete`, which flips the walk's exit. Say so before a snapshot does.
    let status = read(&w, &["scan", "status"]);
    let (sent, cap) = (
        status["scan"]["sent"].as_u64().expect("sent"),
        status["scan"]["settings"]["max_requests"]
            .as_u64()
            .expect("the budget"),
    );
    assert_eq!(status["scan"]["state"], "completed", "{status:#}");
    assert!(
        sent * 2 <= cap,
        "the guide scan used {sent} of {cap} requests: raise the recipe's --max-requests \
         (in the scan topic of guide.rs and SCAN_START here) so it keeps twice what the scan sends"
    );
    let found = read(&w, &["findings", "list", "--ungrouped"]);
    let checks: Vec<&str> = found["findings"]["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|r| r["check"].as_str())
        .collect();
    assert!(
        checks.contains(&"xss.reflected") && checks.contains(&"traversal.file"),
        "{checks:?}"
    );
    let stop = &output_of(&ran, "teapot scan stop").out;
    assert!(stop.contains("already ended: completed"), "{stop}");
}

#[test]
fn the_scan_guide_walks_from_browsing_to_a_scan_and_its_findings() {
    both(scan_recipe);
}

// ---- the race topic -------------------------------------------------------------------

const RACE_WALK: &[Row] = &[
    (
        "teapot flows list 'method:post path:/app/race/coupon/*/redeem'",
        0,
        "",
    ),
    (
        "teapot flows race 412 --times 20 --dry-run",
        0,
        "flows.race-dry-run",
    ),
    (
        "teapot flows race 412 --times 20 --once --yes",
        0,
        "flows.race",
    ),
    ("teapot findings show 1", 0, ""),
    ("teapot jobs show 1", 0, ""),
];

fn race_recipe(mode: Mode) {
    let w = world();
    // One coupon per world: the testbed's coupons are one set per process.
    let coupon = format!("/app/race/coupon/guide-{}/redeem", mode.name());
    let flow = import(&w, "POST", &coupon, "coupon");
    let ran = walk(&w, mode, "race", RACE_WALK, |w, line| {
        if line.contains("jobs show") {
            let jobs = read(w, &["jobs", "list", "--kind", "race"]);
            let id = jobs["jobs"][0]["id"].to_string();
            vec![("1", id)]
        } else if line.contains("findings show") {
            let found = read(w, &["findings", "list", "--ungrouped"]);
            let id = found["findings"]["rows"][0]["id"].to_string();
            vec![("1", id)]
        } else {
            vec![("412", flow.to_string())]
        }
    });
    let shown = &output_of(&ran, "teapot findings show 1").out;
    assert!(shown.contains("race.condition"), "{shown}");
}

#[test]
fn the_race_guide_walks_from_a_coupon_flow_to_the_finding() {
    both(race_recipe);
}

// ---- the findings topic ---------------------------------------------------------------

const FINDINGS_WALK: &[Row] = &[
    ("teapot flows list has:finding", 0, ""),
    ("teapot findings list", 0, "findings.list"),
    ("teapot findings show 1", 0, "findings.show"),
    ("teapot findings repro 1", 0, "findings.repro"),
    (
        "teapot findings repro 1 --verify",
        0,
        "findings.repro-verify",
    ),
    (
        "teapot findings dismiss 2 --reason \"accepted risk\"",
        0,
        "findings.dismiss",
    ),
    (
        "teapot findings fix 1 --reason \"escaped in release 1.8\"",
        0,
        "findings.fix",
    ),
    (
        "teapot findings reopen 1 --reason \"the fix did not hold\"",
        0,
        "findings.reopen",
    ),
    ("teapot findings list --fail-on high", 3, ""),
    (
        "teapot findings export --as markdown --output report.md",
        0,
        "findings.export",
    ),
    (
        "teapot findings export --as sarif --output findings.sarif",
        0,
        "findings.export-sarif",
    ),
];

/// The findings of a world: the id and the check of each, oldest first.
fn finding_checks(w: &World) -> Vec<(u64, String)> {
    let found = read(
        w,
        &[
            "findings",
            "list",
            "--ungrouped",
            "--state",
            "all",
            "--limit",
            "500",
        ],
    );
    let mut rows: Vec<(u64, String)> = found["findings"]["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| {
            (
                r["id"].as_u64().expect("id"),
                r["check"].as_str().expect("check").to_owned(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn findings_recipe(mode: Mode) {
    let w = serial_world();
    browse_all(
        &w,
        &[SCAN_PAGES, &["/app/login?next=/app/account"]].concat(),
    );
    // What a scan leaves behind: header findings (passive) and the two active ones.
    read(
        &w,
        &["scan", "start", "host:127.0.0.1", "--passive", "--wait"],
    );
    read(
        &w,
        &[
            "scan",
            "start",
            "host:127.0.0.1",
            "--wait",
            "--yes",
            "--max-requests",
            "800",
            "--checks",
            "xss.reflected,traversal.file",
        ],
    );
    let checks = finding_checks(&w);
    let xss = checks
        .iter()
        .find(|(_, c)| c == "xss.reflected")
        .expect("xss")
        .0;
    let header = checks
        .iter()
        .find(|(_, c)| c.starts_with("headers."))
        .expect("header")
        .0;
    walk(&w, mode, "findings", FINDINGS_WALK, |_, line| {
        if line.contains("dismiss") {
            vec![("2", header.to_string())]
        } else {
            vec![("1", xss.to_string())]
        }
    });
    for file in ["report.md", "findings.sarif"] {
        let text =
            std::fs::read_to_string(work(&w).join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(text.contains("xss.reflected"), "{file}: {text}");
    }
}

#[test]
fn the_findings_guide_walks_from_the_list_to_the_exported_report() {
    both(findings_recipe);
}

// ---- the leads topic ------------------------------------------------------------------

const LEADS_WALK: &[Row] = &[
    ("teapot sitemap show app.example.test", 0, ""),
    ("teapot leads list --wait", 0, "leads.list"),
    ("teapot leads status", 0, "leads.status"),
    ("teapot leads show 1", 0, "leads.show"),
    (
        "teapot leads dismiss 2 --scope endpoint --reason \"static page\"",
        0,
        "leads.dismiss",
    ),
    (
        "teapot leads promote 1 --note \"reflects in an attribute\"",
        0,
        "leads.promote",
    ),
    ("teapot findings list", 0, ""),
];

/// One page whose parameters the bundled lead rules rank: a reflected
/// value, a file name, an object id and a redirect target. One flow, so the
/// leads are raised in one order (two flows are read by two tasks, and the
/// ids of their leads would follow whichever finished first).
const LEAD_PAGES: &[&str] =
    &["/app/vuln/xss/html?q=hello&name=notes.txt&id=1001&next=%2Fapp%2Faccount"];

/// `leads list --wait`: the leads once the lead rules have run on every
/// flow stored (bn-3li3), with `count` of them and no advice that the rules
/// were behind.
fn leads_raised(w: &World, count: usize) -> Value {
    let listed = read(w, &["leads", "list", "--wait"]);
    let have = listed["leads"]["rows"].as_array().map_or(0, Vec::len);
    let behind = listed["advice"].as_array().is_some_and(|a| {
        a.iter().any(|a| {
            a["type"]
                .as_str()
                .is_some_and(|t| t.starts_with("lead-rules-"))
        })
    });
    assert!(have >= count && !behind, "{listed:#}");
    listed
}

fn leads_recipe(mode: Mode) {
    let w = world();
    browse_all(&w, LEAD_PAGES);
    let listed = leads_raised(&w, 4);
    let rows = listed["leads"]["rows"].as_array().expect("rows").clone();
    assert!(rows.len() >= 3, "{listed:#}");
    let top = rows[0]["id"].to_string();
    let last = rows[rows.len() - 1]["id"].to_string();
    let ran = walk(&w, mode, "leads", LEADS_WALK, |_, line| {
        if line.contains("dismiss") {
            vec![("2", last.clone())]
        } else {
            vec![("1", top.clone())]
        }
    });
    let shown = &output_of(&ran, "teapot leads list --wait").out;
    assert!(shown.contains("lead.file-param"), "{shown}");

    // The top lead's follow-up is the Next line of the list.
    let follow = rows[0]["follow_up"].as_str().expect("a follow-up");
    let next = listed["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "next")
        .and_then(|a| a["command"].as_str())
        .expect("a next line");
    assert!(next.starts_with(follow), "{next} is not {follow}");
}

#[test]
fn the_leads_guide_walks_from_the_site_map_to_a_promoted_lead() {
    both(leads_recipe);
}

// ---- the fuzz topic -------------------------------------------------------------------

const FUZZ_WALK: &[Row] = &[
    ("teapot params list --host app.example.test", 0, ""),
    (
        "teapot fuzz start 412 --at query:id --payloads range:1-100 --dry-run",
        0,
        "fuzz.start-dry-run",
    ),
    (
        "teapot fuzz start 412 --at query:id --payloads range:1-100 --match status:200 --wait",
        0,
        "fuzz.start",
    ),
    ("teapot fuzz status", 0, "fuzz.status"),
    ("teapot fuzz results --sort similarity", 0, "fuzz.results"),
    // The run ended when --wait returned: stop is the no-op `already-ended`.
    ("teapot fuzz stop", 0, "fuzz.stop"),
    (
        "teapot fuzz start http://app.example.test/app/ --preset content --dry-run",
        0,
        "",
    ),
    (
        "teapot fuzz start http://app.example.test/app/ --preset content --wait",
        0,
        "",
    ),
    ("teapot fuzz results --matched", 0, ""),
    (
        "teapot fuzz start --macro checkout --step 4 --at json:qty --payloads range:1-3 --methods all --macro-each request --session alice --dry-run",
        0,
        "fuzz.start-macro-dry-run",
    ),
];

fn fuzz_recipe(mode: Mode) {
    let w = world();
    let flows = browse_all(&w, &["/app/vuln/sqli/error?id=1"]);
    w.macro_file("checkout", CHECKOUT);
    let ran = walk(&w, mode, "fuzz", FUZZ_WALK, |_, _| {
        vec![("412", flows[0].to_string())]
    });
    let status = &output_of(&ran, "teapot fuzz status").out;
    assert!(status.contains("completed"), "{status}");
    let stop = &output_of(&ran, "teapot fuzz stop").out;
    assert!(stop.contains("already ended: completed"), "{stop}");
}

#[test]
fn the_fuzz_guide_walks_from_a_parameter_to_the_rows_that_differ() {
    both(fuzz_recipe);
}

// ---- the checks topic -----------------------------------------------------------------

const CHECKS_WALK: &[Row] = &[
    ("teapot scripts list", 0, ""),
    ("teapot checks list", 0, ""),
    ("teapot checks list --kind active --json", 0, ""),
    ("teapot checks show xss.reflected", 0, "checks.show"),
    ("teapot checks show traversal.file", 0, ""),
    ("teapot scripts new passive-check my-passive-check", 0, ""),
    ("teapot scripts check my-passive-check", 0, ""),
    ("teapot scripts list --json", 0, ""),
    ("teapot scripts check --json", 0, ""),
];

fn checks_recipe(mode: Mode) {
    let w = world();
    let ran = walk(&w, mode, "checks", CHECKS_WALK, |_, _| Vec::new());
    let shown = &output_of(&ran, "teapot checks show traversal.file").out;
    assert!(shown.contains("traversal.file"), "{shown}");
}

#[test]
fn the_checks_guide_walks_from_the_bundled_checks_to_one_of_your_own() {
    both(checks_recipe);
}
