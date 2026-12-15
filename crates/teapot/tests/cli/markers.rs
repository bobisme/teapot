//! One helper for every "teapot never prints or records what a person typed
//! as a credential" test: it runs a command twice (as JSON and as text),
//! and looks for the markers in standard output, standard error, every field
//! of every JSON value (a stream's rows too), and the audit and job tables of
//! the project. A test says what it expects of the answer on top of that.
//!
//! The markers are the four ways a credential reaches a filter: the password
//! of a URL's user information, a `token=` value, an AWS-format value under a
//! neutral name, and `bearer` plus its token as two separate words.

use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use teapot_test_support::pipe::{DRAIN_BOUND, join_within};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

/// The password of a target's user information.
pub const USERINFO: &str = "M1user-5b9e3a7c1d";
/// A value under a sensitive query name (`token`).
pub const TOKEN: &str = "M2token-2c8f6a4e0b";
/// An AWS access key id (a secret format) under a neutral name.
pub const AKIA: &str = "AKIAM3MARKQ7Z3X9W2V4";
/// The token after the word `bearer`.
pub const BEARER: &str = "M4bearer-6a1d8f3c5e";

/// An opaque credential that matches no format detector and sits under no
/// sensitive name: only its argument's class keeps it out of a printed line.
pub const OPAQUE: &str = "zq8Lw2vT0pOpaqueMarker";

/// Every marker.
pub const MARKERS: [&str; 5] = [USERINFO, TOKEN, AKIA, BEARER, OPAQUE];

/// A filter that holds every marker, as the words a shell gives:
/// `first`, then one `or` term per marker kind. `bearer` and its token are
/// two words.
pub fn credential_words(first: &str) -> Vec<String> {
    [
        first.to_owned(),
        "or".to_owned(),
        format!("res.body:http://bob:{USERINFO}@h.test/a"),
        "or".to_owned(),
        format!("req.body:token={TOKEN}"),
        "or".to_owned(),
        format!("res.body:{AKIA}"),
        "or".to_owned(),
        "(bearer".to_owned(),
        format!("{BEARER})"),
    ]
    .to_vec()
}

/// `words` as one parenthesised group, for a command that adds a term of its
/// own after them.
pub fn grouped(words: &[String]) -> Vec<String> {
    let mut out = vec!["(".to_owned()];
    out.extend(words.iter().cloned());
    out.push(")".to_owned());
    out
}

/// `prefix`, the words as positionals or as repeated `--filter` flags, and
/// `suffix`: the two forms a filter is given in.
pub fn forms(
    prefix: &[&str],
    words: &[String],
    suffix: &[&str],
) -> [(&'static str, Vec<String>); 2] {
    let head: Vec<String> = prefix.iter().map(|s| (*s).to_owned()).collect();
    let tail: Vec<String> = suffix.iter().map(|s| (*s).to_owned()).collect();
    let mut positional = head.clone();
    positional.extend(words.iter().cloned());
    positional.extend(tail.iter().cloned());
    let mut flagged = head;
    for word in words {
        flagged.push("--filter".to_owned());
        flagged.push(word.clone());
    }
    flagged.extend(tail);
    [("positional", positional), ("--filter", flagged)]
}

/// What a command printed.
pub struct Observed {
    /// The exit code of the JSON run.
    pub exit: i32,
    /// The last JSON value of the JSON run: the envelope.
    pub envelope: Value,
    /// Every JSON line the JSON run printed (a stream's rows, then the
    /// envelope).
    pub lines: Vec<Value>,
    /// What the text run printed (standard output and error).
    pub text: String,
}

impl Observed {
    /// The advice of the envelope of type `kind`.
    pub fn advice(&self, kind: &str) -> Option<&Value> {
        self.envelope["advice"]
            .as_array()?
            .iter()
            .find(|a| a["type"] == kind)
    }

    /// The advice of `kind`, which a test needs: its line is not runnable
    /// (no `command`), and its message says so.
    pub fn assert_not_runnable(&self, kind: &str) {
        let advice = self
            .advice(kind)
            .unwrap_or_else(|| panic!("no `{kind}` advice: {:#}\n{}", self.envelope, self.text));
        assert!(advice["command"].is_null(), "{kind}: {advice:#}");
        assert!(
            advice["message"]
                .as_str()
                .is_some_and(|m| m.contains("redacted in that command")),
            "{kind}: {advice:#}"
        );
    }

    /// No advice offers a `command` that holds `needle`.
    pub fn assert_no_command_with(&self, needle: &str) {
        let advice = self.envelope["advice"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            advice
                .iter()
                .all(|a| a["command"].as_str().is_none_or(|c| !c.contains(needle))),
            "{:#}",
            self.envelope
        );
    }
}

/// The audit rows and every row of the job table of a project, as text.
pub fn tables(conn: &teapot_store::annotate::Connection) -> String {
    let mut out = format!(
        "{:?}",
        teapot_store::audit::recent(conn, 1000).expect("audit rows")
    );
    let mut st = conn.prepare("SELECT * FROM jobs").expect("jobs");
    let columns = st.column_count();
    let mut rows = st.query([]).expect("query");
    while let Some(row) = rows.next().expect("row") {
        for c in 0..columns {
            let _ = write!(out, "{:?}|", row.get_ref(c).expect("cell"));
        }
        out.push('\n');
    }
    out
}

/// Every string of `value`, with where it is.
fn strings(value: &Value, at: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::String(s) => out.push((at.to_owned(), s.clone())),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                strings(item, &format!("{at}[{i}]"), out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                out.push((format!("{at}.{key} (a name)"), key.clone()));
                strings(item, &format!("{at}.{key}"), out);
            }
        }
        _ => {}
    }
}

fn found(text: &str) -> Vec<&'static str> {
    MARKERS.into_iter().filter(|m| text.contains(m)).collect()
}

/// Fails when a marker is in `streams` (raw), in any field of any JSON line
/// of the first `json_streams`, or in `tables()`.
fn check(
    args: &[String],
    streams: &[(&str, String)],
    json_streams: usize,
    tables: &dyn Fn() -> String,
) -> Vec<Value> {
    for (name, body) in streams {
        assert!(
            found(body).is_empty(),
            "{args:?}: {name} holds {:?}:\n{body}",
            found(body)
        );
    }
    let mut lines: Vec<Value> = Vec::new();
    for (_, body) in &streams[..json_streams] {
        lines.extend(body.lines().filter_map(|l| serde_json::from_str(l).ok()));
    }
    let mut all = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        strings(line, &format!("line {i}"), &mut all);
    }
    for (at, text) in &all {
        assert!(
            found(text).is_empty(),
            "{args:?}: {at} holds {:?}: {text}",
            found(text)
        );
    }
    let held = tables();
    assert!(
        found(&held).is_empty(),
        "{args:?}: the audit or job rows hold {:?}:\n{held}",
        found(&held)
    );
    lines
}

fn envelope_of(lines: &[Value]) -> Value {
    lines
        .iter()
        .rev()
        .find(|l| l.get("advice").is_some() || l.get("error").is_some() || l.get("ok").is_some())
        .or_else(|| lines.last())
        .cloned()
        .unwrap_or(Value::Null)
}

/// Runs `args` with `run` as JSON and as text and fails when a marker is in
/// any output, in any field of any JSON line, or in `tables()` (the audit and
/// job rows, read after both runs).
pub fn observe(
    run: &dyn Fn(&[&str]) -> Output,
    tables: &dyn Fn() -> String,
    args: &[String],
) -> Observed {
    let plain: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut with_json = plain.clone();
    with_json.push("--json");
    let json_out = run(&with_json);
    let text_out = run(&plain);
    let streams = [
        ("json stdout", stdout(&json_out)),
        ("json stderr", stderr(&json_out)),
        ("text stdout", stdout(&text_out)),
        ("text stderr", stderr(&text_out)),
    ];
    let lines = check(args, &streams, 2, tables);
    let mut text = String::new();
    let _ = write!(text, "{}{}", stdout(&text_out), stderr(&text_out));
    Observed {
        exit: code(&json_out),
        envelope: envelope_of(&lines),
        lines,
        text,
    }
}

/// [`observe`] for a command that does not end by itself (`flows tail`): it
/// is run as JSON until a line holds `until`, then stopped; only that stream
/// is looked at.
pub fn observe_stream(
    spawn: &dyn Fn(&[&str]) -> Command,
    tables: &dyn Fn() -> String,
    args: &[String],
    until: &str,
) -> Observed {
    let mut plain: Vec<&str> = args.iter().map(String::as_str).collect();
    plain.push("--json");
    let mut child = spawn(&plain)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("teapot runs");
    let out = child.stdout.take().expect("stdout");
    let err = child.stderr.take().expect("stderr");
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut stdout_text = String::new();
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(60) {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                let done = line.contains(until);
                stdout_text.push_str(&line);
                stdout_text.push('\n');
                if done {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    join_within(reader, DRAIN_BOUND, "the stdout reader");
    // What was already queued when the stop came.
    while let Ok(line) = rx.try_recv() {
        stdout_text.push_str(&line);
        stdout_text.push('\n');
    }
    let mut stderr_text = String::new();
    let _ = BufReader::new(err).read_to_string(&mut stderr_text);
    assert!(
        stdout_text.contains(until),
        "{args:?}: no `{until}` in the stream:\n{}\n{stderr_text}",
        &stdout_text[stdout_text.len().saturating_sub(2000)..]
    );
    let streams = [
        ("stream stdout", stdout_text),
        ("stream stderr", stderr_text),
    ];
    let lines = check(args, &streams, 1, tables);
    Observed {
        exit: 0,
        envelope: envelope_of(&lines),
        lines,
        text: String::new(),
    }
}
