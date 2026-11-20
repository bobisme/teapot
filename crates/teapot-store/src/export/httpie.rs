//! `HTTPie` export: an `http` command line that sends the captured request.
//!
//! As in `curl.rs`, every value is single-quoted ([`shell::quote`]) and a body
//! is written by `printf` into the pipe `http` reads its body from, so any
//! bytes are carried. `HTTPie` adds `User-Agent`, `Accept`, `Accept-Encoding` and
//! `Connection` itself, so each is switched off (`Name:`) unless the request had
//! it. A header whose value `HTTPie` would read as something else (one that
//! starts with `@`, which reads a file, or `=`, which is a data field), a
//! request target that is not the URL's own path, a method that is not
//! upper-case letters, and a `CONNECT` cannot be expressed; the header is left
//! out with a note, and a request that cannot be sent at all is a comment only.
//!
//! This output is checked against the golden files and for shell quoting; the
//! `http` program is not required to be installed here, so it has not been run
//! against `HTTPie` itself.
//!
//! Owner: bn-148.

use super::request::{BodyPlan, Prepared, is_header_name, preamble, prepare};
use super::shell::{self, CommandLine, comment, printf_command};
use super::{ExportItem, ExportOptions, Rendered};

fn item_arg(name: &[u8], value: &[u8]) -> Result<Vec<u8>, String> {
    if !is_header_name(name) {
        return Err(format!("header name {} is not a token", shell::show(name)));
    }
    if value.iter().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(format!(
            "the value of header {} holds a NUL, CR or LF",
            shell::show(name)
        ));
    }
    if value
        .first()
        .is_some_and(|b| matches!(b, b'@' | b'=') || b.is_ascii_whitespace())
    {
        return Err(format!(
            "the value of header {} starts with a character HTTPie reads as syntax",
            shell::show(name)
        ));
    }
    let mut out = name.to_vec();
    if value.is_empty() {
        out.push(b';');
    } else {
        out.push(b':');
        out.extend_from_slice(value);
    }
    Ok(out)
}

fn command(p: &mut Prepared) -> Result<Vec<u8>, String> {
    let method = p
        .method
        .clone()
        .ok_or_else(|| "the request line was not captured".to_owned())?;
    let located = p.target.clone().map_err(|e| e.to_string())?;
    if method.is_empty() || !method.iter().all(u8::is_ascii_uppercase) {
        return Err(format!(
            "the method {} is not upper-case letters, which is all HTTPie accepts",
            shell::show(&method)
        ));
    }
    if located.request_target.is_some() {
        return Err(
            "the request target is not the URL's own path and query, and HTTPie cannot send another"
                .to_owned(),
        );
    }
    if p.version != b"HTTP/1.1" {
        p.notes.push(format!(
            "the request was {}; HTTPie sends HTTP/1.1",
            shell::show(&p.version)
        ));
    }
    let body = match &p.body {
        BodyPlan::Bytes(bytes) => Some(bytes.clone()),
        _ => None,
    };
    let mut cmd = CommandLine::new("http");
    if body.is_none() {
        cmd.flag("--ignore-stdin");
    }
    cmd.flag("--path-as-is");
    cmd.arg(&method);
    if !cmd.arg(&located.url) {
        return Err("the URL holds a NUL".to_owned());
    }
    let mut dropped = Vec::new();
    for (name, value) in &p.headers {
        match item_arg(name, value) {
            Ok(arg) => {
                cmd.arg(&arg);
            }
            Err(why) => dropped.push(why),
        }
    }
    for why in dropped {
        p.notes.push(format!("a header was left out: {why}"));
    }
    for name in ["User-Agent", "Accept", "Accept-Encoding", "Connection"] {
        if !p.msg.headers.contains(name.as_bytes()) {
            cmd.arg(format!("{name}:").as_bytes());
        }
    }
    if body.is_some() && !p.msg.headers.contains(b"content-type") {
        cmd.arg(b"Content-Type:");
    }
    if !p.msg.headers.contains(b"host") {
        p.notes
            .push("the request had no Host header; HTTPie sends one from the URL".to_owned());
    }
    let mut out = Vec::new();
    if let Some(bytes) = body {
        out.extend_from_slice(&printf_command(&bytes));
        out.extend_from_slice(b" | \\\n");
    }
    out.extend_from_slice(&cmd.finish());
    Ok(out)
}

/// One command per flow, separated by a blank line, each under its comments.
#[must_use]
pub fn render(items: &[ExportItem<'_>], options: &ExportOptions) -> Rendered {
    let mut bytes = Vec::new();
    let mut all_notes = Vec::new();
    for (n, item) in items.iter().enumerate() {
        if n > 0 {
            bytes.push(b'\n');
        }
        let mut prepared = prepare(item, options);
        let result = command(&mut prepared);
        let mut notes = prepared.notes.clone();
        let body = match result {
            Ok(cmd) => cmd,
            Err(why) => {
                notes.push(format!(
                    "this request cannot be expressed as an HTTPie command: {why}"
                ));
                Vec::new()
            }
        };
        bytes.extend_from_slice(&preamble(item.flow, "HTTPie", prepared.redacted, &notes));
        if body.is_empty() {
            bytes.extend_from_slice(&comment("no command: see the note above"));
        }
        bytes.extend_from_slice(&body);
        all_notes.extend(
            notes
                .into_iter()
                .map(|n| format!("flow {}: {n}", item.flow.id)),
        );
    }
    Rendered {
        bytes,
        notes: all_notes,
    }
}
