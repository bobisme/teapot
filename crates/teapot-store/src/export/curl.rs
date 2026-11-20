//! curl export: a command line that sends the captured request again.
//!
//! Every value in the command is single-quoted by [`shell::quote`] (see
//! `shell.rs`), so a header value or a body cannot end the argument or run
//! anything, whatever bytes it holds. A body with a NUL, a control character
//! or a leading `@` is written by `printf` into a pipe and read with
//! `--data-binary @-`, because a NUL cannot be in an argument and an
//! argument starting `@` names a file to curl.
//!
//! What curl would add by itself is switched off (`-H 'User-Agent:'`, and the
//! same for `Accept`, `Expect`, the `Content-Type` that `--data-binary`
//! implies, and `Host` when the request had none), and `--noproxy '*'`,
//! `--path-as-is` and `--globoff` keep the environment, the URL parser and
//! globbing from changing the request. Where curl still cannot match the
//! capture, a `# note:` line at the head of the command says so: it puts
//! `Host` first and `Content-Length` last whatever the order of the capture,
//! sends only HTTP/1.0 or 1.1, and picks its own chunk sizes. A request that
//! cannot be expressed at all (a `CONNECT`, no request line) is a comment
//! only, never a wrong command.
//!
//! Owner: bn-148.

use super::request::{BodyPlan, Prepared, is_header_name, is_method, preamble, prepare};
use super::shell::{self, CommandLine, comment, printf_command};
use super::{ExportItem, ExportOptions, Rendered};

fn header_arg(name: &[u8], value: &[u8]) -> Result<Vec<u8>, String> {
    if !is_header_name(name) {
        return Err(format!("header name {} is not a token", shell::show(name)));
    }
    if value.iter().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(format!(
            "the value of header {} holds a NUL, CR or LF",
            shell::show(name)
        ));
    }
    let mut out = name.to_vec();
    if value.is_empty() {
        // `Name:` would remove the header; `Name;` sends it with no value.
        out.push(b';');
    } else {
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
    }
    Ok(out)
}

/// Switches off what curl adds by itself.
fn switch_off_defaults(p: &Prepared, cmd: &mut CommandLine) {
    let body_present = matches!(p.body, BodyPlan::Bytes(_));
    let mut off: Vec<&str> = Vec::new();
    for name in ["Host", "User-Agent", "Accept"] {
        if !p.msg.headers.contains(name.as_bytes()) {
            off.push(name);
        }
    }
    if body_present && !p.msg.headers.contains(b"content-type") {
        off.push("Content-Type");
    }
    if body_present && !p.msg.headers.contains(b"expect") {
        off.push("Expect");
    }
    for name in off {
        cmd.opt("-H", format!("{name}:").as_bytes());
    }
}

fn command(p: &mut Prepared) -> Result<Vec<u8>, String> {
    let method = p
        .method
        .clone()
        .ok_or_else(|| "the request line was not captured".to_owned())?;
    let located = p.target.clone().map_err(|e| e.to_string())?;
    if !is_method(&method) {
        return Err(format!(
            "the method {} is not a token",
            shell::show(&method)
        ));
    }
    let mut cmd = CommandLine::new("curl");
    cmd.opt("--noproxy", b"*");
    cmd.flag("--globoff");
    cmd.flag("--path-as-is");
    match p.version.as_slice() {
        b"HTTP/1.0" => cmd.flag("--http1.0"),
        b"HTTP/1.1" => cmd.flag("--http1.1"),
        other => {
            p.notes.push(format!(
                "the request was {}; curl sends HTTP/1.1",
                shell::show(other)
            ));
            cmd.flag("--http1.1");
        }
    }
    let has_body = !matches!(p.body, BodyPlan::None);
    if method == b"HEAD" && !has_body {
        cmd.flag("--head");
    } else {
        cmd.opt("-X", &method);
    }
    if !cmd.opt("--url", &located.url) {
        return Err("the URL holds a NUL".to_owned());
    }
    if let Some(target) = &located.request_target
        && !cmd.opt("--request-target", target)
    {
        return Err("the request target holds a NUL".to_owned());
    }
    let mut dropped = Vec::new();
    for (name, value) in &p.headers {
        match header_arg(name, value) {
            Ok(arg) => {
                cmd.opt("-H", &arg);
            }
            Err(why) => dropped.push(why),
        }
    }
    for why in dropped {
        p.notes.push(format!("a header was left out: {why}"));
    }
    switch_off_defaults(p, &mut cmd);
    // Order the tool cannot keep.
    if p.msg.headers.contains(b"host")
        && p.msg
            .headers
            .iter()
            .next()
            .is_some_and(|first| !first.is(b"host"))
    {
        p.notes
            .push("curl sends Host first; in the capture it was not first".to_owned());
    }
    let mut pipe = None;
    if let BodyPlan::Bytes(bytes) = &p.body {
        let position = p.msg.headers.position(b"content-length");
        if position.is_some_and(|i| i + 1 != p.msg.headers.len()) {
            p.notes.push(
                "curl writes Content-Length after the other headers; in the capture it was not last"
                    .to_owned(),
            );
        }
        if !bytes.starts_with(b"@") && shell::is_plain_text(bytes) {
            cmd.opt("--data-binary", bytes);
        } else {
            cmd.flag("--data-binary @-");
            pipe = Some(printf_command(bytes));
        }
    }
    let mut out = Vec::new();
    if let Some(pipe) = pipe {
        out.extend_from_slice(&pipe);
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
                    "this request cannot be expressed as a curl command: {why}"
                ));
                Vec::new()
            }
        };
        bytes.extend_from_slice(&preamble(item.flow, "curl", prepared.redacted, &notes));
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
