//! Token helpers, and the check of `t.on(...)` and `t.command(...)` calls
//! whose arguments are written out in the source (literals).

use std::collections::HashMap;

use teapot_core::filter::error::nearest;

use super::alias::Aliases;
use super::lex::{Kind, Token};
use super::{Finding, Severity, shown};
use crate::api::on::{OPTIONS, event_names};
use crate::handoff::HookEvent;

/// Handler role bit: registered with `t.on` for a flow event.
pub const HOOK: u8 = 1;
/// Handler role bit: registered with `t.command`.
pub const COMMAND: u8 = 2;
/// Handler role bit (bn-dev6): the `run` of `t.check.passive` or `t.lead`.
pub const PASSIVE: u8 = 4;
/// Handler role bit (bn-dev6): the `run` of `t.check.active`.
pub const ACTIVE: u8 = 8;

/// What a function registered with `t.on` is handed, as far as the file
/// shows: where its flow is in its life decides what the flow's methods do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// A `request_headers` hook: the request body has not been read.
    RequestHeaders,
    /// A `response_headers` hook: the response body has not been read.
    ResponseHeaders,
    /// A `request` or `response` hook: the body is buffered.
    Body,
    /// Any other event, or a function registered for more than one kind.
    Other,
}

impl Phase {
    /// The phase of a hook for `event` (`None` when the event is unknown).
    const fn of(event: Option<HookEvent>) -> Self {
        match event {
            Some(HookEvent::RequestHeaders) => Self::RequestHeaders,
            Some(HookEvent::ResponseHeaders) => Self::ResponseHeaders,
            Some(HookEvent::Request | HookEvent::Response) => Self::Body,
            _ => Self::Other,
        }
    }
}

/// The keys the options table of `t.command` takes: the loader's own list
/// (bn-6keo), so an unknown key here is the error the load gives.
pub const COMMAND_OPTIONS: &[&str] = crate::api::command::OPTIONS;

/// The keys of one argument of `t.command`'s `args` (the loader's list).
pub const ARG_KEYS: &[&str] = crate::api::command::ARG_KEYS;

/// The index of the token that closes the bracket opened at `open`
/// (`(`, `{` or `[`), or the end when it never closes.
#[must_use]
pub fn matching(toks: &[Token], open: usize) -> usize {
    let mut depth = 0usize;
    for (at, tok) in toks.iter().enumerate().skip(open) {
        if tok.kind != Kind::Sym {
            continue;
        }
        match tok.text.as_str() {
            "(" | "{" | "[" => depth += 1,
            ")" | "}" | "]" => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    toks.len()
}

/// The index of the `end` of the function whose `function` keyword is at
/// `start`, or the end of the tokens.
#[must_use]
pub fn block_end(toks: &[Token], start: usize) -> usize {
    let mut depth = 0usize;
    let mut awaiting_do = 0usize;
    for (at, tok) in toks.iter().enumerate().skip(start) {
        if tok.kind != Kind::Keyword {
            continue;
        }
        match tok.text.as_str() {
            "function" | "if" | "repeat" => depth += 1,
            "for" | "while" => {
                depth += 1;
                awaiting_do += 1;
            }
            "do" => {
                if awaiting_do > 0 {
                    awaiting_do -= 1;
                } else {
                    depth += 1;
                }
            }
            "end" | "until" => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    toks.len()
}

/// Splits the tokens `from..to` at top-level `,` and `;` (function bodies
/// and brackets are skipped over). Empty pieces are dropped.
#[must_use]
pub fn split_top(toks: &[Token], from: usize, to: usize) -> Vec<(usize, usize)> {
    let mut pieces = Vec::new();
    let mut start = from;
    let mut at = from;
    let to = to.min(toks.len());
    while at < to {
        let tok = &toks[at];
        if tok.is("function") {
            at = block_end(toks, at);
        } else if tok.is("(") || tok.is("{") || tok.is("[") {
            at = matching(toks, at);
        } else if tok.is(",") || tok.is(";") {
            if at > start {
                pieces.push((start, at));
            }
            start = at + 1;
        }
        at += 1;
    }
    if to > start {
        pieces.push((start, to));
    }
    pieces
}

/// What the registration scan found.
#[derive(Debug, Default)]
pub struct Scan {
    /// `t.on` calls with a literal event.
    pub hooks: usize,
    /// `t.command` calls.
    pub commands: usize,
    /// `function` token index to the roles it is registered for.
    pub handlers: HashMap<usize, u8>,
    /// bn-1s43: what each registration names, in source order: the line
    /// and `on <event>` or `command <name>` (`?` when the name is not a
    /// literal), escaped and bounded (`scripts trust` shows it).
    pub registered: Vec<(u32, String)>,
    /// `function` token index to the phase of the hooks it is registered
    /// for ([`Phase::Other`] when they differ).
    pub phases: HashMap<usize, Phase>,
}

/// bn-1s43: the longest name kept in [`Scan::registered`], in characters.
const REGISTERED_NAME_MAX: usize = 80;

/// bn-1s43: the most entries kept in [`Scan::registered`].
pub const REGISTERED_MAX: usize = 64;

/// bn-1s43: a registration's name for [`Scan::registered`]: the literal,
/// escaped and cut to [`REGISTERED_NAME_MAX`], or `?`.
fn registered_name(toks: &[Token], range: Option<&(usize, usize)>) -> String {
    match range {
        Some(&(s, e)) if e - s == 1 && toks[s].kind == Kind::Str => {
            let name: String = toks[s].text.chars().take(REGISTERED_NAME_MAX).collect();
            let cut = if toks[s].text.chars().count() > REGISTERED_NAME_MAX {
                "..."
            } else {
                ""
            };
            format!("{}{cut}", shown_plain(&name))
        }
        _ => "?".to_owned(),
    }
}

/// bn-1s43: `text` with every character that could make it display as
/// something else escaped: controls, bidirectional controls, zero-width
/// and other format characters, line separators.
fn shown_plain(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let disguising = c.is_control()
                || matches!(
                    c,
                    '\u{00ad}'
                        | '\u{061c}'
                        | '\u{180e}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}'
                        | '\u{feff}'
                );
            if disguising {
                c.escape_unicode().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

fn register(found: &mut Scan, line: u32, what: String) {
    if found.registered.len() < REGISTERED_MAX {
        found.registered.push((line, what));
    }
}

/// Scans every `alias.on(...)` and `alias.command(...)` call.
#[must_use]
pub fn scan(toks: &[Token], aliases: &Aliases, out: &mut Vec<Finding>) -> Scan {
    let mut found = Scan::default();
    let named = named_functions(toks);
    let mut at = 0;
    while at < toks.len() {
        let tok = &toks[at];
        if tok.is_name()
            && !(at > 0 && (toks[at - 1].is(".") || toks[at - 1].is(":")))
            && let Some(base) = aliases.get(&tok.text)
            && (!base.is_empty() || toks.get(at + 1).is_some_and(|t| t.is(".")))
        {
            let mut segments: Vec<&str> = base.iter().map(String::as_str).collect();
            let mut next = at + 1;
            while toks.get(next).is_some_and(|t| t.is("."))
                && let Some(field) = toks.get(next + 1).filter(|t| t.is_name())
            {
                segments.push(field.text.as_str());
                next += 2;
            }
            if toks.get(next).is_some_and(|t| t.is("(")) {
                match segments.as_slice() {
                    ["on"] => check_on(toks, next, tok.line, &named, &mut found, out),
                    ["command"] => check_command(toks, next, tok.line, &named, &mut found, out),
                    _ => {}
                }
            } else if toks.get(next).is_some_and(|t| t.is("{")) {
                // bn-dev6: `t.check.passive{...}`, `t.check.active{...}`, `t.lead{...}`.
                let role = match segments.as_slice() {
                    ["check", "passive"] | ["lead"] => Some(PASSIVE),
                    ["check", "active"] => Some(ACTIVE),
                    _ => None,
                };
                if let Some(role) = role {
                    run_handler(toks, next, role, &named, &mut found);
                }
            }
        }
        at += 1;
    }
    found
}

/// bn-dev6: records the `run = function` (or `run = name`) key of the options
/// table opened at `open` as a handler of `role`.
fn run_handler(
    toks: &[Token],
    open: usize,
    role: u8,
    named: &HashMap<String, usize>,
    found: &mut Scan,
) {
    let close = matching(toks, open);
    for (s, e) in split_top(toks, open + 1, close) {
        if toks[s].is_name()
            && toks[s].text == "run"
            && toks.get(s + 1).is_some_and(|t| t.is("="))
            && e > s + 2
        {
            handler(toks, (s + 2, e), (role, Phase::Other), named, found);
        }
    }
}

/// `name` to the index of its `function` keyword, for `local function f`,
/// `function f`, and `f = function`.
fn named_functions(toks: &[Token]) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (at, tok) in toks.iter().enumerate() {
        if tok.is("function")
            && let Some(name) = toks.get(at + 1)
            && name.is_name()
            && toks.get(at + 2).is_some_and(|t| t.is("("))
        {
            map.entry(name.text.clone()).or_insert(at);
        }
        if tok.is_name()
            && toks.get(at + 1).is_some_and(|t| t.is("="))
            && toks.get(at + 2).is_some_and(|t| t.is("function"))
            && !(at > 0 && (toks[at - 1].is(".") || toks[at - 1].is(":")))
        {
            map.entry(tok.text.clone()).or_insert(at + 2);
        }
    }
    map
}

const fn finding(line: u32, severity: Severity, code: &'static str, message: String) -> Finding {
    Finding {
        line: Some(line),
        severity,
        code,
        message,
        detail: None,
        fix: None,
    }
}

/// Records `range` as the handler of a registration, when it is a function
/// literal or the name of a function defined in the file. Returns false when
/// the argument is plainly not a function.
fn handler(
    toks: &[Token],
    range: (usize, usize),
    (role, phase): (u8, Phase),
    named: &HashMap<String, usize>,
    found: &mut Scan,
) -> bool {
    let (s, e) = range;
    let first = &toks[s];
    let mut register = |at: usize| {
        *found.handlers.entry(at).or_default() |= role;
        found
            .phases
            .entry(at)
            .and_modify(|p| {
                if *p != phase {
                    *p = Phase::Other;
                }
            })
            .or_insert(phase);
    };
    if first.is("function") {
        register(s);
        return true;
    }
    if e - s == 1 {
        if first.is_name() {
            if let Some(&at) = named.get(&first.text) {
                register(at);
            }
            return true;
        }
        return !matches!(first.kind, Kind::Str | Kind::Number)
            && !first.is("nil")
            && !first.is("true")
            && !first.is("false");
    }
    !first.is("{")
}

fn check_on(
    toks: &[Token],
    open: usize,
    line: u32,
    named: &HashMap<String, usize>,
    found: &mut Scan,
    out: &mut Vec<Finding>,
) {
    let close = matching(toks, open);
    let args = split_top(toks, open + 1, close);
    register(
        found,
        line,
        format!("on {}", registered_name(toks, args.first())),
    );
    let Some(&(s0, e0)) = args.first() else {
        let mut f = finding(
            line,
            Severity::Error,
            "missing-event",
            format!("t.on needs an event name first (one of {})", event_names()),
        );
        f.fix = Some(r#"t.on("request", function(flow) ... end)"#.to_owned());
        out.push(f);
        return;
    };
    let mut event = None;
    if e0 - s0 == 1 && toks[s0].kind == Kind::Str {
        let name = &toks[s0].text;
        found.hooks += 1;
        event = HookEvent::parse(name);
        if event.is_none() {
            {
                let suggestion = nearest(name, HookEvent::ALL.map(HookEvent::as_str));
                let mut f = finding(
                    toks[s0].line,
                    Severity::Error,
                    "unknown-event",
                    format!(
                        "t.on: unknown event `{}`.{} Valid events are: {}",
                        shown(name),
                        suggestion.map_or_else(String::new, |n| format!(" Did you mean `{n}`?")),
                        event_names()
                    ),
                );
                f.fix = suggestion.map(|n| format!("t.on(\"{n}\", ...)"));
                out.push(f);
            }
        }
    }
    let lifecycle = matches!(event, Some(HookEvent::Start | HookEvent::Stop));
    let Some(&last) = args.last().filter(|_| args.len() >= 2) else {
        let mut f = finding(
            line,
            Severity::Error,
            "missing-handler",
            "t.on needs a function after the event name".to_owned(),
        );
        f.fix = Some(r#"t.on("request", function(flow) ... end)"#.to_owned());
        out.push(f);
        return;
    };
    let role = if lifecycle { 0 } else { HOOK };
    if !handler(toks, last, (role, Phase::of(event)), named, found) {
        out.push(finding(
            toks[last.0].line,
            Severity::Error,
            "handler-not-function",
            "t.on: the last argument must be a function".to_owned(),
        ));
    }
    if args.len() >= 3 {
        check_on_options(toks, args[1], event, out);
    }
}

fn check_on_options(
    toks: &[Token],
    range: (usize, usize),
    event: Option<HookEvent>,
    out: &mut Vec<Finding>,
) {
    let (s, e) = range;
    if !toks[s].is("{") {
        if matches!(toks[s].kind, Kind::Str | Kind::Number) {
            out.push(finding(
                toks[s].line,
                Severity::Error,
                "bad-options",
                format!(
                    "t.on: the options are a table ({{filter = \"...\"}}), not {}",
                    if toks[s].kind == Kind::Str {
                        "a string"
                    } else {
                        "a number"
                    }
                ),
            ));
        }
        return;
    }
    let end = matching(toks, s).min(e);
    for (fs, fe) in split_top(toks, s + 1, end) {
        if fe - fs < 3 || !toks[fs].is_name() || !toks[fs + 1].is("=") {
            continue;
        }
        let key = &toks[fs].text;
        if !OPTIONS.contains(&key.as_str()) {
            let suggestion = nearest(key, OPTIONS.iter().copied());
            let mut f = finding(
                toks[fs].line,
                Severity::Error,
                "unknown-option",
                format!(
                    "t.on: unknown option `{}`.{} Options are: {}",
                    shown(key),
                    suggestion.map_or_else(String::new, |n| format!(" Did you mean `{n}`?")),
                    OPTIONS.join(", ")
                ),
            );
            f.fix = suggestion.map(|n| format!("{{ {n} = ... }}"));
            out.push(f);
            continue;
        }
        if fe - fs == 3 && toks[fs + 2].kind == Kind::Str {
            let text = &toks[fs + 2].text;
            let line = toks[fs + 2].line;
            if matches!(event, Some(HookEvent::Start | HookEvent::Stop)) {
                out.push(finding(
                    line,
                    Severity::Error,
                    "filter-on-lifecycle-hook",
                    "t.on: the start and stop hooks have no flow, so they take no filter"
                        .to_owned(),
                ));
            } else if let Err(error) = teapot_core::filter::parse(text) {
                let rendered = error.render(text);
                let message = rendered
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .trim_start_matches("error: ")
                    .to_owned();
                let mut f = finding(
                    line,
                    Severity::Error,
                    "bad-filter",
                    format!("t.on: bad filter: {}", shown(&message)),
                );
                f.detail = Some(shown_block(rendered.trim_end()));
                out.push(f);
            }
        }
    }
}

/// Multi-line text with control characters (other than newlines) escaped.
fn shown_block(text: &str) -> String {
    text.lines().map(shown).collect::<Vec<_>>().join("\n")
}

fn check_command(
    toks: &[Token],
    open: usize,
    line: u32,
    named: &HashMap<String, usize>,
    found: &mut Scan,
    out: &mut Vec<Finding>,
) {
    let close = matching(toks, open);
    let args = split_top(toks, open + 1, close);
    found.commands += 1;
    register(
        found,
        line,
        format!("command {}", registered_name(toks, args.first())),
    );
    let Some(&(s0, e0)) = args.first() else {
        let mut f = finding(
            line,
            Severity::Error,
            "missing-command-name",
            "t.command needs a name first".to_owned(),
        );
        f.fix = Some(
            r#"t.command("script.name", { summary = "..." }, function(args) ... end)"#.to_owned(),
        );
        out.push(f);
        return;
    };
    if e0 - s0 == 1 && toks[s0].kind == Kind::Str {
        let name = &toks[s0].text;
        let bad = name.is_empty()
            || name.chars().any(|c| c.is_whitespace() || c.is_control())
            || name.starts_with('.')
            || name.ends_with('.');
        if bad {
            out.push(finding(
                toks[s0].line,
                Severity::Error,
                "bad-command-name",
                format!(
                    "t.command: `{}` is not a command name: use dotted words such as `orders.dump`",
                    shown(name)
                ),
            ));
        }
    }
    let Some(&last) = args.last().filter(|_| args.len() >= 2) else {
        out.push(finding(
            line,
            Severity::Error,
            "missing-handler",
            "t.command needs a function after the name".to_owned(),
        ));
        return;
    };
    if !handler(toks, last, (COMMAND, Phase::Other), named, found) {
        out.push(finding(
            toks[last.0].line,
            Severity::Error,
            "handler-not-function",
            "t.command: the last argument must be a function".to_owned(),
        ));
    }
    if args.len() >= 3 && toks[args[1].0].is("{") {
        check_command_options(toks, args[1], out);
    }
}

fn check_command_options(toks: &[Token], range: (usize, usize), out: &mut Vec<Finding>) {
    let (s, e) = range;
    let end = matching(toks, s).min(e);
    for (fs, fe) in split_top(toks, s + 1, end) {
        if fe - fs < 3 || !toks[fs].is_name() || !toks[fs + 1].is("=") {
            continue;
        }
        let key = &toks[fs].text;
        if !COMMAND_OPTIONS.contains(&key.as_str()) {
            let suggestion = nearest(key, COMMAND_OPTIONS.iter().copied());
            let mut f = finding(
                toks[fs].line,
                Severity::Error,
                "unknown-option",
                format!(
                    "t.command: unknown option `{}`.{} Known options: {}",
                    shown(key),
                    suggestion.map_or_else(String::new, |n| format!(" Did you mean `{n}`?")),
                    COMMAND_OPTIONS.join(", ")
                ),
            );
            f.fix = suggestion.map(|n| format!("{{ {n} = ... }}"));
            out.push(f);
        } else if key == "level" && fe - fs == 3 && toks[fs + 2].kind == Kind::Number {
            let text = &toks[fs + 2].text;
            if !matches!(text.as_str(), "1" | "2") {
                let mut f = finding(
                    toks[fs + 2].line,
                    Severity::Error,
                    "bad-level",
                    format!(
                        "t.command: level `{}` cannot be declared: a script command is level 1 or 2 (level 3 is never allowed)",
                        shown(text)
                    ),
                );
                f.fix = Some("level = 2".to_owned());
                out.push(f);
            }
        } else if key == "args" && toks[fs + 2].is("{") {
            check_command_args(toks, fs + 2, out);
        }
    }
}

/// The `args` list of `t.command`: each written-out argument's keys and
/// its `type`, as the loader checks them.
fn check_command_args(toks: &[Token], open: usize, out: &mut Vec<Finding>) {
    let close = matching(toks, open);
    for (as_, ae) in split_top(toks, open + 1, close) {
        if !toks[as_].is("{") {
            continue;
        }
        let end = matching(toks, as_).min(ae);
        for (fs, fe) in split_top(toks, as_ + 1, end) {
            if fe - fs < 3 || !toks[fs].is_name() || !toks[fs + 1].is("=") {
                continue;
            }
            let key = &toks[fs].text;
            if !ARG_KEYS.contains(&key.as_str()) {
                let suggestion = nearest(key, ARG_KEYS.iter().copied());
                let mut f = finding(
                    toks[fs].line,
                    Severity::Error,
                    "unknown-arg-key",
                    format!(
                        "t.command: an argument has no key `{}`.{} Its keys: {}",
                        shown(key),
                        suggestion.map_or_else(String::new, |n| format!(" Did you mean `{n}`?")),
                        ARG_KEYS.join(", ")
                    ),
                );
                f.fix = suggestion.map(|n| format!("{{ {n} = ... }}"));
                out.push(f);
            } else if key == "redact" && fe - fs == 3 && toks[fs + 2].kind == Kind::Str {
                // bn-f11l: the seven words of the loader (the load fails on another).
                let word = &toks[fs + 2].text;
                if crate::registrations::Redact::parse(word).is_none() {
                    let words =
                        crate::registrations::Redact::ALL.map(crate::registrations::Redact::as_str);
                    let suggestion = nearest(word, words);
                    let mut f = finding(
                        toks[fs + 2].line,
                        Severity::Error,
                        "bad-redact",
                        format!(
                            "t.command: `{}` is not a redact word.{} Fix: write redact = one of {}",
                            shown(word),
                            suggestion
                                .map_or_else(String::new, |n| format!(" Did you mean `{n}`?")),
                            words.map(|w| format!("\"{w}\"")).join(", ")
                        ),
                    );
                    f.fix = suggestion.map(|n| format!("redact = \"{n}\""));
                    out.push(f);
                }
            } else if key == "type" && fe - fs == 3 && toks[fs + 2].kind == Kind::Str {
                let kind = &toks[fs + 2].text;
                if crate::registrations::ArgKind::parse(kind).is_none() {
                    let kinds = crate::registrations::ArgKind::ALL
                        .map(crate::registrations::ArgKind::as_str);
                    let suggestion = nearest(kind, kinds);
                    let mut f = finding(
                        toks[fs + 2].line,
                        Severity::Error,
                        "bad-arg-type",
                        format!(
                            "t.command: `{}` is not an argument type.{} Types: {}",
                            shown(kind),
                            suggestion
                                .map_or_else(String::new, |n| format!(" Did you mean `{n}`?")),
                            kinds.join(", ")
                        ),
                    );
                    f.fix = suggestion.map(|n| format!("type = \"{n}\""));
                    out.push(f);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::lex::tokens;
    use super::*;

    #[test]
    fn splits_arguments_around_function_bodies() {
        let toks = tokens(b"f(1, function(a, b) local x, y = 1, 2 end, {a = 1, b = 2})");
        let close = matching(&toks, 1);
        let parts = split_top(&toks, 2, close);
        assert_eq!(parts.len(), 3);
        assert!(toks[parts[1].0].is("function"));
    }

    #[test]
    fn block_end_matches_loops_and_repeat() {
        let toks = tokens(
            b"function() for i = 1, 2 do if x then y() end end repeat z() until q while a do end do end end tail",
        );
        let end = block_end(&toks, 0);
        assert_eq!(toks[end + 1].text, "tail");
    }
}
